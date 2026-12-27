// cluster_health_probes_test.go — prober-level coverage: the sweep
// runner's metric emission, error accounting and abort semantics,
// plus the HEALTH_* env-knob resolution. Per-check behavior lives in
// the check's own domain package tests.
package clusterhealthprobes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops/olm"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/ported"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

// testProber builds a prober with the env-equivalent defaults but
// deterministic seams: DNS always resolves, and the HTTP check points
// at a dead address (fast connection-refused FAIL) unless the test
// overrides Cfg.HTTPContent.URL/HTTPClient. dyn is a fake carrying
// every list-kind the sweep touches unconditionally — the fake
// PANICS on an unregistered GVR List, so tests that exercise the
// CR-scanning checks replace it via testProberDyn.
func testProber(cs *fake.Clientset) *clusterHealthProber {
	return testProberDyn(cs, probetest.OpDyn())
}

func testProberDyn(cs *fake.Clientset, dyn dynamic.Interface) *clusterHealthProber {
	p, err := newClusterHealthProber(shared.Deps{
		Name: "cluster-health-probes",
		CS:   cs, Dyn: dyn,
		CheckRegs: sampleCheckRegs(),
	}, probetest.NewDeps(cs, dyn).Cfg)
	if err != nil {
		panic(err)
	}
	p.LookupHost = func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.1"}, nil
	}
	return p
}

// sampleCheckRegs wires the small representative subset of checks exercised by
// clusterhealthprobes' unit tests without duplicating the 168-row health check
// registry (full 168-check fleet wiring is tested in internal/registry).
func sampleCheckRegs() []shared.CheckReg {
	return []shared.CheckReg{
		{Name: ported.CheckNameDNS, New: ported.NewDNSStatusCheck},
		{Name: ported.CheckNameHTTPContent, New: ported.NewHTTPContentCheck},
		{Name: ported.CheckNamePodRestarts, New: ported.NewPodRestartsCheck},
		{Name: ported.CheckNamePodStatus, New: ported.NewPodStatusCheck},
		{Name: ported.CheckNameResourceQuota, New: ported.NewResourceQuotaCheck},
		{Name: apiserver.CheckNameKCMWorkqueue, New: apiserver.NewKcmWorkqueueCheck},
		{Name: olm.CheckNameOLMHealth, New: olm.NewOlmHealthCheck},
		{Name: gitops.CheckNameImagePullSecretAuditor, New: gitops.NewImagePullSecretAuditorCheck},
	}
}

// ---------------------------------------------------------------------------
// run() — metric emission + error accounting
// ---------------------------------------------------------------------------

// A passing cycle emits OK=1/FAIL=0 for every check under the original
// HealthCheck names and the literal "kuberhealthy" namespace label.
func TestRunEmitsAllChecksPassing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "Prometheus Server is Healthy.")
	}))
	t.Cleanup(srv.Close)

	p := testProber(fake.NewSimpleClientset())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, check := range []string{
		ported.CheckNameDNS, ported.CheckNameHTTPContent, ported.CheckNamePodRestarts,
		ported.CheckNamePodStatus, ported.CheckNameResourceQuota, apiserver.CheckNameKCMWorkqueue,
	} {
		v, ok := probetest.HealthGauge(t, check, "OK")
		if !ok || v != 1 {
			t.Fatalf("kuberhealthy_check{check=%s,status=OK} = %v,%v want 1", check, v, ok)
		}
		v, ok = probetest.HealthGauge(t, check, "FAIL")
		if !ok || v != 0 {
			t.Fatalf("kuberhealthy_check{check=%s,status=FAIL} = %v,%v want 0", check, v, ok)
		}
		m := probetest.FindMetric(t, "kuberhealthy_check_seconds_since_success",
			map[string]string{"check": check, "namespace": "kuberhealthy"})
		if m == nil {
			t.Fatalf("seconds_since_success series missing for %s", check)
		}
	}
}

// A check that keeps failing must report a growing
// seconds_since_success — the stale-alert contract.
func TestRunFailGrowsStaleness(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	// Seed a past success so the fail path has something to measure.
	p.lastPass[ported.CheckNameDNS] = time.Now().Add(-time.Hour)
	p.LookupHost = func(context.Context, string) ([]string, error) {
		return nil, errors.New("SERVFAIL")
	}
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNameDNS, "FAIL"); v != 1 {
		t.Fatalf("dns FAIL gauge = %v, want 1", v)
	}
	m := probetest.FindMetric(t, "kuberhealthy_check_seconds_since_success",
		map[string]string{"check": ported.CheckNameDNS, "namespace": "kuberhealthy"})
	if m == nil || m.GetGauge().GetValue() < 3599 {
		t.Fatalf("seconds_since_success = %v, want ~3600", m.GetGauge().GetValue())
	}
}

// An apiserver List error marks the check FAIL AND counts a queue run
// error, but the cycle still returns nil while other checks probe
// fine — check failures are the metric, not the run result.
func TestRunInfraErrorMarksFail(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver boom")
		})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "Prometheus Server is Healthy.")
	}))
	t.Cleanup(srv.Close)

	p := testProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	errCount := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}
	before := errCount()

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("partial infra failure must not fail the cycle: %v", err)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNamePodRestarts, "FAIL"); v != 1 {
		t.Fatalf("pod-restarts FAIL gauge = %v, want 1 on List error", v)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNamePodStatus, "FAIL"); v != 1 {
		t.Fatalf("pod-status FAIL gauge = %v, want 1 on List error", v)
	}
	// In sampleCheckRegs(), pod-restarts, pod-status-check, and
	// imagepull-secret-auditor all list pods -> 3 run errors.
	if got := errCount() - before; got != 3 {
		t.Fatalf("run errors delta = %v, want 3", got)
	}
}

// infraPassCheck models the check bug the prober must defend against:
// a Result with Pass=true but an Infra error attached (the old
// dragonfly infraClose shape). "Can't tell" must read FAIL.
type infraPassCheck struct{ err error }

func (c infraPassCheck) Run(context.Context) probefw.Result {
	return probefw.Result{Pass: true, Infra: c.err}
}

func TestRunCheckIsolatedInfraErrorIsFail(t *testing.T) {
	out := runCheckIsolated(checkEntry{
		name: "infra-pass", check: infraPassCheck{err: errors.New("api down")},
	}, t.Context(), time.Minute)
	if !out.ran {
		t.Fatal("check must have run")
	}
	if out.pass {
		t.Fatalf("Result{Pass:true, Infra:err} must become a FAIL verdict: %+v", out)
	}
	if out.infra == nil {
		t.Fatal("infra error must be carried through for the run's single IncError")
	}
	if clean := runCheckIsolated(checkEntry{
		name: "clean", check: infraPassCheck{},
	}, t.Context(), time.Minute); !clean.pass {
		t.Fatalf("a clean pass must still pass: %+v", clean)
	}
}

// A cancelled sweep context (SIGTERM during rollout/shutdown) aborts
// the run silently: no FAIL series — a dying pod emitting FAIL=1 would
// leave a fake health signal behind — and no run-error increment. The
// DNS probe cancels mid-sweep to simulate the shutdown landing inside
// the first check.
func TestRunAbortEmitsNothing(t *testing.T) {
	cctx, cancel := context.WithCancel(t.Context())
	p := testProber(fake.NewSimpleClientset())
	p.LookupHost = func(context.Context, string) ([]string, error) {
		cancel() // SIGTERM lands mid-sweep
		return []string{"10.0.0.1"}, nil
	}

	snapshot := func() map[string]float64 {
		out := map[string]float64{}
		for _, check := range []string{ported.CheckNameDNS, ported.CheckNameHTTPContent,
			ported.CheckNamePodRestarts, ported.CheckNamePodStatus, ported.CheckNameResourceQuota} {
			for _, status := range []string{"OK", "FAIL"} {
				if v, ok := probetest.HealthGauge(t, check, status); ok {
					out[check+"/"+status] = v
				}
			}
		}
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m != nil {
			out["run-errors"] = m.GetCounter().GetValue()
		}
		return out
	}
	before := snapshot()

	if err := p.run(cctx); err != nil {
		t.Fatalf("aborted sweep must return nil, got %v", err)
	}
	after := snapshot()
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("series %q changed by aborted run: %v -> %v",
				k, v, after[k])
		}
	}
	if len(after) != len(before) {
		t.Fatalf("aborted run emitted new series: %v -> %v", before, after)
	}
}

// Regression test for the CI scheduling race where check #0 (DNS) yields
// slightly while concurrent workers enter olm-subscription-health's
// unmemoized installplans scan right as the sweep context cancels:
// direct IncError paths inside checks must suppress context.Canceled so
// an aborted sweep never leaks a +1 run-errors increment.
func TestRunAbortMidSweepConcurrentInstallPlanScanEmitsNothing(t *testing.T) {
	cctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	dyn := probetest.OpDyn()
	var once sync.Once
	subsListed := make(chan struct{})
	dyn.PrependReactor("list", "subscriptions", func(ktesting.Action) (bool, runtime.Object, error) {
		once.Do(func() {
			cancel()
			close(subsListed)
		})
		return false, nil, nil
	})

	p := testProberDyn(fake.NewSimpleClientset(), dyn)
	p.LookupHost = func(context.Context, string) ([]string, error) {
		select {
		case <-subsListed:
		case <-time.After(5 * time.Second):
			cancel()
		}
		return []string{"10.0.0.1"}, nil
	}

	errCount := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}
	beforeErrs := errCount()
	if err := p.run(cctx); err != nil {
		t.Fatalf("aborted sweep must return nil, got %v", err)
	}
	if afterErrs := errCount(); afterErrs != beforeErrs {
		t.Fatalf("aborted mid-sweep run incremented run-errors: %v -> %v", beforeErrs, afterErrs)
	}
}

// HEALTH_* env knobs: garbage strings, zero and negative values must
// not silently produce dangerous config — HEALTH_CHECK_TIMEOUT=0
// would instant-fail every probe, HEALTH_MAX_POD_RESTARTS=-1 would
// flag every container, and a 0s interval would panic the ticker.
// Each falls back to the default (and logs a warning) via the shared
// env helpers.
func TestHealthEnvKnobsClampBadValues(t *testing.T) {
	// Unset → defaults.
	for _, k := range []string{
		"HEALTH_CHECK_TIMEOUT", "HEALTH_POD_SKIP_DURATION",
		"HEALTH_KCM_LEASE_MAX_AGE", "HEALTH_KCM_FREEZE_MIN_AGE",
		"HEALTH_MAX_POD_RESTARTS", "HEALTH_RESOURCE_QUOTA_THRESHOLD",
		"CLUSTER_HEALTH_PROBES_INTERVAL",
	} {
		t.Setenv(k, "")
	}
	cfg := healthProbeConfigFromEnv()
	if cfg.Timeouts.Check != 30*time.Second || cfg.Timeouts.PerCheck != 2*time.Minute {
		t.Fatalf("unset env produced non-default config: %+v", cfg)
	}

	// Zero/negative durations → default, not instant-fail/panic.
	for _, v := range []string{"0", "0s", "-5s", "garbage"} {
		t.Setenv("HEALTH_CHECK_TIMEOUT", v)
		if got := healthProbeConfigFromEnv().Timeouts.Check; got != 30*time.Second {
			t.Fatalf("HEALTH_CHECK_TIMEOUT=%q → checkTimeout %v, want 30s default", v, got)
		}
	}
	// A parseable positive value wins.
	t.Setenv("HEALTH_CHECK_TIMEOUT", "15s")
	if got := healthProbeConfigFromEnv().Timeouts.Check; got != 15*time.Second {
		t.Fatalf("HEALTH_CHECK_TIMEOUT=15s → %v, want 15s", got)
	}
}

// A roster that shrinks between passes must not strand lastPass
// entries for checks it no longer sweeps: the pass after the shrink
// prunes the dropped check's entry while keeping the survivors — a
// failed survivor keeps its seeded stamp (no pass, no re-stamp), a
// passing survivor is re-stamped as usual. The roster is boot-time
// today, so this only guards a future dynamic roster.
func TestRunShrunkRosterPrunesLastPass(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	// Seed entries as if an earlier pass had recorded passes — the
	// TestRunFailGrowsStaleness seeding convention. HTTP content
	// fails on the dead default URL, DNS passes on the fake resolver.
	seeded := time.Now().Add(-time.Hour)
	for _, name := range []string{
		ported.CheckNameDNS, ported.CheckNameHTTPContent,
		gitops.CheckNameImagePullSecretAuditor,
	} {
		p.lastPass[name] = seeded
	}

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("full-roster run: %v", err)
	}
	if _, ok := p.lastPass[gitops.CheckNameImagePullSecretAuditor]; !ok {
		t.Fatalf("full-roster pass lost %q before the shrink", gitops.CheckNameImagePullSecretAuditor)
	}

	// Shrink the roster the way a future dynamic registry would:
	// only the first two checks (DNS, HTTP content) survive.
	p.checks = p.checks[:2]
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("shrunk-roster run: %v", err)
	}
	if _, ok := p.lastPass[gitops.CheckNameImagePullSecretAuditor]; ok {
		t.Fatalf("shrunk roster kept stale lastPass entry for %q", gitops.CheckNameImagePullSecretAuditor)
	}
	if got := p.lastPass[ported.CheckNameHTTPContent]; !got.Equal(seeded) {
		t.Fatalf("failing survivor's lastPass = %v, want seeded %v untouched", got, seeded)
	}
	if got, ok := p.lastPass[ported.CheckNameDNS]; !ok || got.Equal(seeded) {
		t.Fatalf("passing survivor's lastPass = %v,%v, want re-stamped past %v", got, ok, seeded)
	}
}

// parallelProbeCheck blocks until ALL pool members are running
// simultaneously, then reports — a serial sweep would starve the
// wait and leave serial=true, failing the test. verdict lets one
// member carry a FAIL so the outcome accounting is asserted too.
type parallelProbeCheck struct {
	started    *atomic.Int32
	allStarted chan struct{}
	once       *sync.Once
	serial     bool
	verdict    func() probefw.Result
}

func (c *parallelProbeCheck) Run(ctx context.Context) probefw.Result {
	if ctx.Err() != nil {
		return probefw.Result{Pass: false, Why: "cancelled"}
	}
	if c.started.Add(1) >= defaultCheckParallelism {
		c.once.Do(func() { close(c.allStarted) })
	}
	select {
	case <-c.allStarted:
	case <-time.After(3 * time.Second):
		c.serial = true // sweep is not running the pool concurrently
	}
	return c.verdict()
}

// TestRunBoundedParallelism pins the B9 worker-pool contract: a full
// wave of defaultCheckParallelism checks runs CONCURRENTLY (each observes
// every sibling mid-Run — the serial loop could never do that), every
// verdict is reported exactly once under its own series, a FAIL
// without Infra stays metric-only (no run error), and lastPass
// carries the whole roster.
func TestRunBoundedParallelism(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	started := &atomic.Int32{}
	allStarted := make(chan struct{})
	var once sync.Once
	failing := defaultCheckParallelism - 1
	checks := make([]checkEntry, defaultCheckParallelism)
	names := make([]string, defaultCheckParallelism)
	for i := range checks {
		name := fmt.Sprintf("parallel-probe-%d", i)
		names[i] = name
		verdict := func() probefw.Result { return probefw.Result{Pass: true} }
		if i == failing {
			verdict = func() probefw.Result {
				return probefw.Result{Pass: false, Why: "synthetic gray failure"}
			}
		}
		checks[i] = checkEntry{name: name, check: &parallelProbeCheck{
			started: started, allStarted: allStarted, once: &once, verdict: verdict,
		}}
	}
	p.checks = checks

	// Run errors are a package-shared counter (other tests in this
	// binary bump it) — assert the DELTA across this run, not zero.
	runErrsBefore := 0.0
	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
		map[string]string{"queue": p.Name}); m != nil {
		runErrsBefore = m.GetCounter().GetValue()
	}
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("parallel run: %v", err)
	}
	for i, c := range checks {
		probe := c.check.(*parallelProbeCheck)
		if probe.serial {
			t.Fatalf("check %d ran without full-pool concurrency — sweep serialized", i)
		}
		wantOK, wantFAIL := 1.0, 0.0
		if i == failing {
			wantOK, wantFAIL = 0.0, 1.0
		}
		if ok, _ := probetest.HealthGauge(t, names[i], "OK"); ok != wantOK {
			t.Fatalf("check %s OK series = %v, want %v", names[i], ok, wantOK)
		}
		if fail, _ := probetest.HealthGauge(t, names[i], "FAIL"); fail != wantFAIL {
			t.Fatalf("check %s FAIL series = %v, want %v", names[i], fail, wantFAIL)
		}
		if i != failing { // lastPass stamps PASSes only
			if _, ok := p.lastPass[names[i]]; !ok {
				t.Fatalf("check %s missing from lastPass", names[i])
			}
		}
	}
	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
		map[string]string{"queue": p.Name}); m != nil &&
		m.GetCounter().GetValue()-runErrsBefore != 0 {
		t.Fatalf("metric-only FAIL bumped run errors: +%v",
			m.GetCounter().GetValue()-runErrsBefore)
	}
}

type funcCheck struct {
	fn func(context.Context) probefw.Result
}

func (f funcCheck) Run(ctx context.Context) probefw.Result { return f.fn(ctx) }

// Streaming commit must publish completed prefix checks immediately
// instead of blocking behind g.SetLimit(6) until the whole pool drains.
func TestRunStreamingCommitBeforePoolDrains(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	releaseTail := make(chan struct{})
	defer func() {
		select {
		case <-releaseTail:
		default:
			close(releaseTail)
		}
	}()

	checks := make([]checkEntry, defaultCheckParallelism+2)
	checks[0] = checkEntry{
		name: "stream-prefix-0",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			return probefw.Result{Pass: true}
		}},
	}
	for i := 1; i <= defaultCheckParallelism; i++ {
		checks[i] = checkEntry{
			name: fmt.Sprintf("stream-blocker-%d", i),
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-releaseTail:
				case <-ctx.Done():
				}
				return probefw.Result{Pass: true}
			}},
		}
	}
	checks[len(checks)-1] = checkEntry{
		name: "stream-tail",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			return probefw.Result{Pass: true}
		}},
	}
	p.checks = checks

	done := make(chan error, 1)
	go func() {
		done <- p.run(t.Context())
	}()

	committedEarly := false
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for !committedEarly {
		if v, ok := probetest.HealthGauge(t, "stream-prefix-0", "OK"); ok && v == 1 {
			committedEarly = true
			break
		}
		select {
		case <-tick.C:
		case <-timer.C:
			goto donePoll
		}
	}
donePoll:
	close(releaseTail)
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	if !committedEarly {
		t.Fatal("prefix check stream-prefix-0 did not commit before tail blockers drained")
	}
}

func TestRunDeadlineExceededIncErrorVsCanceled(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	p.checks = []checkEntry{{
		name: "slow-deadline-check",
		check: funcCheck{fn: func(ctx context.Context) probefw.Result {
			<-ctx.Done()
			return probefw.Result{Pass: true}
		}},
	}}

	runErrs := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}

	before := runErrs()
	dctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	if err := p.run(dctx); err != nil {
		t.Fatalf("run must return nil on DeadlineExceeded after counting IncError: %v", err)
	}
	if delta := runErrs() - before; delta != 1 {
		t.Fatalf("DeadlineExceeded run_errors delta = %v, want 1", delta)
	}

	// Verify Periodic.RunTimeout hits DeadlineExceeded and increments
	// run_errors exactly once (no double-counting). Guarantee stop()
	// runs after the first invocation even if RunTimeout expires before
	// runCheckIsolated enters check.Run under heavy -race load.
	beforePeriodic := runErrs()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	per := &shared.Periodic{
		Name:       p.Name,
		Interval:   time.Second,
		RunTimeout: 50 * time.Millisecond,
		Fn: func(c context.Context) error {
			defer stop()
			return p.run(c)
		},
	}
	p.checks = []checkEntry{{
		name: "slow-periodic-deadline",
		check: funcCheck{fn: func(c context.Context) probefw.Result {
			<-c.Done()
			return probefw.Result{Pass: true}
		}},
	}}
	if err := per.Start(ctx); err != nil {
		t.Fatalf("Periodic.Start: %v", err)
	}
	if delta := runErrs() - beforePeriodic; delta != 1 {
		t.Fatalf("Periodic RunTimeout run_errors delta = %v, want 1 (no double-count)", delta)
	}
}

func TestRunCheckIsolatedTimeoutBlocksPass(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	p.Cfg.Timeouts.PerCheck = 10 * time.Millisecond
	p.checks = []checkEntry{{
		name: "ignore-ctx-timeout",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			time.Sleep(35 * time.Millisecond)
			return probefw.Result{Pass: true}
		}},
	}}

	out := runCheckIsolated(p.checks[0], t.Context(), 10*time.Millisecond)
	if !out.timedOut {
		t.Fatal("expected out.timedOut == true")
	}
	if out.pass {
		t.Fatalf("timed-out check must not report pass=true: %+v", out)
	}
	if out.why == "" {
		t.Fatal("timed-out check must carry non-empty why")
	}

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if fail, ok := probetest.HealthGauge(t, "ignore-ctx-timeout", "FAIL"); !ok || fail != 1 {
		t.Fatalf("timed-out check FAIL gauge = %v,%v want 1", fail, ok)
	}
	if _, stamped := p.lastPass["ignore-ctx-timeout"]; stamped {
		t.Fatal("timed-out check must not stamp lastPass")
	}
}

func TestRunCheckIsolatedPanicCapturesStack(t *testing.T) {
	out := runCheckIsolated(checkEntry{
		name: "panicking-check",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			panic("boom-stack")
		}},
	}, t.Context(), time.Minute)
	if out.pass {
		t.Fatalf("panicking check must fail: %+v", out)
	}
	if out.infra == nil || !strings.Contains(out.infra.Error(), "boom-stack") {
		t.Fatalf("infra error = %v, want panic message", out.infra)
	}
	if !strings.Contains(out.stack, "TestRunCheckIsolatedPanicCapturesStack") {
		t.Fatalf("captured stack missing caller frame: %q", out.stack)
	}
}

func TestSharedHealsRetainsMultiHourCooldownsAndBootUsesInjectedClock(t *testing.T) {
	cur := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	p := testProber(cs)
	if p.boot.IsZero() {
		t.Fatal("expected non-zero boot timestamp from deps.Now()")
	}
	p.Now = func() time.Time { return cur }
	p.boot = cur

	p.checks = []checkEntry{{
		name:  "noop-check",
		check: funcCheck{fn: func(context.Context) probefw.Result { return probefw.Result{Pass: true} }},
	}}

	// Seed 2h, 6h, and 24h cooldown entries via sharedHeals ledger.
	p.Heals.Stamp("cnpg/standby-1", cur)
	p.Heals.Stamp("pvc-expand/ns/claim", cur)
	p.Heals.Stamp("linkerd-sync/ns/svc", cur)

	// Advance +5h (exceeds old 1h sharedHealsMaxAge, still inside 6h and 24h cooldowns).
	cur = cur.Add(5 * time.Hour)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("prober run at +5h: %v", err)
	}
	if !p.Heals.CooledDown("pvc-expand/ns/claim", 6*time.Hour, cur) {
		t.Fatal("6h cooldown entry was prematurely pruned by sharedHealsMaxAge")
	}
	if !p.Heals.CooledDown("linkerd-sync/ns/svc", 24*time.Hour, cur) {
		t.Fatal("24h cooldown entry was prematurely pruned by sharedHealsMaxAge")
	}

	// Advance past 24h (now +25h from seed) -> entries are pruned.
	cur = cur.Add(20 * time.Hour)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("prober run at +25h: %v", err)
	}
	if p.Heals.CooledDown("linkerd-sync/ns/svc", 24*time.Hour, cur) {
		t.Fatal("expired 24h entry should be pruned at +25h")
	}
}

func TestSnapshotParallelismSlowMemoAndForceDryRun(t *testing.T) {
	t.Setenv("HEALTH_CHECK_PARALLELISM", "3")

	cs := fake.NewSimpleClientset()
	releasePods := make(chan struct{})
	defer close(releasePods)
	podsEntered := make(chan struct{})
	var podsOnce sync.Once
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podsOnce.Do(func() { close(podsEntered) })
		<-releasePods
		return false, nil, nil
	})

	p := testProber(cs)
	p.NodeReader = nopNodeReader{}
	p.parallelism = clampCheckParallelism(3)
	p.Cfg.Timeouts.PerCheck = 60 * time.Millisecond

	var slowAFinished, slowBFinished, fastPassed, sawForceDryRun atomic.Bool
	var fastErrMsg atomic.Value
	p.checks = []checkEntry{
		{
			name: "slow-pods-a",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				_, err := p.AllPods(ctx)
				slowAFinished.Store(true)
				if err == nil {
					return probefw.Result{Pass: true}
				}
				return probefw.Result{Infra: err}
			}},
		},
		{
			name: "slow-pods-b",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-podsEntered:
				case <-ctx.Done():
					return probefw.Result{Infra: ctx.Err()}
				}
				_, err := p.AllPods(ctx)
				slowBFinished.Store(true)
				if err == nil {
					return probefw.Result{Pass: true}
				}
				return probefw.Result{Infra: err}
			}},
		},
		{
			name: "fast-nodes-dryrun",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-podsEntered:
				case <-ctx.Done():
					fastErrMsg.Store(fmt.Sprintf("waited podsEntered: %v", ctx.Err()))
					return probefw.Result{Infra: ctx.Err()}
				}
				if _, err := p.AllNodes(ctx); err != nil {
					fastErrMsg.Store(fmt.Sprintf("AllNodes: %v", err))
					return probefw.Result{Infra: err}
				}
				sawForceDryRun.Store(heal.IsDryRunContext(ctx))
				fastPassed.Store(true)
				return probefw.Result{Pass: true}
			}},
		},
	}

	start := time.Now()
	if err := p.run(heal.WithForceDryRun(t.Context())); err != nil {
		t.Fatalf("p.run failed: %v", err)
	}
	elapsed := time.Since(start)

	if !slowAFinished.Load() || !slowBFinished.Load() {
		t.Fatalf("expected both stalled-snapshot waiters to honor PerCheck deadline (a=%v b=%v)",
			slowAFinished.Load(), slowBFinished.Load())
	}
	if !fastPassed.Load() {
		t.Fatalf("expected fast check to run concurrently under HEALTH_CHECK_PARALLELISM without starving (err=%v)", fastErrMsg.Load())
	}
	if !sawForceDryRun.Load() {
		t.Fatal("expected heal.WithForceDryRun context flag propagated into concurrent checks")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("sweep took %v; expected quick PerCheck exit on stalled memo", elapsed)
	}
}

type nopNodeReader struct{}

func (nopNodeReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return nil
}

type providerFuncCheck struct {
	timeout time.Duration
	fn      func(context.Context) probefw.Result
}

func (c providerFuncCheck) Run(ctx context.Context) probefw.Result { return c.fn(ctx) }
func (c providerFuncCheck) PerCheckTimeout() time.Duration         { return c.timeout }

func TestRunCheckIsolatedHonorsPerCheckTimeoutProvider(t *testing.T) {
	defaultPerCheck := 40 * time.Millisecond
	wantExtended := 220 * time.Millisecond

	extended := runCheckIsolated(checkEntry{
		name: "kine-cnpg-maint",
		check: providerFuncCheck{
			timeout: wantExtended,
			fn: func(ctx context.Context) probefw.Result {
				select {
				case <-time.After(80 * time.Millisecond):
					return probefw.Result{Pass: true}
				case <-ctx.Done():
					return probefw.Result{Infra: ctx.Err()}
				}
			},
		},
	}, t.Context(), defaultPerCheck)
	if !extended.pass || extended.timedOut {
		t.Fatalf("PerCheckTimeoutProvider check failed prematurely: %+v", extended)
	}

	plain := runCheckIsolated(checkEntry{
		name: "ordinary-check",
		check: funcCheck{fn: func(ctx context.Context) probefw.Result {
			select {
			case <-time.After(150 * time.Millisecond):
				return probefw.Result{Pass: true}
			case <-ctx.Done():
				return probefw.Result{Infra: ctx.Err()}
			}
		}},
	}, t.Context(), defaultPerCheck)
	if !plain.timedOut || plain.pass {
		t.Fatalf("plain check did not enforce default 40ms timeout: %+v", plain)
	}
}
