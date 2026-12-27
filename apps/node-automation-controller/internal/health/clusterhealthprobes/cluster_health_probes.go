// cluster_health_probes.go — the sweep module root: Setup and the
// prober. The 161 checks it drives live in per-domain subpackages
// under internal/health on top of the shared probefw framework (checks
// needing longer deadlines such as kine-cnpg-maint implement
// probefw.PerCheckTimeoutProvider); the roster itself is a registry
// concern — every check is a CheckReg row in internal/registry,
// collected into Deps.CheckRegs in registry order, which IS the sweep
// order:
//
//   - ported — the kuberhealthy health checks ported to run in-process
//     rather than as separate checker Pods.
//   - watchdogs — the workqueue/control-plane/resource/rollout/k0smotron
//     watchdogs (detecting wedged controllers, orphaned jobs/leases,
//     stalled rollouts/HCPs, and delivering gated remediations).
//   - nodehealth — node/pod/namespace/AI-workload wedge checks and
//     gated pod/finalizer remediations.
//   - nethealth — network control-plane checks (coredns, linkerd,
//     cilium, liqo, cloudflared, gateway/ingress, routing/service LB).
//   - datastore — datastore operator health and gated self-heals
//     (scylla, rabbitmq, dragonfly, percona, cnpg/kine-cnpg-maint,
//     nats, kafka, stateful-masterless-services).
//   - storage — CSI/local-PV/PVC/VolumeSnapshot health and gated heals.
//   - gitops — argocd, flux, OLM, and workload-scale checks/nudges.
//
// Layout: each check lives in its domain package alongside its state
// maps and the NewXxxCheck constructor that builds it; the
// registry's health CheckReg rows are the single sweep-order roster.
// Adding a check is two touch points — a CheckReg row + the
// constructor in the check's file — instead of the five (constant,
// prober field, lastPass seed, constructor literal, checks row) the
// monolithic prober needed.
//
// Metric contract: results go out on the SAME series kuberhealthy
// exported — kuberhealthy_check{check,namespace,status} and
// kuberhealthy_check_seconds_since_success{check,namespace} — under
// the original HealthCheck names and the literal "kuberhealthy"
// namespace label, so the KuberhealthyCheckFailed /
// KuberhealthyCheckStale PrometheusRule alerts keep firing with zero
// PromQL or dashboard changes.
//
// Error accounting: a check FAIL is the product — it is reported via
// metrics and logged, never as a run error. Only apiserver/client
// failures count against the queue's run-error counters (IncError,
// same pattern as cronjob-catchup's dedupe List). A cancelled sweep
// context (SIGTERM mid-cycle) aborts the run silently — it is a
// shutdown, not a health signal, so no FAIL series and no run error
// are emitted for it.
package clusterhealthprobes

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/ported"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// healthProbeConfigFromEnv resolves the framework-level sweep knobs
// once at Setup. Check-specific knobs live in the check packages.
func healthProbeConfigFromEnv() probefw.Config {
	return probefw.Config{
		Timeouts: probefw.TimeoutsConfig{
			Check:    envx.GetenvDuration("HEALTH_CHECK_TIMEOUT", 30*time.Second),
			PerCheck: envx.GetenvDuration("HEALTH_PER_CHECK_TIMEOUT", 2*time.Minute),
		},
		HTTPContent:    ported.HTTPContentConfigFromEnv(),
		ObsBackendMode: promq.EnvObsBackendMode(),
	}
}

// checkEntry is one roster row: the check name — the
// kuberhealthy_check label value alerts key on — and the check
// instance Run() invokes.
type checkEntry struct {
	name  string
	check probefw.Check
}

// sharedHealsMaxAge bounds the shared Deps.Heals cooldown ledger —
// every self-healing check stamps into it, mostly under pod and
// controller names that die with the workload, so the sweep prunes
// stamps older than the widest cooldown the ledger serves (1h: the
// mesh watchdog's cilium-operator bounce; every other stamp is 30m).
// sharedHealsMaxAge bounds the shared probe cooldown ledger without
// truncating multi-hour per-check cooldowns (e.g. 2h cnpg_standby_reseed,
// 6h pvc-auto-expand, and 6h/24h linkerd-endpoint-sync escalation).
const sharedHealsMaxAge = 24 * time.Hour

// clusterHealthProber is the thin sweep runner: the shared deps, the
// check registry run() iterates (built once at construction in the
// historical sweep order — each check instance colocates its own
// state with its logic in its own package), and the kuberhealthy
// series reporter. Check names are metric label values and must not
// change.
type clusterHealthProber struct {
	*probefw.Deps

	// boot stamps prober construction — report() lazily seeds a
	// never-passed check's staleness from boot (the semantics the
	// old 27-entry boot literal encoded), matching kuberhealthy's
	// count-from-check-creation behavior.
	boot time.Time

	// lastPass tracks the last OK per check name for the
	// seconds_since_success gauge — it holds REAL passes only; a
	// check with no entry yet counts staleness from p.boot (see
	// report), so a check that never passed still reports a growing
	// staleness. run() prunes names the swept roster no longer
	// carries, so a future dynamic roster cannot strand entries for
	// retired checks (bounded by construction today — the roster is
	// built once at boot). Deliberately NOT a state.CooldownSet/
	// FirstSeenLedger: this is an informational success clock for
	// the seconds_since_success gauge, not a suppression window —
	// there is no cooldown to gate and no streak to mature.
	lastPass    map[string]time.Time
	lastOutcome map[string]bool

	// pressureSweepSeq counts consecutive sweeps under API pressure so
	// Tier1Core checks stretch to a 2x staggered cadence while Tier2Posture
	// checks are shed and Tier0Emergency checks always run.
	pressureSweepSeq int

	// checks is the run() roster — built once at construction from
	// the collected CheckRegs in the order SetupModules collected
	// them (registry order — the historical sweep order).
	checks []checkEntry

	// parallelism bounds the sweep's worker pool (resolved from
	// HEALTH_CHECK_PARALLELISM, clamped to [1, 16], default 8).
	parallelism int

	// releasePlan maps ordered roster indices to heavy sweepSnapshot
	// slices ready for release once that index and all earlier checks finish.
	releasePlan *probefw.SweepReleasePlan
}

// newClusterHealthProber wires the sweep runner from the module's
// registry-stamped Deps: probefw.NewDeps centralizes the shared
// check dependencies (clients, seams, the Prom client) and
// d.CheckRegs carries the roster SetupModules collected from the
// selected, enabled check rows — a mistyped registration fails boot
// here instead of silently dropping the check (see
// check_modules.go).
func newClusterHealthProber(d shared.Deps, cfg probefw.Config) (*clusterHealthProber, error) {
	// NodeReader is the manager's cached client via Deps.CachedClient —
	// a nil Mgr (the literally-constructed test Deps shape shared.Deps
	// documents) returns nil — the documented fall-back-to-ListNodes
	// posture.
	nodeReader := kube.CachedNodeReader(d.CachedClient())
	deps := probefw.NewDeps(d.Name, d.CS, d.Dyn, nodeReader, cfg)
	deps.Maintenance = d.Maintenance
	deps.CRDSize = d.CRDSize
	// The metadata client feeds ListPartialOrFallback's preferred
	// path (AllReplicaSets and the metadata-only censuses) — nil
	// keeps the CS/Dyn fallback the test Deps shape relies on.
	deps.Meta = d.Meta
	deps.Census = d.Census
	if d.Topology != nil {
		deps.Topology = d.Topology
	}
	deps.ReadFile = d.ReadFile
	p := &clusterHealthProber{
		Deps:        deps,
		boot:        deps.Now(),
		lastPass:    map[string]time.Time{},
		lastOutcome: map[string]bool{},
		parallelism: defaultCheckParallelism,
	}
	p.appendCheckRegs(d.CheckRegs)
	checkNames := make([]string, len(p.checks))
	for i, c := range p.checks {
		checkNames[i] = c.name
	}
	p.releasePlan = probefw.NewSweepReleasePlan(checkNames, checkSliceConsumers)
	return p, nil
}

// Setup registers the 5-minute probe sweep. The
// kuberhealthy checks ran always-on, so the registration gate lives
// in CLUSTER_HEALTH_PROBES_ENABLED (default ON — explicit "false"
// opts out); setupModules evaluates it and stamps Deps.Disabled —
// disabled skips mgr.Add entirely, matching the
// cilium-taint-reaper pattern. dyn feeds the CRD scans inside the
// self-healing checks (operator-workqueue-watchdog/stateful-masterless-services) — wired like every other
// dynamic-client module. Deps.CheckRegs carries the whole check
// roster — the registrations SetupModules collected from the
// selected, enabled check rows — a mistyped one fails boot here,
// not silently.
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, setupConfigFromEnv, func(cfg setupConfig) error {
		// Distribute initial HeavyCadence firing on production-scale intervals
		// (>=5m); short intervals (<5m, e.g. 1s in fast local/E2E runs) run
		// every heavy scan immediately on sweep #1.
		cfg.probes.StaggerHeavy = cfg.interval >= 5*time.Minute
		p, err := newClusterHealthProber(d, cfg.probes)
		if err != nil {
			return err
		}
		// Only share the process-wide SharedCensus when the sweep interval is at
		// least the census TTL so back-to-back fast sweeps never reuse stale data.
		if p.Census != nil && cfg.interval < p.Census.EffectiveTTL() {
			p.Census = nil
		}
		p.parallelism = cfg.parallelism
		waves := max(1, (len(p.checks)+p.parallelism-1)/p.parallelism)
		maxTimeout := p.Cfg.Timeouts.PerCheck
		for _, e := range p.checks {
			if prov, ok := e.check.(probefw.PerCheckTimeoutProvider); ok {
				if want := prov.PerCheckTimeout(); want > maxTimeout {
					maxTimeout = want
				}
			}
		}
		runTimeout := max(2*cfg.interval, max(time.Duration(waves)*p.Cfg.Timeouts.PerCheck, maxTimeout)+time.Minute)
		// Bound /healthz liveness budget to 2*PerCheck + 1m (or max check
		// timeout + PerCheck + 1m when a check declares PerCheckTimeoutProvider,
		// e.g. 12m kine-cnpg-maint): run() emits shared.BeatLiveness(ctx) as
		// each check commits so a healthy sweep refreshes the watchdog while
		// long-running checks do not fire /healthz prematurely (M38).
		livenessBudget := max(2*p.Cfg.Timeouts.PerCheck, maxTimeout+p.Cfg.Timeouts.PerCheck) + time.Minute
		logf.Log.WithName(d.Name).Info("registered",
			"checks", len(p.checks),
			"parallelism", p.parallelism,
			"interval", cfg.interval, "runTimeout", runTimeout,
			"livenessBudget", livenessBudget,
			"perCheckTimeout", p.Cfg.Timeouts.PerCheck,
			"checkTimeout", p.Cfg.Timeouts.Check, "httpURL", p.Cfg.HTTPContent.URL,
			"httpExpectedContent", p.Cfg.HTTPContent.Expected,
			"obsBackendMode", p.Cfg.ObsBackendMode,
			"httpAutoDetect", p.Cfg.HTTPContent.AutoDetect)
		return shared.AddPeriodicWithBudget(d.Mgr, d.Name, cfg.interval, runTimeout, livenessBudget, p.run)
	})
}

// setupConfig couples the resolved per-check knobs with the sweep
// interval and worker-pool parallelism so SetupWithConfig can hand them
// to register as one value.
type setupConfig struct {
	probes      probefw.Config
	interval    time.Duration
	parallelism int
}

// setupConfigFromEnv resolves every module knob. SetupWithConfig runs
// it BEFORE the Deps.Disabled gate so knob-parse warnings still fire
// for a gated-off module — the codebase's parse-before-gate contract.
func setupConfigFromEnv() setupConfig {
	return setupConfig{
		probes: healthProbeConfigFromEnv(),
		// envx.GetenvDuration rejects <1s (the retired helper accepted
		// any d > 0) — a sub-second sweep interval was already a
		// hot-loop bug, never a sane setting.
		interval:    envx.GetenvDuration("CLUSTER_HEALTH_PROBES_INTERVAL", 5*time.Minute),
		parallelism: clampCheckParallelism(envx.GetenvInt("HEALTH_CHECK_PARALLELISM", defaultCheckParallelism)),
	}
}

// defaultCheckParallelism bounds the sweep's worker pool — the B9
// head-of-line fix: serial checks meant 3-4 slow Prometheus or
// cross-DC checks at the head of the roster delayed every
// fast-breaker check behind them by 6-10 minutes. Concurrent
// checks keep one hung census from stretching the cycle while the
// per-check PerCheck deadline still bounds each member's share.
// Every shared mutable the pool touches is guarded: Deps.Heals is a
// locked CooldownSet, the maintenance verdict memoizes under its own
// mutex, and the sweep snapshot's memos lock per kind — the pool only
// removes the roster's serialization.
const (
	defaultCheckParallelism = 8
	minCheckParallelism     = 1
	maxCheckParallelism     = 16
)

func clampCheckParallelism(v int) int {
	return min(max(v, minCheckParallelism), maxCheckParallelism)
}

// checkOutcome is one finished check's result, slotted by roster
// index. Workers write only their own slot; the report loop replays
// the slots in roster order so metric/log ordering stays the
// deterministic serial contract regardless of completion order.
type checkOutcome struct {
	name     string
	ran      bool
	shed     bool
	pass     bool
	why      string
	infra    error
	stack    string
	timedOut bool
}

var (
	apiPressureActiveGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_api_pressure_active",
		Help: "1 while the operator adaptive API self-throttling tracker reports apiserver pressure.",
	})
	probeShedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_probe_shed_total",
		Help: "Total health-check executions shed or cadence-stretched due to apiserver pressure.",
	}, []string{"check", "tier"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(apiPressureActiveGauge, probeShedTotal)
}

func (p *clusterHealthProber) priorOutcomeOrTrue(name string) bool {
	if prev, ok := p.lastOutcome[name]; ok {
		return prev
	}
	return true
}

func (p *clusterHealthProber) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	// One fresh cluster-state snapshot per sweep: the ~40 checks
	// that census pods/nodes/EndpointSlices/Services/Namespaces used
	// to each issue their own full LIST (~17 pod + ~11 node LISTs
	// per cycle); the ctx-carried memoizer turns that into one LIST
	// per resource per run. Checks invalidate it on their own
	// mutations via Deps.InvalidateSweep.
	parentCtx := ctx
	sweepCtx, cancelSweep := context.WithCancel(parentCtx)
	defer cancelSweep()
	ctx = probefw.WithSweepSnapshot(sweepCtx, p.Deps)
	if p.Cfg.StaggerHeavy {
		ctx = probefw.WithSweepStagger(ctx)
	}
	if len(p.checks) > 0 && (p.Deps.CS != nil || p.Deps.NodeReader != nil) {
		if nodes, nerr := p.Deps.AllNodes(ctx); nerr == nil {
			heal.ResolvePolicy(ctx, p.Deps.Policy).ObserveClusterNodes(nodes, p.Now())
		}
	}
	if len(p.checks) > 0 {
		topo := p.Deps.ClusterTopology(ctx)
		probefw.ObserveTopologyMetric(topo)
	}
	underPressure := false
	if tracker := p.Deps.APIPressureTracker(); tracker != nil {
		var snap kube.PressureSnapshot
		underPressure, snap = tracker.UnderPressure(p.Now())
		if underPressure {
			apiPressureActiveGauge.Set(1)
			p.pressureSweepSeq++
			log.Info("API pressure active — shedding Tier2Posture checks and stretching Tier1Core cadence",
				"reason", snap.Reason, "count429", snap.Count429, "count503", snap.Count503,
				"p99", snap.P99Latency, "sweepSeq", p.pressureSweepSeq)
		} else {
			apiPressureActiveGauge.Set(0)
			p.pressureSweepSeq = 0
		}
	}
	// Deps.Heals accumulates one stamp per healed target under keys
	// that outlive the object (pod/controller names) — bound the
	// shared ledger once per sweep at the widest cooldown it serves.
	p.Heals.PruneExpired(p.Now(), sharedHealsMaxAge)
	// lastPass is keyed by check name, so record the names this pass
	// actually sweeps — the prune after the loop needs the roster's
	// live set (the stateful-masterless pattern: prune the ledger
	// against the pass's seen keys).
	seen := make(map[string]bool, len(p.checks))
	shedMask := make([]bool, len(p.checks))
	outcomes := make([]checkOutcome, len(p.checks))
	tier1Ord := 0
	for i, c := range p.checks {
		seen[c.name] = true
		if !underPressure {
			continue
		}
		tier := probefw.ResolveShedTier(c.name, c.check)
		switch tier {
		case probefw.Tier2Posture:
			shedMask[i] = true
		case probefw.Tier1Core:
			if (p.pressureSweepSeq+tier1Ord)%2 == 0 {
				shedMask[i] = true
			}
			tier1Ord++
		}
		if shedMask[i] {
			probeShedTotal.WithLabelValues(c.name, tier.String()).Inc()
			outcomes[i] = checkOutcome{
				name: c.name,
				ran:  true,
				shed: true,
				pass: p.priorOutcomeOrTrue(c.name),
			}
		}
	}

	// Bounded worker pool: each check runs under its own PerCheck
	// deadline — a hung apiserver call still cancels only that
	// check's share — and slots its verdict into outcomes[idx].
	// Jobs are pre-queued into a buffered channel and drained by a
	// fixed worker pool so the main goroutine never blocks on
	// g.SetLimit and immediately begins streaming completed prefix
	// slots to p.report.
	finished := make(chan int, len(p.checks))
	jobs := make(chan int, len(p.checks))
	for i := range p.checks {
		if shedMask[i] {
			finished <- i
			continue
		}
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	parallelism := p.parallelism
	if parallelism <= 0 {
		parallelism = defaultCheckParallelism
	}
	workers := min(parallelism, len(p.checks))
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				// A cancelled sweep context (SIGTERM during
				// rollout/shutdown) is not a health signal: the slot
				// stays empty so no verdict is invented for a check
				// the dying pod never ran — the surviving leader's
				// next cycle reports it.
				if ctx.Err() == nil {
					checkCtx := ctx
					pol := heal.ResolvePolicy(parentCtx, p.Deps.Policy)
					if pol.IsDryRunModule(p.Name) || pol.IsDryRunContext(parentCtx) {
						checkCtx = heal.WithForceDryRun(checkCtx)
					}
					outcomes[idx] = runCheckIsolated(p.checks[idx], checkCtx,
						p.Cfg.Timeouts.PerCheck)
				}
				finished <- idx
			}
		}()
	}

	// commitIdx: workers signal each finished slot and this loop
	// commits p.report in roster order the moment the prefix is
	// complete — one slow check at the tail no longer holds every
	// earlier check's metrics/log lines hostage until the whole
	// pool drains. Ordering stays the deterministic serial
	// contract: slot i reports only after slots 0..i-1 have.
	done := make([]bool, len(p.checks))
	next, remaining := 0, len(p.checks)
	for remaining > 0 {
		select {
		case <-ctx.Done():
			remaining = 0 // stop committing; wg.Wait still joins
		case idx := <-finished:
			if ctx.Err() != nil {
				// SIGTERM raced the completion signal — select
				// picked finished over ctx.Done at random. Do not
				// commit: reporting now would emit series for a
				// sweep the dying pod never finished.
				remaining = 0
				continue
			}
			done[idx] = true
			remaining--
			for next < len(outcomes) && done[next] {
				if ctx.Err() != nil {
					remaining = 0
					break
				}
				completedIdx := next
				o := outcomes[next]
				next++
				shared.BeatLiveness(ctx)
				probefw.ReleaseAfterCheck(ctx, p.releasePlan, completedIdx)
				if !o.ran {
					continue // unreachable post-Wait without cancellation
				}
				if o.timedOut {
					log.Info("health check exceeded per-check timeout",
						"check", o.name)
				}
				if !o.shed {
					p.lastOutcome[o.name] = o.pass
				}
				p.report(o.name, o.pass, o.shed)
				// A check FAIL is the product — it is reported via
				// metrics and logged, never as a run error. Only
				// apiserver/client failures count against the
				// queue's run-error counters.
				if o.infra != nil {
					p.IncError(ctx)
					if o.stack != "" {
						log.Error(o.infra,
							"health check probe panicked — marked FAIL",
							"check", o.name, "stack", o.stack)
					} else {
						log.Error(o.infra,
							"health check probe errored — marked FAIL",
							"check", o.name)
					}
				} else if !o.pass {
					log.Info("health check FAIL",
						"check", o.name, "reason", o.why)
				}
			}
		}
	}
	wg.Wait()
	cancelSweep()
	// Join any background snapshot memo flights (e.g. from checks that timed out
	// mid-LIST) bounded by a short shutdown cap so goroutines drain cleanly
	// without allowing a wedged transport to stall sweep teardown forever.
	waitCtx, waitCancel := context.WithTimeout(context.WithoutCancel(ctx), p.flightShutdownCap())
	probefw.WaitSweepSnapshotFlights(waitCtx)
	waitCancel()

	// A cancelled sweep context (SIGTERM during rollout/shutdown) is
	// not a health signal: emitting FAIL=1 or a run error now would
	// leave fake series behind on the dying pod. Bail out silently —
	// the surviving leader's next cycle reports (completed workers'
	// slots included: half a sweep's series is still half a fake
	// signal). By contrast, DeadlineExceeded means the sweep blew its
	// overall RunTimeout budget — count it once here and return nil
	// so Periodic.invokeOnce does not double-count.
	if err := parentCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			metrics.IncError(p.Name)
			log.Error(err, "sweep deadline exceeded — bailing without completing")
		} else {
			log.V(1).Info("sweep context cancelled — bailing without reporting",
				"error", err)
		}
		return nil
	}

	// Post-sweep mutation guard: re-verify every census memo the
	// sweep loaded against its load-time fingerprint — the residue
	// the per-read guard cannot observe (a census object mutated in
	// place AFTER its memo's last read). Panic contract, same as the
	// per-read guard: a mutated shared census is a bug, never a
	// verdict. No-op outside a test binary — production never arms
	// EnableSnapshotVerify, so the sweep pays nothing here; under
	// probetest the overlay's read-only contract is enforced on the
	// WHOLE prober run, not just the per-check tests that call
	// probetest.VerifySweep themselves.
	probefw.VerifySweepSnapshotUnmutated(ctx)

	// Drop lastPass entries for checks the pass did not sweep — a
	// cancelled sweep bails above without pruning, so only a full
	// pass shrinks the ledger.
	for name := range p.lastPass {
		if !seen[name] {
			delete(p.lastPass, name)
		}
	}
	for name := range p.lastOutcome {
		if !seen[name] {
			delete(p.lastOutcome, name)
		}
	}
	return nil
}

const maxSweepFlightShutdownCap = 5 * time.Second

// flightShutdownCap returns the bounded wait window for joining background
// snapshot memo flights after cancelSweep(): 5s in production (PerCheck=2m),
// scaled down proportionally for short-PerCheck tests.
func (p *clusterHealthProber) flightShutdownCap() time.Duration {
	if p.Cfg.Timeouts.PerCheck > 0 {
		return min(max(p.Cfg.Timeouts.PerCheck*2, 50*time.Millisecond), maxSweepFlightShutdownCap)
	}
	return maxSweepFlightShutdownCap
}

// runCheckIsolated runs one check under its PerCheck deadline with a
// panic guard: a panic inside any of the ~50 check bodies used to
// take down the whole binary — one bad nil-map write in a single
// check killed every module the process hosts. The recovered panic
// surfaces as the check's Infra error (FAIL + queue IncError via the
// normal report path) so the sweep keeps its accounting contract:
// the check failed, the run did not.
func runCheckIsolated(entry checkEntry, ctx context.Context,
	perCheck time.Duration) (out checkOutcome) {

	out = checkOutcome{name: entry.name, ran: true}
	defer func() {
		if r := recover(); r != nil {
			out = checkOutcome{
				name:  entry.name,
				ran:   true,
				infra: fmt.Errorf("check panicked: %v", r),
				stack: string(debug.Stack()),
			}
		}
	}()
	timeout := perCheck
	if prov, ok := entry.check.(probefw.PerCheckTimeoutProvider); ok {
		if want := prov.PerCheckTimeout(); want > timeout {
			timeout = want
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cctx = heal.WithModule(cctx, entry.name)
	res := entry.check.Run(cctx)
	// An Infra error or per-check timeout is "can't tell", never
	// "healthy": a check that ignores cctx.Done and returns Pass:true
	// after PerCheck expires must still report FAIL.
	// The queue IncError for o.infra happens once in run()'s report
	// loop — do NOT add one here (the run would double-count it).
	out.timedOut = errors.Is(cctx.Err(), context.DeadlineExceeded)
	out.pass = res.Pass && res.Infra == nil && !out.timedOut
	out.why = res.Why
	if out.timedOut && out.why == "" {
		out.why = fmt.Sprintf("check timed out after %s", timeout)
	}
	out.infra = res.Infra
	return out
}

// report updates the kuberhealthy-compatible series for one check.
// When shed is true (skipped due to API pressure), lastPass is NOT refreshed
// so kuberhealthy_check_seconds_since_success ages honestly under sustained
// shedding instead of falsely resetting to 0 (while keeping prior status and
// series presence intact so alerts never observe missing series).
func (p *clusterHealthProber) report(name string, ok, shed bool) {
	now := p.Now()
	if ok && !shed {
		p.lastPass[name] = now
	}
	// Lazy seed: a check with no recorded pass yet counts staleness
	// from prober boot — the semantics the old boot-time lastPass
	// literal encoded — so a never-passing check still alerts stale.
	last, seeded := p.lastPass[name]
	if !seeded {
		last = p.boot
	}
	since := now.Sub(last).Seconds()
	metrics.ObserveHealthCheck(name, ok, since)
}
