// etcdguard_test.go — embedded-etcd quota guard: evpurge + compact/defrag rescue remediation.

package etcd_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/eventpurge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// --- Guard e: etcdguard (embedded-etcd quota self-defence) ---

// etcdGuardFake scripts the etcdctl probe seam and records the
// evpurge/rescue remediation calls.
type etcdGuardFake struct {
	ctlCalls       [][]string
	status         string // canned `endpoint status -w json`
	clusterStatus  string // optional canned `endpoint status --cluster -w json` (defaults to status)
	alarms         string // canned `alarm list`
	members        string // optional canned `member list -w json` (defaults to single member)
	health         string // optional canned `endpoint health --cluster -w json`
	healthErr      error  // optional non-zero exit error returned alongside health stdout
	failMemberList bool
	failHealth     bool
	failMoveLeader bool
	stickLeader    bool // when true, move-leader succeeds but endpoint status keeps old leader
	purges         int
	cutoffs        []time.Time
	rescues        []etcdmaint.Config
}

var fakeStatusLeaderRe = regexp.MustCompile(`"leader":\d+`)

func (g *etcdGuardFake) ctl(_ context.Context, args ...string) ([]byte, error) {
	g.ctlCalls = append(g.ctlCalls, append([]string{}, args...))
	j := strings.Join(args, " ")
	switch {
	case strings.Contains(j, "endpoint status") && strings.Contains(j, "--cluster"):
		if g.clusterStatus != "" {
			return []byte(g.clusterStatus), nil
		}
		return []byte(g.status), nil
	case strings.Contains(j, "endpoint status"):
		return []byte(g.status), nil
	case strings.Contains(j, "alarm list"):
		return []byte(g.alarms), nil
	case strings.Contains(j, "member list"):
		if g.failMemberList {
			return nil, errors.New("fake: member list failed")
		}
		if g.members != "" {
			return []byte(g.members), nil
		}
		return []byte(`{"members":[{"ID":8845123669947417847,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
	case strings.Contains(j, "endpoint health"):
		if g.failHealth {
			return nil, errors.New("fake: endpoint health failed")
		}
		if g.health != "" {
			return []byte(g.health), g.healthErr
		}
		return []byte(`[{"endpoint":"https://127.0.0.1:2379","health":true,"took":"1ms"}]`), g.healthErr
	case strings.Contains(j, "move-leader"):
		if g.failMoveLeader {
			return nil, errors.New("fake: move-leader failed")
		}
		if !g.stickLeader && len(args) >= 2 {
			if newLeader, perr := strconv.ParseUint(args[len(args)-1], 16, 64); perr == nil && newLeader != 0 {
				g.status = fakeStatusLeaderRe.ReplaceAllString(g.status, fmt.Sprintf(`"leader":%d`, newLeader))
			}
		}
		return []byte("Leadership transferred\n"), nil
	case strings.Contains(j, "snapshot save"):
		// The real seam lands a non-empty file at the argv path —
		// mirror it so the guard's post-save verify sees one.
		if err := os.WriteFile(args[len(args)-1],
			[]byte("fake-snapshot"), 0o600); err != nil {
			return nil, err
		}
		return []byte(`{"hash":1,"revision":1,"totalKey":1,"totalSize":16384}`), nil
	case strings.Contains(j, "snapshot status"):
		return []byte(`{"hash":1,"revision":1,"totalKey":1,"totalSize":16384}`), nil
	}
	return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
}

// mkEtcdHost fabricates <k0s>/{bin/etcdctl,pki/etcd/ca.crt} — the
// file pair the guard's presence gate keys on — and returns the
// fabricated K0sDir.
func (e *env) mkEtcdHost(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(filepath.Dir(e.State), "k0s")
	testutil.WriteFile(t, filepath.Join(dir, "bin", "etcdctl"), "#!/bin/sh\n")
	testutil.WriteFile(t, filepath.Join(dir, "pki", "etcd", "ca.crt"), "fake\n")
	return dir
}

// wireEtcdGuard points cfg.K0sDir at the fabricated host tree and
// installs the scripted seams. EtcdBackupDir gets a writable tempdir
// — the pre-maintenance snapshot gate runs before every remediation
// and would otherwise try /var/backups/etcd on the test host — with
// the StatFSFn seam pinned to ample headroom: the real statfs makes
// the 30%-free ratio gate depend on the host's tempdir occupancy and
// flakes under parallel load (tests that exercise the gate itself
// override StatFSFn after wiring).
func (e *env) wireEtcdGuard(t *testing.T, g *etcdGuardFake) {
	t.Helper()
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdBackupDir = filepath.Join(filepath.Dir(e.State), "etcd-backups")
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
		return "", nil
	}
	e.H.Cfg.EvpurgeRunFn = func(_ context.Context, _ eventpurge.Config,
		cutoff time.Time, _ io.Writer) error {
		g.purges++
		g.cutoffs = append(g.cutoffs, cutoff)
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(_ context.Context,
		cfg etcdmaint.Config, _ io.Writer) error {
		g.rescues = append(g.rescues, cfg)
		return nil
	}
}

// wireEtcdSeamsOnly installs the seams WITHOUT fabricating the K0sDir
// tree — the no-op tests assert the probe is never even spawned.
func (e *env) wireEtcdSeamsOnly(g *etcdGuardFake) {
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		g.purges++
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(_ context.Context,
		cfg etcdmaint.Config, _ io.Writer) error {
		g.rescues = append(g.rescues, cfg)
		return nil
	}
}

func etcdStatusJSON(dbSize, inUse int64) string {
	return fmt.Sprintf(`[{"Endpoint":"https://127.0.0.1:2379",`+
		`"Status":{"header":{"revision":1},"dbSize":%d,"dbSizeInUse":%d,"leader":1}}]`,
		dbSize, inUse)
}

func TestEtcdGuardAbsentEtcdctlNoop(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{status: etcdStatusJSON(1<<30, 1<<29)}
	e.wireEtcdSeamsOnly(g)
	// Point K0sDir at an empty dir — no bin/etcdctl.
	e.H.Cfg.K0sDir = filepath.Join(filepath.Dir(e.State), "absent-k0s")
	e.H.Cycle(context.Background())
	if len(g.ctlCalls) != 0 || g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("etcdguard ran without etcdctl: calls=%v purges=%d rescues=%d",
			g.ctlCalls, g.purges, len(g.rescues))
	}
}

func TestEtcdGuardAbsentCANoop(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{status: etcdStatusJSON(1<<30, 1<<29)}
	e.wireEtcdSeamsOnly(g)
	// bin/etcdctl present but pki/etcd/ca.crt absent — a half-seeded
	// k0s dir must still no-op.
	dir := filepath.Join(filepath.Dir(e.State), "k0s")
	testutil.WriteFile(t, filepath.Join(dir, "bin", "etcdctl"), "#!/bin/sh\n")
	e.H.Cfg.K0sDir = dir
	e.H.Cycle(context.Background())
	if len(g.ctlCalls) != 0 || g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("etcdguard ran without etcd CA: calls=%v purges=%d rescues=%d",
			g.ctlCalls, g.purges, len(g.rescues))
	}
}

func TestEtcdGuardBelowThreshold(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(100<<20, 90<<20), // ~100MiB — healthy
		alarms: "",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("healthy etcd triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.EtcdDBSize); got != float64(100<<20) {
		t.Fatalf("db_size gauge=%v want %v", got, 100<<20)
	}
	if got := promtest.ToFloat64(e.H.EtcdDBUse); got != float64(90<<20) {
		t.Fatalf("db_in_use gauge=%v want %v", got, 90<<20)
	}
	if got := promtest.ToFloat64(e.H.EtcdNospace); got != 0 {
		t.Fatalf("nospace gauge=%v want 0", got)
	}
	// Both probes ran exactly once.
	if len(g.ctlCalls) != 2 {
		t.Fatalf("etcdctl calls=%v want status+alarm", g.ctlCalls)
	}
}

func TestEtcdGuardNospaceTriggers(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(100<<20, 90<<20), // small db
		alarms: "memberID:8845123669947417847 alarm:NOSPACE\n",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	// Under NOSPACE (C-01), EtcdRescueFn runs first to disarm NOSPACE,
	// then EvpurgeRunFn, then a follow-up online rescue (2 rescues total).
	if g.purges != 1 || len(g.rescues) != 2 {
		t.Fatalf("nospace alarm did not trigger: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if !g.rescues[0].OnlineOnly {
		t.Fatal("rescue ran without OnlineOnly — offline path allowed")
	}
	if g.rescues[0].CallTimeout != cdeps.DefaultEtcdGuardCallTimeout {
		t.Fatalf("rescue CallTimeout=%v want %v (the short guard cap, "+
			"not etcdmaint's 10m interactive default)",
			g.rescues[0].CallTimeout, cdeps.DefaultEtcdGuardCallTimeout)
	}
	if g.rescues[0].K0sDir != e.H.Cfg.K0sDir {
		t.Fatalf("rescue K0sDir=%q want %q", g.rescues[0].K0sDir, e.H.Cfg.K0sDir)
	}
	if got := promtest.ToFloat64(e.H.EtcdNospace); got != 1 {
		t.Fatalf("nospace gauge=%v want 1", got)
	}
	// Rate budget spent.
	if h := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); h == 0 {
		t.Fatal("last-etcd-guard budget not spent")
	}
	// The purge cutoff is now - 1h (the apiserver event TTL).
	if len(g.cutoffs) != 1 ||
		g.cutoffs[0] != e.Now.Add(-cdeps.EventStaleAge) {
		t.Fatalf("evpurge cutoff=%v want %v", g.cutoffs,
			e.Now.Add(-cdeps.EventStaleAge))
	}
}

func TestEtcdGuardSizeTriggers(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit, 1<<30), // at limit
		alarms: "",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	if g.purges != 1 || len(g.rescues) != 1 {
		t.Fatalf("dbSize>=limit did not trigger: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if !g.rescues[0].OnlineOnly {
		t.Fatal("rescue ran without OnlineOnly")
	}
	// Wave-3 #8: alarm list always runs BEFORE compact/defrag even when
	// dbSize >= DBSizeLimit so CORRUPT alarms can block destructive
	// remediation. H-07 also probes member list to detect HA clusters.
	// Expected calls: endpoint status, alarm list, member list, snapshot save, snapshot status.
	if len(g.ctlCalls) != 5 ||
		!strings.Contains(strings.Join(g.ctlCalls[0], " "), "endpoint status") ||
		!strings.Contains(strings.Join(g.ctlCalls[1], " "), "alarm list") ||
		!strings.Contains(strings.Join(g.ctlCalls[2], " "), "member list") {
		t.Fatalf("etcdctl calls=%v want status + alarm list + member list + snapshot save/status", g.ctlCalls)
	}
}

func TestEtcdGuardRateLimitSuppressesSecondRun(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
		alarms: "memberID:1 alarm:NOSPACE\n",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background()) // run 1: spends the budget
	if g.purges != 1 || len(g.rescues) != 2 {
		t.Fatalf("first guard run missing: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	e.H.Cycle(context.Background()) // still tripped but in cooldown
	if g.purges != 1 || len(g.rescues) != 2 {
		t.Fatalf("cooldown did not suppress second run: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	// Past the 1h window the guard fires again.
	e.Now = e.Now.Add(2 * time.Hour)
	e.H.Cycle(context.Background())
	if g.purges != 2 || len(g.rescues) != 4 {
		t.Fatalf("post-window run missing: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
}

func TestEtcdGuardEvpurgeFailRescueOkStillRemediated(t *testing.T) {
	// The rescue (compact+defrag) is the step that actually relieves
	// the quota — when it lands, the cycle verdict is ok even though
	// the upstream evpurge failed. The purge failure must still be
	// logged on its own.
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		g.purges++
		return errors.New("purge boom")
	}
	e.H.Cycle(context.Background())
	if g.purges != 1 || len(g.rescues) != 1 {
		t.Fatalf("steps ran purges=%d rescues=%d want 1/1",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 1 {
		t.Fatalf("cycles{ok}=%v want 1 — a landed rescue must not "+
			"count as remediate_error", got)
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "remediate_error")); got != 0 {
		t.Fatalf("cycles{remediate_error}=%v want 0", got)
	}
	if log := e.LogLines(); !strings.Contains(log, "evpurge failed") {
		t.Fatalf("evpurge failure not logged separately:\n%s", log)
	}
}

func TestEtcdGuardRescueFailCountsRemediateError(t *testing.T) {
	// The inverse verdict: a failed rescue means the quota fix did
	// NOT land — remediate_error even when evpurge succeeded.
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.EtcdRescueFn = func(context.Context,
		etcdmaint.Config, io.Writer) error {
		g.rescues = append(g.rescues, etcdmaint.Config{})
		return errors.New("rescue boom")
	}
	e.H.Cycle(context.Background())
	if g.purges != 1 || len(g.rescues) != 1 {
		t.Fatalf("steps ran purges=%d rescues=%d want 1/1",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "remediate_error")); got != 1 {
		t.Fatalf("cycles{remediate_error}=%v want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 0 {
		t.Fatalf("cycles{ok}=%v want 0 — failed rescue is not remediated", got)
	}
}

func TestEtcdGuardStatusErrorNoop(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{status: "not json"}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("unparseable status triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
}

func TestEtcdGuardRunCtxBounded(t *testing.T) {
	// Both remediation steps must run under a bounded ctx — evpurge
	// gets a dedicated sub-budget min(2m, rem/3) so it cannot starve
	// rescue, which gets the full guard budget (~10m).
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdBackupDir = filepath.Join(filepath.Dir(e.State), "etcd-backups")
	e.H.Cfg.EtcdctlFn = g.ctl
	var purgeDL, rescueDL time.Time
	e.H.Cfg.EvpurgeRunFn = func(ctx context.Context, _ eventpurge.Config,
		_ time.Time, _ io.Writer) error {
		g.purges++
		d, ok := ctx.Deadline()
		if !ok {
			t.Error("evpurge ctx carries no deadline")
			return nil
		}
		purgeDL = d
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(ctx context.Context,
		cfg etcdmaint.Config, _ io.Writer) error {
		g.rescues = append(g.rescues, cfg)
		d, ok := ctx.Deadline()
		if !ok {
			t.Error("rescue ctx carries no deadline")
			return nil
		}
		rescueDL = d
		return nil
	}
	e.H.Cycle(context.Background())
	wantPurge := min(2*time.Minute, cdeps.DefaultEtcdGuardBudget/3)
	if rem := time.Until(purgeDL); rem > wantPurge || rem < wantPurge-30*time.Second {
		t.Fatalf("evpurge ctx deadline in %s — want ~%s out", rem, wantPurge)
	}
	if rem := time.Until(rescueDL); rem > cdeps.DefaultEtcdGuardBudget || rem < cdeps.DefaultEtcdGuardBudget-time.Minute {
		t.Fatalf("rescue ctx deadline in %s — want ~%s out",
			rem, cdeps.DefaultEtcdGuardBudget)
	}
}

func TestEtcdGuardBudgetExhaustedDefers(t *testing.T) {
	// Sub-budget isolation: evpurge stalling until its sub-budget
	// dies must NOT starve EtcdRescueFn. And when EtcdRescueFn itself
	// exhausts the 80ms guard budget, the guard aborts cleanly, keeps
	// the budget spent, and logs the deferral.
	t.Run("evpurge_subbudget_expiry_does_not_starve_rescue", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
		}
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		e.H.Cfg.EtcdBackupDir = filepath.Join(filepath.Dir(e.State), "etcd-backups")
		e.H.Cfg.EtcdctlFn = g.ctl
		e.H.Cfg.EvpurgeRunFn = func(ctx context.Context, _ eventpurge.Config,
			_ time.Time, _ io.Writer) error {
			g.purges++
			<-ctx.Done()
			return ctx.Err()
		}
		e.H.Cfg.EtcdRescueFn = func(ctx context.Context,
			cfg etcdmaint.Config, _ io.Writer) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			g.rescues = append(g.rescues, cfg)
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		e.H.Cycle(ctx)
		if g.purges != 1 || len(g.rescues) != 1 {
			t.Fatalf("purges=%d rescues=%d want 1/1 (evpurge sub-budget should not starve rescue)",
				g.purges, len(g.rescues))
		}
	})

	t.Run("rescue_budget_exhausted_logs_deferral", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
		}
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		e.H.Cfg.EtcdBackupDir = filepath.Join(filepath.Dir(e.State), "etcd-backups")
		e.H.Cfg.EtcdctlFn = g.ctl
		e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
			time.Time, io.Writer) error {
			g.purges++
			return nil
		}
		e.H.Cfg.EtcdRescueFn = func(ctx context.Context,
			_ etcdmaint.Config, _ io.Writer) error {
			<-ctx.Done()
			return ctx.Err()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		e.H.Cycle(ctx)
		if g.purges != 1 || len(g.rescues) != 0 {
			t.Fatalf("purges=%d rescues=%d want 1/0", g.purges, len(g.rescues))
		}
		if v := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); v == 0 {
			t.Fatal("last-etcd-guard budget not spent")
		}
		if log := e.LogLines(); !strings.Contains(log, "budget") ||
			!strings.Contains(log, "deferred") {
			t.Fatalf("exhausted budget not logged clearly:\n%s", log)
		}
	})
}

// --- pre-maintenance snapshot (1.5) ---

func TestEtcdGuardPreMaintSnapshot(t *testing.T) {
	e := fixture(t)
	snapDir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = snapDir
	// Pin the headroom gate — real statfs on the host tempdir makes
	// the 30%-free ratio host-dependent.
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	snapSaved := false
	var order []string
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil // conclusive: no CORRUPT, no NOSPACE
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot save"):
			// The real seam lands a file at the argv path — mirror it
			// so the verify sees a non-empty artifact.
			path := args[len(args)-1]
			if err := os.WriteFile(path, []byte("fake-snapshot"), 0o600); err != nil {
				return nil, err
			}
			snapSaved = true
			order = append(order, "snapshot")
			return []byte(`{"hash":1,"revision":1,"totalKey":1,"totalSize":16384}`), nil
		case strings.Contains(j, "snapshot status"):
			return []byte(`{"hash":1,"revision":1,"totalKey":1,"totalSize":16384}`), nil
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		order = append(order, "evpurge")
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(context.Context,
		etcdmaint.Config, io.Writer) error {
		order = append(order, "rescue")
		return nil
	}
	e.H.Cycle(context.Background())
	if !snapSaved {
		t.Fatal("pre-maintenance snapshot not saved")
	}
	if len(order) != 3 || order[0] != "snapshot" || order[1] != "evpurge" || order[2] != "rescue" {
		t.Fatalf("remediation order = %v want [snapshot evpurge rescue]", order)
	}
	ents, _ := os.ReadDir(snapDir)
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "premaint-") {
		t.Fatalf("snapshot file not in EtcdBackupDir: %v", ents)
	}
	// Second cycle inside the guard cooldown: no second snapshot
	// call and no remediation — the guard budget was spent.
	e.H.Cycle(context.Background())
	if got := len(order); got != 3 {
		t.Fatalf("cooldown re-ran remediation steps: %v", order)
	}
}

func TestEtcdGuardSnapshotInvalidAbortsRescue(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	// Pin the headroom gate so the abort is attributable to the
	// invalid snapshot, not the host's tempdir occupancy.
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil // conclusive: no CORRUPT, no NOSPACE
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot save"):
			// Save "succeeds" but lands a zero-byte artifact — the
			// verify must fail and the destructive half must NOT run.
			return []byte(""), nil
		case strings.Contains(j, "snapshot status"):
			return nil, errors.New("invalid snapshot")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		g.purges++
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(context.Context,
		etcdmaint.Config, io.Writer) error {
		g.rescues = append(g.rescues, etcdmaint.Config{})
		return nil
	}
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran without a verified snapshot: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
}

// M-17: when st.dbSize > 0, savePreMaintSnapshot requires max(st.dbSize*2, minFloor)
// free bytes; only when st.dbSize <= 0 does it fall back to 1.1x newest existing
// snapshot or 30% of disk capacity.
func TestEtcdGuardSnapshotHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name        string
		dbSize      int64
		alarms      string
		free, total int64
		seed        int64 // byte size of a seeded premaint-*.db, 0 = none
		wantSave    bool
	}{
		{"fallback-ratio-gate-blocks-no-prev", 0, "memberID:1 alarm:NOSPACE\n", 10, 1000, 0, false},
		{"fallback-byte-gate-blocks-prev", 0, "memberID:1 alarm:NOSPACE\n", 1099, 1 << 30, 1000, false},
		{"fallback-byte-gate-passes-prev", 0, "memberID:1 alarm:NOSPACE\n", 1100, 1 << 30, 1000, true},
		{"dbsize-200GiB-disk-40GiB-free-2GiB-db-passes", 2 << 30, "", 40 << 30, 200 << 30, 0, true},
		{"dbsize-4GiB-db-100MiB-prev-500MiB-free-blocks", 4 << 30, "", 500 << 20, 200 << 30, 100 << 20, false},
		{"dbsize-4GiB-db-8GiB-free-passes", 4 << 30, "", 8 << 30, 200 << 30, 100 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.EtcdBackupDir = t.TempDir()
			if tc.seed > 0 {
				if err := os.WriteFile(
					filepath.Join(e.H.Cfg.EtcdBackupDir, "premaint-100.db"),
					make([]byte, tc.seed), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			g := &etcdGuardFake{
				status: etcdStatusJSON(tc.dbSize, tc.dbSize/2),
				alarms: tc.alarms,
			}
			e.H.Cfg.K0sDir = e.MkEtcdHost(t)
			e.H.Cfg.EtcdctlFn = g.ctl
			e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
				return tc.free, tc.total, nil
			}
			e.H.Cycle(context.Background())
			saved := false
			for _, c := range g.ctlCalls {
				if strings.Contains(strings.Join(c, " "), "snapshot save") {
					saved = true
				}
			}
			if saved != tc.wantSave {
				t.Fatalf("snapshot save ran=%v want %v (calls=%v)",
					saved, tc.wantSave, g.ctlCalls)
			}
			if !tc.wantSave && len(g.rescues) != 0 {
				t.Fatalf("rescue ran without headroom: %d", len(g.rescues))
			}
		})
	}
}

// A successful save prunes premaint-*.db down to the newest two —
// the fresh dump plus the previous window's.
func TestEtcdGuardSnapshotRetention(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = dir
	for _, n := range []string{"premaint-1.db", "premaint-2.db", "premaint-3.db"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("snap"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cycle(context.Background())
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range ents {
		names = append(names, f.Name())
	}
	slices.Sort(names)
	if len(names) != 2 {
		t.Fatalf("retention kept %v want 2 files", names)
	}
	for _, gone := range []string{"premaint-1.db", "premaint-2.db"} {
		if slices.Contains(names, gone) {
			t.Fatalf("retention kept %s: %v", gone, names)
		}
	}
	if !slices.Contains(names, "premaint-3.db") {
		t.Fatalf("retention dropped the surviving premaint-3.db: %v", names)
	}
	if !strings.Contains(e.LogLines(), "pruned") {
		t.Fatalf("prune not logged:\n%s", e.LogLines())
	}
}

// Inside the hourly snapshot budget the fallback must verify the
// NEWEST premaint-*.db with `snapshot status` — remediation proceeds.
func TestEtcdGuardSnapshotFallbackVerifiesNewest(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = dir
	if err := os.WriteFile(filepath.Join(dir, "premaint-100.db"),
		[]byte("snap"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(context.Context,
		etcdmaint.Config, io.Writer) error {
		g.rescues = append(g.rescues, etcdmaint.Config{})
		return nil
	}
	e.H.Cycle(context.Background())
	verified := false
	saved := false
	for _, c := range g.ctlCalls {
		j := strings.Join(c, " ")
		switch {
		case strings.Contains(j, "snapshot status") && strings.Contains(j, "premaint"):
			verified = true
		case strings.Contains(j, "snapshot save"):
			saved = true
		}
	}
	if saved {
		t.Fatal("budgeted cycle attempted a second save")
	}
	if !verified {
		t.Fatalf("fallback did not snapshot-status the premaint file: %v", g.ctlCalls)
	}
	if len(g.rescues) != 1 {
		t.Fatalf("verified fallback must let the rescue run: %d", len(g.rescues))
	}
}

// A non-premaint file under EtcdBackupDir is NOT a valid fallback —
// the destructive half must abort.
func TestEtcdGuardSnapshotFallbackRejectsNonPremaint(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = dir
	if err := os.WriteFile(filepath.Join(dir, "some-other-backup.db"),
		[]byte("not-an-etcd-snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
	e.H.State.RateSpend(cdeps.FileRateEtcdBackupVerify)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cycle(context.Background())
	for _, c := range g.ctlCalls {
		if strings.Contains(strings.Join(c, " "), "snapshot status") {
			t.Fatalf("snapshot status ran against a non-premaint dir: %v", g.ctlCalls)
		}
	}
	if len(g.rescues) != 0 || g.purges != 0 {
		t.Fatalf("remediation ran without a verified snapshot: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
}

func TestVerifySnapshots(t *testing.T) {
	e := fixture(t)
	snapDir := t.TempDir()
	e.H.Cfg.EtcdSnapshotDir = snapDir
	c := etcd.NewGuard(e.H.Deps)

	// No snapshot → suspect log, gauge stays 0.
	c.VerifySnapshots()
	if got := promtest.ToFloat64(e.H.Deps.EtcdSnapAge); got != 0 {
		t.Fatalf("etcdSnapAge=%v want 0 with no snapshot", got)
	}
	// A 2h-old non-empty snapshot → age ~7200s.
	snap := filepath.Join(snapDir, "snapshot.db")
	if err := os.WriteFile(snap, []byte("etcd-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := e.Now.Add(-2 * time.Hour)
	_ = os.Chtimes(snap, old, old)
	c.VerifySnapshots()
	got := promtest.ToFloat64(e.H.Deps.EtcdSnapAge)
	if got < 7100 || got > 7300 {
		t.Fatalf("etcdSnapAge=%v want ~7200", got)
	}
	// Empty snapshot → suspect path but age still reported.
	if err := os.WriteFile(snap, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(snap, old, old)
	c.VerifySnapshots()
	if got := promtest.ToFloat64(e.H.Deps.EtcdSnapAge); got < 7100 {
		t.Fatalf("etcdSnapAge=%v after empty snapshot", got)
	}
}

// Directory entries under a snapshot dir are not snapshots — the
// scan must skip them and keep ageing the newest real file.
func TestVerifySnapshotsSkipsDirectories(t *testing.T) {
	e := fixture(t)
	snapDir := t.TempDir()
	e.H.Cfg.EtcdSnapshotDir = snapDir
	c := etcd.NewGuard(e.H.Deps)

	// A stray directory plus a 1h-old snapshot file: only the file
	// may land on the age gauge.
	if err := os.MkdirAll(filepath.Join(snapDir, "staged-restore"), 0o755); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(snapDir, "snapshot.db")
	if err := os.WriteFile(snap, []byte("etcd-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := e.Now.Add(-time.Hour)
	_ = os.Chtimes(snap, old, old)
	c.VerifySnapshots()
	if got := promtest.ToFloat64(e.H.Deps.EtcdSnapAge); got < 3500 || got > 3700 {
		t.Fatalf("etcdSnapAge=%v want ~3600 — dir entries must not feed the gauge", got)
	}
	if n := e.CountLogLines("no etcd snapshot"); n != 0 {
		t.Fatalf("real snapshot misreported as missing (%d lines)", n)
	}
}

// --- probe error paths (alarm list / endpoint status) ---

// A failed alarm read must not hide a real alarm NOR fabricate a
// clear one: the size signal stays authoritative, the gauge keeps
// its last value, and the healthy cycle still closes as ok.
func TestEtcdGuardAlarmListErrorKeepsGaugeAndOk(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{status: etcdStatusJSON(100<<20, 90<<20)} // below limit → probe runs
	e.wireEtcdGuard(t, g)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return nil, errors.New("alarm boom")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cycle(context.Background())
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 1 {
		t.Fatalf("cycles{ok}=%v want 1 — a failed alarm read is not a trigger", got)
	}
	if got := promtest.ToFloat64(e.H.EtcdNospace); got != 0 {
		t.Fatalf("nospace gauge=%v want 0 — keep last, never force-clear", got)
	}
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("alarm-read failure triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if !strings.Contains(e.LogLines(), "alarm list failed") {
		t.Fatalf("alarm failure not logged:\n%s", e.LogLines())
	}
}

// A failed alarm read must ABSOLUTELY block the destructive half when the
// size trigger is live — eventpurge/etcdmaint issue alarm disarm + defrag.
func TestEtcdGuardAlarmListErrorAboveLimitBlocksRemediation(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return nil, errors.New("alarm boom")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("alarm-read failure triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "alarm_blocked")); got != 1 {
		t.Fatalf("cycles{alarm_blocked}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "alarm state unverifiable/CORRUPT") {
		t.Fatalf("missing block ACTION log:\n%s", e.LogLines())
	}
}

// Once a CORRUPT alarm was observed, an inconclusive later alarm read keeps
// the destructive half blocked (sticky corruptArmed in quorumTracker).
func TestEtcdGuardCorruptArmedSticksThroughAlarmReadError(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
		alarms: "memberID:1 alarm:CORRUPT\n",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("CORRUPT did not block first cycle: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}

	// Second cycle: alarm list unreadable — the sticky armed state plus
	// the inconclusive read must keep remediation off.
	g.alarms = ""
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return nil, errors.New("alarm boom")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("armed CORRUPT + alarm error triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
}

// A transport-level endpoint status failure (not just a parse
// failure) skips the cycle — nothing measurable, status_error.
func TestEtcdGuardStatusTransportErrorNoop(t *testing.T) {
	e := fixture(t)
	e.wireEtcdGuard(t, &etcdGuardFake{})
	e.H.Cfg.EtcdctlFn = func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("etcdctl boom")
	}
	e.H.Cycle(context.Background())
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "status_error")); got != 1 {
		t.Fatalf("cycles{status_error}=%v want 1", got)
	}
	if g := promtest.ToFloat64(e.H.EtcdDBSize); g != 0 {
		t.Fatalf("db_size gauge=%v want untouched 0", g)
	}
	if !strings.Contains(e.LogLines(), "endpoint status failed") {
		t.Fatalf("status failure not logged:\n%s", e.LogLines())
	}
}

// A well-formed but empty endpoint JSON list is a parse-level error
// too — element[0] does not exist, so the quota check must skip.
func TestEtcdGuardStatusEmptyEndpointListNoop(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{status: "[]"}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "status_error")); got != 1 {
		t.Fatalf("cycles{status_error}=%v want 1", got)
	}
	if len(g.ctlCalls) != 1 {
		t.Fatalf("empty endpoint list probed again: %v", g.ctlCalls)
	}
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("empty endpoint list triggered remediation: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
}

// --- pre-maintenance snapshot environment failure paths ---

// EtcdBackupDir impossible to create (its parent is a regular file)
// aborts before any etcdctl call — no rollback point, no destructive
// half.
func TestEtcdGuardSnapshotDirUncreatableAborts(t *testing.T) {
	e := fixture(t)
	blocker := filepath.Join(filepath.Dir(e.State), "not-a-dir")
	testutil.WriteFile(t, blocker, "regular file")
	e.H.Cfg.EtcdBackupDir = filepath.Join(blocker, "backups")
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) { return "", nil }
	e.H.Cycle(context.Background())
	if len(g.ctlCalls) != 3 { // endpoint status + alarm list + member list before snapshot dir abort
		t.Fatalf("etcdctl ran past the failed snapshot dir: %v", g.ctlCalls)
	}
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran without a snapshot dir: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "snapshot dir") {
		t.Fatalf("dir failure not logged:\n%s", e.LogLines())
	}
}

// A failing statfs on the backup fs must abort the snapshot the same
// way — unknown headroom, no write.
func TestEtcdGuardSnapshotStatfsFailAborts(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 0, 0, errors.New("statfs boom")
	}
	e.H.Cycle(context.Background())
	for _, c := range g.ctlCalls {
		if strings.Contains(strings.Join(c, " "), "snapshot") {
			t.Fatalf("snapshot attempted on statfs failure: %v", g.ctlCalls)
		}
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "statfs") {
		t.Fatalf("statfs failure not logged:\n%s", e.LogLines())
	}
}

// The `snapshot save` call itself failing aborts before evpurge and
// the rescue — the budget already spent (retry no sooner than the
// next guard window).
func TestEtcdGuardSnapshotSaveFailAborts(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil // conclusive: no CORRUPT, no NOSPACE
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot save"):
			return nil, errors.New("save boom")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran on a failed snapshot save: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "snapshot save failed") {
		t.Fatalf("save failure not logged:\n%s", e.LogLines())
	}
}

// A save that exits 0 but leaves an artifact `snapshot status`
// cannot parse aborts the destructive half (truncated-stream parity).
func TestEtcdGuardSnapshotVerifyAfterSaveFailAborts(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil // conclusive: no CORRUPT, no NOSPACE
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot save"):
			// Non-empty this time — the size check must pass so the
			// snapshot-status verify is what fails.
			if err := os.WriteFile(args[len(args)-1], []byte("truncated"), 0o600); err != nil {
				return nil, err
			}
			return []byte("{}"), nil
		case strings.Contains(j, "snapshot status"):
			return nil, errors.New("corrupt snapshot")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran on an unverifiable snapshot: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "failed verification") {
		t.Fatalf("verify failure not logged:\n%s", e.LogLines())
	}
}

// Inside the hourly snapshot budget a zero-byte newest premaint
// snapshot is no rollback point — the destructive half must abort.
func TestEtcdGuardSnapshotFallbackEmptyNewestAborts(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = dir
	if err := os.WriteFile(filepath.Join(dir, "premaint-100.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = g.ctl
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cycle(context.Background())
	for _, c := range g.ctlCalls {
		if strings.Contains(strings.Join(c, " "), "snapshot status") {
			t.Fatalf("snapshot status ran against an empty file: %v", g.ctlCalls)
		}
	}
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran on an empty fallback: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
}

// Inside the hourly budget a non-empty premaint snapshot that no
// longer parses aborts too — a truncated artifact proves nothing.
func TestEtcdGuardSnapshotFallbackVerifyFailAborts(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.EtcdBackupDir = dir
	if err := os.WriteFile(filepath.Join(dir, "premaint-100.db"),
		[]byte("snap"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil // conclusive: no CORRUPT, no NOSPACE
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot status"):
			return nil, errors.New("corrupt snapshot")
		}
		return nil, fmt.Errorf("fake: unexpected etcdctl args %q", j)
	}
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }
	e.H.Cycle(context.Background())
	if g.purges != 0 || len(g.rescues) != 0 {
		t.Fatalf("remediation ran on a corrupt fallback: purges=%d rescues=%d",
			g.purges, len(g.rescues))
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(), "failed verification") {
		t.Fatalf("fallback verify failure not logged:\n%s", e.LogLines())
	}
}

func TestEtcdGuardSnapshotHardeningDir0700AndAtomicTmp(t *testing.T) {
	e := fixture(t)
	bdir := filepath.Join(filepath.Dir(e.State), "etcd-backups")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleTmp := filepath.Join(bdir, "premaint-1.db.tmp")
	if err := os.WriteFile(staleTmp, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	unrelatedTmp := filepath.Join(bdir, "other-tool.tmp")
	if err := os.WriteFile(unrelatedTmp, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}

	g := &etcdGuardFake{
		status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.EtcdBackupDir = bdir

	var saveTarget, statusTarget string
	var saveTmpPermBeforeStatus os.FileMode
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "endpoint status"):
			return []byte(g.status), nil
		case strings.Contains(j, "alarm list"):
			return []byte(""), nil
		case strings.Contains(j, "member list"):
			return []byte(`{"members":[{"ID":1,"name":"m0","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`), nil
		case strings.Contains(j, "snapshot save"):
			saveTarget = args[len(args)-1]
			// Simulate world-readable umask artifact — savePreMaintSnapshot must Chmod 0600.
			if err := os.WriteFile(saveTarget, []byte("snap-bytes"), 0o644); err != nil {
				return nil, err
			}
			return []byte(`{"hash":1}`), nil
		case strings.Contains(j, "snapshot status"):
			statusTarget = args[len(args)-1]
			if fi, err := os.Stat(statusTarget); err == nil {
				saveTmpPermBeforeStatus = fi.Mode().Perm()
			}
			return []byte(`{"hash":1}`), nil
		}
		return nil, fmt.Errorf("unexpected etcdctl %q", j)
	}

	e.H.Cycle(context.Background())

	if fi, err := os.Stat(bdir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("EtcdBackupDir mode = %v, want 0700", fi)
	}
	if !strings.HasSuffix(saveTarget, ".db.tmp") || statusTarget != saveTarget {
		t.Fatalf("snapshot save/status did not stage to .tmp: save=%q status=%q", saveTarget, statusTarget)
	}
	if saveTmpPermBeforeStatus != 0o600 {
		t.Fatalf(".tmp mode at snapshot status = %o, want 0600", saveTmpPermBeforeStatus)
	}
	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		t.Fatal("stale *.tmp not swept by prunePremaint")
	}
	if _, err := os.Stat(unrelatedTmp); err != nil {
		t.Fatalf("unrelated *.tmp removed by prunePremaint: %v", err)
	}
	published := strings.TrimSuffix(saveTarget, ".tmp")
	if fi, err := os.Stat(published); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("published snapshot %s missing/wrong mode: %v %v", published, fi, err)
	}
	if _, err := os.Stat(saveTarget); !os.IsNotExist(err) {
		t.Fatal(".tmp left behind after rename")
	}
}

// --- Fragmentation-ratio auto-defrag ---

func TestEtcdGuardFragDefragTriggersOnHighFrag(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		// 824 MiB file / 197 MiB in-use => ~76% fragmented (>= 50% and >= 512 MiB).
		status: etcdStatusJSON(824<<20, 197<<20),
		alarms: "",
	}
	e.wireEtcdGuard(t, g)
	e.H.Cycle(context.Background())

	if g.purges != 0 {
		t.Fatalf("frag defrag should not run eventpurge, got purges=%d", g.purges)
	}
	if len(g.rescues) != 1 {
		t.Fatalf("frag defrag rescues=%d want 1", len(g.rescues))
	}
	if !g.rescues[0].OnlineOnly {
		t.Fatal("frag defrag ran without OnlineOnly=true")
	}
	log := e.LogLines()
	if !strings.Contains(log, "ACTION: etcdguard frag defrag") ||
		!strings.Contains(log, "db_size=824MiB") ||
		!strings.Contains(log, "in_use=197MiB") ||
		!strings.Contains(log, "frag_ratio=0.76") {
		t.Fatalf("frag defrag ACTION log missing expected fields:\n%s", log)
	}
}

func TestEtcdGuardFragDefragSkipsLowFragAndSmallDB(t *testing.T) {
	cases := []struct {
		name   string
		dbMiB  int64
		useMiB int64
	}{
		{"low_frag_201_193", 201, 193},           // ~4% unused, < 512 MiB
		{"below_min_size_400_100", 400, 100},     // 75% unused, but < 512 MiB
		{"large_but_low_frag_800_500", 800, 500}, // >= 512 MiB, but 37.5% < 50%
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			g := &etcdGuardFake{
				status: etcdStatusJSON(tc.dbMiB<<20, tc.useMiB<<20),
				alarms: "",
			}
			e.wireEtcdGuard(t, g)
			e.H.Cycle(context.Background())
			if g.purges != 0 || len(g.rescues) != 0 {
				t.Fatalf("%s triggered defrag: purges=%d rescues=%d",
					tc.name, g.purges, len(g.rescues))
			}
		})
	}
}

func TestEtcdGuardFragDefragCooldownRespected(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(824<<20, 197<<20),
		alarms: "",
	}
	e.wireEtcdGuard(t, g)

	// Cycle 1: triggers frag defrag and spends last-etcd-frag-defrag (6h).
	e.H.Cycle(context.Background())
	if len(g.rescues) != 1 {
		t.Fatalf("first frag defrag rescues=%d want 1", len(g.rescues))
	}
	// 3h later: still inside 6h cooldown -> skip.
	e.Now = e.Now.Add(3 * time.Hour)
	e.H.Cycle(context.Background())
	if len(g.rescues) != 1 {
		t.Fatalf("cooldown did not suppress second frag defrag: rescues=%d", len(g.rescues))
	}
	if !strings.Contains(e.LogLines(), "but in cooldown") {
		t.Fatalf("cooldown skip not logged:\n%s", e.LogLines())
	}
	// 6h+ later: cooldown elapsed -> runs again.
	e.Now = e.Now.Add(3*time.Hour + time.Minute)
	e.H.Cycle(context.Background())
	if len(g.rescues) != 2 {
		t.Fatalf("frag defrag did not re-run after cooldown: rescues=%d want 2", len(g.rescues))
	}
}

func TestEtcdGuardFragDefragDisabledAndCorruptBlocked(t *testing.T) {
	t.Run("disabled_zero", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(824<<20, 197<<20),
			alarms: "",
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 0
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("disabled frag defrag ran: rescues=%d", len(g.rescues))
		}
	})

	t.Run("alarm_read_error_blocks", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(824<<20, 197<<20),
		}
		e.wireEtcdGuard(t, g)
		origCtl := e.H.Cfg.EtcdctlFn
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "alarm list") {
				return nil, errors.New("alarm list timeout")
			}
			return origCtl(ctx, args...)
		}
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("unverifiable alarm allowed frag defrag: rescues=%d", len(g.rescues))
		}
		if !strings.Contains(e.LogLines(), "blocking frag defrag") {
			t.Fatalf("alarm block not logged:\n%s", e.LogLines())
		}
	})
}

func haStatusJSON(memberID, leader uint64, dbSize, inUse int64) string {
	return fmt.Sprintf(`[{"Endpoint":"https://10.0.0.2:2379",`+
		`"Status":{"header":{"member_id":%d,"revision":100},"dbSize":%d,"dbSizeInUse":%d,"leader":%d}}]`,
		memberID, dbSize, inUse, leader)
}

const (
	ha3MembersJSON = `{"members":[` +
		`{"ID":101,"name":"ctrl-1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},` +
		`{"ID":202,"name":"ctrl-2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},` +
		`{"ID":303,"name":"ctrl-3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false}]}`
	ha3HealthyJSON = `[` +
		`{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},` +
		`{"endpoint":"https://10.0.0.2:2379","health":true,"took":"1ms"},` +
		`{"endpoint":"https://10.0.0.3:2379","health":true,"took":"1ms"}]`
)

func TestEtcdGuardHAProactiveSafetyPreFlightAndLease(t *testing.T) {
	t.Run("member_list_failure_fails_closed", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:         haStatusJSON(202, 101, 824<<20, 197<<20),
			failMemberList: true,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = fake.NewClientset()
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("proactive defrag ran on member list failure: rescues=%d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_preflight_error")); got != 1 {
			t.Fatalf("cycles{ha_preflight_error}=%v want 1", got)
		}
	})

	t.Run("unhealthy_voter_aborts_proactive_defrag", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health: `[` +
				`{"endpoint":"https://10.0.0.1:2379","health":true},` +
				`{"endpoint":"https://10.0.0.2:2379","health":true},` +
				`{"endpoint":"https://10.0.0.3:2379","health":false,"error":"dial tcp timeout"}]`,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = fake.NewClientset()
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("defrag ran while voting peer unhealthy: rescues=%d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
	})

	t.Run("lagging_learner_aborts_and_caught_up_learner_allows", func(t *testing.T) {
		e := fixture(t)
		membersWithLearner := `{"members":[` +
			`{"ID":101,"name":"ctrl-1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},` +
			`{"ID":202,"name":"ctrl-2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},` +
			`{"ID":303,"name":"ctrl-3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false},` +
			`{"ID":404,"name":"ctrl-4","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}]}`
		health4 := `[` +
			`{"endpoint":"https://10.0.0.1:2379","health":true},` +
			`{"endpoint":"https://10.0.0.2:2379","health":true},` +
			`{"endpoint":"https://10.0.0.3:2379","health":true},` +
			`{"endpoint":"https://10.0.0.4:2379","health":true}]`
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: membersWithLearner,
			health:  health4,
			clusterStatus: `[` +
				`{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":101,"revision":1000},"leader":101,"raftIndex":1000,"raftAppliedIndex":1000}},` +
				`{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":404,"revision":200},"leader":101,"isLearner":true,"raftIndex":1000,"raftAppliedIndex":200}}]`,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = fake.NewClientset()
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("defrag ran while learner lagging: rescues=%d", len(g.rescues))
		}
		// Catch up learner -> allowed.
		g.clusterStatus = `[` +
			`{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":101,"revision":1000},"leader":101,"raftIndex":1000,"raftAppliedIndex":1000}},` +
			`{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":404,"revision":995},"leader":101,"isLearner":true,"raftIndex":1000,"raftAppliedIndex":995}}]`
		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 {
			t.Fatalf("expected defrag once learner caught up, rescues=%d", len(g.rescues))
		}
	})

	t.Run("missing_kube_client_fails_closed_on_HA", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = nil
		e.H.Cfg.KubeClientFn = nil
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("HA proactive defrag ran without KubeClient: rescues=%d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "lease_error")); got != 1 {
			t.Fatalf("cycles{lease_error}=%v want 1", got)
		}
	})

	t.Run("lease_serializes_active_peer_enforces_2m_settle_and_ttl_takeover", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset(&coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "node-host-agent-etcd-defrag",
				Namespace: "kube-system",
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To("ctrl-3"),
				LeaseDurationSeconds: ptr.To(int32(300)),
				AcquireTime:          &metav1.MicroTime{Time: e.Now.Add(-1 * time.Minute)},
				RenewTime:            &metav1.MicroTime{Time: e.Now.Add(-1 * time.Minute)},
			},
		})
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = cs

		// Active peer Lease held by ctrl-3 -> busy.
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("defrag ran while ctrl-3 held active Lease: rescues=%d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "defrag_lease_busy")); got != 1 {
			t.Fatalf("cycles{defrag_lease_busy}=%v want 1", got)
		}

		// Peer Lease expires (>5m TTL) -> ctrl-2 takes over, defrags, and enters 2m settling state!
		e.Now = e.Now.Add(5 * time.Minute)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 {
			t.Fatalf("ctrl-2 did not take over expired Lease: rescues=%d", len(g.rescues))
		}

		lease, err := cs.CoordinationV1().Leases("kube-system").Get(context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get released lease: %v", err)
		}
		if ptr.Deref(lease.Spec.HolderIdentity, "x") != "" ||
			lease.Annotations["node-host-agent/defrag-state"] != "settling" ||
			lease.Annotations["node-host-agent/defrag-finished-at"] == "" {
			t.Fatalf("released lease missing settling metadata: holder=%q annos=%v",
				ptr.Deref(lease.Spec.HolderIdentity, ""), lease.Annotations)
		}

		// Second controller node (ctrl-3) MUST be blocked inside 2m settle gap.
		e2 := fixture(t)
		g2 := &etcdGuardFake{
			status:  haStatusJSON(303, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e2.Now = e.Now.Add(60 * time.Second)
		e2.wireEtcdGuard(t, g2)
		e2.H.Cfg.NodeName = "ctrl-3"
		e2.H.Cfg.KubeClient = cs
		e2.H.Cycle(context.Background())
		if len(g2.rescues) != 0 {
			t.Fatalf("ctrl-3 bypassed 2m post-defrag settle gap: rescues=%d", len(g2.rescues))
		}

		// After 2m settle gap elapses -> ctrl-3 acquires Lease and defrags cleanly!
		e2.Now = e2.Now.Add(65 * time.Second)
		e2.H.Cycle(context.Background())
		if len(g2.rescues) != 1 {
			t.Fatalf("ctrl-3 did not acquire Lease after 2m settle gap: rescues=%d", len(g2.rescues))
		}
	})
}

func TestEtcdGuardHALeaderLastDeferralAndMoveLeader(t *testing.T) {
	e := fixture(t)
	cs := fake.NewClientset()
	g := &etcdGuardFake{
		// Local member ID 101 IS leader (leader=101).
		status:  haStatusJSON(101, 101, 824<<20, 197<<20),
		members: ha3MembersJSON,
		health:  ha3HealthyJSON,
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.NodeName = "ctrl-1"
	e.H.Cfg.KubeClient = cs

	// Cycles 1 and 2: leader defers so followers defrag first (no Lease, no move-leader, no rescue).
	for cycle := 1; cycle <= 2; cycle++ {
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("leader defragged early on cycle %d", cycle)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "leader_defer")); got != float64(cycle) {
			t.Fatalf("leader_defer=%v want %d", got, cycle)
		}
	}

	// Cycle 3: leader acquires Lease, transfers leadership to healthy follower 202 (0xca), and defrags self!
	e.H.Cycle(context.Background())
	if len(g.rescues) != 1 {
		t.Fatalf("leader did not defrag on cycle 3: rescues=%d", len(g.rescues))
	}
	moved := false
	for _, call := range g.ctlCalls {
		if slices.Equal(call, []string{"move-leader", "ca"}) {
			moved = true
			break
		}
	}
	if !moved {
		t.Fatalf("expected `etcdctl move-leader ca` before leader defrag; ctlCalls=%v", g.ctlCalls)
	}
}

func TestEtcdGuardHANospaceSlotStaggerNoLeaseBlock(t *testing.T) {
	const membersSorted = `{"members":[` +
		`{"ID":10,"name":"ctrl-0","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},` +
		`{"ID":20,"name":"ctrl-1","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},` +
		`{"ID":30,"name":"ctrl-2","clientURLs":["https://10.0.0.3:2379"],"isLearner":false}]}`

	// Even when KubeClient fails ALL Lease writes (typical under NOSPACE!) or another node holds a Lease:
	failingCS := fake.NewClientset()
	failingCS.PrependReactor("*", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("etcdserver: mvcc: database space exceeded")
	})

	// Slot 0 (ID=10) runs immediately at T=0 without waiting on K8s Lease.
	t.Run("slot_0_immediate_ignores_broken_apiserver", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:  haStatusJSON(10, 10, 100<<20, 90<<20),
			alarms:  "memberID:10 alarm:NOSPACE\n",
			members: membersSorted,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = failingCS
		e.H.Cycle(context.Background())
		if len(g.rescues) != 2 {
			t.Fatalf("slot 0 NOSPACE rescue did not run immediately: rescues=%d", len(g.rescues))
		}
	})

	// Slot 2 (ID=30) waits slotIdx * 90s = 180s before rescuing.
	t.Run("slot_2_staggers_180s", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:  haStatusJSON(30, 10, 100<<20, 90<<20),
			alarms:  "memberID:30 alarm:NOSPACE\n",
			members: membersSorted,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.KubeClient = nil // also proves Lease client is never required for NOSPACE

		// T=0 -> first seen, deferred.
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatal("slot 2 NOSPACE ran at t=0s, want 180s stagger")
		}
		// T=120s -> still < 180s, deferred.
		e.Now = e.Now.Add(120 * time.Second)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatal("slot 2 NOSPACE ran at t=120s, want >=180s")
		}
		// T=185s -> past 180s stagger -> rescues cleanly!
		e.Now = e.Now.Add(65 * time.Second)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 2 {
			t.Fatalf("slot 2 NOSPACE did not run after 180s stagger: rescues=%d", len(g.rescues))
		}
	})
}

// R2-NHA-02: HA proactive defrag Lease must renew periodically while held
// so defrags exceeding the 5m TTL (up to DefaultEtcdGuardBudget 10m) cannot be
// stolen by peers, must cancel gctx immediately when Lease ownership is lost,
// and must stop + join renewal deterministically before releaseDefragLease.
func TestEtcdGuardHADefragLeaseRenewalOwnershipLossAndCleanStop(t *testing.T) {
	t.Run("long_running_defrag_renews_lease_past_ttl", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		var clockMu sync.Mutex
		now := e.Now
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advanceClock := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.Clock.Set(getNow)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.EtcdGuard.DefragLeaseRenewInterval = 5 * time.Millisecond

		renewCh := make(chan time.Time, 32)
		cs.PrependReactor("update", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ua := action.(k8stesting.UpdateAction)
			l := ua.GetObject().(*coordinationv1.Lease)
			if ptr.Deref(l.Spec.HolderIdentity, "") == "ctrl-2" &&
				l.Annotations["node-host-agent/defrag-state"] == "active" &&
				l.Spec.RenewTime != nil {
				select {
				case renewCh <- l.Spec.RenewTime.Time:
				default:
				}
			}
			return false, nil, nil
		})

		t0 := getNow()
		var rescueCtxErr error
		e.H.Cfg.EtcdRescueFn = func(ctx context.Context, cfg etcdmaint.Config, _ io.Writer) error {
			g.rescues = append(g.rescues, cfg)
			// Advance clock past the 5m Lease TTL across multiple renewal ticks
			// and verify another node still sees the Lease as busy.
			for range 3 {
				advanceClock(2 * time.Minute)
				wantAt := getNow()
				deadline := time.After(2 * time.Second)
				for {
					select {
					case rt := <-renewCh:
						if !rt.Before(wantAt) {
							goto renewed
						}
					case <-deadline:
						return errors.New("timed out waiting for Lease renewal tick")
					}
				}
			renewed:
			}
			// At T0 + 6m (> 5m TTL), competing ctrl-3 must still see ctrl-2 holding active Lease.
			lease, lerr := cs.CoordinationV1().Leases("kube-system").Get(context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{})
			if lerr != nil {
				return lerr
			}
			if lease.Spec.RenewTime == nil || !lease.Spec.RenewTime.Time.After(t0.Add(5*time.Minute)) {
				return fmt.Errorf("RenewTime=%v not renewed past TTL (%v)", lease.Spec.RenewTime, t0.Add(5*time.Minute))
			}
			ePeer := fixture(t)
			gPeer := &etcdGuardFake{
				status:  haStatusJSON(303, 101, 824<<20, 197<<20),
				members: ha3MembersJSON,
				health:  ha3HealthyJSON,
			}
			ePeer.Now = getNow()
			ePeer.wireEtcdGuard(t, gPeer)
			ePeer.H.Cfg.NodeName = "ctrl-3"
			ePeer.H.Cfg.KubeClient = cs
			ePeer.H.Cycle(context.Background())
			if len(gPeer.rescues) != 0 {
				return errors.New("ctrl-3 stole Lease despite active renewal past TTL")
			}
			rescueCtxErr = ctx.Err()
			return nil
		}

		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 {
			t.Fatalf("rescues=%d want 1", len(g.rescues))
		}
		if rescueCtxErr != nil {
			t.Fatalf("gctx unexpectedly cancelled during renewed defrag: %v", rescueCtxErr)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 1 {
			t.Fatalf("cycles{ok}=%v want 1 (logs: %s)", got, e.LogLines())
		}
	})

	for _, tc := range []struct {
		name           string
		stealHolder    string
		newDefragState string
	}{
		{name: "holder_changed_cancels_gctx", stealHolder: "ctrl-3", newDefragState: "active"},
		{name: "state_non_active_cancels_gctx", stealHolder: "ctrl-2", newDefragState: "idle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			cs := fake.NewClientset()
			var clockMu sync.Mutex
			now := e.Now
			e.H.Cfg.Clock.Set(func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			})

			g := &etcdGuardFake{
				status:  haStatusJSON(202, 101, 824<<20, 197<<20),
				members: ha3MembersJSON,
				health:  ha3HealthyJSON,
			}
			e.wireEtcdGuard(t, g)
			e.H.Cfg.NodeName = "ctrl-2"
			e.H.Cfg.KubeClient = cs
			e.H.Cfg.EtcdGuard.DefragLeaseRenewInterval = 5 * time.Millisecond

			var stolen atomic.Bool
			cs.PrependReactor("update", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
				ua, ok := action.(k8stesting.UpdateAction)
				if !ok {
					return false, nil, nil
				}
				l, ok := ua.GetObject().(*coordinationv1.Lease)
				if !ok {
					return false, nil, nil
				}
				if stolen.Load() &&
					ptr.Deref(l.Spec.HolderIdentity, "") == "ctrl-2" &&
					l.Annotations["node-host-agent/defrag-state"] == "active" {
					return true, nil, apierrors.NewConflict(
						schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
						l.Name, errors.New("stale resourceVersion after external ownership change"))
				}
				return false, nil, nil
			})

			var rescueCtxErr error
			e.H.Cfg.EtcdRescueFn = func(ctx context.Context, cfg etcdmaint.Config, _ io.Writer) error {
				g.rescues = append(g.rescues, cfg)
				stolen.Store(true)
				applySteal := func() error {
					cur, err := cs.CoordinationV1().Leases("kube-system").Get(context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{})
					if err != nil {
						return err
					}
					if ptr.Deref(cur.Spec.HolderIdentity, "") == tc.stealHolder &&
						cur.Annotations["node-host-agent/defrag-state"] == tc.newDefragState {
						return nil
					}
					mut := cur.DeepCopy()
					mut.Spec.HolderIdentity = ptr.To(tc.stealHolder)
					if mut.Annotations == nil {
						mut.Annotations = map[string]string{}
					}
					mut.Annotations["node-host-agent/defrag-state"] = tc.newDefragState
					_, err = cs.CoordinationV1().Leases("kube-system").Update(context.Background(), mut, metav1.UpdateOptions{})
					return err
				}
				if err := applySteal(); err != nil {
					return err
				}
				// Re-assert once if an in-flight renewal passed the reactor
				// right before stolen.Store(true) and overwrote the tracker.
				recheck := time.NewTicker(10 * time.Millisecond)
				defer recheck.Stop()
				timeout := time.NewTimer(10 * time.Second)
				defer timeout.Stop()
				for {
					select {
					case <-ctx.Done():
						rescueCtxErr = ctx.Err()
						return rescueCtxErr
					case <-recheck.C:
						if err := applySteal(); err != nil {
							return err
						}
					case <-timeout.C:
						return errors.New("timed out waiting for gctx cancel on Lease ownership loss")
					}
				}
			}

			e.H.Cycle(context.Background())
			if !errors.Is(rescueCtxErr, context.Canceled) {
				t.Fatalf("rescueCtxErr=%v want context.Canceled", rescueCtxErr)
			}
			// releaseDefragLease must NOT clobber the external holder/state mutation.
			after, err := cs.CoordinationV1().Leases("kube-system").Get(context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if ptr.Deref(after.Spec.HolderIdentity, "") != tc.stealHolder ||
				after.Annotations["node-host-agent/defrag-state"] != tc.newDefragState {
				t.Fatalf("releaseDefragLease clobbered external Lease state: holder=%q annos=%v",
					ptr.Deref(after.Spec.HolderIdentity, ""), after.Annotations)
			}
		})
	}

	t.Run("renewal_stops_and_joins_before_release_update", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		var clockMu sync.Mutex
		now := e.Now
		e.H.Cfg.Clock.Set(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		})

		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.EtcdGuard.DefragLeaseRenewInterval = 5 * time.Millisecond

		renewStarted := make(chan struct{})
		releaseGate := make(chan struct{})
		var renewOnce sync.Once
		var renewInFlight atomic.Int32
		var released atomic.Bool
		var overlapDetected atomic.Bool
		var renewAfterRelease atomic.Bool

		cs.PrependReactor("update", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ua := action.(k8stesting.UpdateAction)
			l := ua.GetObject().(*coordinationv1.Lease)
			state := l.Annotations["node-host-agent/defrag-state"]
			holder := ptr.Deref(l.Spec.HolderIdentity, "")

			if holder == "ctrl-2" && state == "active" {
				if released.Load() {
					renewAfterRelease.Store(true)
				}
				renewInFlight.Add(1)
				renewOnce.Do(func() {
					close(renewStarted)
					<-releaseGate
				})
				renewInFlight.Add(-1)
			} else if holder == "" && state == "settling" {
				if renewInFlight.Load() != 0 {
					overlapDetected.Store(true)
				}
				released.Store(true)
			}
			return false, nil, nil
		})

		e.H.Cfg.EtcdRescueFn = func(_ context.Context, cfg etcdmaint.Config, _ io.Writer) error {
			g.rescues = append(g.rescues, cfg)
			// Wait until a renew Update is actively in flight inside the reactor,
			// then release the gate slightly after EtcdRescueFn returns so defer's
			// <-renewDone must actually wait for the in-flight renew to drain before
			// calling releaseDefragLease.
			select {
			case <-renewStarted:
			case <-time.After(2 * time.Second):
				return errors.New("timed out waiting for in-flight renew")
			}
			time.AfterFunc(25*time.Millisecond, func() {
				close(releaseGate)
			})
			return nil
		}

		e.H.Cycle(context.Background())
		if overlapDetected.Load() {
			t.Fatal("releaseDefragLease ran while renew update was still in flight")
		}
		if renewAfterRelease.Load() {
			t.Fatal("renew update ran after releaseDefragLease")
		}
		if !released.Load() {
			t.Fatal("releaseDefragLease update never ran")
		}
	})

	t.Run("renewal_failure_past_ttl_margin_cancels_gctx_with_fake_clock", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		var clockMu sync.Mutex
		now := e.Now
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advanceClock := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.Clock.Set(getNow)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.EtcdGuard.DefragLeaseRenewInterval = 5 * time.Millisecond

		var failRenew atomic.Bool
		renewAttemptCh := make(chan bool, 64)
		cs.PrependReactor("update", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ua := action.(k8stesting.UpdateAction)
			l := ua.GetObject().(*coordinationv1.Lease)
			if ptr.Deref(l.Spec.HolderIdentity, "") == "ctrl-2" &&
				l.Annotations["node-host-agent/defrag-state"] == "active" {
				if failRenew.Load() {
					select {
					case renewAttemptCh <- false:
					default:
					}
					return true, nil, errors.New("apiserver unreachable")
				}
				select {
				case renewAttemptCh <- true:
				default:
				}
			}
			return false, nil, nil
		})

		waitAttempt := func(wantOK bool) error {
			deadline := time.After(2 * time.Second)
			for {
				select {
				case ok := <-renewAttemptCh:
					if ok == wantOK {
						return nil
					}
				case <-deadline:
					return fmt.Errorf("timed out waiting for renew attempt ok=%v", wantOK)
				}
			}
		}

		var rescueCtxErr error
		e.H.Cfg.EtcdRescueFn = func(ctx context.Context, cfg etcdmaint.Config, _ io.Writer) error {
			g.rescues = append(g.rescues, cfg)
			// 1. Transient failure within TTL margin (+2m) must NOT cancel gctx.
			failRenew.Store(true)
			advanceClock(2 * time.Minute)
			if err := waitAttempt(false); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return fmt.Errorf("cancelled prematurely on transient failure at +2m: %w", ctx.Err())
			}

			// 2. Successful renewal at +3m resets lastRenewOK.
			advanceClock(time.Minute)
			failRenew.Store(false)
			if err := waitAttempt(true); err != nil {
				return err
			}

			// 3. Subsequent failure at +6m (3m since +3m OK) still within margin -> keep running.
			failRenew.Store(true)
			advanceClock(3 * time.Minute)
			if err := waitAttempt(false); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return fmt.Errorf("cancelled prematurely at +6m (3m since +3m OK): %w", ctx.Err())
			}

			// 4. Advance +2m (5m since +3m OK >= TTL - interval) and fail -> gcancel() fires.
			advanceClock(2 * time.Minute)
			select {
			case <-ctx.Done():
				rescueCtxErr = ctx.Err()
				return rescueCtxErr
			case <-time.After(2 * time.Second):
				return errors.New("timed out waiting for gcancel after renewal failure exceeded TTL margin")
			}
		}

		e.H.Cycle(context.Background())
		if !errors.Is(rescueCtxErr, context.Canceled) {
			t.Fatalf("rescueCtxErr=%v want context.Canceled", rescueCtxErr)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "remediate_error")); got != 1 {
			t.Fatalf("cycles{remediate_error}=%v want 1", got)
		}
	})
}

func TestEtcdGuardMaintenanceHold(t *testing.T) {
	t.Run("emergency_rescue_held_by_HoldEmergencyHeal_and_fails_open_on_coord_err", func(t *testing.T) {
		e := fixture(t)
		var mode atomic.Int32 // 0 = active maint, 1 = coord error, 2 = cleared
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetNode: func(context.Context) (map[string]string, []string, error) {
				switch mode.Load() {
				case 0:
					return map[string]string{nodecond.AnnoClusterMaintenanceUntil: "2099-01-01T00:00:00Z"}, nil, nil
				case 1:
					return nil, nil, errors.New("apiserver down")
				default:
					return nil, nil, nil
				}
			},
		}
		g := &etcdGuardFake{
			status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			alarms: "memberID:1 alarm:NOSPACE\n",
		}
		e.wireEtcdGuard(t, g)

		// Active maintenance holds emergency rescue without spending cooldown.
		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("emergency rescue ran during maintenance: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); got != 0 {
			t.Fatalf("FileRateEtcdGuard spent while held: %d", got)
		}
		if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckEtcd, "maint_hold")); got != 1 {
			t.Fatalf("actions{maint_hold}=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "maint_hold")); got != 1 {
			t.Fatalf("cycles{maint_hold}=%v want 1", got)
		}

		// Maintenance cleared -> advance past Coord CacheTTL -> emergency rescue proceeds.
		mode.Store(2)
		e.Now = e.Now.Add(nodecoord.CacheTTL + time.Second)
		e.H.Cycle(context.Background())
		if g.purges != 1 || len(g.rescues) != 2 {
			t.Fatalf("emergency rescue did not run after maintenance cleared: purges=%d rescues=%d", g.purges, len(g.rescues))
		}

		// Transient Coord error with no cached window -> HoldEmergencyHeal fails OPEN.
		e2 := fixture(t)
		e2.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e2.Now },
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return nil, nil, errors.New("apiserver unreachable")
			},
		}
		g2 := &etcdGuardFake{
			status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			alarms: "memberID:1 alarm:NOSPACE\n",
		}
		e2.wireEtcdGuard(t, g2)
		e2.H.Cycle(context.Background())
		if g2.purges != 1 || len(g2.rescues) != 2 {
			t.Fatalf("HoldEmergencyHeal failed closed on Coord error: purges=%d rescues=%d", g2.purges, len(g2.rescues))
		}
	})

	t.Run("proactive_frag_defrag_gated_by_HoldLocalAction", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			getErr   error
			annos    map[string]string
			wantHold bool
		}{
			{
				name:     "active_maintenance_holds",
				annos:    map[string]string{nodecond.AnnoClusterMaintenanceUntil: "2099-01-01T00:00:00Z"},
				wantHold: true,
			},
			{
				name:     "transient_coord_error_fails_closed",
				getErr:   errors.New("apiserver unreachable"),
				wantHold: true,
			},
			{
				name:     "not_found_standalone_fails_open",
				getErr:   apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, "ctrl-1"),
				wantHold: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				var cleared atomic.Bool
				e.H.Cfg.Coord = &nodecoord.Coord{
					Now: func() time.Time { return e.Now },
					GetNode: func(context.Context) (map[string]string, []string, error) {
						if cleared.Load() {
							return nil, nil, nil
						}
						return tc.annos, nil, tc.getErr
					},
				}
				g := &etcdGuardFake{
					status: etcdStatusJSON(824<<20, 197<<20), // 824 MiB, ~76% unused -> triggers proactive frag defrag
				}
				e.wireEtcdGuard(t, g)
				e.H.Cycle(context.Background())
				if tc.wantHold {
					if len(g.rescues) != 0 {
						t.Fatalf("proactive frag defrag ran while held: rescues=%d", len(g.rescues))
					}
					if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdFragDefrag)); got != 0 {
						t.Fatalf("FileRateEtcdFragDefrag spent while held: %d", got)
					}
					if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckEtcd, "frag_maint_hold")); got != 1 {
						t.Fatalf("actions{frag_maint_hold}=%v want 1", got)
					}
					if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "maint_hold")); got != 1 {
						t.Fatalf("cycles{maint_hold}=%v want 1", got)
					}
					cleared.Store(true)
					e.Now = e.Now.Add(nodecoord.CacheTTL + time.Second)
					e.H.Cycle(context.Background())
					if len(g.rescues) != 1 {
						t.Fatalf("proactive frag defrag did not run after hold cleared: rescues=%d", len(g.rescues))
					}
				} else if len(g.rescues) != 1 {
					t.Fatalf("expected proactive frag defrag to fail open on 404, rescues=%d", len(g.rescues))
				}
			})
		}
	})
}

// C-01 realistic-fixture regression: under NOSPACE, real eventpurge.Run
// hits HTTP 500 "etcdserver: mvcc: database space exceeded" if run before
// compact/defrag/alarm-disarm. Verify EtcdRescueFn runs FIRST to disarm
// NOSPACE, then bounded eventpurge.Run deletes stale events, then a
// follow-up EtcdRescueFn compacts the freed event revisions.
func TestEtcdGuardC01NospaceRescuesBeforeRealEvpurge(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusJSON(100<<20, 90<<20),
		alarms: "memberID:8845123669947417847 alarm:NOSPACE\n",
	}
	e.wireEtcdGuard(t, g)

	var nospaceDisarmed atomic.Bool
	var order []string
	var deletedCount atomic.Int32
	staleTS := e.Now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)

	apiRT := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/api/v1/events"):
			body := fmt.Sprintf(`{"apiVersion":"v1","kind":"EventList","metadata":{"resourceVersion":"10"},"items":[{"metadata":{"name":"ev-1","namespace":"default","uid":"uid-1","creationTimestamp":%q},"lastTimestamp":%q}]}`, staleTS, staleTS)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    req,
			}, nil
		case req.Method == http.MethodDelete && strings.Contains(req.URL.Path, "/events/"):
			if !nospaceDisarmed.Load() {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"message":"etcdserver: mvcc: database space exceeded"}`)),
					Request:    req,
				}, nil
			}
			deletedCount.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":"Success"}`)),
				Request:    req,
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       http.NoBody,
				Request:    req,
			}, nil
		}
	})}
	e.H.Cfg.HTTPClient = apiRT
	e.H.Client = apiRT

	e.H.Cfg.EtcdRescueFn = func(_ context.Context, cfg etcdmaint.Config, _ io.Writer) error {
		order = append(order, "rescue")
		nospaceDisarmed.Store(true)
		g.rescues = append(g.rescues, cfg)
		return nil
	}
	e.H.Cfg.EvpurgeRunFn = func(ctx context.Context, cfg eventpurge.Config, cutoff time.Time, out io.Writer) error {
		order = append(order, "evpurge")
		g.purges++
		return eventpurge.Run(ctx, cfg, cutoff, out)
	}

	e.H.Cycle(context.Background())

	if !slices.Equal(order, []string{"rescue", "evpurge", "rescue"}) {
		t.Fatalf("execution order = %v, want [rescue evpurge rescue]", order)
	}
	if deletedCount.Load() != 1 {
		t.Fatalf("deleted events = %d, want 1 after NOSPACE disarmed", deletedCount.Load())
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 1 {
		t.Fatalf("cycles{ok} = %v, want 1", got)
	}
}

// H-07: proactive dbSize >= DBSizeLimit && !nospace in HA clusters coordinates
// via kube-system/node-host-agent-etcd-defrag Lease + renew loop + move-leader,
// falling back to memberID stagger only when Lease acquisition fails.
func TestEtcdGuardHAProactiveSizeLimitCoordination(t *testing.T) {
	t.Run("busy_lease_blocks_simultaneous_size_limit_rescue", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset(&coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "node-host-agent-etcd-defrag",
				Namespace: "kube-system",
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To("ctrl-3"),
				LeaseDurationSeconds: ptr.To(int32(300)),
				AcquireTime:          &metav1.MicroTime{Time: e.Now.Add(-30 * time.Second)},
				RenewTime:            &metav1.MicroTime{Time: e.Now.Add(-30 * time.Second)},
			},
		})
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = cs

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("HA size-limit rescue bypassed active Lease: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "defrag_lease_busy")); got != 1 {
			t.Fatalf("cycles{defrag_lease_busy}=%v want 1", got)
		}
		if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); got != 0 {
			t.Fatalf("FileRateEtcdGuard spent while Lease busy: %d", got)
		}
	})

	t.Run("leader_acquires_lease_moves_leader_renews_and_releases_settling", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		var renewCount atomic.Int32
		cs.PrependReactor("update", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
			renewCount.Add(1)
			return false, nil, nil
		})
		g := &etcdGuardFake{
			status:  haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.EtcdGuard.DefragLeaseRenewInterval = 15 * time.Millisecond
		e.H.Cfg.EtcdRescueFn = func(_ context.Context, cfg etcdmaint.Config, _ io.Writer) error {
			time.Sleep(60 * time.Millisecond)
			g.rescues = append(g.rescues, cfg)
			return nil
		}

		e.H.Cycle(context.Background())
		if g.purges != 1 || len(g.rescues) != 1 || !g.rescues[0].OnlineOnly {
			t.Fatalf("HA size-limit rescue did not complete: purges=%d rescues=%+v", g.purges, g.rescues)
		}
		if renewCount.Load() < 2 {
			t.Fatalf("expected Lease renewal + release updates, got update count=%d", renewCount.Load())
		}
		moved := false
		for _, call := range g.ctlCalls {
			if slices.Equal(call, []string{"move-leader", "ca"}) {
				moved = true
				break
			}
		}
		if !moved {
			t.Fatalf("expected move-leader -> ca before leader size-limit rescue; ctlCalls=%v", g.ctlCalls)
		}
		lease, err := cs.CoordinationV1().Leases("kube-system").Get(
			context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get released lease: %v", err)
		}
		if ptr.Deref(lease.Spec.HolderIdentity, "x") != "" ||
			lease.Annotations["node-host-agent/defrag-state"] != "settling" {
			t.Fatalf("released lease missing settling state: holder=%q annos=%v",
				ptr.Deref(lease.Spec.HolderIdentity, ""), lease.Annotations)
		}
	})

	t.Run("lease_error_falls_back_to_ha_member_stagger", func(t *testing.T) {
		const membersSorted = `{"members":[` +
			`{"ID":10,"name":"ctrl-0","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},` +
			`{"ID":20,"name":"ctrl-1","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},` +
			`{"ID":30,"name":"ctrl-2","clientURLs":["https://10.0.0.3:2379"],"isLearner":false}]}`
		failingCS := fake.NewClientset()
		failingCS.PrependReactor("*", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver unavailable")
		})
		e := fixture(t)
		g := &etcdGuardFake{
			// Member 30 is slot 2 -> 180s stagger when Lease fails.
			status:  haStatusJSON(30, 10, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: membersSorted,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = failingCS

		// T=0: Lease error falls back to stagger (deferred).
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 || g.purges != 0 {
			t.Fatalf("slot 2 rescued at T=0 despite stagger fallback: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if !strings.Contains(e.LogLines(), "falling back to HA memberID stagger") {
			t.Fatalf("missing stagger fallback log:\n%s", e.LogLines())
		}

		// T=120s: still < 180s, marker must NOT have been wiped across cycles.
		e.Now = e.Now.Add(120 * time.Second)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("slot 2 rescued early at T=120s: rescues=%d", len(g.rescues))
		}

		// T=185s: past 180s stagger -> rescue executes!
		e.Now = e.Now.Add(65 * time.Second)
		e.H.Cycle(context.Background())
		if g.purges != 1 || len(g.rescues) != 1 {
			t.Fatalf("slot 2 did not rescue after 180s stagger: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
	})

	t.Run("member_list_error_fails_closed_on_proactive_size_limit", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:         haStatusJSON(202, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			failMemberList: true,
		}
		e.wireEtcdGuard(t, g)
		// Seed a pre-existing stagger marker to verify fail-closed does NOT wipe it.
		firstSeenPath := filepath.Join(e.State, cdeps.FileFirstSeenEtcdNospace)
		if err := os.WriteFile(firstSeenPath, []byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("proactive size-limit rescue proceeded despite member list error: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_preflight_error")); got != 1 {
			t.Fatalf("cycles{ha_preflight_error}=%v want 1", got)
		}
		if _, err := os.Stat(firstSeenPath); err != nil {
			t.Fatalf("FileFirstSeenEtcdNospace cleared on member list failure: %v", err)
		}
		if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); got != 0 {
			t.Fatalf("FileRateEtcdGuard spent on fail-closed preflight error: %d", got)
		}
	})

	t.Run("leader_refuses_self_defrag_when_all_peers_confirmed_unhealthy", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		const allPeersUnhealthy = `[` +
			`{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},` +
			`{"endpoint":"https://10.0.0.2:2379","health":false,"error":"context deadline exceeded"},` +
			`{"endpoint":"https://10.0.0.3:2379","health":false,"error":"connection refused"}]`
		g := &etcdGuardFake{
			status:  haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health:  allPeersUnhealthy,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = cs

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("leader defragged itself despite all peers unhealthy: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		for _, call := range g.ctlCalls {
			if len(call) > 0 && call[0] == "move-leader" {
				t.Fatalf("unexpected move-leader when all peers unhealthy: %v", g.ctlCalls)
			}
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
		if _, err := cs.CoordinationV1().Leases("kube-system").Get(context.Background(), "node-host-agent-etcd-defrag", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("Lease acquired despite refusing leader self-defrag: err=%v", err)
		}
	})

	t.Run("snapshot_runs_before_move_leader_and_aborts_cleanly_on_snapshot_failure", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status string
		}{
			{
				name:   "proactive_size_limit_rescue",
				status: haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			},
			{
				name:   "proactive_frag_defrag",
				status: haStatusJSON(101, 101, 824<<20, 197<<20),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				cs := fake.NewClientset()
				g := &etcdGuardFake{
					status:  tc.status,
					members: ha3MembersJSON,
					health:  ha3HealthyJSON,
				}
				e.wireEtcdGuard(t, g)
				e.H.Cfg.NodeName = "ctrl-1"
				e.H.Cfg.KubeClient = cs
				// Force snapshot save failure.
				baseCtl := g.ctl
				e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
					if strings.Contains(strings.Join(args, " "), "snapshot save") {
						g.ctlCalls = append(g.ctlCalls, append([]string{}, args...))
						return nil, errors.New("disk full")
					}
					return baseCtl(ctx, args...)
				}

				// Run 3 cycles for frag_defrag (2 leader_defer cycles + 1 execution cycle);
				// proactive size limit executes on cycle 1.
				cycles := 1
				if tc.name == "proactive_frag_defrag" {
					cycles = 3
				}
				for range cycles {
					e.H.Cycle(context.Background())
				}
				for _, call := range g.ctlCalls {
					if len(call) > 0 && call[0] == "move-leader" {
						t.Fatalf("move-leader ran despite snapshot failure: calls=%v", g.ctlCalls)
					}
				}
				if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
					t.Fatalf("cycles{snapshot_error}=%v want 1", got)
				}

				// Also verify ordering when snapshot succeeds: snapshot save precedes move-leader.
				e2 := fixture(t)
				cs2 := fake.NewClientset()
				g2 := &etcdGuardFake{
					status:  tc.status,
					members: ha3MembersJSON,
					health:  ha3HealthyJSON,
				}
				e2.wireEtcdGuard(t, g2)
				e2.H.Cfg.NodeName = "ctrl-1"
				e2.H.Cfg.KubeClient = cs2
				for range cycles {
					e2.H.Cycle(context.Background())
				}
				snapIdx, moveIdx := -1, -1
				for i, call := range g2.ctlCalls {
					if len(call) >= 2 && call[0] == "snapshot" && call[1] == "save" {
						snapIdx = i
					}
					if len(call) >= 1 && call[0] == "move-leader" {
						moveIdx = i
					}
				}
				if snapIdx < 0 || moveIdx < 0 || snapIdx >= moveIdx {
					t.Fatalf("expected snapshot save before move-leader: snapIdx=%d moveIdx=%d calls=%v", snapIdx, moveIdx, g2.ctlCalls)
				}
			})
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// L-14: VerifySnapshots ignores *.tmp partials and maybeFragDefrag does not
// spend the 6h FileRateEtcdFragDefrag cooldown when savePreMaintSnapshot fails.
func TestEtcdGuardL14TmpSnapshotsAndFragCooldown(t *testing.T) {
	t.Run("VerifySnapshots_skips_tmp_partials", func(t *testing.T) {
		e := fixture(t)
		snapDir := t.TempDir()
		e.H.Cfg.EtcdSnapshotDir = snapDir
		c := etcd.NewGuard(e.H.Deps)

		// Real scheduled snapshot is 2h old.
		realSnap := filepath.Join(snapDir, "scheduled-100.db")
		if err := os.WriteFile(realSnap, []byte("real"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := e.Now.Add(-2 * time.Hour)
		_ = os.Chtimes(realSnap, old, old)

		// Fresh .tmp partial, premaint-*, and quorum-forensic-* must all be ignored,
		// so scheduled backup age remains ~7200s.
		for _, ignoreName := range []string{"scheduled-200.db.tmp", "premaint-300.db", "quorum-forensic-400.db"} {
			p := filepath.Join(snapDir, ignoreName)
			if err := os.WriteFile(p, []byte("ignore"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(p, e.Now, e.Now)
		}

		c.VerifySnapshots()
		got := promtest.ToFloat64(e.H.Deps.EtcdSnapAge)
		if got < 7100 || got > 7300 {
			t.Fatalf("EtcdSnapAge=%v want ~7200 (must skip *.tmp, premaint-*, quorum-forensic-*)", got)
		}
	})

	t.Run("frag_defrag_does_not_spend_6h_cooldown_when_snapshot_fails", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(824<<20, 197<<20),
		}
		e.wireEtcdGuard(t, g)
		origCtl := e.H.Cfg.EtcdctlFn
		failSnap := true
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if failSnap && len(args) >= 2 && args[0] == "snapshot" && args[1] == "save" {
				return nil, errors.New("snapshot I/O error")
			}
			return origCtl(ctx, args...)
		}

		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("frag defrag ran despite snapshot failure: %d", len(g.rescues))
		}
		if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdFragDefrag)); got != 0 {
			t.Fatalf("FileRateEtcdFragDefrag spent (%d) despite failed snapshot", got)
		}

		// Once snapshot succeeds on a subsequent cycle (still inside 6h), frag defrag runs.
		failSnap = false
		e.Now = e.Now.Add(61 * time.Minute) // past 1h pre-maint snap budget
		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 {
			t.Fatalf("frag defrag blocked by wrongly spent cooldown: rescues=%d", len(g.rescues))
		}
	})
}

func TestEtcdGuardSnapshotRejectsStaleSkewedAndFailedRetry(t *testing.T) {
	t.Run("stale_snapshot_inside_hourly_budget_aborts", func(t *testing.T) {
		e := fixture(t)
		dir := t.TempDir()
		e.H.Cfg.EtcdBackupDir = dir
		stale := filepath.Join(dir, "premaint-100.db")
		if err := os.WriteFile(stale, []byte("old-snap"), 0o600); err != nil {
			t.Fatal(err)
		}
		oldMT := e.Now.Add(-2 * time.Hour)
		if err := os.Chtimes(stale, oldMT, oldMT); err != nil {
			t.Fatal(err)
		}
		e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
		g := &etcdGuardFake{status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30)}
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		e.H.Cfg.EtcdctlFn = g.ctl
		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }

		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("rescue ran against a 2h-old snapshot: %d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
			t.Fatalf("cycles{snapshot_error}=%v want 1", got)
		}
	})

	t.Run("future_skewed_snapshot_aborts", func(t *testing.T) {
		e := fixture(t)
		dir := t.TempDir()
		e.H.Cfg.EtcdBackupDir = dir
		skewed := filepath.Join(dir, "premaint-200.db")
		if err := os.WriteFile(skewed, []byte("future-snap"), 0o600); err != nil {
			t.Fatal(err)
		}
		futMT := e.Now.Add(10 * time.Minute)
		if err := os.Chtimes(skewed, futMT, futMT); err != nil {
			t.Fatal(err)
		}
		e.H.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
		g := &etcdGuardFake{status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30)}
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		e.H.Cfg.EtcdctlFn = g.ctl
		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 30, 20 << 30, nil }

		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("rescue ran against a future-skewed snapshot: %d", len(g.rescues))
		}
	})

	t.Run("failed_save_does_not_spend_hourly_budget_or_accept_old_prev", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{status: etcdStatusJSON(824<<20, 197<<20)}
		e.wireEtcdGuard(t, g)
		if err := os.MkdirAll(e.H.Cfg.EtcdBackupDir, 0o700); err != nil {
			t.Fatal(err)
		}
		oldSnap := filepath.Join(e.H.Cfg.EtcdBackupDir, "premaint-50.db")
		if err := os.WriteFile(oldSnap, []byte("weeks-old"), 0o600); err != nil {
			t.Fatal(err)
		}
		oldMT := e.Now.Add(-72 * time.Hour)
		_ = os.Chtimes(oldSnap, oldMT, oldMT)

		origCtl := e.H.Cfg.EtcdctlFn
		failSave := true
		saveAttempts := 0
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "snapshot" && args[1] == "save" {
				saveAttempts++
				if failSave {
					return nil, errors.New("transient save failure")
				}
			}
			return origCtl(ctx, args...)
		}

		// Cycle 1: snapshot save fails -> hourly budget NOT spent; rescue aborted.
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("rescue ran after failed save: %d", len(g.rescues))
		}
		if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdPreMaintSnap)); got != 0 {
			t.Fatalf("1h snapshot budget spent (%d) on failed save", got)
		}

		// Cycle 2 (+1m, inside 5m failure backoff): does NOT reuse oldSnap and does NOT spam save.
		e.Now = e.Now.Add(1 * time.Minute)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 || saveAttempts != 1 {
			t.Fatalf("unexpected retry/reuse inside failure backoff: rescues=%d saveAttempts=%d", len(g.rescues), saveAttempts)
		}

		// Cycle 3 (+6m, past 5m failure backoff, still well under 1h): retries save and succeeds.
		failSave = false
		e.Now = e.Now.Add(5 * time.Minute)
		e.H.Cycle(context.Background())
		if saveAttempts != 2 || len(g.rescues) != 1 {
			t.Fatalf("expected retry save after 5m backoff: saveAttempts=%d rescues=%d", saveAttempts, len(g.rescues))
		}
	})
}

func TestEtcdGuardHeadroomCheckedBeforeAcquiringHALease(t *testing.T) {
	e := fixture(t)
	cs := fake.NewClientset()
	e.H.Cfg.NodeName = "ctrl-2"
	e.H.Cfg.KubeClient = cs
	g := &etcdGuardFake{
		status:  `[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":2,"revision":500},"dbSize":` + fmt.Sprintf("%d", cdeps.DefaultEtcdDBSizeLimit+1) + `,"dbSizeInUse":1073741824,"leader":1}}]`,
		members: `{"members":[{"ID":1,"name":"ctrl-1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},{"ID":2,"name":"ctrl-2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},{"ID":3,"name":"ctrl-3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false}]}`,
		health:  ha3HealthyJSON,
	}
	e.wireEtcdGuard(t, g)
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 10 << 20, 20 << 30, nil }

	e.H.Cycle(context.Background())
	leases, err := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(leases.Items) != 0 {
		t.Fatalf("HA defrag Lease acquired despite low backup disk headroom: %+v", leases.Items)
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error")); got != 1 {
		t.Fatalf("cycles{snapshot_error}=%v want 1", got)
	}
}
