// etcdguard_wave1_wave3_test.go — Wave 1 P0 #1, P1 #10, P2 forensics, and
// Wave 3 P1 #2 realistic fixture tests for embedded etcd guard.
package etcd_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/eventpurge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
)

func TestEtcdGuardP0HAHealthNonZeroExitAndFollowerGate(t *testing.T) {
	const mixedHealthJSON = `[` +
		`{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},` +
		`{"endpoint":"https://10.0.0.2:2379","health":false,"error":"context deadline exceeded"},` +
		`{"endpoint":"https://10.0.0.3:2379","health":true,"took":"2ms"}]`
	const allPeersDownJSON = `[` +
		`{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},` +
		`{"endpoint":"https://10.0.0.2:2379","health":false,"error":"connection refused"},` +
		`{"endpoint":"https://10.0.0.3:2379","health":false,"error":"context deadline exceeded"}]`

	t.Run("leader_blocks_when_endpoint_health_exits_nonzero_with_mixed_json", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:    haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members:   ha3MembersJSON,
			health:    mixedHealthJSON,
			healthErr: errors.New("exit status 1: unhealthy cluster"),
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = fake.NewClientset()

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("leader proceeded with degraded peer on non-zero health exit: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
	})

	t.Run("leader_blocks_when_endpoint_health_exits_nonzero_with_all_peers_unhealthy", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:    haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members:   ha3MembersJSON,
			health:    allPeersDownJSON,
			healthErr: errors.New("exit status 1: unhealthy cluster"),
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = fake.NewClientset()

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("leader defragged with all peers down: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		for _, call := range g.ctlCalls {
			if len(call) > 0 && call[0] == "move-leader" {
				t.Fatalf("unexpected move-leader when all peers down: %v", g.ctlCalls)
			}
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
	})

	t.Run("leader_fails_closed_when_endpoint_health_errors_without_stdout", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:     haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members:    ha3MembersJSON,
			failHealth: true,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = fake.NewClientset()

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("leader failed open on empty health error: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
	})

	t.Run("follower_enforces_ha_cluster_health_on_proactive_size_limit", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			// Local member 202 is a FOLLOWER (leader=101), peer 303 is unhealthy.
			status:  haStatusJSON(202, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health: `[` +
				`{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},` +
				`{"endpoint":"https://10.0.0.2:2379","health":true,"took":"1ms"},` +
				`{"endpoint":"https://10.0.0.3:2379","health":false,"error":"connection refused"}]`,
			healthErr: errors.New("exit status 1"),
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = fake.NewClientset()

		e.H.Cycle(context.Background())
		if g.purges != 0 || len(g.rescues) != 0 {
			t.Fatalf("follower defragged while 3rd peer was down (would lose quorum): purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got != 1 {
			t.Fatalf("cycles{ha_unhealthy}=%v want 1", got)
		}
	})

	t.Run("leader_runs_move_leader_even_on_lease_fallback_stagger", func(t *testing.T) {
		failingCS := fake.NewClientset()
		failingCS.PrependReactor("*", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver lease timeout")
		})
		e := fixture(t)
		g := &etcdGuardFake{
			// Member 101 is slot 0 (immediate stagger) AND Raft leader.
			status:  haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = failingCS

		e.H.Cycle(context.Background())
		if g.purges != 1 || len(g.rescues) != 1 {
			t.Fatalf("expected leader rescue to finish via stagger fallback: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		moved := false
		for _, call := range g.ctlCalls {
			if slices.Equal(call, []string{"move-leader", "ca"}) {
				moved = true
				break
			}
		}
		if !moved {
			t.Fatalf("expected move-leader -> ca even when haLeaseHeld==false; ctlCalls=%v", g.ctlCalls)
		}
	})
}

func TestEtcdGuardP1CooldownAfterSnapshotAndNospaceOfflineDefragStillRunsEvpurge(t *testing.T) {
	t.Run("failed_snapshot_does_not_burn_1h_guard_cooldown", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
		}
		e.wireEtcdGuard(t, g)
		origCtl := e.H.Cfg.EtcdctlFn
		failSnap := true
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if failSnap && len(args) >= 2 && args[0] == "snapshot" && args[1] == "save" {
				return nil, errors.New("transient snapshot I/O error")
			}
			return origCtl(ctx, args...)
		}

		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("rescue ran despite failed snapshot: %d", len(g.rescues))
		}
		if ep := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdGuard)); ep != 0 {
			t.Fatalf("FileRateEtcdGuard burned (%d) before snapshot succeeded", ep)
		}

		// After 6 minutes (past 5m snap-fail backoff, well inside 1h guard cooldown), retry succeeds.
		failSnap = false
		e.Now = e.Now.Add(6 * time.Minute)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 || g.purges != 1 {
			t.Fatalf("retry after 5m snap-fail backoff did not run: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
	})

	t.Run("nospace_offline_pending_still_runs_evpurge_and_followup_rescue", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status: etcdStatusJSON(100<<20, 90<<20),
			alarms: "memberID:1 alarm:NOSPACE\n",
		}
		e.wireEtcdGuard(t, g)
		var order []string
		rescueCalls := 0
		e.H.Cfg.EtcdRescueFn = func(_ context.Context, cfg etcdmaint.Config, _ io.Writer) error {
			rescueCalls++
			g.rescues = append(g.rescues, cfg)
			order = append(order, "rescue")
			if rescueCalls == 1 {
				return etcdmaint.ErrOfflineDefragRequired
			}
			return nil
		}
		e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config, time.Time, io.Writer) error {
			g.purges++
			order = append(order, "evpurge")
			return nil
		}

		e.H.Cycle(context.Background())
		if !slices.Equal(order, []string{"rescue", "evpurge", "rescue"}) {
			t.Fatalf("order=%v want [rescue evpurge rescue] when rescue #1 returns ErrOfflineDefragRequired", order)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok")); got != 1 {
			t.Fatalf("cycles{ok}=%v want 1 after follow-up rescue succeeded", got)
		}
	})
}

func TestEtcdGuardWave3MoveLeaderVerificationFsyncAbortFragAndCompactionLag(t *testing.T) {
	t.Run("unconfirmed_move_leader_hard_aborts_leader_defrag", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		g := &etcdGuardFake{
			status:      haStatusJSON(101, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members:     ha3MembersJSON,
			health:      ha3HealthyJSON,
			stickLeader: true, // move-leader returns 0, but endpoint status still shows leader=101
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-1"
		e.H.Cfg.KubeClient = cs

		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 || g.purges != 0 {
			t.Fatalf("defragged active leader despite unconfirmed leadership transfer: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "move_leader_failed")); got != 1 {
			t.Fatalf("cycles{move_leader_failed}=%v want 1", got)
		}
	})

	t.Run("wal_fsync_p99_over_50ms_hard_aborts_proactive_defrag", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			status:  haStatusJSON(202, 101, 824<<20, 197<<20), // >50% fragmented, >512MiB
			members: `{"members":[{"ID":202,"name":"ctrl-2","clientURLs":["https://127.0.0.1:2379"],"isLearner":false}]}`,
		}
		e.wireEtcdGuard(t, g)

		// Cycle 1: baseline fsync histogram (below threshold on first scrape).
		// Cycle 2: +100 fsync samples in (0.064s, 0.128s] -> p99 > 50ms -> hard-abort!
		scrapes := []string{
			"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.032\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.064\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.128\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"+Inf\"} 10\n",
			"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.032\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.064\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.128\"} 110\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"+Inf\"} 110\n",
		}
		idx := 0
		e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
			s := scrapes[idx]
			if idx < len(scrapes)-1 {
				idx++
			}
			return s, nil
		}
		// Disable defrag on cycle 1 just to seed baseline, then enable on cycle 2.
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 0
		e.H.Cycle(context.Background())

		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 512
		e.H.Cycle(context.Background())
		if len(g.rescues) != 0 {
			t.Fatalf("proactive frag defrag ran despite WAL fsync p99 > 50ms: rescues=%d", len(g.rescues))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "fsync_high")); got != 1 {
			t.Fatalf("cycles{fsync_high}=%v want 1", got)
		}
	})

	t.Run("wal_fsync_p99_over_50ms_does_not_block_near_quota_ha_rescue", func(t *testing.T) {
		e := fixture(t)
		g := &etcdGuardFake{
			// Follower member 202 at dbSize >= 1.5 GiB near-quota rescue threshold.
			status:  haStatusJSON(202, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30),
			members: ha3MembersJSON,
			health:  ha3HealthyJSON,
		}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.NodeName = "ctrl-2"
		e.H.Cfg.KubeClient = fake.NewClientset()

		// Seed WAL fsync p99 at ~75ms (>50ms frag gate, <100ms degraded threshold).
		scrapes := []string{
			"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.032\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.064\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.08\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"+Inf\"} 10\n",
			"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.032\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.064\"} 10\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"0.08\"} 110\n" +
				"etcd_disk_wal_fsync_duration_seconds_bucket{le=\"+Inf\"} 110\n",
		}
		idx := 0
		e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
			s := scrapes[idx]
			if idx < len(scrapes)-1 {
				idx++
			}
			return s, nil
		}
		// Cycle 1: under quota to establish baseline histogram.
		g.status = haStatusJSON(202, 101, 500<<20, 400<<20)
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 0
		e.H.Cycle(context.Background())

		// Cycle 2: dbSize exceeds 1.5 GiB while WAL fsync p99 is ~75ms -> rescue MUST run.
		g.status = haStatusJSON(202, 101, cdeps.DefaultEtcdDBSizeLimit+1, 1<<30)
		e.H.Cycle(context.Background())
		if len(g.rescues) != 1 || g.purges != 1 {
			t.Fatalf("near-quota HA rescue was blocked by 50ms WAL fsync gate: purges=%d rescues=%d", g.purges, len(g.rescues))
		}
	})

	t.Run("boltdb_fragmentation_and_mvcc_compaction_lag_observe_only_metrics_and_warnings", func(t *testing.T) {
		e := fixture(t)
		rev := int64(1000)
		g := &etcdGuardFake{
			alarms: "",
		}
		e.wireEtcdGuard(t, g)
		// Strictly observe-only: disable proactive frag defrag.
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 0
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "endpoint status") {
				return []byte(fmt.Sprintf(`[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":1,"revision":%d},"dbSize":%d,"dbSizeInUse":%d,"leader":1}}]`,
					rev, int64(800)<<20, int64(250)<<20)), nil
			}
			return g.ctl(ctx, args...)
		}
		// Compaction keys counter stays flat at 5000 while revisions advance.
		e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
			return "etcd_debugging_mvcc_db_compaction_keys_total 5000\n", nil
		}

		chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
		// 4 cycles across 4 minutes (normal <5m Kubernetes compaction interval)
		// MUST NOT trip the stall gauge.
		for i := range 4 {
			rev = int64(1000 + i*100)
			if i > 0 {
				e.Now = e.Now.Add(time.Minute)
			}
			chk.Run(context.Background())
		}
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 0 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 0 within 4m (<15m stall threshold)", got)
		}

		// Advancing wall-clock past 15m from the first revision advance (at T+1m)
		// with flat compaction_keys_total and advancing revisions MUST trip the stall gauge.
		e.Now = e.Now.Add(13 * time.Minute) // T+16m -> 15m since first rev advance at T+1m
		rev += 100
		chk.Run(context.Background())

		// BoltDB fragmentation ratio = (800 - 250) / 800 = 0.6875 (>0.50 and >512MiB).
		if got := promtest.ToFloat64(e.H.EtcdDBFragmentationRatio); got < 0.68 || got > 0.69 {
			t.Fatalf("EtcdDBFragmentationRatio=%v want ~0.6875", got)
		}
		if !strings.Contains(e.LogLines(), "BoltDB fragmentation high") {
			t.Fatalf("missing BoltDB fragmentation observe-only warning:\n%s", e.LogLines())
		}
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 1 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 1 after >=15m stall", got)
		}
		if !strings.Contains(e.LogLines(), "MVCC compaction stalled") {
			t.Fatalf("missing MVCC compaction lag warning:\n%s", e.LogLines())
		}
		if len(g.rescues) != 0 {
			t.Fatalf("observe-only warnings must not trigger defrag: rescues=%d", len(g.rescues))
		}
		// When compaction keys advance again, stall gauge clears to 0.
		e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
			return "etcd_debugging_mvcc_db_compaction_keys_total 6200\n", nil
		}
		rev += 100
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background())
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 0 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 0 after compaction keys advanced", got)
		}
	})

	t.Run("mvcc_compaction_stall_reanchors_after_idle_period_before_first_write", func(t *testing.T) {
		e := fixture(t)
		rev := int64(2000)
		g := &etcdGuardFake{alarms: ""}
		e.wireEtcdGuard(t, g)
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 0
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "endpoint status") {
				return []byte(fmt.Sprintf(`[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":1,"revision":%d},"dbSize":%d,"dbSizeInUse":%d,"leader":1}}]`,
					rev, int64(200)<<20, int64(180)<<20)), nil
			}
			return g.ctl(ctx, args...)
		}
		e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
			return "etcd_debugging_mvcc_db_compaction_keys_total 1000\n", nil
		}

		chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
		// T=0: baseline.
		chk.Run(context.Background())
		// T=20m: cluster was completely idle (rev unchanged). First write arrives now ->
		// compactLastAdvance must re-anchor to T=20m, NOT fire stall immediately!
		e.Now = e.Now.Add(20 * time.Minute)
		rev = 2001
		chk.Run(context.Background())
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 0 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 0 immediately after idle period + first write", got)
		}
		// T=34m (14m since first write): still below 15m stall threshold.
		e.Now = e.Now.Add(14 * time.Minute)
		rev = 2005
		chk.Run(context.Background())
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 0 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 0 at 14m after first write", got)
		}
		// T=35m (15m since first write without compaction): now trips stall=1.
		e.Now = e.Now.Add(1 * time.Minute)
		rev = 2010
		chk.Run(context.Background())
		if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionStall); got != 1 {
			t.Fatalf("EtcdMVCCCompactionStall=%v want 1 at 15m after first write", got)
		}
	})
}

func TestEtcdQuorumForensicSnapshotFailureDoesNotSpendCooldownAndCleansTmp(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.NodeName = "ctrl-01"
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 1 << 30, 2 << 30, nil }

	fg := &etcdGuardFake{
		status: `[{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":10},"dbSize":1024,"dbSizeInUse":512,"leader":0}}]`,
		alarms: "",
	}
	e.wireEtcdGuard(t, fg)
	origCtl := e.H.Cfg.EtcdctlFn
	e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) >= 3 && args[0] == "snapshot" && args[1] == "save" {
			_ = os.WriteFile(args[2], []byte("partial"), 0o644)
			return nil, errors.New("save aborted")
		}
		return origCtl(ctx, args...)
	}

	cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd).Run(context.Background())

	if ep := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateEtcdQuorumForensicSnap)); ep != 0 {
		t.Fatalf("forensic snapshot cooldown burned (%d) despite failed snapshot save", ep)
	}
	tmps, _ := filepath.Glob(filepath.Join(e.H.Cfg.EtcdBackupDir, "*.db.tmp"))
	if len(tmps) != 0 {
		t.Fatalf("leaked *.db.tmp files after failed forensic snapshot: %v", tmps)
	}
}
