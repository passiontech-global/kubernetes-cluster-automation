package etcd_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func memberRemoveCount(calls [][]string) []string {
	var removed []string
	for _, argv := range calls {
		if len(argv) >= 3 && argv[0] == "member" && argv[1] == "remove" {
			removed = append(removed, argv[2])
		}
	}
	return removed
}

func deadLearnerSetup(t *testing.T, enabled bool) (*env, *etcdGuardFake, *etcd.GuardCheck) {
	t.Helper()
	e := fixture(t)
	e.H.Cfg.NodeName = "c1"
	e.H.Cfg.EtcdGuard.DeadLearnerRemoveEnabled = enabled
	fg := &etcdGuardFake{
		status: `[{"Header":{"member_id":1,"revision":500},"Status":{"dbSize":1024,"dbSizeInUse":512,"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}}]`,
	}
	e.wireEtcdGuard(t, fg)
	baseCtl := e.H.Cfg.EtcdctlFn
	e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "member" && args[1] == "remove" {
			fg.ctlCalls = append(fg.ctlCalls, append([]string{}, args...))
			return []byte("Member removed\n"), nil
		}
		return baseCtl(ctx, args...)
	}
	chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
	return e, fg, chk
}

func TestEtcdDeadLearnerRemovalGuardrails(t *testing.T) {
	t.Run("opt_in_default_false_is_observe_only", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, false)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":3,"name":"c3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false},
			{"ID":4,"name":"l4","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.3:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"dial fail"}
		]`
		chk.Run(context.Background())
		e.Now = e.Now.Add(2 * time.Hour)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("expected 0 removals when opt-in default false, got %v", got)
		}
	})

	t.Run("voting_member_unreachable_is_never_removed", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":3,"name":"c3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.3:2379","health":false,"error":"down"}
		]`
		chk.Run(context.Background())
		e.Now = e.Now.Add(2 * time.Hour)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("voting member MUST NEVER be removed, got %v", got)
		}
	})

	t.Run("learner_unreachable_under_1h_not_removed_and_recovery_resets_marker", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		unhealthy := `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false}
		]`
		healthy := `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":true}
		]`
		fg.health = unhealthy
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":500},"leader":1,"isLearner":true,"raftIndex":1000,"raftAppliedIndex":1000}}
		]`
		chk.Run(context.Background())

		e.Now = e.Now.Add(45 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("removed learner before >1h (<45m): %v", got)
		}

		// Learner recovers and catches up -> marker clears!
		fg.health = healthy
		chk.Run(context.Background())

		// Unreachable again at t=45m, 30m later (total from original would be 75m,
		// but from re-arm is only 30m): must NOT be removed yet!
		fg.health = unhealthy
		chk.Run(context.Background())
		e.Now = e.Now.Add(30 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("recovery should have cleared 1h timer, got removals=%v", got)
		}
	})

	t.Run("learner_unreachable_over_1h_with_partial_voting_quorum_blocked", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":3,"name":"c3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.3:2379","health":false,"error":"down"},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"down"}
		]`
		chk.Run(context.Background())
		e.Now = e.Now.Add(65 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("partial voting quorum (<100%%) must block learner removal, got %v", got)
		}
	})

	t.Run("learner_unreachable_over_1h_100pct_voting_quorum_hold_removed_once_cooldown", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		// Hold maintenance until t+75m so it is still active at t+61m.
		maintNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "c1",
				Annotations: map[string]string{nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(75 * time.Minute).UTC().Format(time.RFC3339)},
			},
		}
		cs := fake.NewClientset(maintNode)
		e.H.Cfg.Coord = nodecoord.NewKube("c1", cs)
		e.H.Cfg.Coord.Now = func() time.Time { return e.Now }

		// Seed two dead learners (id 16 -> "10", id 17 -> "11") to also test max-1 per cycle.
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":3,"name":"c3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true},
			{"ID":17,"name":"l17","clientURLs":["https://10.0.0.5:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.3:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false},
			{"endpoint":"https://10.0.0.5:2379","health":false}
		]`

		// Cycle 1: mark first seen at t=0.
		chk.Run(context.Background())

		// At t=61m with HoldLocalAction active -> blocked!
		e.Now = e.Now.Add(61 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("HoldLocalAction must block removal, got %v", got)
		}

		// Clear maintenance hold and advance past nodecoord TTL: removes AT MOST 1 dead learner ("10").
		delete(maintNode.Annotations, nodecond.AnnoClusterMaintenanceUntil)
		_, _ = cs.CoreV1().Nodes().Update(context.Background(), maintNode, metav1.UpdateOptions{})
		e.Now = e.Now.Add(2 * time.Minute)
		chk.Run(context.Background())
		got := memberRemoveCount(fg.ctlCalls)
		if len(got) != 1 || got[0] != "10" {
			t.Fatalf("removed=%v want [10] (max 1 per cycle)", got)
		}
		if v := testutil.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckEtcd, "remove_dead_learner")); v != 1 {
			t.Fatalf("remove_dead_learner metric=%v want 1", v)
		}

		// If learner "10" remained in mock list within cooldown -> cooldown prevents immediate re-remove.
		e.Now = e.Now.Add(15 * time.Minute)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":3,"name":"c3","clientURLs":["https://10.0.0.3:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		chk.Run(context.Background())
		if got2 := memberRemoveCount(fg.ctlCalls); len(got2) != 1 {
			t.Fatalf("cooldown should prevent immediate second remove of same learner, got %v", got2)
		}
	})

	t.Run("zero_raft_progress_reachable_learner_over_1h_removed", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":true}
		]`
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":100},"leader":1,"isLearner":true,"raftIndex":50,"raftAppliedIndex":50}}
		]`
		chk.Run(context.Background())
		e.Now = e.Now.Add(62 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 1 || got[0] != "10" {
			t.Fatalf("stalled reachable learner removals=%v want [10]", got)
		}
		if !strings.Contains(e.LogLines(), "ACTION: etcdguard removed dead learner l16 (10)") {
			t.Fatalf("missing ACTION log line in:\n%s", e.LogLines())
		}
	})

	t.Run("canceled_ctx_skips_removal", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false}
		]`
		chk.Run(context.Background())
		e.Now = e.Now.Add(62 * time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		chk.Run(ctx)
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("canceled ctx should not remove learner: %v", got)
		}
	})

	t.Run("non_zero_exit_with_valid_health_json_removes_dead_learner_over_1h_and_prunes_stale_markers", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		staleMarker := filepath.Join(e.H.State.Dir, "first-seen-dead-etcd-learner-deadbeef")
		if err := os.WriteFile(staleMarker, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"context deadline exceeded"}
		]`
		base := e.H.Cfg.EtcdctlFn
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "endpoint" && args[1] == "health" {
				return []byte(fg.health), errors.New("exit status 1")
			}
			return base(ctx, args...)
		}

		// Exact 1h elapsed must NOT confirm (> 1h required in second resolution).
		chk.Run(context.Background())
		if _, err := os.Stat(staleMarker); !os.IsNotExist(err) {
			t.Fatalf("expected pre-restart stale marker %s to be pruned, err=%v", staleMarker, err)
		}
		e.Now = e.Now.Add(time.Hour)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("at exact 1h (not > 1h) must not remove yet, got %v", got)
		}

		e.Now = e.Now.Add(time.Second)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 1 || got[0] != "10" {
			t.Fatalf("expected learner 10 removed when health exits non-zero with valid JSON, got %v", got)
		}
	})

	t.Run("non_zero_exit_empty_or_invalid_health_json_fails_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			out  string
		}{
			{name: "empty", out: ""},
			{name: "invalid_json", out: "Error: dial tcp timeout"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, fg, chk := deadLearnerSetup(t, true)
				fg.members = `{"members":[
					{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
					{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
				]}`
				base := e.H.Cfg.EtcdctlFn
				e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
					if len(args) >= 2 && args[0] == "endpoint" && args[1] == "health" {
						return []byte(tc.out), errors.New("exit status 1")
					}
					return base(ctx, args...)
				}
				chk.Run(context.Background())
				e.Now = e.Now.Add(2 * time.Hour)
				chk.Run(context.Background())
				if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
					t.Fatalf("%s must fail closed, got %v", tc.name, got)
				}
			})
		}
	})

	t.Run("recovered_catching_up_learner_after_over_1h_unreachable_is_not_removed", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"down"}
		]`
		// Cycle 1 (t=0): learner unreachable -> marker stamped.
		chk.Run(context.Background())

		// After >1h unreachable, learner recovers and begins catching up (500 < leader 1000).
		e.Now = e.Now.Add(62 * time.Minute)
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":true}
		]`
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":100},"leader":1,"isLearner":true,"raftIndex":500,"raftAppliedIndex":500}}
		]`
		// Baseline cycle after recovery MUST NOT remove the learner.
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("baseline recovery cycle must not remove catching-up learner, got %v", got)
		}

		// Subsequent cycle shows RaftAppliedIndex advancing (500 -> 750) -> MUST NOT remove and marker clears immediately.
		e.Now = e.Now.Add(time.Minute)
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":200},"leader":1,"isLearner":true,"raftIndex":750,"raftAppliedIndex":750}}
		]`
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("catching-up learner must not be removed, got %v", got)
		}
		markerPath := filepath.Join(e.H.State.Dir, "first-seen-dead-etcd-learner-10")
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("expected marker %s to be cleared on RaftAppliedIndex progress, err=%v", markerPath, err)
		}
	})

	t.Run("post_restart_baseline_cycle_with_aged_marker_requires_two_samples", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":true}
		]`
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":100},"leader":1,"isLearner":true,"raftIndex":500,"raftAppliedIndex":500}}
		]`
		// Cycle 1 before restart stamps marker at t=0.
		chk.Run(context.Background())

		// Advance >1h and simulate agent restart (fresh GuardCheck / empty in-memory lastApplied).
		e.Now = e.Now.Add(62 * time.Minute)
		h2, err := controllerhygiene.New(e.H.Cfg, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		e.Bind(h2.Deps)
		chk2 := cdepstest.Check[*etcd.GuardCheck](h2, cdeps.CheckEtcd)

		// Post-restart baseline cycle: even with aged marker and lagging index, must NOT remove yet.
		chk2.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("post-restart baseline cycle must not remove learner, got %v", got)
		}

		// If learner progresses (500 -> 600), marker is cleared without removal.
		e.Now = e.Now.Add(time.Minute)
		fg.clusterStatus = `[
			{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":500},"leader":1,"isLearner":false,"raftIndex":1000,"raftAppliedIndex":1000}},
			{"Endpoint":"https://10.0.0.4:2379","Status":{"header":{"member_id":16,"revision":120},"leader":1,"isLearner":true,"raftIndex":600,"raftAppliedIndex":600}}
		]`
		chk2.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("progressing learner post-restart must not be removed, got %v", got)
		}
		markerPath := filepath.Join(e.H.State.Dir, "first-seen-dead-etcd-learner-10")
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("expected marker %s cleared after progress post-restart, err=%v", markerPath, err)
		}

		// Conversely, if a post-restart learner stays stuck at the same index across two cycles
		// and a fresh >1h marker exists, the second post-restart cycle confirms 0 progress and removes it.
		if err := os.WriteFile(markerPath, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		h3, err := controllerhygiene.New(e.H.Cfg, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		e.Bind(h3.Deps)
		chk3 := cdepstest.Check[*etcd.GuardCheck](h3, cdeps.CheckEtcd)
		chk3.Run(context.Background()) // Cycle 1 post-restart: baseline sample (600)
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("post-restart baseline must not remove stalled learner immediately, got %v", got)
		}
		e.Now = e.Now.Add(time.Minute)
		chk3.Run(context.Background()) // Cycle 2 post-restart: still 600 -> confirmed zero progress
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 1 || got[0] != "10" {
			t.Fatalf("expected second post-restart stalled cycle to remove learner 10, got %v", got)
		}
	})

	t.Run("alarm_list_error_blocks_learner_removal", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"down"}
		]`
		markerPath := filepath.Join(e.H.State.Dir, "first-seen-dead-etcd-learner-10")
		if err := os.WriteFile(markerPath, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		base := e.H.Cfg.EtcdctlFn
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "alarm" && args[1] == "list" {
				return nil, errors.New("alarm list timeout")
			}
			return base(ctx, args...)
		}
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("aerr != nil must block dead-learner removal, got %v", got)
		}
	})

	t.Run("sticky_corrupt_alarm_with_alarm_list_error_blocks_removal", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"down"}
		]`
		// Pre-seed aged marker so removal would trigger if not blocked.
		markerPath := filepath.Join(e.H.State.Dir, "first-seen-dead-etcd-learner-10")
		if err := os.WriteFile(markerPath, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Cycle 1: CORRUPT alarm arms sticky corruptArmed.
		fg.alarms = "memberID:1 alarm:CORRUPT \n"
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("CORRUPT alarm must block removal, got %v", got)
		}

		// Cycle 2: alarm list fails (aerr != nil) -> sticky corruptBlocked() + aerr != nil must still block!
		e.Now = e.Now.Add(62 * time.Minute)
		base := e.H.Cfg.EtcdctlFn
		e.H.Cfg.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			if len(args) >= 2 && args[0] == "alarm" && args[1] == "list" {
				return nil, errors.New("alarm list rpc timeout")
			}
			return base(ctx, args...)
		}
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("sticky corruptArmed + alarm list error must block learner removal, got %v", got)
		}
	})

	t.Run("nospace_alarm_blocks_learner_removal", func(t *testing.T) {
		e, fg, chk := deadLearnerSetup(t, true)
		fg.members = `{"members":[
			{"ID":1,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},
			{"ID":2,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":false},
			{"ID":16,"name":"l16","clientURLs":["https://10.0.0.4:2379"],"isLearner":true}
		]}`
		fg.health = `[
			{"endpoint":"https://10.0.0.1:2379","health":true},
			{"endpoint":"https://10.0.0.2:2379","health":true},
			{"endpoint":"https://10.0.0.4:2379","health":false,"error":"down"}
		]`
		fg.alarms = "memberID:1 alarm:NOSPACE \n"
		// Avoid failing/running full rescue when testing learner gate: hold emergency heal or check ctlCalls.
		e.H.Cfg.EtcdGuard.MinRun = time.Hour
		chk.Run(context.Background())
		e.Now = e.Now.Add(62 * time.Minute)
		chk.Run(context.Background())
		if got := memberRemoveCount(fg.ctlCalls); len(got) != 0 {
			t.Fatalf("NOSPACE alarm must block dead-learner removal, got %v", got)
		}
	})
}
