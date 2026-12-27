// kine_seqhole_recover_test.go — W17-P0-3 unit tests for opt-in
// Lease-serialized k0scontroller recovery when KineSequenceHoleBurnStorm
// pairs with ApiserverWatchCacheWedged.
package storelocal_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func setupSeqHoleFixture(t *testing.T, nodeName string) (*env, *fake.Clientset) {
	t.Helper()
	e := fixture(t)
	cs := fake.NewClientset()
	e.H.Cfg.NodeName = nodeName
	e.H.Cfg.KubeClient = cs
	e.EPReady = map[string]int{"10.0.0.2:6443": 3}
	e.MkProc(t, 2101, "kine", []string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
	return e, cs
}

func seedWedgedAndStorm(t *testing.T, e *env, cs *fake.Clientset, viaEvent bool) {
	t.Helper()
	e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000 rv_cache=100 rv_now=25100")
	if viaEvent {
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "kine-seqhole-storm-1",
				Namespace: "default",
			},
			EventTime:           metav1.NewMicroTime(e.Now.Add(-2 * time.Minute)),
			Reason:              "KineSequenceHoleBurnStorm",
			Note:                "burn_ratio=10.0 streak=3",
			Type:                corev1.EventTypeWarning,
			ReportingController: "node-host-agent",
			Action:              "KineSequenceHoleBurnStorm",
		}
		if _, err := cs.EventsV1().Events("default").Create(context.Background(), ev, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	e.H.WriteState(cdeps.FileKineSeqHoleBurnStorm, "burn_ratio=10.0")
}

func TestKineSeqHoleRecoverDefaultDisabledObserveOnly(t *testing.T) {
	e, cs := setupSeqHoleFixture(t, "ctrl-1")
	// Verify default compiled state is false.
	if e.H.Cfg.KineSeqHole.RecoverEnabled {
		t.Fatal("expected KineSeqHole.RecoverEnabled default false")
	}
	seedWedgedAndStorm(t, e, cs, false)

	e.H.Check(cdeps.CheckKineTTL).Run(context.Background())

	if e.RstN() != 0 {
		t.Fatalf("default-off must NEVER restart k0scontroller, got %v", e.Rst)
	}
	leases, err := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(leases.Items) != 0 {
		t.Fatalf("default-off must not create recovery Lease: %+v", leases.Items)
	}
	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foundWarn := false
	for _, ev := range evs.Items {
		if ev.Reason == "KineSequenceHoleBurnStormObserved" && ev.Type == corev1.EventTypeWarning {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected KineSequenceHoleBurnStormObserved Warning Event in observe-only mode: %+v", evs.Items)
	}
	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_observe")); got != 1 {
		t.Fatalf("seqhole_observe action=%v want 1", got)
	}
}

func TestKineSeqHoleRecoverRequiresBothSignals(t *testing.T) {
	t.Run("storm_without_watch_cache_wedge", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		e.H.WriteState(cdeps.FileKineSeqHoleBurnStorm, "burn_ratio=10.0")

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("must not restart without ApiserverWatchCacheWedged: %v", e.Rst)
		}
		leases, _ := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
		if len(leases.Items) != 0 {
			t.Fatalf("unexpected Lease created: %+v", leases.Items)
		}
	})

	t.Run("watch_cache_wedge_without_storm", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("must not restart without KineSequenceHoleBurnStorm: %v", e.Rst)
		}
		leases, _ := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
		if len(leases.Items) != 0 {
			t.Fatalf("unexpected Lease created: %+v", leases.Items)
		}
	})
}

func TestKineSeqHoleRecoverBlockedByAPIBackends(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(e *env, cs *fake.Clientset)
	}{
		{
			name: "fewer_than_2_ready_backends",
			mut: func(e *env, _ *fake.Clientset) {
				e.EPReady = map[string]int{"10.0.0.2:6443": 1}
			},
		},
		{
			name: "unreadable_endpoints_fails_closed",
			mut: func(e *env, _ *fake.Clientset) {
				e.EPReady = nil
			},
		},
		{
			name: "single_controller_topology",
			mut: func(e *env, _ *fake.Clientset) {
				e.H.Cfg.TotalControllers = 1
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cs := setupSeqHoleFixture(t, "ctrl-1")
			e.H.Cfg.KineSeqHole.RecoverEnabled = true
			seedWedgedAndStorm(t, e, cs, true)
			tc.mut(e, cs)

			e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
			if e.RstN() != 0 {
				t.Fatalf("%s: restarted k0scontroller despite <2 API backends: %v", tc.name, e.Rst)
			}
			if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_quorum_hold")); got != 1 {
				t.Fatalf("%s: seqhole_quorum_hold=%v want 1", tc.name, got)
			}
		})
	}
}

func TestKineSeqHoleRecoverBlockedByHoldLocalAction(t *testing.T) {
	t.Run("active_maintenance_annotation", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		seedWedgedAndStorm(t, e, cs, false)
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "ctrl-1",
				Annotations: map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(15 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
		}
		if _, err := cs.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		coord := nodecoord.NewKube("ctrl-1", cs)
		coord.Now = func() time.Time { return e.Now }
		e.H.Cfg.Coord = coord

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("HoldLocalAction active must block restart: %v", e.Rst)
		}
		if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_maint_hold")); got != 1 {
			t.Fatalf("seqhole_maint_hold=%v want 1", got)
		}
	})

	t.Run("coord_error_fails_closed", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		seedWedgedAndStorm(t, e, cs, false)
		cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		coord := nodecoord.NewKube("ctrl-1", cs)
		coord.Now = func() time.Time { return e.Now }
		e.H.Cfg.Coord = coord

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("HoldLocalAction must fail closed on error: %v", e.Rst)
		}
		if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_maint_hold")); got != 1 {
			t.Fatalf("seqhole_maint_hold=%v want 1", got)
		}
	})
}

func TestKineSeqHoleRecoverLeaseSerializationSettleGapAndCooldown(t *testing.T) {
	// Start with an active Lease held by peer ctrl-2 -> ctrl-1 MUST defer.
	e1, cs := setupSeqHoleFixture(t, "ctrl-1")
	e1.H.Cfg.KineSeqHole.RecoverEnabled = true
	seedWedgedAndStorm(t, e1, cs, false)
	if _, err := cs.CoordinationV1().Leases("kube-system").Create(context.Background(), &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "node-host-agent-kine-seqhole-recover",
			Namespace: "kube-system",
			Annotations: map[string]string{
				"node-host-agent/seqhole-recover-state": "active",
			},
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To("ctrl-2"),
			LeaseDurationSeconds: ptr.To(int32(300)),
			AcquireTime:          &metav1.MicroTime{Time: e1.Now.Add(-1 * time.Minute)},
			RenewTime:            &metav1.MicroTime{Time: e1.Now.Add(-1 * time.Minute)},
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e1.RstN() != 0 {
		t.Fatalf("ctrl-1 restarted while ctrl-2 held active Lease: %v", e1.Rst)
	}
	if got := promtest.ToFloat64(e1.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_lease_busy")); got != 1 {
		t.Fatalf("seqhole_lease_busy=%v want 1", got)
	}

	// Verify Lease contention did NOT burn ctrl-1's 30m per-node cooldown.
	// Advance past 5m Lease TTL -> ctrl-1 acquires Lease and restarts k0scontroller.service!
	e1.Now = e1.Now.Add(5 * time.Minute)
	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e1.RstN() != 1 || e1.RstAt(0) != "k0scontroller.service" {
		t.Fatalf("expected 1 k0scontroller.service restart after TTL expiry, got %v", e1.Rst)
	}
	if got := promtest.ToFloat64(e1.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_restart_controller")); got != 1 {
		t.Fatalf("seqhole_restart_controller=%v want 1", got)
	}

	// Lease must now be in 2m settling state with empty HolderIdentity.
	lease, err := cs.CoordinationV1().Leases("kube-system").Get(
		context.Background(), "node-host-agent-kine-seqhole-recover", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ptr.Deref(lease.Spec.HolderIdentity, "x") != "" ||
		lease.Annotations["node-host-agent/seqhole-recover-state"] != "settling" ||
		lease.Annotations["node-host-agent/seqhole-recover-finished-at"] == "" {
		t.Fatalf("released Lease missing settling state: holder=%q annos=%v",
			ptr.Deref(lease.Spec.HolderIdentity, ""), lease.Annotations)
	}

	// Verify KineSequenceHoleRecovery Warning Event was emitted.
	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foundRecoverEv := false
	for _, ev := range evs.Items {
		if ev.Reason == "KineSequenceHoleRecovery" && ev.Type == corev1.EventTypeWarning {
			foundRecoverEv = true
			break
		}
	}
	if !foundRecoverEv {
		t.Fatalf("expected KineSequenceHoleRecovery Warning Event: %+v", evs.Items)
	}

	// Peer ctrl-3 MUST be blocked during 2m settle gap.
	e3, _ := setupSeqHoleFixture(t, "ctrl-3")
	e3.Now = e1.Now.Add(60 * time.Second)
	e3.H.Cfg.KubeClient = cs
	e3.H.Cfg.KineSeqHole.RecoverEnabled = true
	seedWedgedAndStorm(t, e3, cs, false)
	e3.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e3.RstN() != 0 {
		t.Fatalf("ctrl-3 bypassed 2m post-restart settle gap: %v", e3.Rst)
	}

	// After 2m settle gap -> ctrl-3 acquires Lease and restarts cleanly.
	e3.Now = e3.Now.Add(65 * time.Second)
	e3.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e3.RstN() != 1 || e3.RstAt(0) != "k0scontroller.service" {
		t.Fatalf("ctrl-3 did not restart after settle gap: %v", e3.Rst)
	}

	// Per-node 30m cooldown: ctrl-1 cannot restart again at +10m even after settle gap,
	// and succeeds once 30m has elapsed.
	e1.Now = e1.Now.Add(10 * time.Minute)
	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e1.RstN() != 1 {
		t.Fatalf("ctrl-1 bypassed 30m per-node cooldown: %v", e1.Rst)
	}
	if got := promtest.ToFloat64(e1.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_cooldown")); got != 1 {
		t.Fatalf("seqhole_cooldown=%v want 1", got)
	}

	e1.Now = e1.Now.Add(21 * time.Minute)
	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e1.RstN() != 2 {
		t.Fatalf("ctrl-1 did not restart after 30m cooldown expired: %v", e1.Rst)
	}
}

func TestKineSeqHoleRecoverCoLocatedGuardDirAndLeaseCreateRace(t *testing.T) {
	e, cs := setupSeqHoleFixture(t, "ctrl-1")
	e.H.Cfg.KineSeqHole.RecoverEnabled = true
	guardDir := t.TempDir()
	e.H.Cfg.KineSeqHole.GuardStateDir = guardDir
	testutil.WriteFile(t, filepath.Join(guardDir, "state-kine-sequence-hole-burn-storm"), "1700000000\n")
	e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")

	// Simulate Lease creation contention on first attempt, then allow on second.
	var contended atomic.Bool
	contended.Store(true)
	cs.PrependReactor("create", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
		if contended.Swap(false) {
			return true, nil, errors.New("leases.coordination.k8s.io \"node-host-agent-kine-seqhole-recover\" already exists")
		}
		return false, nil, nil
	})

	// First run: create error -> fail-closed, no restart.
	e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e.RstN() != 0 {
		t.Fatalf("create failure must fail closed: %v", e.Rst)
	}
	if !strings.Contains(e.LogLines(), "create Lease failed") {
		t.Fatalf("expected Lease create error log:\n%s", e.LogLines())
	}

	// Second run: detects co-located GuardStateDir latch + acquires Lease -> restarts!
	e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e.RstN() != 1 || e.RstAt(0) != "k0scontroller.service" {
		t.Fatalf("expected restart on second cycle: %v", e.Rst)
	}
}

func TestKineSeqHoleObserveEventNeverSelfTriggersRecovery(t *testing.T) {
	// Node 1 (observe-only) detects local storm marker + watch-cache wedge and
	// emits a KineSequenceHoleBurnStorm Warning Event tagged with Action=KineSequenceHoleObserve.
	e1, cs := setupSeqHoleFixture(t, "ctrl-1")
	seedWedgedAndStorm(t, e1, cs, false)
	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())

	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Action != "KineSequenceHoleObserve" {
		t.Fatalf("expected 1 observe-only event with Action=KineSequenceHoleObserve, got %+v err=%v", evs.Items, err)
	}

	// Peer Node 2 (RecoverEnabled=true, NO local storm marker) sees ONLY the
	// observe-only echo event in the cluster: must NOT treat it as an active storm!
	e2, _ := setupSeqHoleFixture(t, "ctrl-2")
	e2.H.Cfg.KubeClient = cs
	e2.H.Cfg.KineSeqHole.RecoverEnabled = true
	e2.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")
	e2.H.Check(cdeps.CheckKineTTL).Run(context.Background())

	if e2.RstN() != 0 {
		t.Fatalf("peer restarted k0scontroller from observe-only echo event: %v", e2.Rst)
	}
	leases, _ := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
	if len(leases.Items) != 0 {
		t.Fatalf("observe-only echo event unexpectedly triggered Lease acquisition: %+v", leases.Items)
	}
}

func TestKineSeqHoleRecoverFailedRestartStillEnforcesSettleGap(t *testing.T) {
	e1, cs := setupSeqHoleFixture(t, "ctrl-1")
	e1.H.Cfg.KineSeqHole.RecoverEnabled = true
	seedWedgedAndStorm(t, e1, cs, false)

	origExec := e1.H.Cfg.HostExecFn
	e1.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 1 && args[0] == "restart" {
			return "", errors.New("dbus restart timeout")
		}
		return origExec(ctx, combined, budget, name, args...)
	}

	e1.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if got := promtest.ToFloat64(e1.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_restart_fail")); got != 1 {
		t.Fatalf("seqhole_restart_fail=%v want 1", got)
	}

	// Lease MUST be released into "settling" with finished-at even on Restart error/timeout!
	lease, err := cs.CoordinationV1().Leases("kube-system").Get(
		context.Background(), "node-host-agent-kine-seqhole-recover", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ptr.Deref(lease.Spec.HolderIdentity, "x") != "" ||
		lease.Annotations["node-host-agent/seqhole-recover-state"] != "settling" ||
		lease.Annotations["node-host-agent/seqhole-recover-finished-at"] == "" {
		t.Fatalf("failed Restart did not enforce settling Lease state: holder=%q annos=%v",
			ptr.Deref(lease.Spec.HolderIdentity, ""), lease.Annotations)
	}

	// Peer ctrl-2 MUST remain blocked inside the 2m settle gap.
	e2, _ := setupSeqHoleFixture(t, "ctrl-2")
	e2.Now = e1.Now.Add(30 * time.Second)
	e2.H.Cfg.KubeClient = cs
	e2.H.Cfg.KineSeqHole.RecoverEnabled = true
	seedWedgedAndStorm(t, e2, cs, false)
	e2.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e2.RstN() != 0 {
		t.Fatalf("ctrl-2 bypassed 2m settle gap after failed peer Restart: %v", e2.Rst)
	}
}

func TestKineSeqHoleRecoverRunsWhenJournalUnreadable(t *testing.T) {
	e, cs := setupSeqHoleFixture(t, "ctrl-1")
	e.H.Cfg.KineSeqHole.RecoverEnabled = true
	e.JErr = errors.New("journald read failed")
	seedWedgedAndStorm(t, e, cs, false)

	e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
	if e.RstN() != 1 || e.RstAt(0) != "k0scontroller.service" {
		t.Fatalf("expected recovery to run despite unreadable journald, got %v", e.Rst)
	}
}

func TestKineSeqHoleRecoverRespectsAndSpendsSharedFileRateRestart(t *testing.T) {
	t.Run("blocked_when_shared_restart_budget_in_cooldown", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		seedWedgedAndStorm(t, e, cs, false)
		// Another controller check recently restarted k0scontroller.service.
		e.H.State.RateSpend(cdeps.FileRateRestart)

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("seqhole recovery double-bounced k0scontroller despite FileRateRestart cooldown: %v", e.Rst)
		}
		if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_cooldown")); got != 1 {
			t.Fatalf("seqhole_cooldown=%v want 1", got)
		}
		leases, _ := cs.CoordinationV1().Leases("kube-system").List(context.Background(), metav1.ListOptions{})
		if len(leases.Items) != 0 {
			t.Fatalf("must not acquire Lease when FileRateRestart is in cooldown: %+v", leases.Items)
		}
	})

	t.Run("spends_shared_restart_budget_on_recovery", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		seedWedgedAndStorm(t, e, cs, false)

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 1 {
			t.Fatalf("expected 1 restart, got %v", e.Rst)
		}
		if e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateRestart)) == 0 {
			t.Fatal("seqhole recovery did not spend shared FileRateRestart budget")
		}
		if e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateKineSeqHoleRecover)) == 0 {
			t.Fatal("seqhole recovery did not spend FileRateKineSeqHoleRecover budget")
		}
	})
}

func TestKineSeqHoleRecoverUsesNewestEventTimestampAcrossSeriesAndDeprecated(t *testing.T) {
	t.Run("series_last_observed_time_freshens_old_event", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "storm-series",
				Namespace:         "default",
				CreationTimestamp: metav1.NewTime(e.Now.Add(-40 * time.Minute)),
			},
			EventTime: metav1.NewMicroTime(e.Now.Add(-40 * time.Minute)),
			Series: &eventsv1.EventSeries{
				Count:            12,
				LastObservedTime: metav1.NewMicroTime(e.Now.Add(-2 * time.Minute)),
			},
			Reason: "KineSequenceHoleBurnStorm",
			Type:   corev1.EventTypeWarning,
		}
		if _, err := cs.EventsV1().Events("default").Create(context.Background(), ev, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 1 {
			t.Fatalf("expected recovery using fresh Series.LastObservedTime, got restarts=%v", e.Rst)
		}
	})

	t.Run("deprecated_last_timestamp_freshens_projected_corev1_event", func(t *testing.T) {
		e, cs := setupSeqHoleFixture(t, "ctrl-1")
		e.H.Cfg.KineSeqHole.RecoverEnabled = true
		e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "storm-corev1-projected",
				Namespace:         "default",
				CreationTimestamp: metav1.NewTime(e.Now.Add(-45 * time.Minute)),
			},
			DeprecatedLastTimestamp: metav1.NewTime(e.Now.Add(-3 * time.Minute)),
			Reason:                  "KineSequenceHoleBurnStorm",
			Type:                    corev1.EventTypeWarning,
		}
		if _, err := cs.EventsV1().Events("default").Create(context.Background(), ev, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())
		if e.RstN() != 1 {
			t.Fatalf("expected recovery using fresh DeprecatedLastTimestamp, got restarts=%v", e.Rst)
		}
	})
}
