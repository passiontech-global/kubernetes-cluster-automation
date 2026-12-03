package nodehealth

import (
	"net/http"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestSpotTerminationCoordGuardPresenceGate(t *testing.T) {
	t.Cleanup(func() { spotTermActiveGauge.Reset() })

	t.Run("bare-metal nodes no-op with zero writes", func(t *testing.T) {
		bm := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "bm-01"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		cs := fake.NewSimpleClientset(bm)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSpotTermCoordGuardCheck := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)
		chk := chkPSpotTermCoordGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true on bare-metal node, got %+v", res)
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() != "list" {
				t.Fatalf("expected zero write actions on bare-metal cluster, got %v", a)
			}
		}
	})

	t.Run("healthy cloud nodes without termination signals no-op with zero writes", func(t *testing.T) {
		awsN := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "aws-1"}, Spec: corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-123"}}
		gceN := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "gce-1",
				Labels: map[string]string{"cloud.google.com/gke-preemptible": "true"},
			},
			Spec: corev1.NodeSpec{ProviderID: "gce://proj/zone/inst"},
		}
		azN := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "az-1"}, Spec: corev1.NodeSpec{ProviderID: "azure:///subscriptions/sub/vm"}}

		cs := fake.NewSimpleClientset(awsN, gceN, azN)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSpotTermCoordGuardCheck := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)
		chk := chkPSpotTermCoordGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true when no active spot signals, got %+v", res)
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() != "list" {
				t.Fatalf("expected zero write actions without termination signals, got %v", a)
			}
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_spot_termination_active", map[string]string{"node": "gce-1"}); ok {
			t.Fatal("healthy gke-preemptible node must not emit spot termination gauge")
		}
	})
}

func TestSpotTerminationCoordGuardStampsMaintenanceAndRecovers(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	t.Cleanup(func() { spotTermActiveGauge.Reset() })

	// 1. AWS node with spot-itn taint + already cordoned (Unschedulable=true must NOT block coordination).
	nTaint := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-spot-1", UID: types.UID("n-aws")},
		Spec: corev1.NodeSpec{
			ProviderID:    "aws:///us-east-1a/i-spot1",
			Unschedulable: true,
			Taints: []corev1.Taint{
				{Key: "aws-node-termination-handler/spot-itn", Effect: corev1.TaintEffectNoSchedule},
				{Key: "node.kubernetes.io/unschedulable", Effect: corev1.TaintEffectNoSchedule, TimeAdded: ptr.To(metav1.NewTime(base))},
			},
		},
	}
	// 2. Azure node with SpotTerminationPending condition True + already fresh AnnoClusterMaintenanceUntil.
	nFresh := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "az-spot-fresh",
			UID:  types.UID("n-az"),
			Annotations: map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: base.Add(3 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: corev1.NodeSpec{ProviderID: "azure:///subscriptions/s/vm-1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:              nodecond.SpotTerminationPending,
				Status:            corev1.ConditionTrue,
				LastHeartbeatTime: metav1.NewTime(base),
			}},
		},
	}
	// 3. Node with label node.kubernetes.io/spot-termination=true.
	nLabel := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "gce-spot-2",
			UID:    types.UID("n-gce"),
			Labels: map[string]string{"node.kubernetes.io/spot-termination": "true"},
		},
		Spec: corev1.NodeSpec{ProviderID: "gce://p/z/i-2"},
	}

	cs := fake.NewSimpleClientset(nTaint, nFresh, nLabel)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected Fail (active reporting) while spot termination signals are present")
	}

	wantStamp := base.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	for _, name := range []string{"aws-spot-1", "gce-spot-2"} {
		got, err := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		if got.Annotations[nodecond.AnnoClusterMaintenanceUntil] != wantStamp {
			t.Fatalf("node %s %s = %q, want %q", name, nodecond.AnnoClusterMaintenanceUntil, got.Annotations[nodecond.AnnoClusterMaintenanceUntil], wantStamp)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_spot_termination_active", map[string]string{"node": name}); !ok || v != 1 {
			t.Fatalf("node %s gauge = (%v, %v), want (1, true)", name, v, ok)
		}
	}

	// az-spot-fresh had >1m remaining, so its timestamp must remain untouched (+3m).
	gotFresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "az-spot-fresh", metav1.GetOptions{})
	if gotFresh.Annotations[nodecond.AnnoClusterMaintenanceUntil] != base.Add(3*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("fresh maintenance window should not be overwritten, got %q", gotFresh.Annotations[nodecond.AnnoClusterMaintenanceUntil])
	}

	evs, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 2 || evs.Items[0].Reason != spotTermEventCoordinated {
		t.Fatalf("expected 2 %s events, got %d", spotTermEventCoordinated, len(evs.Items))
	}

	// Cooldown check: even if annotation is stripped within 5m, cooldown prevents re-patch at +2m.
	gotAWS, _ := cs.CoreV1().Nodes().Get(t.Context(), "aws-spot-1", metav1.GetOptions{})
	delete(gotAWS.Annotations, nodecond.AnnoClusterMaintenanceUntil)
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), gotAWS, metav1.UpdateOptions{})
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotAWS, _ = cs.CoreV1().Nodes().Get(t.Context(), "aws-spot-1", metav1.GetOptions{})
	if gotAWS.Annotations[nodecond.AnnoClusterMaintenanceUntil] != "" {
		t.Fatalf("expected 5m cooldown to block re-stamp at +2m, got %q", gotAWS.Annotations[nodecond.AnnoClusterMaintenanceUntil])
	}

	// At +5m cooldown expired -> re-stamps aws-spot-1 and az-spot-fresh (whose +3m stamp is now expired).
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	wantStamp2 := base.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	gotAWS, _ = cs.CoreV1().Nodes().Get(t.Context(), "aws-spot-1", metav1.GetOptions{})
	if gotAWS.Annotations[nodecond.AnnoClusterMaintenanceUntil] != wantStamp2 {
		t.Fatalf("expected re-stamp %q after cooldown, got %q", wantStamp2, gotAWS.Annotations[nodecond.AnnoClusterMaintenanceUntil])
	}

	// Remove all spot signals -> Pass + pruned gauges.
	for _, name := range []string{"aws-spot-1", "az-spot-fresh", "gce-spot-2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		n.Spec.Taints = nil
		delete(n.Labels, "node.kubernetes.io/spot-termination")
		n.Status.Conditions = nil
		_, _ = cs.CoreV1().Nodes().Update(t.Context(), n, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after spot signals cleared, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_spot_termination_active", map[string]string{"node": "aws-spot-1"}); ok {
		t.Fatal("expected gauge pruned after spot signals cleared")
	}
}

func TestSpotTerminationCoordGuardDryRun(t *testing.T) {
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	t.Cleanup(func() { spotTermActiveGauge.Reset() })

	nOptOut := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "aws-dry-1",
			UID:         types.UID("n-dry1"),
			Annotations: map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
		},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-dry1",
			Taints:     []corev1.Taint{{Key: "aws-node-termination-handler/spot-itn", Effect: corev1.TaintEffectNoSchedule}},
		},
	}
	nForce := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-dry-2", UID: types.UID("n-dry2")},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-dry2",
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:              "NodeTerminationPending",
				Status:            corev1.ConditionTrue,
				LastHeartbeatTime: metav1.NewTime(base),
			}},
		},
	}

	cs := fake.NewSimpleClientset(nOptOut, nForce)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)

	res := probetest.Drive(t, heal.WithForceDryRun(t.Context()), p, chk)
	if res.Pass {
		t.Fatal("expected Fail reporting active spot termination even in dry-run")
	}
	for _, name := range []string{"aws-dry-1", "aws-dry-2"} {
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if got.Annotations[nodecond.AnnoClusterMaintenanceUntil] != "" {
			t.Fatalf("dry-run must NOT stamp %s on %s", nodecond.AnnoClusterMaintenanceUntil, name)
		}
	}
}

func TestSpotTerminationCoordGuardConditionFreshness(t *testing.T) {
	base := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	t.Cleanup(func() { spotTermActiveGauge.Reset() })

	// Stale LastHeartbeatTime (>10m ago) must be ignored even if LastTransitionTime is recent.
	nStaleHB := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-stale-hb", UID: types.UID("n-shb")},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-shb"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:               nodecond.SpotTerminationPending,
				Status:             corev1.ConditionTrue,
				LastHeartbeatTime:  metav1.NewTime(base.Add(-11 * time.Minute)),
				LastTransitionTime: metav1.NewTime(base.Add(-1 * time.Minute)),
			}},
		},
	}
	// Zero timestamps must be treated as stale.
	nZero := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-zero-ts", UID: types.UID("n-zts")},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-zts"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:   "NodeTerminationPending",
				Status: corev1.ConditionTrue,
			}},
		},
	}
	// Zero LastHeartbeatTime falls back to LastTransitionTime: stale (>10m) ignored.
	nStaleTransition := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-stale-trans", UID: types.UID("n-str")},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-str"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:               "NodeTerminationPending",
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(base.Add(-12 * time.Minute)),
			}},
		},
	}
	// Fresh LastHeartbeatTime (<=10m) stamps maintenance annotation.
	nFreshHB := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-fresh-hb", UID: types.UID("n-fhb")},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-fhb"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:              nodecond.SpotTerminationPending,
				Status:            corev1.ConditionTrue,
				LastHeartbeatTime: metav1.NewTime(base.Add(-10 * time.Minute)),
			}},
		},
	}
	// Zero LastHeartbeatTime + fresh LastTransitionTime fallback (<=10m) stamps maintenance annotation.
	nFreshTransition := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-fresh-trans", UID: types.UID("n-ftr")},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-ftr"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:               "NodeTerminationPending",
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(base.Add(-4 * time.Minute)),
			}},
		},
	}

	cs := fake.NewSimpleClientset(nStaleHB, nZero, nStaleTransition, nFreshHB, nFreshTransition)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected Fail with nil Infra for fresh nodes, got %+v", res)
	}
	for _, staleName := range []string{"aws-stale-hb", "aws-zero-ts", "aws-stale-trans"} {
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), staleName, metav1.GetOptions{})
		if got.Annotations[nodecond.AnnoClusterMaintenanceUntil] != "" {
			t.Fatalf("stale condition on %s must NOT stamp maintenance annotation", staleName)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_spot_termination_active", map[string]string{"node": staleName}); ok {
			t.Fatalf("stale condition on %s must NOT emit spot termination gauge", staleName)
		}
	}
	wantStamp := base.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	for _, freshName := range []string{"aws-fresh-hb", "aws-fresh-trans"} {
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), freshName, metav1.GetOptions{})
		if got.Annotations[nodecond.AnnoClusterMaintenanceUntil] != wantStamp {
			t.Fatalf("fresh condition on %s annotation = %q, want %q", freshName, got.Annotations[nodecond.AnnoClusterMaintenanceUntil], wantStamp)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_spot_termination_active", map[string]string{"node": freshName}); !ok || v != 1 {
			t.Fatalf("fresh condition on %s gauge = (%v, %v), want (1, true)", freshName, v, ok)
		}
	}
}

func TestSpotTerminationCoordGuardAbsorbs403_404_409(t *testing.T) {
	base := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"403_forbidden", apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "aws-err", http.ErrNotSupported)},
		{"404_not_found", apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, "aws-err")},
		{"409_conflict", apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "aws-err", http.ErrAbortHandler)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { spotTermActiveGauge.Reset() })
			n := &corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "aws-err", UID: types.UID("n-err")},
				Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-err"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{
						Type:              nodecond.SpotTerminationPending,
						Status:            corev1.ConditionTrue,
						LastHeartbeatTime: metav1.NewTime(base),
					}},
				},
			}
			cs := fake.NewSimpleClientset(n)
			cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})
			p := probetest.NewDeps(cs, probetest.OpDyn())
			probetest.FreezeNow(p, base)
			chk := NewSpotTerminationCoordGuardCheck(p).(*spotTermCoordGuardCheck)

			res := probetest.Drive(t, t.Context(), p, chk)
			if res.Infra != nil {
				t.Fatalf("expected %s to be absorbed cleanly without InfraErr, got %v", tc.name, res.Infra)
			}
			if res.Pass {
				t.Fatal("expected Fail reporting active spot termination even when patch absorbed")
			}
		})
	}
}
