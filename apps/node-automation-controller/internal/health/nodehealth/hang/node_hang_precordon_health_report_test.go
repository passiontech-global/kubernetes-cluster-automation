// node_hang_precordon_health_report_test.go — verifies Wave 18 Tier-2
// off-node NodeHealthReport Lease fallback in node-hang-precordon for sparse
// nodes omitting Tier-B conditions from Node.status.Conditions.
package hang

import (
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestNodeHangPrecordonUsesOffNodeHealthReportWhenSparseOmitted(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// Sparse w1 omits Tier-B KernelModulesMissing from Node.status.Conditions.
	w1 := probetest.ReadyWorkerNode("w1", "", 0, false)
	w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	// Encode KernelModulesMissing=True (fused 5m, fresh heartbeat 30s ago) onto w1's Lease.
	payloadTrue, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          "w1",
		UpdatedAt:     now.Add(-30 * time.Second),
		ConditionMode: "sparse",
		ActiveCount:   1,
		Conditions: []nodecond.ProjectedCondition{
			{
				Type:               nodecond.KernelModulesMissing,
				Status:             "True",
				Reason:             "KernelModulesMissingDetected",
				Message:            "modules.dep missing",
				LastTransitionTime: now.Add(-5 * time.Minute),
				LastHeartbeatTime:  now.Add(-30 * time.Second),
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport(True): %v", err)
	}
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("w1"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       "w1",
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: payloadTrue,
			},
		},
	}

	cs := fake.NewSimpleClientset(w1, w2, w3, lease)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewNodeHangCheck(p)

	// 1. Fresh off-node Lease triggers precordon on sparse w1.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected node-hang-precordon to fail when off-node NodeHealthReport asserts KernelModulesMissing=True")
	}
	got1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !got1.Spec.Unschedulable || got1.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("expected w1 precordoned, got unschedulable=%v annos=%v", got1.Spec.Unschedulable, got1.Annotations)
	}

	// 2. Clearing KernelModulesMissing in the off-node Lease auto-uncordons w1.
	payloadFalse, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          "w1",
		UpdatedAt:     now.Add(1 * time.Minute),
		ConditionMode: "sparse",
		ActiveCount:   0,
		Conditions: []nodecond.ProjectedCondition{
			{
				Type:               nodecond.KernelModulesMissing,
				Status:             "False",
				Reason:             "KernelModulesPresent",
				LastTransitionTime: now.Add(1 * time.Minute),
				LastHeartbeatTime:  now.Add(1 * time.Minute),
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport(False): %v", err)
	}
	curLease, err := cs.CoordinationV1().Leases(nodecond.HealthReportDefaultNamespace).Get(t.Context(), lease.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	curLease.Annotations[nodecond.HealthReportAnnoKey] = payloadFalse
	if _, err := cs.CoordinationV1().Leases(nodecond.HealthReportDefaultNamespace).Update(t.Context(), curLease, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	now = now.Add(1 * time.Minute)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected pass after off-node KernelModulesMissing cleared, got %+v", res2)
	}
	got1After, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if got1After.Spec.Unschedulable {
		t.Fatal("expected w1 auto-uncordoned after off-node report cleared")
	}

	// 3. Stale off-node Lease (> 10m) must NOT precordon a healthy node.
	curLease.Annotations[nodecond.HealthReportAnnoKey] = payloadTrue
	if _, err := cs.CoordinationV1().Leases(nodecond.HealthReportDefaultNamespace).Update(t.Context(), curLease, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(20 * time.Minute)
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("stale off-node Lease must not trigger precordon, got %+v", res3)
	}
	got1Stale, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if got1Stale.Spec.Unschedulable {
		t.Fatal("stale off-node Lease should not have cordoned w1")
	}
	_ = corev1.NodeReady
}

func TestNodeHangPrecordonHoldsOnStaleTrueReportAndTransientListError(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// Pre-cordoned sparse w1 (stamped by node-hang-precordon) whose off-node
	// report is True but stale (>10m, e.g. dead reporter). Must stay cordoned!
	w1 := probetest.ReadyWorkerNode("w1", "", 0, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	staleTruePayload, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          "w1",
		UpdatedAt:     now.Add(-25 * time.Minute),
		ConditionMode: "sparse",
		ActiveCount:   1,
		Conditions: []nodecond.ProjectedCondition{
			{
				Type:               nodecond.KernelModulesMissing,
				Status:             "True",
				Reason:             "KernelModulesMissingDetected",
				LastTransitionTime: now.Add(-30 * time.Minute),
				LastHeartbeatTime:  now.Add(-25 * time.Minute),
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport: %v", err)
	}
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("w1"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: staleTruePayload,
			},
		},
	}

	cs := fake.NewSimpleClientset(w1, w2, w3, lease)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewNodeHangCheck(p)

	_ = probetest.Drive(t, t.Context(), p, chk)
	got1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !got1.Spec.Unschedulable {
		t.Fatal("precordoned sparse node must NOT auto-uncordon when off-node True report is stale (>10m)")
	}

	// Transient non-403 Lease LIST failure must also hold stamped precordons (fail closed).
	cs2 := fake.NewSimpleClientset(w1.DeepCopy(), w2.DeepCopy(), w3.DeepCopy())
	cs2.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("transient apiserver timeout"))
	})
	p2 := probetest.NewDeps(cs2, probetest.OpDyn())
	p2.Now = func() time.Time { return now }
	chk2 := NewNodeHangCheck(p2)

	_ = probetest.Drive(t, t.Context(), p2, chk2)
	got2, err := cs2.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !got2.Spec.Unschedulable {
		t.Fatal("precordoned sparse node must NOT auto-uncordon on transient Lease LIST failure")
	}
}
