package hang

import (
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeOverloadedLease(t *testing.T, nodeName string, since, hb time.Time) *coordinationv1.Lease {
	t.Helper()
	payload, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          nodeName,
		UpdatedAt:     hb.UTC(),
		ConditionMode: "sparse",
		ActiveCount:   1,
		Conditions: []nodecond.ProjectedCondition{{
			Type:               nodecond.NodeOverloaded,
			Status:             "True",
			Reason:             "PSIHigh",
			LastTransitionTime: since.UTC(),
			LastHeartbeatTime:  hb.UTC(),
		}},
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport: %v", err)
	}
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: nodecond.HealthReportDefaultNamespace,
			Name:      nodecond.HealthReportLeaseName(nodeName),
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       nodeName,
			},
			Annotations: map[string]string{nodecond.HealthReportAnnoKey: payload},
		},
	}
}

func TestNodeHangCordonLatchedGatedByHealAllowedEmergencyFreeze(t *testing.T) {
	base := time.Now().UTC()
	nHung := probetest.ReadyWorkerNode("w-hung", nodecond.KernelHungTasks, 10*time.Minute, false)
	nOK := probetest.ReadyWorkerNode("w-ok", "", 0, false)
	freezeCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: maintenance.DefaultFreezeNamespace,
			Name:      maintenance.FreezeConfigMapName,
		},
		Data: map[string]string{"freeze": "true", "reason": "incident-freeze"},
	}

	cs := fake.NewSimpleClientset(nHung, nOK, freezeCM)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)

	chk := NewNodeHangCheck(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected check to report hung node finding even while frozen")
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-hung", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("cordonLatched MUST NOT cordon worker while EmergencyFreeze is active")
	}
}

func TestNodeOverloadedShedUsesLeaseReportsForDetectionAndReceiverCheck(t *testing.T) {
	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	t.Run("lease-overloaded workers are never chosen as shed receivers", func(t *testing.T) {
		dep, rs, pod := makeDeployChain("apps", "api", 3, "w-ov1", "api-1")
		n1 := probetest.ReadyWorkerNode("w-ov1", "", 0, true) // already cordoned
		n2 := probetest.ReadyWorkerNode("w-ov2", "", 0, false)
		n3 := probetest.ReadyWorkerNode("w-ov3", "", 0, false)
		n4 := probetest.ReadyWorkerNode("w-ov4", "", 0, false)
		l1 := makeOverloadedLease(t, "w-ov1", base.Add(-20*time.Minute), base.Add(-1*time.Minute))
		l2 := makeOverloadedLease(t, "w-ov2", base.Add(-2*time.Minute), base.Add(-1*time.Minute))
		l3 := makeOverloadedLease(t, "w-ov3", base.Add(-2*time.Minute), base.Add(-1*time.Minute))
		l4 := makeOverloadedLease(t, "w-ov4", base.Add(-2*time.Minute), base.Add(-1*time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, n3, n4, l1, l2, l3, l4, dep, rs, pod)
		evicted := captureEvictions(cs)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		_ = probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if len(*evicted) != 0 {
			t.Fatalf("must NOT shed when all other workers are Lease-overloaded, evicted=%v", *evicted)
		}
	})

	t.Run("lease-only sustained overloaded worker triggers shed when healthy receiver exists", func(t *testing.T) {
		dep, rs, pod := makeDeployChain("apps", "api", 3, "w-ov1", "api-1")
		n1 := probetest.ReadyWorkerNode("w-ov1", "", 0, false)
		n2 := probetest.ReadyWorkerNode("w-ok1", "", 0, false)
		n3 := probetest.ReadyWorkerNode("w-ok2", "", 0, false)
		n4 := probetest.ReadyWorkerNode("w-ok3", "", 0, false)
		l1 := makeOverloadedLease(t, "w-ov1", base.Add(-20*time.Minute), base.Add(-1*time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, n3, n4, l1, dep, rs, pod)
		evicted := captureEvictions(cs)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		_ = probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if len(*evicted) != 1 || (*evicted)[0] != "apps/api-1" {
			t.Fatalf("expected Lease-overloaded worker to shed apps/api-1, got %v", *evicted)
		}
	})
}

func TestNodeHangAndConditionSweeper403Suppression(t *testing.T) {
	base := time.Now().UTC()
	nHung := probetest.ReadyWorkerNode("w-hung", nodecond.KernelHungTasks, 10*time.Minute, false)
	nOK := probetest.ReadyWorkerNode("w-ok", "", 0, false)

	cs := fake.NewSimpleClientset(nHung, nOK)
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "w-hung", nil)
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Name = "test-hang-403"
	probetest.FreezeNow(p, base)
	before := testutil.QueueErrorCount(t, p.Name)

	_ = probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	after := testutil.QueueErrorCount(t, p.Name)
	if after != before {
		t.Fatalf("expected 0 IncError on 403 node cordon patch, got delta=%v", after-before)
	}
}
