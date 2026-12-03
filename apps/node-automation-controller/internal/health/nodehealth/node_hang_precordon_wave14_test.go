// node_hang_precordon_wave14_test.go — L1-to-L3 wiring verification for
// Wave 14A.1's KernelModulesMissing NodeCondition in node-hang-precordon.
package nodehealth

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestNodeHangPrecordonKernelModulesMissing(t *testing.T) {
	condKM := corev1.NodeConditionType(nodecond.KernelModulesMissing)
	w1 := probetest.ReadyWorkerNode("w1", condKM, 5*time.Minute, false)
	w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p).(*nodeHangCheck)

	// Sustained KernelModulesMissing (>= 2m) with fresh heartbeat precordons w1.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("KernelModulesMissing worker must fail node-hang-precordon check")
	}
	got1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !got1.Spec.Unschedulable {
		t.Fatal("worker with KernelModulesMissing was not precordoned")
	}
	if got1.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("precordon annotation = %q, want %q", got1.Annotations[nodeHangPreCordonAnno], nodeHangPreCordonValue)
	}

	// Clearing KernelModulesMissing auto-uncordons w1.
	got1.Status.Conditions = []corev1.NodeCondition{{
		Type:   corev1.NodeReady,
		Status: corev1.ConditionTrue,
	}}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), got1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("cleared KernelModulesMissing must pass: %+v", res2)
	}
	got1After, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if got1After.Spec.Unschedulable {
		t.Fatal("worker remained cordoned after KernelModulesMissing cleared")
	}
}
