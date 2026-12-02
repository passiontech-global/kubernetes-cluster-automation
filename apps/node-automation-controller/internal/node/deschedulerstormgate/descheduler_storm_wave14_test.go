// descheduler_storm_wave14_test.go — L1-to-L3 wiring verification for
// Wave 14A.1's SwapThrashing NodeCondition in descheduler-storm-gate.
package deschedulerstormgate

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestStormGateScalesDownAndRecoversOnSwapThrashing(t *testing.T) {
	n1 := withStormCond(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		corev1.NodeConditionType(nodecond.SwapThrashing),
	)
	cs := fake.NewSimpleClientset(n1, deschedulerDeploy(1, nil))
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}

	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 0 {
		t.Fatalf("SwapThrashing replicas = %d, want 0", got)
	}

	// Stale/frozen SwapThrashing heartbeat (zombie agent) must not pin descheduler at 0.
	gotNode, _ := cs.CoreV1().Nodes().Get(ctx, "n1", metav1.GetOptions{})
	for i := range gotNode.Status.Conditions {
		if string(gotNode.Status.Conditions[i].Type) == nodecond.SwapThrashing {
			gotNode.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now().Add(-30 * time.Minute))
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(ctx, gotNode, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 1 {
		t.Fatalf("stale SwapThrashing replicas = %d, want 1", got)
	}
}
