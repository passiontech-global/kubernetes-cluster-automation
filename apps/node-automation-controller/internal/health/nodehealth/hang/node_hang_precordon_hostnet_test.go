// node_hang_precordon_hostnet_test.go — P14 coverage for isolated
// HostNetworkProblems precordoning strictly gated behind
// FleetFaultCorrelator.SharedNetworkFault.
package hang

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestNodeHangIsolatedHostNetworkProblemsCordonsAndAutoUncordons(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.HostNetworkProblems, 5*time.Minute, false)
	w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("isolated HostNetworkProblems worker must fail check and cordon")
	}

	n1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !n1.Spec.Unschedulable || n1.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("expected w1 cordoned with precordon stamp, got unschedulable=%t anno=%q",
			n1.Spec.Unschedulable, n1.Annotations[nodeHangPreCordonAnno])
	}
	n2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if n2.Spec.Unschedulable {
		t.Fatal("healthy w2 must stay schedulable")
	}

	// Once HostNetworkProblems clears to False, auto-uncordon lifts the cordon.
	for i := range n1.Status.Conditions {
		if n1.Status.Conditions[i].Type == corev1.NodeConditionType(nodecond.HostNetworkProblems) {
			n1.Status.Conditions[i].Status = corev1.ConditionFalse
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	res2 := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res2.Pass {
		t.Fatalf("expected check to pass after HostNetworkProblems cleared: %+v", res2)
	}
	n1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if n1.Spec.Unschedulable {
		t.Fatal("expected w1 auto-uncordoned after HostNetworkProblems cleared")
	}
}

func TestNodeHangHostNetworkProblemsTransientAndStaleIgnored(t *testing.T) {
	// <2m transition age must NOT cordon.
	w1 := probetest.ReadyWorkerNode("w1", nodecond.HostNetworkProblems, 30*time.Second, false)
	// Stale heartbeat (>10m) must NOT cordon.
	now := time.Now()
	w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
	w2.Status.Conditions = append(w2.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.HostNetworkProblems),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-15 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now.Add(-12 * time.Minute)),
	})
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res.Pass {
		t.Fatalf("transient/stale HostNetworkProblems must not fail check: %+v", res)
	}
	for _, name := range []string{"w1", "w2", "w3"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			t.Fatalf("node %s should not be cordoned", name)
		}
	}
}

func TestNodeHangSharedNetworkFaultVetoesHostNetworkProblems(t *testing.T) {
	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	// w1 was previously precordoned solely for HostNetworkProblems, now w2 also
	// asserts HostNetworkProblems (multi-node / TOR outage -> SharedNetworkFault=true).
	w1 := probetest.ReadyWorkerNode("w1", nodecond.HostNetworkProblems, 5*time.Minute, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("w2", nodecond.HostNetworkProblems, 5*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	pol.ShutdownEscalation(t.Context())
	if !res.Pass {
		t.Fatalf("SharedNetworkFault with no orthogonal hang latch must pass: %+v", res)
	}

	for _, name := range []string{"w1", "w2", "w3"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			t.Fatalf("worker %s stayed cordoned under SharedNetworkFault TOR outage", name)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(evts) == 0 || evts[0].GuardrailReason != "correlated_suppression_shared_network" {
		t.Fatalf("expected correlated_suppression_shared_network escalation, got %+v", evts)
	}
}

func TestNodeHangSharedNetworkFaultStillCordonsOrthogonalHangLatch(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.HostNetworkProblems, 5*time.Minute, false)
	now := time.Now()
	w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now),
	})
	w2 := probetest.ReadyWorkerNode("w2", nodecond.HostNetworkProblems, 5*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("orthogonal KubeletPLEGUnhealthy must still fail check and cordon w1")
	}
	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !n1.Spec.Unschedulable {
		t.Fatal("w1 with orthogonal KubeletPLEGUnhealthy was not cordoned")
	}
	n2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if n2.Spec.Unschedulable {
		t.Fatal("w2 with vetoed HostNetworkProblems only must stay schedulable")
	}
}
