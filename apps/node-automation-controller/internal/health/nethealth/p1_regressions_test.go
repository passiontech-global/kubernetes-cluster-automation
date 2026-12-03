// p1_regressions_test.go — regression coverage for TargetBreaker / Budget refund on failed taint
// and partition-evictor nil dynamic client gateConsumed tracking.
package nethealth

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestApiserverDarkFailedTaintRefundsBudgetAndTargetBreaker(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(1, time.Hour)
	heal.ConfigureTargetBreaker(1, time.Hour)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})

	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		probetest.ReadyWorkerNode("w2", "", 0, false),
		probetest.ReadyWorkerNode("w3", "", 0, false),
		probetest.ReadyWorkerNode("w4", "", 0, false),
		anrNodeLease("w1", now), anrNodeLease("w2", now),
		anrNodeLease("w3", now), anrNodeLease("w4", now),
		anrWebhookConfig("wh-test", "ns", "svc", admissionv1.Fail),
	)
	failTaint := true
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		if failTaint {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "w1", errors.New("resourceVersion conflict"))
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	check := anrCheck(t, p, map[string]bool{"w1": true})

	probetest.Drive(t, t.Context(), check.Deps, check)
	now = now.Add(11 * time.Minute)
	probetest.FreezeNow(p, now)
	anrRefreshLeases(t, cs, []string{"w1", "w2", "w3", "w4"}, now)
	probetest.Drive(t, t.Context(), check.Deps, check)

	// Clear transient 409 conflict: PatchObject refunded budget & RefundTarget refunded target breaker, so next sweep taints w1!
	failTaint = false
	now = now.Add(time.Minute)
	probetest.FreezeNow(p, now)
	anrRefreshLeases(t, cs, []string{"w1", "w2", "w3", "w4"}, now)
	probetest.Drive(t, t.Context(), check.Deps, check)

	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if len(n1.Spec.Taints) == 0 {
		t.Fatal("expected w1 to be tainted once transient 409 conflict cleared (budget & target breaker must have refunded)")
	}
}

func TestApiserverDarkPatch409DoesNotDoubleRefundSiblingBudget(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(2, time.Hour)
	heal.ConfigureTargetBreaker(1, time.Hour)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})

	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		probetest.ReadyWorkerNode("w2", "", 0, false),
		probetest.ReadyWorkerNode("w3", "", 0, false),
		probetest.ReadyWorkerNode("w4", "", 0, false),
		anrNodeLease("w1", now), anrNodeLease("w2", now),
		anrNodeLease("w3", now), anrNodeLease("w4", now),
		anrWebhookConfig("wh-test", "ns", "svc", admissionv1.Fail),
	)
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "w1", errors.New("conflict"))
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	check := anrCheck(t, p, map[string]bool{"w1": true})

	probetest.Drive(t, t.Context(), check.Deps, check)
	now = now.Add(11 * time.Minute)
	probetest.FreezeNow(p, now)
	anrRefreshLeases(t, cs, []string{"w1", "w2", "w3", "w4"}, now)

	// Consume 1 sibling grant at the exact same `now` before the dark taint fails with 409.
	ok, unverifiable := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: p.Dyn, Key: "sibling-grant", Now: now})
	if !ok || unverifiable {
		t.Fatalf("sibling grant failed: (%v,%v)", ok, unverifiable)
	}
	probetest.Drive(t, t.Context(), check.Deps, check)

	ok1, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: p.Dyn, Key: "probe-1", Now: now})
	ok2, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: p.Dyn, Key: "probe-2", Now: now})
	if !ok1 || ok2 {
		t.Fatalf("budget grants after 409 taint failure: ok1=%v ok2=%v, want ok1=true ok2=false (double refund popped sibling grant)", ok1, ok2)
	}
}
