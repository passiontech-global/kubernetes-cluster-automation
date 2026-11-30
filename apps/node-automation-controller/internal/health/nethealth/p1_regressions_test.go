// p1_regressions_test.go — regression coverage for TargetBreaker / Budget refund on failed taint
// and partition-evictor nil dynamic client gateConsumed tracking.
package nethealth

import (
	"errors"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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
			return true, nil, errors.New("taint rejected")
		}
		return false, nil, nil
	})
	p := testProber(cs)
	probetest.FreezeNow(p.Deps, now)
	check := anrCheck(t, p, map[string]bool{"w1": true})

	check.Run(probetest.SweepCtx(t.Context(), check.Deps))
	now = now.Add(11 * time.Minute)
	probetest.FreezeNow(p.Deps, now)
	anrRefreshLeases(t, cs, []string{"w1", "w2", "w3", "w4"}, now)
	check.Run(probetest.SweepCtx(t.Context(), check.Deps))

	// Clear transient taint error: if budget & target breaker were refunded, the next sweep can taint w1!
	failTaint = false
	now = now.Add(time.Minute)
	probetest.FreezeNow(p.Deps, now)
	anrRefreshLeases(t, cs, []string{"w1", "w2", "w3", "w4"}, now)
	check.Run(probetest.SweepCtx(t.Context(), check.Deps))

	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if len(n1.Spec.Taints) == 0 {
		t.Fatal("expected w1 to be tainted once transient error cleared (budget & target breaker must have refunded)")
	}
}
