// dryrun_test.go — regression coverage for dry-run suppression across
// webhookguard sweep duties (orphan sweep, criticalns, timeoutclamp, breaker).
package webhookguard

import (
	"sync/atomic"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestWebhookGuardDryRunSuppressesPatches(t *testing.T) {
	t.Setenv("WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED", "true")
	heal.ConfigureDryRun(false, map[string]bool{"webhook-guard": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "cfg"},
		Webhooks: []admissionv1.MutatingWebhook{
			{
				Name:           "orphan.example.com",
				FailurePolicy:  ptr.To(admissionv1.Fail),
				TimeoutSeconds: ptr.To(int32(30)),
				Rules: []admissionv1.RuleWithOperations{{
					Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
				}},
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "dead-ns", Name: "svc"},
				},
			},
			{
				Name:           "crit.example.com",
				FailurePolicy:  ptr.To(admissionv1.Fail),
				TimeoutSeconds: ptr.To(int32(25)),
				Rules: []admissionv1.RuleWithOperations{{
					Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
				}},
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "kube-system", Name: "live-svc"},
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "live-svc"}},
		mwc,
	)
	var patches atomic.Int32
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	g := &webhookGuard{Guard: guardstate.Guard{
		CS: cs, Dyn: wgDyn(), Queue: "webhook-guard",
		TimeoutClampEnabled: true, MaxWebhookTimeoutSeconds: 10,
	}}
	if err := g.run(heal.WithModule(t.Context(), "webhook-guard")); err != nil {
		t.Fatalf("dry-run g.run: %v", err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 webhook patches under dry-run, got %d", patches.Load())
	}
}
