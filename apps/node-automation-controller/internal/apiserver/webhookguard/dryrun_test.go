// dryrun_test.go — regression coverage for dry-run suppression across
// webhookguard sweep duties (orphan sweep, criticalns, timeoutclamp, breaker).
package webhookguard

import (
	"sync/atomic"
	"testing"
	"time"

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

func TestWebhookGuardDryRunDoesNotPoisonFluxPatchGate(t *testing.T) {
	t.Setenv("WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED", "true")
	heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
	t.Cleanup(func() { heal.ConfigureFluxConflictLoop(0, 0) })

	fluxFields := []metav1.ManagedFieldsEntry{{Manager: "helm-controller", Operation: "Update"}}
	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "flux-dryrun-cfg", ManagedFields: fluxFields},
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
	g := &webhookGuard{Guard: guardstate.Guard{
		CS: cs, Dyn: wgDyn(), Queue: "webhook-guard",
		TimeoutClampEnabled: true, MaxWebhookTimeoutSeconds: 10,
	}}
	// Run 3 sweeps under ForceDryRun: must NOT trip FluxPatchGate.
	for i := 0; i < 3; i++ {
		if err := g.run(heal.WithForceDryRun(t.Context())); err != nil {
			t.Fatalf("dry-run g.run %d: %v", i+1, err)
		}
	}
	// First live sweep must still execute all patches unblocked by dry-run sweeps.
	if err := g.run(t.Context()); err != nil {
		t.Fatalf("live g.run: %v", err)
	}
	got, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(t.Context(), "flux-dryrun-cfg", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Webhooks) != 1 || got.Webhooks[0].Name != "crit.example.com" {
		t.Fatalf("orphansweep blocked after dry-run sweeps: %+v", got.Webhooks)
	}
	if got.Webhooks[0].TimeoutSeconds == nil || *got.Webhooks[0].TimeoutSeconds != 5 {
		t.Fatalf("timeoutclamp blocked after dry-run sweeps: %v", got.Webhooks[0].TimeoutSeconds)
	}
	if got.Webhooks[0].NamespaceSelector == nil {
		t.Fatal("criticalns blocked after dry-run sweeps")
	}
}
