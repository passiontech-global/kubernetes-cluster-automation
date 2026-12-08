package criticalns

import (
	"slices"
	"testing"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
)

func labeledCPNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				guardstate.LabelK0smotronCP: "true",
			},
		},
	}
}

func TestCriticalNSLabelBasedK0smotronExclusion(t *testing.T) {
	t.Cleanup(metrics.WebhookMissingCriticalNSExclusion.Reset)
	t.Setenv("WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED", "true")

	// Excludes static base namespaces by metadata.name and hosted-CP namespaces
	// (k0smotron, capi-system, kmc-*) via platform.passiontech.dev/k0smotron-cp NotIn ["true"].
	sel := &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{
				Key:      "kubernetes.io/metadata.name",
				Operator: metav1.LabelSelectorOpNotIn,
				Values:   []string{"kube-system", "kube-node-lease", "node-ops", "medik8s", "operators"},
			},
			{
				Key:      guardstate.LabelK0smotronCP,
				Operator: metav1.LabelSelectorOpNotIn,
				Values:   []string{"true"},
			},
		},
	}
	fail := admissionv1.Fail
	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "label-excluded-pods"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:                    "validate.pods.example.io",
			FailurePolicy:           &fail,
			NamespaceSelector:       sel,
			ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("apps", "wh")},
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create},
				Rule: admissionv1.Rule{
					APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
				},
			}},
		}},
	}

	cs := fake.NewSimpleClientset(
		labeledCPNamespace("k0smotron"),
		labeledCPNamespace("capi-system"),
		labeledCPNamespace("kmc-nonprod"),
		labeledCPNamespace("kmc-production"),
		vwc,
	)
	sw, g := upGuard(cs)
	snap := g.TakeSnapshot(t.Context())
	sw.Sweep(snap)

	if v := ptestutil.ToFloat64(metrics.WebhookMissingCriticalNSExclusion.WithLabelValues(
		"ValidatingWebhookConfiguration", "label-excluded-pods", "validate.pods.example.io",
	)); v != 0 {
		t.Fatalf("label-excluded webhook must not be flagged, got gauge=%v", v)
	}
	gotVWC, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(t.Context(), "label-excluded-pods", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotVWC.Webhooks[0].NamespaceSelector.MatchExpressions) != 2 {
		t.Fatalf("expected selector untouched without redundant metadata.name patch, got %+v", gotVWC.Webhooks[0].NamespaceSelector)
	}
}

func TestCriticalNSK0smotronCAPIWebhooksAvoidSelfBlockingKMC(t *testing.T) {
	t.Cleanup(metrics.WebhookMissingCriticalNSExclusion.Reset)
	t.Setenv("WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED", "true")

	// Simulate real k0smotron / capi-core webhooks: exclude base + k0smotron + capi-system,
	// intentionally allowing kmc-* so CAPI/k0smotron CRDs in kmc-* stay validated/defaulted.
	fail := admissionv1.Fail
	k0sSelector := &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      "kubernetes.io/metadata.name",
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   slices.Clone(guardstate.CriticalSelfHealingNamespaces),
		}},
	}
	capiHook := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "capi-validating-webhook-configuration"},
		Webhooks: []admissionv1.ValidatingWebhook{
			{
				Name:                    "validation.k0smotroncontrolplane.controlplane.cluster.x-k8s.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       k0sSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("k0smotron", "wh")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
					Rule: admissionv1.Rule{
						APIGroups: []string{"controlplane.cluster.x-k8s.io"}, APIVersions: []string{"v1beta1"},
						Resources: []string{"k0smotroncontrolplanes"},
					},
				}},
			},
			{
				Name:                    "validation.cluster.cluster.x-k8s.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       k0sSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("capi-system", "capi-wh")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create},
					Rule: admissionv1.Rule{
						APIGroups: []string{"cluster.x-k8s.io"}, APIVersions: []string{"v1beta1"},
						Resources: []string{"clusters"},
					},
				}},
			},
			{
				// A CAPI CRD webhook missing base exclusions still gets base+k0smotron+capi-system
				// injected, NEVER kmc-*.
				Name:                    "default.remotemachine.infrastructure.cluster.x-k8s.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       &metav1.LabelSelector{},
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("k0smotron", "wh")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create},
					Rule: admissionv1.Rule{
						APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, APIVersions: []string{"v1beta1"},
						Resources: []string{"remotemachines"},
					},
				}},
			},
		},
	}

	// Pod webhook MUST still protect dynamically discovered kmc-* hosted-CP namespaces.
	podHook := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-policy-webhook"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:                    "validate.pods.policy.io",
			FailurePolicy:           &fail,
			NamespaceSelector:       k0sSelector.DeepCopy(),
			ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("apps", "wh")},
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create},
				Rule: admissionv1.Rule{
					APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
				},
			}},
		}},
	}

	cs := fake.NewSimpleClientset(
		labeledCPNamespace("k0smotron"),
		labeledCPNamespace("capi-system"),
		labeledCPNamespace("kmc-nonprod"),
		labeledCPNamespace("kmc-production"),
		capiHook,
		podHook,
	)
	sw, g := upGuard(cs)
	g.ExtraCriticalSelfHealingNamespaces = guardstate.ParseExtraCriticalNamespaces("kmc-cicd")
	snap := g.TakeSnapshot(t.Context())
	sw.Sweep(snap)

	for _, hookName := range []string{
		"validation.k0smotroncontrolplane.controlplane.cluster.x-k8s.io",
		"validation.cluster.cluster.x-k8s.io",
	} {
		if v := ptestutil.ToFloat64(metrics.WebhookMissingCriticalNSExclusion.WithLabelValues(
			"ValidatingWebhookConfiguration", "capi-validating-webhook-configuration", hookName,
		)); v != 0 {
			t.Fatalf("k0smotron/CAPI CRD webhook %s must not be flagged for kmc-*, got %v", hookName, v)
		}
	}

	gotCAPI, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(t.Context(), "capi-validating-webhook-configuration", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		for _, expr := range gotCAPI.Webhooks[i].NamespaceSelector.MatchExpressions {
			for _, v := range expr.Values {
				if v == "kmc-nonprod" || v == "kmc-production" || v == "kmc-cicd" {
					t.Fatalf("k0smotron/CAPI CRD webhook[%d] must NOT exclude %q (self-block): %v", i, v, expr.Values)
				}
			}
		}
	}
	// RemoteMachine hook was missing base exclusions -> gets base namespaces, still NO kmc-*.
	rmExprs := gotCAPI.Webhooks[2].NamespaceSelector.MatchExpressions
	if len(rmExprs) != 1 || !slices.Contains(rmExprs[0].Values, "kube-system") || !slices.Contains(rmExprs[0].Values, "k0smotron") {
		t.Fatalf("missing base namespaces not injected on RemoteMachine webhook: %+v", rmExprs)
	}
	if slices.Contains(rmExprs[0].Values, "kmc-nonprod") || slices.Contains(rmExprs[0].Values, "kmc-cicd") {
		t.Fatalf("RemoteMachine CRD webhook must NOT exclude kmc-*: %v", rmExprs[0].Values)
	}

	// Pod webhook MUST receive dynamically discovered kmc-nonprod, kmc-production, and configured kmc-cicd.
	gotPod, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(t.Context(), "pod-policy-webhook", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	podVals := gotPod.Webhooks[0].NamespaceSelector.MatchExpressions[0].Values
	for _, want := range []string{"kube-system", "k0smotron", "capi-system", "kmc-nonprod", "kmc-production", "kmc-cicd"} {
		if !slices.Contains(podVals, want) {
			t.Fatalf("pod webhook missing critical CP namespace %q in patched values: %v", want, podVals)
		}
	}
}

func TestCriticalNSOperatorCRDWebhooksKeepKMCActiveWhileEnforcingBaseNamespaces(t *testing.T) {
	t.Cleanup(metrics.WebhookMissingCriticalNSExclusion.Reset)
	t.Setenv("WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED", "true")

	fail := admissionv1.Fail
	baseSelector := &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      "kubernetes.io/metadata.name",
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   slices.Clone(guardstate.CriticalSelfHealingNamespaces),
		}},
	}

	vwcBaseExcluded := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "operator-crd-webhooks"},
		Webhooks: []admissionv1.ValidatingWebhook{
			{
				Name:                    "vcluster.cnpg.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       baseSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("cnpg-system", "cnpg-webhook-service")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
					Rule: admissionv1.Rule{
						APIGroups: []string{"postgresql.cnpg.io"}, APIVersions: []string{"v1"}, Resources: []string{"clusters", "poolers"},
					},
				}},
			},
			{
				Name:                    "webhook.cert-manager.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       baseSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("cert-manager", "cert-manager-webhook")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
					Rule: admissionv1.Rule{
						APIGroups: []string{"cert-manager.io", "acme.cert-manager.io"}, APIVersions: []string{"*"}, Resources: []string{"certificates", "challenges"},
					},
				}},
			},
			{
				Name:                    "validate.externalsecret.external-secrets.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       baseSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("external-secrets", "external-secrets-webhook")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
					Rule: admissionv1.Rule{
						APIGroups: []string{"external-secrets.io"}, APIVersions: []string{"v1"}, Resources: []string{"externalsecrets"},
					},
				}},
			},
		},
	}

	mwcMedik8s := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "medik8s-remediation-mutating"},
		Webhooks: []admissionv1.MutatingWebhook{
			{
				Name:                    "mselfnoderemediationtemplate.kb.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       baseSelector.DeepCopy(),
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("operators", "snr-wh")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
					Rule: admissionv1.Rule{
						APIGroups: []string{"self-node-remediation.medik8s.io"}, APIVersions: []string{"v1alpha1"}, Resources: []string{"selfnoderemediationtemplates"},
					},
				}},
			},
			{
				// Missing base namespaces on a CNPG webhook -> patched with 7 base namespaces ONLY, never kmc-*.
				Name:                    "mcluster.cnpg.io",
				FailurePolicy:           &fail,
				NamespaceSelector:       &metav1.LabelSelector{},
				ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("cnpg-system", "cnpg-webhook-service")},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create},
					Rule: admissionv1.Rule{
						APIGroups: []string{"postgresql.cnpg.io"}, APIVersions: []string{"v1"}, Resources: []string{"clusters"},
					},
				}},
			},
		},
	}

	// Wildcard/core webhooks MUST still exclude kmc-*.
	vwcWildcard := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "wildcard-policy"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:                    "validate.all.policy.io",
			FailurePolicy:           &fail,
			NamespaceSelector:       baseSelector.DeepCopy(),
			ClientConfig:            admissionv1.WebhookClientConfig{Service: wgSvcRef("apps", "wh")},
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             ptr.To(admissionv1.SideEffectClassNone),
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create},
				Rule: admissionv1.Rule{
					APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*"},
				},
			}},
		}},
	}

	cs := fake.NewSimpleClientset(
		labeledCPNamespace("k0smotron"),
		labeledCPNamespace("capi-system"),
		labeledCPNamespace("kmc-nonprod"),
		labeledCPNamespace("kmc-production"),
		vwcBaseExcluded,
		mwcMedik8s,
		vwcWildcard,
	)
	sw, g := upGuard(cs)
	g.ExtraCriticalSelfHealingNamespaces = guardstate.ParseExtraCriticalNamespaces("kmc-cicd")
	snap := g.TakeSnapshot(t.Context())
	sw.Sweep(snap)

	for _, hookName := range []string{
		"vcluster.cnpg.io",
		"webhook.cert-manager.io",
		"validate.externalsecret.external-secrets.io",
	} {
		if v := ptestutil.ToFloat64(metrics.WebhookMissingCriticalNSExclusion.WithLabelValues(
			"ValidatingWebhookConfiguration", "operator-crd-webhooks", hookName,
		)); v != 0 {
			t.Fatalf("operator CRD webhook %s must not be flagged for kmc-*, got %v", hookName, v)
		}
	}
	if v := ptestutil.ToFloat64(metrics.WebhookMissingCriticalNSExclusion.WithLabelValues(
		"MutatingWebhookConfiguration", "medik8s-remediation-mutating", "mselfnoderemediationtemplate.kb.io",
	)); v != 0 {
		t.Fatalf("medik8s CRD webhook must not be flagged for kmc-*, got %v", v)
	}

	gotVWC, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(t.Context(), "operator-crd-webhooks", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range gotVWC.Webhooks {
		for _, expr := range w.NamespaceSelector.MatchExpressions {
			for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
				if slices.Contains(expr.Values, kmc) {
					t.Fatalf("operator CRD webhook %s must NOT exclude %q: %v", w.Name, kmc, expr.Values)
				}
			}
		}
	}

	gotMWC, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(t.Context(), "medik8s-remediation-mutating", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mclusterVals := gotMWC.Webhooks[1].NamespaceSelector.MatchExpressions[0].Values
	for _, want := range guardstate.CriticalSelfHealingNamespaces {
		if !slices.Contains(mclusterVals, want) {
			t.Fatalf("mcluster.cnpg.io missing base namespace %q in patched values: %v", want, mclusterVals)
		}
	}
	for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
		if slices.Contains(mclusterVals, kmc) {
			t.Fatalf("mcluster.cnpg.io must NOT exclude %q: %v", kmc, mclusterVals)
		}
	}

	gotWildcard, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(t.Context(), "wildcard-policy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wildcardVals := gotWildcard.Webhooks[0].NamespaceSelector.MatchExpressions[0].Values
	for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
		if !slices.Contains(wildcardVals, kmc) {
			t.Fatalf("wildcard webhook missing kmc-* exclusion %q: %v", kmc, wildcardVals)
		}
	}
}
