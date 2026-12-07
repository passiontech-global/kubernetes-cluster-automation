package guardstate

import (
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestFindReinvocationOverlapsAndSelectors(t *testing.T) {
	if got := FindReinvocationIfNeededOverlaps(nil); got != nil {
		t.Fatalf("nil MWC list = %v, want nil", got)
	}

	ifNeeded := admissionv1.IfNeededReinvocationPolicy
	never := admissionv1.NeverReinvocationPolicy
	nsScope := admissionv1.NamespacedScope
	clScope := admissionv1.ClusterScope
	now := metav1.Now()

	mwc := &admissionv1.MutatingWebhookConfigurationList{
		Items: []admissionv1.MutatingWebhookConfiguration{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "deleting", DeletionTimestamp: &now},
				Webhooks: []admissionv1.MutatingWebhook{{
					Name:               "del.example.com",
					ReinvocationPolicy: &ifNeeded,
					Rules: []admissionv1.RuleWithOperations{{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
					}},
				}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "mwc-1"},
				Webhooks: []admissionv1.MutatingWebhook{
					{
						Name:               "m1",
						ReinvocationPolicy: &never,
						ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "ns1", Name: "s1"}},
						NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}, MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"web", "api"}}}},
						ObjectSelector:     &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "skip", Operator: metav1.LabelSelectorOpDoesNotExist}}},
						MatchConditions:    []admissionv1.MatchCondition{{Expression: "object.metadata.namespace == 'apps'"}},
						Rules: []admissionv1.RuleWithOperations{{
							Operations: []admissionv1.OperationType{admissionv1.OperationAll},
							Rule:       admissionv1.Rule{APIGroups: []string{"*"}, Resources: []string{"pods/*"}, Scope: &nsScope},
						}},
					},
					{
						Name:               "no-rules",
						ReinvocationPolicy: &ifNeeded,
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "mwc-2"},
				Webhooks: []admissionv1.MutatingWebhook{
					{
						Name:               "m2",
						ReinvocationPolicy: &ifNeeded,
						ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "ns2", Name: "s2"}},
						NamespaceSelector:  &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "env", Operator: metav1.LabelSelectorOpIn, Values: []string{"prod", "stage"}}, {Key: "tier", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"db"}}}},
						ObjectSelector:     &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: metav1.LabelSelectorOpExists}}},
						MatchConditions:    []admissionv1.MatchCondition{{Expression: "object.metadata.namespace == \"apps\""}},
						Rules: []admissionv1.RuleWithOperations{{
							Operations: []admissionv1.OperationType{admissionv1.Create},
							Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods/status"}, Scope: &nsScope},
						}},
					},
					{
						Name:               "disjoint-cel",
						ReinvocationPolicy: &ifNeeded,
						MatchConditions:    []admissionv1.MatchCondition{{Expression: "!(object.metadata.namespace == 'apps')"}},
						Rules: []admissionv1.RuleWithOperations{{
							Operations: []admissionv1.OperationType{admissionv1.Create},
							Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}, Scope: &nsScope},
						}},
					},
					{
						Name:               "disjoint-scope",
						ReinvocationPolicy: &ifNeeded,
						Rules: []admissionv1.RuleWithOperations{{
							Operations: []admissionv1.OperationType{admissionv1.Create},
							Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods/*"}, Scope: &clScope},
						}},
					},
				},
			},
		},
	}

	// Without includeBroken, only mwc-2/m2 is IfNeeded (cannot overlap itself).
	if got := FindReinvocationIfNeededOverlaps(mwc); len(got) != 0 {
		t.Fatalf("FindReinvocationIfNeededOverlaps = %+v, want 0", got)
	}

	// With includeBroken including mwc-1/m1, m1 and m2 overlap cleanly.
	got := FindEffectiveReinvocationOverlaps(mwc, func(cfgName, hookName string, _ map[string]string) bool {
		return cfgName == "mwc-1" && hookName == "m1"
	})
	if len(got) != 2 {
		t.Fatalf("FindEffectiveReinvocationOverlaps = %+v, want 2", got)
	}
	if !slices.Contains(got[0].Peers, "mwc-2/m2") || !slices.Contains(got[1].Peers, "mwc-1/m1") {
		t.Fatalf("unexpected peers: %+v", got)
	}
}

func TestReinvocationHelpersEdgeCases(t *testing.T) {
	if !resourcesOverlap("pods/*", "pods") || !resourcesOverlap("pods", "pods/*") || !resourcesOverlap("*", "deployments") {
		t.Fatal("resourcesOverlap failed expected matches")
	}
	if resourcesOverlap("pods", "deployments") {
		t.Fatal("pods must not overlap deployments")
	}
	// Conflicting MatchLabels / In / Exists+DoesNotExist / In+NotIn.
	a := &metav1.LabelSelector{MatchLabels: map[string]string{"a": "1"}}
	b := &metav1.LabelSelector{MatchLabels: map[string]string{"a": "2"}}
	if labelSelectorsOverlap(a, b) {
		t.Fatal("conflicting MatchLabels overlapped")
	}
	c := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: metav1.LabelSelectorOpIn, Values: nil}}}
	if labelSelectorsOverlap(a, c) {
		t.Fatal("empty In values overlapped")
	}
	d := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: metav1.LabelSelectorOpIn, Values: []string{"2"}}}}
	if labelSelectorsOverlap(a, d) {
		t.Fatal("disjoint In overlapped")
	}
	e := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: metav1.LabelSelectorOpDoesNotExist}}}
	if labelSelectorsOverlap(a, e) {
		t.Fatal("mustExist + mustNotExist overlapped")
	}
	f := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"1"}}}}
	if labelSelectorsOverlap(a, f) {
		t.Fatal("allowed={1} + denied={1} overlapped")
	}

	if !celExprsProvablyDisjoint("request.dryRun == true", "request.dryRun == false") {
		t.Fatal("bool CEL equality mismatch should be disjoint")
	}
	if celExprsProvablyDisjoint("a == '1' && b == '2'", "a == '3'") {
		t.Fatal("compound CEL expression must conservatively return false")
	}
	if !isSimpleCELFieldPath("request.userInfo.username") || isSimpleCELFieldPath("") || isSimpleCELFieldPath("a+b") {
		t.Fatal("isSimpleCELFieldPath mismatch")
	}
}
