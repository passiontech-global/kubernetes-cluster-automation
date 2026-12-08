package guardstate

import (
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func TestParseAndEffectiveCriticalNamespaces(t *testing.T) {
	var warned bool
	envx.SetWarnf(func(string, ...any) { warned = true })
	t.Cleanup(func() { envx.SetWarnf(nil) })

	if got := ParseExtraCriticalNamespaces("  "); got != nil {
		t.Fatalf("empty input = %v, want nil", got)
	}
	got := ParseExtraCriticalNamespaces("kube-system, custom-ns, INVALID_NS, custom-ns, cert-manager")
	if !warned {
		t.Fatal("expected envx warning for INVALID_NS")
	}
	want := []string{"custom-ns", "cert-manager"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseExtraCriticalNamespaces = %v, want %v", got, want)
	}

	eff := EffectiveCriticalNamespaces("custom-ns", "kube-system", " ", "custom-ns")
	if !slices.Contains(eff, "custom-ns") || !slices.Contains(eff, "kube-system") {
		t.Fatalf("EffectiveCriticalNamespaces missing expected entries: %v", eff)
	}
	if count := func() int {
		n := 0
		for _, ns := range eff {
			if ns == "custom-ns" {
				n++
			}
		}
		return n
	}(); count != 1 {
		t.Fatalf("duplicate custom-ns in %v", eff)
	}
}

func TestSnapshotCriticalNamespaces(t *testing.T) {
	now := metav1.Now()
	snap := &Snapshot{
		G: &Guard{ExtraCriticalSelfHealingNamespaces: []string{"ops-extra"}},
		NS: &corev1.NamespaceList{Items: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-tenant-b", Labels: map[string]string{LabelK0smotronCP: "true"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-tenant-a", Labels: map[string]string{LabelK0smotronCP: "true"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-deleting", DeletionTimestamp: &now, Labels: map[string]string{LabelK0smotronCP: "true"}}},
		}},
	}
	got := snap.CriticalNamespaces()
	for _, want := range []string{"kube-system", "ops-extra", "kmc-tenant-a", "kmc-tenant-b"} {
		if !slices.Contains(got, want) {
			t.Fatalf("CriticalNamespaces missing %q: %v", want, got)
		}
	}
	if slices.Contains(got, "kmc-deleting") {
		t.Fatalf("terminating namespace must not be included: %v", got)
	}
	var nilSnap *Snapshot
	if !slices.Equal(nilSnap.CriticalNamespaces(), CriticalSelfHealingNamespaces) {
		t.Fatalf("nil Snapshot CriticalNamespaces = %v", nilSnap.CriticalNamespaces())
	}
}

func TestHeartbeatRuleHitsAndScopes(t *testing.T) {
	cluster := admissionv1.ClusterScope
	namespaced := admissionv1.NamespacedScope
	all := admissionv1.AllScopes

	if !AllClusterScopedRules([]admissionv1.RuleWithOperations{{Scope: &cluster}}) {
		t.Fatal("expected AllClusterScopedRules=true")
	}
	if AllClusterScopedRules(nil) || AllClusterScopedRules([]admissionv1.RuleWithOperations{{Scope: &cluster}, {Scope: &namespaced}}) {
		t.Fatal("expected AllClusterScopedRules=false for empty or mixed scopes")
	}

	if !HeartbeatScopeAllows(nil, "pods/eviction") || !HeartbeatScopeAllows(&all, "nodes/status") {
		t.Fatal("nil/AllScopes must allow all heartbeat resources")
	}
	if HeartbeatScopeAllows(&cluster, "leases") || !HeartbeatScopeAllows(&cluster, "nodes/status") {
		t.Fatal("ClusterScope check wrong")
	}
	if HeartbeatScopeAllows(&namespaced, "nodes/status") || !HeartbeatScopeAllows(&namespaced, "pods/status") {
		t.Fatal("NamespacedScope check wrong")
	}

	cases := []struct {
		name string
		rule admissionv1.RuleWithOperations
		want []string
	}{
		{
			name: "crd webhook wildcard resources must not hit core/coordination heartbeat",
			rule: admissionv1.RuleWithOperations{
				Rule: admissionv1.Rule{APIGroups: []string{"cert-manager.io"}, Resources: []string{"*", "*/*"}},
			},
			want: nil,
		},
		{
			name: "cluster-scoped wildcard with coordination group only cannot hit nodes/status",
			rule: admissionv1.RuleWithOperations{
				Rule: admissionv1.Rule{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"*"}, Scope: &cluster},
			},
			want: nil,
		},
		{
			name: "namespaced wildcard with coordination group hits leases path",
			rule: admissionv1.RuleWithOperations{
				Rule: admissionv1.Rule{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"*"}, Scope: &namespaced},
			},
			want: []string{"*"},
		},
		{
			name: "core group wildcard hits",
			rule: admissionv1.RuleWithOperations{
				Rule: admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"*/*", "leases", "nodes/status"}},
			},
			want: []string{"*/*", "nodes/status"},
		},
		{
			name: "coordination group leases hits",
			rule: admissionv1.RuleWithOperations{
				Rule: admissionv1.Rule{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases", "pods/status"}},
			},
			want: []string{"leases"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := HeartbeatRuleHits(tc.rule)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("HeartbeatRuleHits = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCriticalNSMatcherFilteringAndMerge(t *testing.T) {
	if _, ok := MatchedCriticalNamespaces(nil); ok {
		t.Fatal("nil snapshot must return ok=false")
	}
	snap := &Snapshot{
		NS: &corev1.NamespaceList{Items: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", Labels: map[string]string{"env": "sys"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-app1", Labels: map[string]string{LabelK0smotronCP: "true"}}},
		}},
	}
	matcher, ok := CriticalNSMatcher(snap)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if !matcher(nil) {
		t.Fatal("nil selector must match critical namespaces")
	}
	if !matcher(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "k", Operator: "InvalidOp"}}}) {
		t.Fatal("malformed selector must fail-closed (match critical namespaces)")
	}

	k0sRules := []admissionv1.RuleWithOperations{{
		Rule: admissionv1.Rule{APIGroups: []string{"k0smotron.io", "infrastructure.cluster.x-k8s.io"}},
	}}
	if !IsK0smotronOrCAPICRDOnlyRules(k0sRules) {
		t.Fatal("expected k0smotron/CAPI CRD-only rules=true")
	}
	if IsK0smotronOrCAPICRDOnlyRules(nil) || IsK0smotronOrCAPICRDOnlyRules([]admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{""}}}}) {
		t.Fatal("expected non-k0smotron rules=false")
	}
	filtered := FilterCriticalNamespacesForRules(snap, snap.CriticalNamespaces(), k0sRules)
	if slices.Contains(filtered, "kmc-app1") || !slices.Contains(filtered, "kube-system") {
		t.Fatalf("FilterCriticalNamespacesForRules = %v", filtered)
	}
	matched, _ := MatchedCriticalNamespaces(snap)
	exposed := ExposedCriticalNamespacesForRules(matched, snap, snap.CriticalNamespaces(), k0sRules, nil)
	if slices.Contains(exposed, "kmc-app1") || !slices.Contains(exposed, "kube-system") {
		t.Fatalf("ExposedCriticalNamespacesForRules = %v", exposed)
	}

	// CNPG, cert-manager (+ acme.cert-manager.io), ESO, and *.medik8s.io CRD-only
	// rules must exempt kmc-* tenant namespaces while still enforcing all 7 base
	// CriticalSelfHealingNamespaces.
	safeSnap := &Snapshot{
		G: &Guard{ExtraCriticalSelfHealingNamespaces: ParseExtraCriticalNamespaces("kmc-cicd")},
		NS: &corev1.NamespaceList{Items: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-nonprod", Labels: map[string]string{LabelK0smotronCP: "true"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "kmc-production", Labels: map[string]string{LabelK0smotronCP: "true"}}},
		}},
	}
	baseOnlySel := &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      "kubernetes.io/metadata.name",
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   slices.Clone(CriticalSelfHealingNamespaces),
		}},
	}
	safeMatched, ok := MatchedCriticalNamespaces(safeSnap)
	if !ok {
		t.Fatal("expected safeMatched ok=true")
	}

	safeCRDGroupCases := []struct {
		name  string
		rules []admissionv1.RuleWithOperations
	}{
		{
			name:  "cnpg",
			rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"postgresql.cnpg.io"}, Resources: []string{"clusters", "poolers"}}}},
		},
		{
			name:  "cert-manager_and_acme",
			rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"cert-manager.io", "acme.cert-manager.io"}, Resources: []string{"certificates", "challenges"}}}},
		},
		{
			name:  "external-secrets",
			rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"external-secrets.io"}, Resources: []string{"externalsecrets", "secretstores"}}}},
		},
		{
			name: "medik8s_subdomains",
			rules: []admissionv1.RuleWithOperations{
				{Rule: admissionv1.Rule{APIGroups: []string{"self-node-remediation.medik8s.io"}, Resources: []string{"selfnoderemediationtemplates"}}},
				{Rule: admissionv1.Rule{APIGroups: []string{"fence-agents-remediation.medik8s.io"}, Resources: []string{"fenceagentsremediations"}}},
			},
		},
	}
	for _, tc := range safeCRDGroupCases {
		t.Run("kmc_exempt_"+tc.name, func(t *testing.T) {
			if !IsKMCTenantSafeCRDOnlyRules(tc.rules) {
				t.Fatalf("expected IsKMCTenantSafeCRDOnlyRules=true for %s", tc.name)
			}
			gotFiltered := FilterCriticalNamespacesForRules(safeSnap, safeSnap.CriticalNamespaces(), tc.rules)
			for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
				if slices.Contains(gotFiltered, kmc) {
					t.Fatalf("%s must not require %s exclusion: %v", tc.name, kmc, gotFiltered)
				}
			}
			for _, base := range CriticalSelfHealingNamespaces {
				if !slices.Contains(gotFiltered, base) {
					t.Fatalf("%s missing base namespace %q in filtered=%v", tc.name, base, gotFiltered)
				}
			}
			if gotExp := ExposedCriticalNamespacesForRules(safeMatched, safeSnap, safeSnap.CriticalNamespaces(), tc.rules, baseOnlySel); len(gotExp) != 0 {
				t.Fatalf("%s with base exclusions still exposed: %v", tc.name, gotExp)
			}
			// Missing a base namespace must still expose all 7 base namespaces (and never kmc-*).
			if gotNilExp := ExposedCriticalNamespacesForRules(safeMatched, safeSnap, safeSnap.CriticalNamespaces(), tc.rules, nil); len(gotNilExp) != len(CriticalSelfHealingNamespaces) {
				t.Fatalf("%s nil selector exposed=%v, want %v", tc.name, gotNilExp, CriticalSelfHealingNamespaces)
			}
		})
	}

	mustExcludeKMCCases := []struct {
		name  string
		rules []admissionv1.RuleWithOperations
	}{
		{name: "core", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}}}}},
		{name: "apps", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"apps"}, Resources: []string{"deployments"}}}}},
		{name: "batch", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"batch"}, Resources: []string{"jobs"}}}}},
		{name: "wildcard", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"*"}, Resources: []string{"*"}}}}},
		{name: "mixed_cnpg_and_core", rules: []admissionv1.RuleWithOperations{
			{Rule: admissionv1.Rule{APIGroups: []string{"postgresql.cnpg.io"}, Resources: []string{"clusters"}}},
			{Rule: admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}}},
		}},
		{name: "bare_medik8s_dot", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{".medik8s.io"}, Resources: []string{"*"}}}}},
		{name: "bare_medik8s_root", rules: []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"medik8s.io"}, Resources: []string{"*"}}}}},
		{name: "empty_rules", rules: nil},
	}
	for _, tc := range mustExcludeKMCCases {
		t.Run("kmc_required_"+tc.name, func(t *testing.T) {
			if IsKMCTenantSafeCRDOnlyRules(tc.rules) {
				t.Fatalf("expected IsKMCTenantSafeCRDOnlyRules=false for %s", tc.name)
			}
			gotFiltered := FilterCriticalNamespacesForRules(safeSnap, safeSnap.CriticalNamespaces(), tc.rules)
			for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
				if !slices.Contains(gotFiltered, kmc) {
					t.Fatalf("%s must still require %s exclusion: %v", tc.name, kmc, gotFiltered)
				}
			}
			gotExp := ExposedCriticalNamespacesForRules(safeMatched, safeSnap, safeSnap.CriticalNamespaces(), tc.rules, baseOnlySel)
			for _, kmc := range []string{"kmc-nonprod", "kmc-production", "kmc-cicd"} {
				if !slices.Contains(gotExp, kmc) {
					t.Fatalf("%s with base-only selector must flag missing %s, got %v", tc.name, kmc, gotExp)
				}
			}
		})
	}

	merged := MergeCriticalNSExclusion(&metav1.LabelSelector{
		MatchLabels: map[string]string{"team": "a"},
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      "kubernetes.io/metadata.name",
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   []string{"custom-keep"},
		}},
	}, "extra-1")
	if ml, ok := merged["matchLabels"].(map[string]string); !ok || ml["team"] != "a" {
		t.Fatalf("matchLabels not preserved: %+v", merged)
	}
	exprs, ok := merged["matchExpressions"].([]map[string]any)
	if !ok || len(exprs) != 1 {
		t.Fatalf("unexpected matchExpressions: %+v", merged)
	}
	vals := exprs[0]["values"].([]string)
	if !slices.Contains(vals, "custom-keep") || !slices.Contains(vals, "extra-1") {
		t.Fatalf("merged values missing expected entries: %v", vals)
	}

	fresh := MergeCriticalNSExclusion(nil)
	if exprs, ok := fresh["matchExpressions"].([]map[string]any); !ok || len(exprs) != 1 {
		t.Fatalf("fresh MergeCriticalNSExclusion = %+v", fresh)
	}
}
