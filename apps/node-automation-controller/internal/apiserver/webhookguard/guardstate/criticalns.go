// criticalns.go — shared critical-namespace and heartbeat-resource
// matching and exclusion-patch helpers used by both criticalns (MWC/VWC)
// and celpolicy (ValidatingAdmissionPolicy/MutatingAdmissionPolicy).
package guardstate

import (
	"maps"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// LabelK0smotronCP marks hosted control plane namespaces on k0smotron
// management clusters (`k0smotron`, `capi-system`, `kmc-*`).
const LabelK0smotronCP = "platform.passiontech.dev/k0smotron-cp"

// CriticalSelfHealingNamespaces are the namespaces that run CNI,
// DNS, the kubelet heartbeat, the OLM operator stack, and the node
// self-healing stack itself — a fail-closed admission webhook or CEL
// policy that matches any of them can deadlock recovery when its own
// backend or parameter resource dies.
var CriticalSelfHealingNamespaces = []string{
	"kube-system", "kube-node-lease", "node-ops", "medik8s", "operators",
	"k0smotron", "capi-system",
}

// ParseExtraCriticalNamespaces parses a comma-separated list of
// extra critical namespaces (e.g. from CRITICAL_SELF_HEALING_NAMESPACES_EXTRA),
// trimming whitespace, discarding invalid DNS-1123 labels with a warning, and
// dropping empty or duplicate entries already in CriticalSelfHealingNamespaces.
func ParseExtraCriticalNamespaces(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]bool, len(CriticalSelfHealingNamespaces))
	for _, ns := range CriticalSelfHealingNamespaces {
		seen[ns] = true
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		ns := strings.TrimSpace(part)
		if ns == "" {
			continue
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			envx.Warnf("ignoring invalid extra critical namespace",
				"key", "CRITICAL_SELF_HEALING_NAMESPACES_EXTRA",
				"value", ns,
				"errors", strings.Join(errs, "; "))
			continue
		}
		if seen[ns] {
			continue
		}
		seen[ns] = true
		out = append(out, ns)
	}
	return out
}

// EffectiveCriticalNamespaces merges CriticalSelfHealingNamespaces with any
// extra namespaces, preserving order and deduplicating.
func EffectiveCriticalNamespaces(extra ...string) []string {
	out := slices.Clone(CriticalSelfHealingNamespaces)
	if len(extra) == 0 {
		return out
	}
	seen := make(map[string]bool, len(out)+len(extra))
	for _, ns := range out {
		seen[ns] = true
	}
	for _, ns := range extra {
		ns = strings.TrimSpace(ns)
		if ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true
		out = append(out, ns)
	}
	return out
}

// CriticalNamespaces returns the merged base + Guard.ExtraCriticalSelfHealingNamespaces
// list plus any active namespaces carrying platform.passiontech.dev/k0smotron-cp=true.
func (s *Snapshot) CriticalNamespaces() []string {
	var extra []string
	if s != nil && s.G != nil {
		extra = append(extra, s.G.ExtraCriticalSelfHealingNamespaces...)
	}
	if s != nil && s.NS != nil {
		var discovered []string
		for i := range s.NS.Items {
			ns := &s.NS.Items[i]
			if ns.DeletionTimestamp != nil || ns.Labels[LabelK0smotronCP] != "true" {
				continue
			}
			discovered = append(discovered, ns.Name)
		}
		slices.Sort(discovered)
		extra = append(extra, discovered...)
	}
	if len(extra) == 0 {
		return slices.Clone(CriticalSelfHealingNamespaces)
	}
	return EffectiveCriticalNamespaces(extra...)
}

// WebhookHeartbeatResources is the rule-resource set on the node/pod
// lifecycle heartbeat path. A fail-closed webhook or CEL policy
// intercepting any of these turns its own outage into cluster-wide
// wedging.
var WebhookHeartbeatResources = map[string]bool{
	"nodes/status":  true,
	"pods/status":   true,
	"pods/eviction": true,
	"leases":        true,
	"pods/*":        true,
	"nodes/*":       true,
	"*":             true,
	"*/*":           true,
}

// HeartbeatClusterScopedResources are the heartbeat hits a
// namespaceSelector can never exclude: nodes/status is cluster-scoped,
// pods/eviction wedges every drain in every namespace, and wildcards
// cover both by definition.
var HeartbeatClusterScopedResources = map[string]bool{
	"nodes/status":  true,
	"pods/eviction": true,
	"pods/*":        true,
	"nodes/*":       true,
	"*":             true,
	"*/*":           true,
}

// HeartbeatNamespacedResources are the heartbeat literals whose
// underlying resources are namespaced — a Cluster-scoped rule can never
// intercept them.
var HeartbeatNamespacedResources = map[string]bool{
	"pods/status":   true,
	"pods/eviction": true,
	"leases":        true,
	"pods/*":        true,
}

// HeartbeatClusterResources are the cluster-scoped heartbeat literals
// — a Namespaced-scoped rule can never intercept them.
var HeartbeatClusterResources = map[string]bool{
	"nodes/status": true,
	"nodes/*":      true,
}

// RuleGroupMatches reports whether an admission rule's APIGroups
// includes want (either literally or via the "*" wildcard).
func RuleGroupMatches(groups []string, want string) bool {
	return slices.Contains(groups, want) || slices.Contains(groups, "*")
}

// HeartbeatScopeAllows reports whether a rule carrying the given
// Scope can actually intercept the heartbeat literal res.
func HeartbeatScopeAllows(scope *admissionv1.ScopeType, res string) bool {
	if scope == nil || *scope == admissionv1.AllScopes {
		return true
	}
	switch *scope {
	case admissionv1.ClusterScope:
		return !HeartbeatNamespacedResources[res]
	case admissionv1.NamespacedScope:
		return !HeartbeatClusterResources[res]
	}
	return true
}

// AllClusterScopedRules reports whether every admission rule is
// cluster-scoped — such a policy/webhook's namespaceSelector is never
// consulted, so a missing critical-namespace exclusion is not a
// finding and patching the selector would be a no-op.
func AllClusterScopedRules(rules []admissionv1.RuleWithOperations) bool {
	if len(rules) == 0 {
		return false
	}
	for _, r := range rules {
		if r.Scope == nil || *r.Scope != admissionv1.ClusterScope {
			return false
		}
	}
	return true
}

// HeartbeatRuleHits returns the rule's resource literals that land on
// the heartbeat path, checked group-aware and scope-aware.
func HeartbeatRuleHits(rule admissionv1.RuleWithOperations) []string {
	var hits []string
	for _, res := range rule.Resources {
		if !WebhookHeartbeatResources[res] {
			continue
		}
		if !HeartbeatScopeAllows(rule.Scope, res) {
			continue
		}
		switch {
		case res == "leases":
			if !RuleGroupMatches(rule.APIGroups, "coordination.k8s.io") {
				continue
			}
		case res == "*" || res == "*/*":
			if rule.Scope != nil && *rule.Scope == admissionv1.ClusterScope {
				if !RuleGroupMatches(rule.APIGroups, "") {
					continue
				}
			} else if !RuleGroupMatches(rule.APIGroups, "") && !RuleGroupMatches(rule.APIGroups, "coordination.k8s.io") {
				continue
			}
		default:
			if !RuleGroupMatches(rule.APIGroups, "") {
				continue
			}
		}
		hits = append(hits, res)
	}
	return hits
}

// MatchedCriticalNamespaces returns a function returning which of
// CriticalSelfHealingNamespaces match a given namespaceSelector (nil or
// malformed selectors match all critical namespaces). Returns ok=false
// when the namespace census failed or snap is nil.
func MatchedCriticalNamespaces(snap *Snapshot) (matched func(*metav1.LabelSelector) []string, ok bool) {
	if snap == nil || snap.NSErr != nil {
		return nil, false
	}
	critNamespaces := snap.CriticalNamespaces()
	critLabels := make(map[string]labels.Set, len(critNamespaces))
	for _, ns := range critNamespaces {
		lbls := labels.Set{"kubernetes.io/metadata.name": ns}
		if ns == "k0smotron" || ns == "capi-system" || strings.HasPrefix(ns, "kmc-") {
			lbls[LabelK0smotronCP] = "true"
		}
		critLabels[ns] = lbls
	}
	if snap.NS != nil {
		for i := range snap.NS.Items {
			ns := &snap.NS.Items[i]
			if _, exists := critLabels[ns.Name]; !exists {
				continue
			}
			merged := make(labels.Set, len(ns.Labels)+1)
			maps.Copy(merged, ns.Labels)
			merged["kubernetes.io/metadata.name"] = ns.Name
			critLabels[ns.Name] = merged
		}
	}
	return func(ls *metav1.LabelSelector) []string {
		if ls == nil {
			return slices.Clone(critNamespaces)
		}
		sel, err := metav1.LabelSelectorAsSelector(ls)
		if err != nil {
			return slices.Clone(critNamespaces)
		}
		var out []string
		for _, ns := range critNamespaces {
			if sel.Matches(critLabels[ns]) {
				out = append(out, ns)
			}
		}
		return out
	}, true
}

// CriticalNSMatcher builds the namespaceSelector predicate from the
// snapshot's namespace census: true when the selector still matches any
// of CriticalSelfHealingNamespaces.
func CriticalNSMatcher(snap *Snapshot) (matches func(*metav1.LabelSelector) bool, ok bool) {
	matched, ok := MatchedCriticalNamespaces(snap)
	if !ok {
		return nil, false
	}
	return func(ls *metav1.LabelSelector) bool {
		return len(matched(ls)) > 0
	}, true
}

func matchesDomainOrSubdomain(group, base string) bool {
	return group == base || (len(group) > len(base)+1 && strings.HasSuffix(group, "."+base))
}

func isK0smotronOrCAPIGroup(group string) bool {
	return matchesDomainOrSubdomain(group, "k0smotron.io") ||
		matchesDomainOrSubdomain(group, "cluster.x-k8s.io")
}

func isKMCTenantSafeCRDGroup(group string) bool {
	return isK0smotronOrCAPIGroup(group) ||
		matchesDomainOrSubdomain(group, "postgresql.cnpg.io") ||
		matchesDomainOrSubdomain(group, "cert-manager.io") ||
		matchesDomainOrSubdomain(group, "external-secrets.io") ||
		(len(group) > len(".medik8s.io") && strings.HasSuffix(group, ".medik8s.io"))
}

func allRulesMatchAPIGroup(rules []admissionv1.RuleWithOperations, match func(string) bool) bool {
	if len(rules) == 0 {
		return false
	}
	for _, r := range rules {
		if len(r.APIGroups) == 0 {
			return false
		}
		for _, g := range r.APIGroups {
			g = strings.ToLower(strings.TrimSpace(g))
			if !match(g) {
				return false
			}
		}
	}
	return true
}

// IsK0smotronOrCAPICRDOnlyRules reports whether every rule exclusively targets
// k0smotron / Cluster API CRDs (k0smotron.io, *.k0smotron.io, cluster.x-k8s.io,
// *.cluster.x-k8s.io) without core (""), apps, or wildcard ("*") groups.
// Those webhooks must remain active on kmc-* hosted control-plane namespaces
// where CAPI/k0smotron custom resources live, while still excluding base
// control-plane namespaces (kube-system, node-ops, medik8s, etc.).
func IsK0smotronOrCAPICRDOnlyRules(rules []admissionv1.RuleWithOperations) bool {
	return allRulesMatchAPIGroup(rules, isK0smotronOrCAPIGroup)
}

// IsKMCTenantSafeCRDOnlyRules reports whether every rule exclusively targets
// operator CRD groups whose resources legitimately live in kmc-* hosted
// control-plane namespaces (k0smotron.io, cluster.x-k8s.io,
// postgresql.cnpg.io, cert-manager.io / *.cert-manager.io,
// external-secrets.io, and *.medik8s.io) without core (""), apps, batch,
// or wildcard ("*") groups.
func IsKMCTenantSafeCRDOnlyRules(rules []admissionv1.RuleWithOperations) bool {
	return allRulesMatchAPIGroup(rules, isKMCTenantSafeCRDGroup)
}

func isK0smotronTenantNamespace(snap *Snapshot, ns string) bool {
	if slices.Contains(CriticalSelfHealingNamespaces, ns) {
		return false
	}
	if strings.HasPrefix(ns, "kmc-") {
		return true
	}
	if snap != nil && snap.NS != nil {
		for i := range snap.NS.Items {
			if snap.NS.Items[i].Name == ns && snap.NS.Items[i].Labels[LabelK0smotronCP] == "true" {
				return true
			}
		}
	}
	return false
}

// FilterCriticalNamespacesForRules narrows critNS for CRD-only operator
// webhooks (k0smotron/CAPI, CNPG, cert-manager, ESO, medik8s) so hosted
// control-plane tenant namespaces (kmc-* / non-system k0smotron-cp=true
// namespaces) are not required to be excluded, while strictly enforcing all 7
// base CriticalSelfHealingNamespaces.
func FilterCriticalNamespacesForRules(snap *Snapshot, critNS []string, rules []admissionv1.RuleWithOperations) []string {
	if !IsKMCTenantSafeCRDOnlyRules(rules) {
		return critNS
	}
	out := make([]string, 0, len(critNS))
	for _, ns := range critNS {
		if isK0smotronTenantNamespace(snap, ns) {
			continue
		}
		out = append(out, ns)
	}
	return out
}

// ExposedCriticalNamespacesForRules returns the subset of critNS required for
// rules that match ls.
func ExposedCriticalNamespacesForRules(
	matched func(*metav1.LabelSelector) []string,
	snap *Snapshot,
	critNS []string,
	rules []admissionv1.RuleWithOperations,
	ls *metav1.LabelSelector,
) []string {
	reqCritNS := FilterCriticalNamespacesForRules(snap, critNS, rules)
	if len(reqCritNS) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(reqCritNS))
	for _, ns := range reqCritNS {
		allowed[ns] = true
	}
	var out []string
	for _, ns := range matched(ls) {
		if allowed[ns] {
			out = append(out, ns)
		}
	}
	return out
}

// MergeCriticalNSExclusion builds a namespaceSelector map merging the
// kubernetes.io/metadata.name NotIn CriticalSelfHealingNamespaces (plus any
// extra configured namespaces) exclusion into sel while preserving existing
// MatchLabels and MatchExpressions.
func MergeCriticalNSExclusion(sel *metav1.LabelSelector, extra ...string) map[string]any {
	critNamespaces := EffectiveCriticalNamespaces(extra...)
	var cur metav1.LabelSelector
	if sel != nil {
		cur = *sel
	}
	const nameKey = "kubernetes.io/metadata.name"
	patch := map[string]any{}
	if len(cur.MatchLabels) > 0 {
		ml := make(map[string]string, len(cur.MatchLabels))
		maps.Copy(ml, cur.MatchLabels)
		patch["matchLabels"] = ml
	}
	exprs := make([]map[string]any, 0, len(cur.MatchExpressions)+1)
	merged := false
	for _, e := range cur.MatchExpressions {
		vals := slices.Clone(e.Values)
		if e.Key == nameKey && e.Operator == metav1.LabelSelectorOpNotIn {
			for _, ns := range critNamespaces {
				if !slices.Contains(vals, ns) {
					vals = append(vals, ns)
				}
			}
			merged = true
		}
		expr := map[string]any{
			"key": e.Key, "operator": string(e.Operator),
		}
		if len(vals) > 0 {
			expr["values"] = vals
		}
		exprs = append(exprs, expr)
	}
	if !merged {
		exprs = append(exprs, map[string]any{
			"key":      nameKey,
			"operator": string(metav1.LabelSelectorOpNotIn),
			"values":   slices.Clone(critNamespaces),
		})
	}
	patch["matchExpressions"] = exprs
	return patch
}
