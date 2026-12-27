// cel_criticalns.go — critical self-healing namespace & heartbeat
// exposure audit and safe NotIn exclusion auto-patch for CEL policies.
package celpolicy

import (
	"context"
	json "encoding/json/v2"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// criticalPolicyAllowlist holds "<kind>/<policyName>" entries exempted
// from critical-NS auto-patching.
var criticalPolicyAllowlist = map[string]bool{}

func (s *Sweeper) sweepCriticalNS(ctx context.Context, snap *guardstate.Snapshot, censuses []*kindCensus) {
	matchedCritNS, ok := guardstate.MatchedCriticalNamespaces(snap)
	if !ok {
		// Namespace census unavailable — preserve existing critNSEmitted
		// gauges without pruning rather than dropping live series.
		return
	}

	s.critNSEmitted.Begin()
	log := logf.FromContext(ctx)
	g := snap.G
	now := g.Now.Now()
	auditOnly := auditOnlyForContext(ctx)
	enforce := CriticalNSEnforceEnabled() && !auditOnly
	critNS := snap.CriticalNamespaces()

	for _, c := range censuses {
		if c.absent {
			continue
		}
		if c.skipped {
			s.carryCritNSKind(c.kind)
			continue
		}
		for i := range c.policies {
			p := &c.policies[i]
			if !guardstate.FailClosed(p.FailurePolicy) || p.MatchConstraints == nil {
				continue
			}
			rules := toRuleWithOps(p.MatchConstraints.ResourceRules)
			hbHits := policyHeartbeatHits(rules)
			if len(hbHits) > 0 {
				log.V(1).Info("fail-closed CEL policy rules match heartbeat resource",
					"kind", p.Kind, "policy", p.Name, "resources", hbHits)
			}
			if guardstate.AllClusterScopedRules(rules) {
				continue
			}
			reqCritNS := guardstate.FilterCriticalNamespacesForRules(snap, critNS, rules)
			exposed := exposedCriticalNamespaces(p, c.bindings[p.Name], matchedCritNS, reqCritNS)
			if len(exposed) == 0 {
				continue
			}

			emitExposed := func() {
				for _, ns := range exposed {
					s.critNSEmitted.Set(metrics.CELPolicyCriticalNSExposed, 1,
						p.Kind+"/"+p.Name+"/"+ns, p.Kind, p.Name, ns)
				}
				if auditOnly {
					s.auditViolationEmitted.Set(metrics.CELPolicyAuditViolation, 1,
						p.key()+"/critical_ns_exposed", p.Kind, p.Name, "critical_ns_exposed")
				}
			}

			if !enforce || criticalPolicyAllowlist[p.key()] || isFluxManagedPolicy(p.Object) {
				emitExposed()
				continue
			}

			gateKey := "cel_criticalns/" + p.key()
			proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Verdict: g.Verdict, CS: g.CS, Dyn: g.Dyn, Heals: &s.heals, Key: gateKey, Now: now})
			if unverifiable {
				metrics.IncError(g.Queue)
			}
			if !proceed {
				emitExposed()
				continue
			}
			payload, err := json.Marshal(map[string]any{
				"spec": map[string]any{
					"matchConstraints": map[string]any{
						"namespaceSelector": guardstate.MergeCriticalNSExclusion(p.MatchConstraints.NamespaceSelector, reqCritNS...),
					},
				},
			})
			if err != nil {
				heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "patch-cel-critical-ns", now)
				metrics.IncError(g.Queue)
				log.Error(err, "marshal CEL critical-NS exclusion patch", "kind", p.Kind, "policy", p.Name)
				emitExposed()
				continue
			}

			log.Info("PATCH: injecting critical-ns NotIn exclusion into fail-closed CEL policy",
				"kind", p.Kind, "policy", p.Name, "namespaces", exposed)
			var patched *policyView
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            g.CS,
				Obj:           p.Object,
				Action:        "patch-cel-critical-ns",
				Now:           now,
				BudgetGranted: true,
				FluxKind:      p.Kind,
				FluxKey:       gateKey,
			}, func(ctx context.Context) error {
				var perr error
				patched, perr = p.patchFn(ctx, payload)
				return perr
			})
			if err != nil {
				switch {
				case apierrors.IsForbidden(err):
					log.V(1).Info("WARN: CEL critical-NS exclusion patch forbidden (403) — skipping",
						"kind", p.Kind, "policy", p.Name, "error", err)
					emitExposed()
				case kube.IsCRDAbsent(err):
					log.V(1).Info("WARN: CEL critical-NS exclusion patch target not found (404) — skipping",
						"kind", p.Kind, "policy", p.Name, "error", err)
					// Omit emitExposed so critNSEmitted prunes any stale series for the vanished policy.
				default:
					metrics.IncError(g.Queue)
					log.Error(err, "CEL critical-NS exclusion patch failed", "kind", p.Kind, "policy", p.Name)
					emitExposed()
				}
				continue
			}
			if !executed {
				emitExposed()
				continue
			}
			p.applyPatched(patched)
			metrics.CELPolicyActionsTotal.WithLabelValues(p.Kind, "criticalns_patch").Inc()
		}
	}

	s.critNSEmitted.Prune(metrics.CELPolicyCriticalNSExposed.DeleteLabelValues)
}

func (s *Sweeper) carryCritNSKind(kind string) {
	for k, lv := range s.critNSEmitted.Last() {
		if len(lv) >= 1 && lv[0] == kind {
			s.critNSEmitted.Emit(k, lv...)
		}
	}
}

func toRuleWithOps(in []admissionv1.NamedRuleWithOperations) []admissionv1.RuleWithOperations {
	if len(in) == 0 {
		return nil
	}
	out := make([]admissionv1.RuleWithOperations, len(in))
	for i := range in {
		out[i] = in[i].RuleWithOperations
	}
	return out
}

func policyHeartbeatHits(rules []admissionv1.RuleWithOperations) []string {
	var hits []string
	seen := map[string]bool{}
	for _, r := range rules {
		for _, res := range guardstate.HeartbeatRuleHits(r) {
			if !seen[res] {
				seen[res] = true
				hits = append(hits, res)
			}
		}
	}
	return hits
}

func exposedCriticalNamespaces(p *policyView, bindings []bindingView,
	matched func(*metav1.LabelSelector) []string, critNS []string) []string {

	allowed := make(map[string]bool, len(critNS))
	for _, ns := range critNS {
		allowed[ns] = true
	}
	var polMatched []string
	for _, ns := range matched(p.MatchConstraints.NamespaceSelector) {
		if allowed[ns] {
			polMatched = append(polMatched, ns)
		}
	}
	if len(polMatched) == 0 {
		return nil
	}
	if len(bindings) == 0 {
		return polMatched
	}
	polSet := make(map[string]bool, len(polMatched))
	for _, ns := range polMatched {
		polSet[ns] = true
	}
	union := map[string]bool{}
	for _, b := range bindings {
		var bMatched []string
		if b.MatchResources == nil || b.MatchResources.NamespaceSelector == nil {
			bMatched = critNS
		} else {
			bMatched = matched(b.MatchResources.NamespaceSelector)
		}
		for _, ns := range bMatched {
			if polSet[ns] {
				union[ns] = true
			}
		}
	}
	var out []string
	for _, ns := range critNS {
		if union[ns] && !slices.Contains(out, ns) {
			out = append(out, ns)
		}
	}
	return out
}

// isFluxManagedPolicy reports whether obj is owned by Flux/Helm
// (kustomize-controller / helm-controller in managedFields, or
// helm.toolkit.fluxcd.io/* / kustomize.toolkit.fluxcd.io/* labels).
// Flux-managed policies are audited via CELPolicyCriticalNSExposed rather
// than mutated in-cluster, preventing HelmRelease drift ping-pong and
// GitOpsAutoHealConflict loops.
func isFluxManagedPolicy(obj metav1.Object) bool {
	if obj == nil {
		return false
	}
	if heal.FluxManagerOf(obj) != "" {
		return true
	}
	for k := range obj.GetLabels() {
		if strings.HasPrefix(k, "helm.toolkit.fluxcd.io/") ||
			strings.HasPrefix(k, "kustomize.toolkit.fluxcd.io/") {
			return true
		}
	}
	return false
}
