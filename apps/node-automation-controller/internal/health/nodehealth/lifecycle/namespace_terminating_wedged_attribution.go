// namespace_terminating_wedged_attribution.go — orphaned-operator finalizer
// attribution (P11) for namespace-terminating-wedged: cross-references stuck
// CR finalizers (from Namespace conditions and terminating CRs) against
// AllCRDs and running AllDeployments/AllStatefulSets to emit
// orphaned_operator=<group> diagnostics and escalation alerts.
package lifecycle

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

var genericFinalizerTokens = map[string]bool{
	"io": true, "com": true, "org": true, "net": true, "dev": true,
	"k8s": true, "kubernetes": true, "sigs": true, "app": true,
	"api": true, "apis": true, "operator": true, "controller": true,
	"finalizer": true, "finalizers": true, "cleanup": true,
	"toolkit": true, "system": true, "resources": true,
	"cluster": true, "clusters": true, "backup": true, "backups": true,
	"volume": true, "volumes": true, "service": true, "services": true,
	"policy": true, "policies": true, "manager": true, "managers": true,
	"certificate": true, "certificates": true, "cert": true, "certs": true,
	"secret": true, "secrets": true, "config": true, "configs": true,
	"database": true, "databases": true, "db": true,
	"node": true, "nodes": true, "pod": true, "pods": true,
	"network": true, "networks": true, "storage": true,
	"ingress": true, "route": true, "routes": true,
	"job": true, "jobs": true, "cronjob": true,
	"snapshot": true, "snapshots": true, "replication": true,
	"webhook": true, "webhooks": true, "cloud": true, "core": true,
	"data": true, "infra": true, "platform": true, "auth": true,
	"security": true, "monitor": true, "monitoring": true, "metrics": true,
	"alert": true, "alerts": true, "log": true, "logs": true,
	"group": true, "groups": true, "v1": true, "v2": true,
	"alpha": true, "beta": true,
}

func isCoreFinalizerDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	return d == "" || d == "kubernetes" || d == "kubernetes.io" ||
		strings.HasSuffix(d, ".kubernetes.io") || d == "k8s.io" || strings.HasSuffix(d, ".k8s.io")
}

func (p *namespaceTerminatingWedgedCheck) attributeOrphanedOperators(
	ctx context.Context,
	log logr.Logger,
	ns *corev1.Namespace,
	sweepDomains []string,
) []string {
	candidates := collectNamespaceStuckDomains(ns, sweepDomains)
	if len(candidates) == 0 {
		return nil
	}

	deps, depErr := p.deps.AllDeployments(ctx)
	stss, stsErr := p.deps.AllStatefulSets(ctx)
	if depErr != nil || stsErr != nil {
		return nil
	}
	crds, crdErr := p.deps.AllCRDs(ctx)

	orphanedSet := map[string]bool{}
	for _, cand := range candidates {
		group, matchedCRDs := matchCRDGroup(cand, crds, crdErr == nil)
		if group == "" {
			continue
		}
		if hasRunningOperatorForGroup(group, cand, matchedCRDs, deps, stss) {
			continue
		}
		orphanedSet[group] = true
	}
	if len(orphanedSet) == 0 {
		return nil
	}
	orphaned := slices.Sorted(maps.Keys(orphanedSet))
	joined := strings.Join(orphaned, ",")
	log.Info("WARN: terminating namespace blocked by orphaned operator finalizer",
		"namespace", ns.Name, "orphaned_operator", joined)
	heal.ResolvePolicy(ctx, p.deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameNamespaceWedged,
		Severity:          "warning",
		GuardrailReason:   "orphaned_operator_finalizer",
		TargetKind:        "Namespace",
		TargetName:        ns.Name,
		EvidenceSummary:   fmt.Sprintf("Namespace %s is stuck Terminating with orphaned_operator=%s (matching CRD/finalizer present without running Deployment/StatefulSet)", ns.Name, joined),
		ManualRunbookHint: fmt.Sprintf("Inspect remaining CRs in namespace %s for API group(s) [%s]; reinstall the controller or verify external cleanup before removing finalizers", ns.Name, joined),
	})
	return orphaned
}

func collectNamespaceStuckDomains(ns *corev1.Namespace, sweepDomains []string) []string {
	set := map[string]bool{}
	for _, d := range sweepDomains {
		if !isCoreFinalizerDomain(d) {
			set[d] = true
		}
	}
	if ns != nil {
		for _, f := range ns.Spec.Finalizers {
			if d, ok := finalizerDomain(string(f)); ok && !isCoreFinalizerDomain(d) {
				set[d] = true
			}
		}
		for _, c := range ns.Status.Conditions {
			if c.Status != corev1.ConditionTrue {
				continue
			}
			switch c.Type {
			case corev1.NamespaceFinalizersRemaining:
				for _, d := range parseFinalizerDomainsFromCondition(c.Message) {
					if !isCoreFinalizerDomain(d) {
						set[d] = true
					}
				}
			case corev1.NamespaceContentRemaining:
				for _, h := range parseNamespaceContentRemainingHints(c.Message) {
					if h.hasGroup && !isCoreFinalizerDomain(h.group) {
						set[h.group] = true
					}
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func parseFinalizerDomainsFromCondition(msg string) []string {
	idx := strings.Index(msg, ":")
	if idx < 0 {
		return nil
	}
	body := msg[idx+1:]
	var domains []string
	for _, part := range strings.Split(body, ",") {
		part = strings.TrimSpace(part)
		if inIdx := strings.Index(part, " in "); inIdx > 0 {
			fin := strings.TrimSpace(part[:inIdx])
			if d, ok := finalizerDomain(fin); ok {
				domains = append(domains, d)
			}
		}
	}
	return domains
}

func matchCRDGroup(cand string, crds []apiextensionsv1.CustomResourceDefinition, crdsKnown bool) (string, []apiextensionsv1.CustomResourceDefinition) {
	if !crdsKnown || len(crds) == 0 {
		return cand, nil
	}
	var matched []apiextensionsv1.CustomResourceDefinition
	group := ""
	for i := range crds {
		crd := &crds[i]
		g := crd.Spec.Group
		if g == "" {
			continue
		}
		if cand == g || strings.HasSuffix(cand, "."+g) || strings.HasSuffix(g, "."+cand) {
			if group == "" {
				group = g
			}
			matched = append(matched, *crd)
		}
	}
	if len(matched) > 0 {
		return group, matched
	}
	return cand, nil
}

func hasRunningOperatorForGroup(
	group, cand string,
	crds []apiextensionsv1.CustomResourceDefinition,
	deps []appsv1.Deployment,
	stss []appsv1.StatefulSet,
) bool {
	tokens := operatorMatchTokens(group, cand, crds)
	if len(tokens) == 0 {
		return true
	}
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil || !deploymentRunning(d) {
			continue
		}
		if workloadMatchesOperatorTokens(d.ObjectMeta, d.Spec.Template.Spec.Containers, tokens) {
			return true
		}
	}
	for i := range stss {
		s := &stss[i]
		if s.DeletionTimestamp != nil || !statefulSetRunning(s) {
			continue
		}
		if workloadMatchesOperatorTokens(s.ObjectMeta, s.Spec.Template.Spec.Containers, tokens) {
			return true
		}
	}
	return false
}

func deploymentRunning(d *appsv1.Deployment) bool {
	if d.Spec.Replicas != nil && *d.Spec.Replicas == 0 {
		return false
	}
	return d.Status.ReadyReplicas > 0 || d.Status.AvailableReplicas > 0
}

func statefulSetRunning(s *appsv1.StatefulSet) bool {
	if s.Spec.Replicas != nil && *s.Spec.Replicas == 0 {
		return false
	}
	return s.Status.ReadyReplicas > 0 || s.Status.AvailableReplicas > 0
}

func operatorMatchTokens(group, cand string, crds []apiextensionsv1.CustomResourceDefinition) []string {
	set := map[string]bool{}
	addRaw := func(raw string) {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return
		}
		if len(raw) >= 3 && !genericFinalizerTokens[raw] {
			set[raw] = true
		}
		for _, seg := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '.' || r == '-' || r == '_' || r == '/'
		}) {
			if len(seg) >= 3 && !genericFinalizerTokens[seg] {
				set[seg] = true
			}
		}
	}
	addRaw(group)
	addRaw(cand)
	for i := range crds {
		crd := &crds[i]
		if partOf := crd.Labels["app.kubernetes.io/part-of"]; partOf != "" {
			addRaw(partOf)
		}
		if rel := crd.Annotations["meta.helm.sh/release-name"]; rel != "" {
			addRaw(rel)
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func isTokenBoundaryChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func containsTokenBoundary(haystack, tok string) bool {
	if tok == "" || len(haystack) < len(tok) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(haystack[start:], tok)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(tok)
		leftOK := abs == 0 || !isTokenBoundaryChar(haystack[abs-1])
		rightOK := end == len(haystack) || !isTokenBoundaryChar(haystack[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func workloadMatchesOperatorTokens(meta metav1.ObjectMeta, containers []corev1.Container, tokens []string) bool {
	haystack := make([]string, 0, 8+len(containers))
	haystack = append(haystack, strings.ToLower(meta.Name), strings.ToLower(meta.Namespace))
	for _, k := range []string{"app.kubernetes.io/name", "app.kubernetes.io/instance", "app.kubernetes.io/part-of", "app", "k8s-app"} {
		if v := strings.ToLower(meta.Labels[k]); v != "" {
			haystack = append(haystack, v)
		}
	}
	for _, c := range containers {
		haystack = append(haystack, strings.ToLower(c.Image))
	}
	for _, tok := range tokens {
		for _, h := range haystack {
			if containsTokenBoundary(h, tok) {
				return true
			}
		}
	}
	return false
}
