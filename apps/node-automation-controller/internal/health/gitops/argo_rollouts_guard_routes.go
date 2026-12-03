// argo_rollouts_guard_routes.go — orphaned canary HTTPRoute scanning and
// weight-reset healing split from argo_rollouts_guard.go.
package gitops

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *argoRollGuardCheck) scanOrphanHTTPRoutes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	rolloutByKey map[string]*unstructured.Unstructured,
	claimedCanarySvcs map[string]bool,
) ([]argoRollOrphanRouteCandidate, bool) {
	routes, err := c.SafeAllUnstructured(ctx, k8smeta.GVRHTTPRoute)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, false
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "httproute list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "HTTPRoute"
			})
			return nil, true
		}
		rep.CarryLedgerWhere(&c.emitted, "httproute list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "HTTPRoute"
		})
		rep.InfraErr(fmt.Errorf("list httproutes: %w", err))
		return nil, true
	}
	if len(routes) == 0 {
		return nil, false
	}

	slicesList, err := c.AllEndpointSlices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "endpointslice list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "HTTPRoute"
			})
			return nil, true
		}
		rep.CarryLedgerWhere(&c.emitted, "endpointslice list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "HTTPRoute"
		})
		rep.InfraErr(fmt.Errorf("list endpointslices: %w", err))
		return nil, true
	}
	readyEndpointsBySvc := argoRollCountReadyEndpoints(slicesList)

	var candidates []argoRollOrphanRouteCandidate
	for i := range routes {
		rt := &routes[i]
		if rt.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := rt.GetNamespace(), rt.GetName()
		hasProvenance, ownerRolloutMissing := argoRollRouteProvenance(rt, rolloutByKey)
		if !hasProvenance {
			continue
		}

		rawRules, found := k8smeta.NestedSlice(rt.Object, "spec", "rules")
		if !found || len(rawRules) == 0 {
			continue
		}

		var orphanCanaries []string
		newRules := make([]any, 0, len(rawRules))
		anyRuleChanged := false

		for _, rawRule := range rawRules {
			ruleMap, ok := rawRule.(map[string]any)
			if !ok {
				newRules = append(newRules, rawRule)
				continue
			}
			updatedRule, ruleOrphans, changed := argoRollInspectRule(ns, ruleMap, readyEndpointsBySvc, claimedCanarySvcs, hasProvenance, ownerRolloutMissing)
			if changed {
				anyRuleChanged = true
				orphanCanaries = append(orphanCanaries, ruleOrphans...)
			}
			newRules = append(newRules, updatedRule)
		}

		if !anyRuleChanged {
			continue
		}

		rep.Emit(argoRollUnhealthyGauge, "HTTPRoute/"+ns+"/"+name+"/"+argoRollReasonOrphanCanaryWT,
			[]string{ns, "HTTPRoute", name, argoRollReasonOrphanCanaryWT},
			fmt.Sprintf("HTTPRoute %s/%s routes weight>0 to orphaned 0-endpoint canary Service(s) [%s]", ns, name, strings.Join(orphanCanaries, ",")))
		c.emitWarning(ctx, log, now, argoRollEventOrphanRoute, k8smeta.GVRHTTPRoute.GroupVersion().String(), "HTTPRoute", ns, name, rt.GetUID(),
			fmt.Sprintf("HTTPRoute %s/%s retains non-zero canary weight on orphaned 0-endpoint Service(s): %s", ns, name, strings.Join(orphanCanaries, ", ")))
		candidates = append(candidates, argoRollOrphanRouteCandidate{
			route:      rt,
			newRules:   newRules,
			canarySvcs: orphanCanaries,
		})
	}
	return candidates, false
}

func argoRollCountReadyEndpoints(slicesList []discoveryv1.EndpointSlice) map[string]int {
	counts := map[string]int{}
	for i := range slicesList {
		es := &slicesList[i]
		svc := es.Labels[discoveryv1.LabelServiceName]
		if svc == "" {
			continue
		}
		key := es.Namespace + "/" + svc
		for _, ep := range es.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				counts[key] += len(ep.Addresses)
			}
		}
	}
	return counts
}

// argoRollRouteProvenance verifies Argo Rollouts provenance before an HTTPRoute
// is eligible for canary weight cleanup: either an OwnerReference to a missing
// Rollout (returning ownerRolloutMissing=true), or an Argo Rollouts label or
// annotation (without an active owning Rollout).
func argoRollRouteProvenance(rt *unstructured.Unstructured, rolloutByKey map[string]*unstructured.Unstructured) (hasProvenance, ownerRolloutMissing bool) {
	ns := rt.GetNamespace()
	for _, ref := range rt.GetOwnerReferences() {
		if ref.Kind == "Rollout" && (ref.APIVersion == "" || strings.HasPrefix(ref.APIVersion, "argoproj.io/")) {
			if rolloutByKey[ns+"/"+ref.Name] == nil {
				return true, true
			}
			return false, false
		}
	}
	for k, v := range rt.GetLabels() {
		if strings.Contains(k, "argo-rollouts") || strings.Contains(k, "rollouts.argoproj.io") ||
			(k == "app.kubernetes.io/managed-by" && v == "argo-rollouts") {
			return true, false
		}
	}
	for k := range rt.GetAnnotations() {
		if strings.Contains(k, "argo-rollouts") || strings.Contains(k, "rollouts.argoproj.io") {
			return true, false
		}
	}
	return false, false
}

func argoRollInspectRule(
	routeNS string,
	ruleMap map[string]any,
	readyEndpoints map[string]int,
	claimedCanarySvcs map[string]bool,
	hasProvenance bool,
	ownerRolloutMissing bool,
) (map[string]any, []string, bool) {
	if !hasProvenance {
		return ruleMap, nil, false
	}
	rawRefs, ok := ruleMap["backendRefs"].([]any)
	if !ok || len(rawRefs) < 2 {
		return ruleMap, nil, false
	}

	type refMeta struct {
		idx       int
		svcKey    string
		svcName   string
		weight    int64
		readyCnt  int
		isService bool
		isCanary  bool
	}

	metas := make([]refMeta, len(rawRefs))
	var healthyStableIdxs []int
	var healthyStableTotal int64
	hasOrphanCanary := false

	for i, rr := range rawRefs {
		rm, ok := rr.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := rm["kind"].(string)
		if kind != "" && kind != "Service" {
			continue
		}
		name, _ := rm["name"].(string)
		if name == "" {
			continue
		}
		ns := routeNS
		if rns, _ := rm["namespace"].(string); rns != "" {
			ns = rns
		}
		svcKey := ns + "/" + name
		wt := argoRollBackendWeight(rm)
		readyCnt := readyEndpoints[svcKey]
		isCanary := strings.HasSuffix(name, "-canary") || (ownerRolloutMissing && readyCnt == 0)

		metas[i] = refMeta{
			idx:       i,
			svcKey:    svcKey,
			svcName:   name,
			weight:    wt,
			readyCnt:  readyCnt,
			isService: true,
			isCanary:  isCanary,
		}
		if readyCnt > 0 && !isCanary {
			healthyStableIdxs = append(healthyStableIdxs, i)
			healthyStableTotal += wt
		}
		if isCanary && wt > 0 && readyCnt == 0 && !claimedCanarySvcs[svcKey] {
			hasOrphanCanary = true
		}
	}

	if len(healthyStableIdxs) == 0 || !hasOrphanCanary {
		return ruleMap, nil, false
	}

	// Rebalance weights across healthy stable Services only when needed:
	// - 1 healthy stable Service -> weight 100 (legacy 100/0 normalization)
	// - >=2 healthy stable Services with positive total -> preserve their weights
	// - >=2 healthy stable Services all at weight 0 -> split 100 evenly
	rebalancedStable := map[int]int64{}
	switch {
	case len(healthyStableIdxs) == 1:
		rebalancedStable[healthyStableIdxs[0]] = 100
	case healthyStableTotal == 0:
		n := int64(len(healthyStableIdxs))
		base, rem := int64(100)/n, int64(100)%n
		for pos, idx := range healthyStableIdxs {
			w := base
			if int64(pos) < rem {
				w++
			}
			rebalancedStable[idx] = w
		}
	}

	// Build updated rule resetting orphaned canary refs to weight 0 while
	// preserving/rebalancing weights across all healthy stable Services.
	newRefs := make([]any, len(rawRefs))
	var orphanNames []string
	for i, rr := range rawRefs {
		rm, ok := rr.(map[string]any)
		if !ok {
			newRefs[i] = rr
			continue
		}
		cloned := make(map[string]any, len(rm))
		for k, v := range rm {
			cloned[k] = v
		}
		m := metas[i]
		if m.isService && m.isCanary && m.weight > 0 && m.readyCnt == 0 && !claimedCanarySvcs[m.svcKey] {
			cloned["weight"] = int64(0)
			orphanNames = append(orphanNames, m.svcName)
		} else if w, set := rebalancedStable[i]; set {
			cloned["weight"] = w
		}
		newRefs[i] = cloned
	}

	clonedRule := make(map[string]any, len(ruleMap))
	for k, v := range ruleMap {
		clonedRule[k] = v
	}
	clonedRule["backendRefs"] = newRefs
	return clonedRule, orphanNames, true
}

func argoRollBackendWeight(rm map[string]any) int64 {
	switch w := rm["weight"].(type) {
	case int64:
		return w
	case int32:
		return int64(w)
	case int:
		return int64(w)
	case float64:
		return int64(w)
	default:
		return 1
	}
}

func (c *argoRollGuardCheck) healOrphanHTTPRoutes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []argoRollOrphanRouteCandidate,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameArgoRolloutsGuard)
	for _, cand := range candidates {
		rt := cand.route
		ns, name := rt.GetNamespace(), rt.GetName()
		healKey := probefw.SelfHealKey(CheckNameArgoRolloutsGuard, "httproute/"+ns+"/"+name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: argoRollHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		patchBytes, err := json.Marshal(map[string]any{
			"spec": map[string]any{
				"rules": cand.newRules,
			},
		})
		if err != nil {
			heal.RefundGrant(now)
			c.IncError(ctx)
			continue
		}

		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           rt,
			Action:        "reset-canary-httproute-weight",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "httproute",
			FluxKey:       ns + "/" + name,
		}, func(pctx context.Context) error {
			_, err := c.Dyn.Resource(k8smeta.GVRHTTPRoute).Namespace(ns).Patch(
				pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) && !apierrors.IsForbidden(perr) {
				c.IncError(ctx)
			}
			log.Error(perr, "reset orphaned canary HTTPRoute weights failed", "httproute", ns+"/"+name)
			continue
		}
		if executed {
			c.Heals.Stamp(healKey, now)
			c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRHTTPRoute)
			log.Info("ACTION: reset orphaned canary HTTPRoute weights to 100/0",
				"httproute", ns+"/"+name, "canaryServices", cand.canarySvcs)
		}
	}
}
