// argo_rollouts_guard.go — health check "argo-rollouts-guard":
// audits argoproj.io/v1alpha1 Rollouts (clean no-op when CRD is absent) stuck
// Degraded or Aborting >=30m, or Paused indefinitely >=24h, AND detects
// orphaned Gateway API HTTPRoute canary backend weights (weight > 0 targeting
// a canary Service with 0 Ready endpoints whose owning Rollout is gone while
// a sibling stable Service has Ready endpoints).
//
// Emits node_automation_argo_rollout_unhealthy{namespace,kind,name,reason} and
// cooldown-deduped Warning Events (ArgoRolloutUnhealthy / OrphanedCanaryHTTPRoute).
//
// Opt-in heal (NODE_AUTOMATION_ARGO_ROLLOUTS_HEAL_ENABLED=true): resets
// orphaned canary HTTPRoute rule weights to stable 100/0 via heal.PatchObject +
// FluxPatchGate (maintenance+dry-run gated).
//
// SYMBOL HYGIENE: every package-private symbol uses the argoRoll* prefix.
package gitops

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameArgoRolloutsGuard is the registry check name for argo-rollouts-guard.
	CheckNameArgoRolloutsGuard = "argo-rollouts-guard"

	argoRollDegradedMinAge   = 30 * time.Minute
	argoRollPausedMinAge     = 24 * time.Hour
	argoRollEventCooldown    = 30 * time.Minute
	argoRollHealCooldown     = 30 * time.Minute
	argoRollEventRollout     = "ArgoRolloutUnhealthy"
	argoRollEventOrphanRoute = "OrphanedCanaryHTTPRoute"

	argoRollReasonDegraded       = "degraded"
	argoRollReasonAborting       = "aborting"
	argoRollReasonPausedStale    = "paused_stale"
	argoRollReasonOrphanCanaryWT = "orphaned_canary_weight"
)

var argoRollUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_argo_rollout_unhealthy",
	Help: "1 while an Argo Rollout is Degraded/Aborting >=30m or Paused >=24h, or an HTTPRoute holds weight>0 on an orphaned 0-endpoint canary Service.",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(argoRollUnhealthyGauge)
}

type argoRollGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewArgoRolloutsGuard constructs the argo-rollouts-guard check, resolving
// NODE_AUTOMATION_ARGO_ROLLOUTS_HEAL_ENABLED once at construction.
func NewArgoRolloutsGuard(d *probefw.Deps) probefw.Check {
	return &argoRollGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_ARGO_ROLLOUTS_HEAL_ENABLED", false),
	}
}

type argoRollOrphanRouteCandidate struct {
	route      *unstructured.Unstructured
	newRules   []any
	canarySvcs []string
}

func (c *argoRollGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, argoRollEventCooldown)

	var rep probefw.SweepReport
	if c.Dyn == nil {
		return probefw.Result{Infra: fmt.Errorf("no dynamic client — %s unverifiable", CheckNameArgoRolloutsGuard)}
	}

	liveFirstSeen := map[string]bool{}
	preserveAllFirstSeen := false
	preserveRouteFirstSeen := false
	rolloutByKey, claimedCanarySvcs, ok, rolloutsForbidden := c.scanRollouts(ctx, log, now, &rep, liveFirstSeen)
	if rolloutsForbidden {
		preserveAllFirstSeen = true
	}
	if ok {
		candidates, routeForbidden := c.scanOrphanHTTPRoutes(ctx, log, now, &rep, rolloutByKey, claimedCanarySvcs)
		if routeForbidden {
			preserveRouteFirstSeen = true
		}
		if c.healEnabled && len(candidates) > 0 {
			c.healOrphanHTTPRoutes(ctx, log, now, candidates)
		}
	}

	if !preserveAllFirstSeen {
		c.firstSeen.Prune(func(k string) bool {
			if liveFirstSeen[k] {
				return true
			}
			return preserveRouteFirstSeen && strings.HasPrefix(k, "httproute/")
		})
	}

	return rep.Result(&c.emitted, argoRollUnhealthyGauge.DeleteLabelValues,
		"argo rollouts unhealthy: ", ", ")
}

func (c *argoRollGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				items = nil
				err = apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
				return
			}
			panic(r)
		}
	}()
	return c.AllUnstructured(ctx, gvr)
}

func (c *argoRollGuardCheck) scanRollouts(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (map[string]*unstructured.Unstructured, map[string]bool, bool, bool) {
	rollouts, err := c.safeAllUnstructured(ctx, kube.GVRArgoRollout)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, nil, false, false
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "rollout list forbidden (403)")
			return nil, nil, false, true
		}
		rep.CarryLedger(&c.emitted, "rollout list error")
		rep.InfraErr(fmt.Errorf("list argo rollouts: %w", err))
		return nil, nil, false, true
	}

	byKey := make(map[string]*unstructured.Unstructured, len(rollouts))
	claimedCanarySvcs := map[string]bool{}

	for i := range rollouts {
		r := &rollouts[i]
		ns, name := r.GetNamespace(), r.GetName()
		byKey[ns+"/"+name] = r
		if cs, _ := kube.NestedString(r.Object, "spec", "strategy", "canary", "canaryService"); cs != "" {
			claimedCanarySvcs[ns+"/"+cs] = true
		}

		if r.GetDeletionTimestamp() != nil {
			continue
		}

		phase, _ := kube.NestedString(r.Object, "status", "phase")
		aborted, _, _ := unstructured.NestedBool(r.Object, "status", "abort")
		paused, _, _ := unstructured.NestedBool(r.Object, "spec", "paused")

		switch {
		case strings.EqualFold(phase, "Degraded") || aborted || strings.EqualFold(phase, "Aborting"):
			reason := argoRollReasonDegraded
			if aborted || strings.EqualFold(phase, "Aborting") {
				reason = argoRollReasonAborting
			}
			since := argoRollConditionSince(r, "Progressing", "Degraded", "Paused")
			fsKey := "rollout/" + reason + "/" + ns + "/" + name
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, argoRollDegradedMinAge, liveFirstSeen, log) {
				rep.Emit(argoRollUnhealthyGauge, "Rollout/"+ns+"/"+name+"/"+reason,
					[]string{ns, "Rollout", name, reason},
					fmt.Sprintf("Rollout %s/%s %s >=%s", ns, name, reason, argoRollDegradedMinAge))
				c.emitWarning(ctx, log, now, argoRollEventRollout, kube.GVRArgoRollout.GroupVersion().String(), "Rollout", ns, name, r.GetUID(),
					fmt.Sprintf("Argo Rollout %s/%s stuck in %s >=%s", ns, name, reason, argoRollDegradedMinAge))
			}

		case strings.EqualFold(phase, "Paused") || paused:
			since := argoRollPausedSince(r)
			fsKey := "rollout/" + argoRollReasonPausedStale + "/" + ns + "/" + name
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, argoRollPausedMinAge, liveFirstSeen, log) {
				rep.Emit(argoRollUnhealthyGauge, "Rollout/"+ns+"/"+name+"/"+argoRollReasonPausedStale,
					[]string{ns, "Rollout", name, argoRollReasonPausedStale},
					fmt.Sprintf("Rollout %s/%s Paused >=%s", ns, name, argoRollPausedMinAge))
				c.emitWarning(ctx, log, now, argoRollEventRollout, kube.GVRArgoRollout.GroupVersion().String(), "Rollout", ns, name, r.GetUID(),
					fmt.Sprintf("Argo Rollout %s/%s paused >=%s", ns, name, argoRollPausedMinAge))
			}
		}
	}

	return byKey, claimedCanarySvcs, true, false
}

func argoRollConditionSince(r *unstructured.Unstructured, typesWanted ...string) time.Time {
	conds := kube.Conditions(r.Object, "status", "conditions")
	for _, want := range typesWanted {
		for _, c := range conds {
			if c.Type == want && !c.LastTransitionTime.IsZero() {
				return c.LastTransitionTime
			}
		}
	}
	return time.Time{}
}

func argoRollPausedSince(r *unstructured.Unstructured) time.Time {
	raw, found, _ := unstructured.NestedSlice(r.Object, "status", "pauseConditions")
	if found {
		for _, item := range raw {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := m["startTime"].(string); ok && s != "" {
				if t, err := time.Parse(time.RFC3339, s); err == nil {
					return t
				}
			}
		}
	}
	return argoRollConditionSince(r, "Paused", "Progressing")
}

func (c *argoRollGuardCheck) scanOrphanHTTPRoutes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	rolloutByKey map[string]*unstructured.Unstructured,
	claimedCanarySvcs map[string]bool,
) ([]argoRollOrphanRouteCandidate, bool) {
	routes, err := c.safeAllUnstructured(ctx, kube.GVRHTTPRoute)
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

		rawRules, found, _ := unstructured.NestedSlice(rt.Object, "spec", "rules")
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
		c.emitWarning(ctx, log, now, argoRollEventOrphanRoute, kube.GVRHTTPRoute.GroupVersion().String(), "HTTPRoute", ns, name, rt.GetUID(),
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
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, argoRollHealCooldown, now)
		if unverifiable {
			metrics.IncError(c.Name)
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
			metrics.IncError(c.Name)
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
			_, err := c.Dyn.Resource(kube.GVRHTTPRoute).Namespace(ns).Patch(
				pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) && !apierrors.IsForbidden(perr) {
				metrics.IncError(c.Name)
			}
			log.Error(perr, "reset orphaned canary HTTPRoute weights failed", "httproute", ns+"/"+name)
			continue
		}
		if executed {
			c.Heals.Stamp(healKey, now)
			c.InvalidateUnstructuredGVR(ctx, kube.GVRHTTPRoute)
			log.Info("ACTION: reset orphaned canary HTTPRoute weights to 100/0",
				"httproute", ns+"/"+name, "canaryServices", cand.canarySvcs)
		}
	}
}

func (c *argoRollGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	reason, apiVersion, kind, ns, name string,
	uid types.UID,
	note string,
) {
	cdKey := "argoroll." + kind + "." + ns + "." + name + "." + reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, argoRollEventCooldown, now, kube.WarningEvent{
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:            reason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}
