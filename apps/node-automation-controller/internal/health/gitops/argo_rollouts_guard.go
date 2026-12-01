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
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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
