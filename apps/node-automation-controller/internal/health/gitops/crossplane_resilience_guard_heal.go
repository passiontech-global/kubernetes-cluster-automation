// crossplane_resilience_guard_heal.go — fail-safe managed-CR pause, provider pod bounce, and events for crossplane-resilience-guard.
// Split from crossplane_resilience_guard.go.
package gitops

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *crossplaneResilienceGuardCheck) pauseManagedCRs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	grp *crossplaneCascadeGroup,
) {
	slices.SortFunc(grp.unpausedCRs, func(a, b *unstructured.Unstructured) int {
		if x := cmp.Compare(a.GetNamespace(), b.GetNamespace()); x != 0 {
			return x
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})

	groupKey := "pause/" + grp.provider + "/" + grp.kind
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.pauseCooldown, Key: groupKey, Cooldown: crossplanePauseCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				crossplanePausedAnno: "true",
			},
		},
	})
	if err != nil {
		c.RefundGrant(ctx, now)
		c.IncError(ctx)
		return
	}

	limit := min(len(grp.unpausedCRs), crossplaneMaxPausePerSweep)
	paused := 0
	grantConsumed := false

	fluxKind := strings.ToLower(grp.kind)
	for _, cr := range grp.unpausedCRs[:limit] {
		ns, name := cr.GetNamespace(), cr.GetName()
		fluxKey := grp.provider + "/" + fluxKind + "/" + ns + "/" + name
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           cr,
			Action:        "crossplane-pause-managed-cr",
			Now:           now,
			BudgetGranted: false,
			FluxKind:      fluxKind,
			FluxKey:       fluxKey,
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			if ns != "" {
				_, err := c.Dyn.Resource(grp.gvr).Namespace(ns).Patch(
					pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
				return err
			}
			_, err := c.Dyn.Resource(grp.gvr).Patch(
				pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) || apierrors.IsAlreadyExists(perr) {
				if apierrors.IsForbidden(perr) {
					log.V(1).Info("WARN: crossplane auto-pause forbidden (403)", "kind", grp.kind, "name", name)
					break
				}
				continue
			}
			grantConsumed = true
			c.IncError(ctx)
			log.Error(perr, "crossplane Managed CR auto-pause failed", "kind", grp.kind, "namespace", ns, "name", name)
			continue
		}
		if !executed {
			if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(ctx) {
				break
			}
			continue
		}
		grantConsumed = true
		paused++
		kube.RecordAnnoPatch(ctx, cr, patch)
	}

	if !grantConsumed {
		c.RefundGrant(ctx, now)
	}
	if paused > 0 {
		c.pauseCooldown.Stamp(groupKey, now)
		c.InvalidateUnstructuredGVR(ctx, grp.gvr)
		log.Info("ACTION: auto-paused Crossplane Managed CRs to halt mass-delete cascade",
			"provider", grp.provider, "kind", grp.kind, "paused", paused, "deleting", grp.deletingCount)
	}
}

func (c *crossplaneResilienceGuardCheck) reconcileProviderPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	providerNames []string,
	degradedProviders map[string]string,
	holdBreakerProviders map[string]bool,
	mrAllFailed bool,
	revToProvider map[string]string,
) {
	pods, err := c.AllPods(ctx)
	if err != nil {
		return
	}

	crossplaneNS := crossplaneObservedNamespaces(pods)

	// Clear target breaker history only for providers known to be healthy
	// (neither currently degraded nor holding cached/inconclusive MR auth state).
	for _, prov := range providerNames {
		if _, deg := degradedProviders[prov]; !deg && !holdBreakerProviders[prov] && !mrAllFailed {
			for i := range pods {
				p := &pods[i]
				if crossplanePodMatchesProvider(p, prov, revToProvider, crossplaneNS) {
					c.RecordTargetHealthy(ctx, CheckNameCrossplaneResilienceGuard, kube.PodControllerKey(p))
				}
			}
		}
	}

	if len(degradedProviders) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — crossplane provider bounce skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	var candidates []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || metav1.GetControllerOf(p) == nil {
			continue
		}
		if p.Spec.NodeName == "" {
			continue
		}
		node := nodeByName[p.Spec.NodeName]
		if node == nil || !kube.NodeReady(node) {
			continue
		}
		for prov := range degradedProviders {
			if crossplanePodMatchesProvider(p, prov, revToProvider, crossplaneNS) {
				candidates = append(candidates, p)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if x := a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time); x != 0 {
			return x
		}
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameCrossplaneResilienceGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, crossplaneHealCooldown, now) {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCrossplaneResilienceGuard, targetKey, now); !allowed {
			log.Info("DEFER: crossplane provider bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}
		deleted := c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCrossplaneResilienceGuard, TargetKey: targetKey, Pod: pod, Cooldown: crossplaneHealCooldown, Now: now})
		if !deleted {
			c.RefundTarget(ctx, CheckNameCrossplaneResilienceGuard, targetKey, now)
			if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(ctx) {
				return
			}
			continue
		}
		return
	}
}

func crossplaneObservedNamespaces(pods []corev1.Pod) map[string]bool {
	out := map[string]bool{"crossplane-system": true}
	for i := range pods {
		p := &pods[i]
		if p.Labels[crossplaneProviderLabel] != "" || p.Labels[crossplaneRevisionLabel] != "" {
			out[p.Namespace] = true
		}
	}
	return out
}

func crossplanePodMatchesProvider(p *corev1.Pod, provider string, revToProvider map[string]string, crossplaneNS map[string]bool) bool {
	if p.Labels[crossplaneProviderLabel] == provider {
		return true
	}
	if rev := p.Labels[crossplaneRevisionLabel]; rev != "" {
		if revToProvider[rev] == provider || rev == provider || strings.HasPrefix(rev, provider+"-") {
			return true
		}
	}
	return crossplaneNS[p.Namespace] && strings.HasPrefix(p.Name, provider+"-")
}

func (c *crossplaneResilienceGuardCheck) emitProviderWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	obj *unstructured.Unstructured,
	provider, reason, detail string,
) bool {
	eventNS := cmp.Or(obj.GetNamespace(), metav1.NamespaceDefault)
	cdKey := "crossplane.provider." + provider + "." + reason
	note := fmt.Sprintf("Crossplane provider %s degraded (%s: %s)", provider, reason, detail)
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: eventNS,
		Regarding: corev1.ObjectReference{
			APIVersion: obj.GetAPIVersion(),
			Kind:       obj.GetKind(),
			Namespace:  obj.GetNamespace(),
			Name:       obj.GetName(),
			UID:        obj.GetUID(),
		},
		Reason: crossplaneEventProviderDegraded,
		Note:   note,
	})
}

func (c *crossplaneResilienceGuardCheck) emitMassDeleteWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	obj *unstructured.Unstructured,
	provider, kind string,
	deletingCount int,
) bool {
	eventNS := cmp.Or(obj.GetNamespace(), metav1.NamespaceDefault)
	cdKey := "crossplane.massdelete." + provider + "." + kind
	note := fmt.Sprintf("Crossplane mass-delete cascade detected: %d %s CRs for provider %s deleting with deletionPolicy != Orphan",
		deletingCount, kind, provider)
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: eventNS,
		Regarding: corev1.ObjectReference{
			APIVersion: obj.GetAPIVersion(),
			Kind:       obj.GetKind(),
			Namespace:  obj.GetNamespace(),
			Name:       obj.GetName(),
			UID:        obj.GetUID(),
		},
		Reason: crossplaneEventMassDelete,
		Note:   note,
	})
}
