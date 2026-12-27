// autoscaler_runaway_breaker_heal.go — Warning Event emission, runaway pause, and recovery unpause helpers for autoscaler-runaway-breaker.
// Split from autoscaler_runaway_breaker.go.
package gitops

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *autoscalerRunawayBreakerCheck) emitRunawayEvents(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	findings []autoscalerRunawayFinding,
) {
	for _, f := range findings {
		if em.Capped() {
			break
		}
		cooldownKey := "runaway." + f.ref.ns + "." + f.ref.kind + "." + f.ref.name
		note := fmt.Sprintf(
			"%s %s/%s (%s) surged %d->%d replicas within %s while Ready=%d/%d (<30%%) and %d/%d pods in CrashLoopBackOff/OOMKilled/Pending",
			f.ref.kind, f.ref.ns, f.ref.name, f.ref.scaler,
			f.minDesired, f.desired, autoscalerSurgeWindow,
			f.readyPods, f.desired, f.failingPods, f.totalPods)
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: f.ref.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.ref.kind,
				Namespace:  f.ref.ns,
				Name:       f.ref.name,
				UID:        f.uid,
			},
			Reason: autoscalerEventReason,
			Note:   note,
		})
	}
}

func (c *autoscalerRunawayBreakerCheck) isFindingExemptOrOptIn(ctx context.Context, f autoscalerRunawayFinding) (exempt, optIn bool) {
	var targetObj metav1.Object
	if f.dep != nil {
		targetObj = f.dep
	} else if f.sts != nil {
		targetObj = f.sts
	}
	var scalerObj metav1.Object
	if f.ref.so != nil {
		scalerObj = f.ref.so
	} else if f.ref.hpa != nil {
		scalerObj = f.ref.hpa
	}
	for _, obj := range []metav1.Object{targetObj, scalerObj} {
		if obj == nil {
			continue
		}
		if kube.EffectiveAnno(ctx, obj, annoAutoscalerRunawayExempt) == "true" {
			exempt = true
		}
		if strings.EqualFold(kube.EffectiveAnno(ctx, obj, annoAutoscalerRunawayOptIn), "true") {
			optIn = true
		}
	}
	return exempt, optIn
}

func (c *autoscalerRunawayBreakerCheck) maybePauseRunawayScalers(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []autoscalerRunawayFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)
	paused := 0
	dirtyKEDA := false
	dirtyHPA := false
	for _, f := range findings {
		if paused >= autoscalerMaxBreaksPerSweep {
			log.Info("SKIP rest: autoscaler-runaway-breaker pause cap reached",
				"cap", autoscalerMaxBreaksPerSweep)
			break
		}
		if f.dep == nil && f.sts == nil {
			continue
		}
		exempt, optIn := c.isFindingExemptOrOptIn(ctx, f)
		if exempt || (!c.breakEnabled && !optIn) {
			continue
		}
		var tmplLabels map[string]string
		if f.dep != nil {
			tmplLabels = f.dep.Spec.Template.Labels
		} else if f.sts != nil {
			tmplLabels = f.sts.Spec.Template.Labels
		}
		if probefw.IsProtectedSystemNamespace(f.ref.ns) ||
			probefw.IsK0smotronHostedCPNamespace(f.ref.ns) ||
			probefw.IsDBQuorumWorkload(tmplLabels) {
			log.Info("skip autoscaler runaway pause on protected/DB workload",
				"target", f.ref.ns+"/"+f.ref.kind+"/"+f.ref.name)
			continue
		}

		// Pause the autoscaler itself (H37a): Deployment.spec.paused only halts
		// rollouts, not Deployment/scale, so HPA/KEDA continue scaling replicas.
		switch {
		case f.ref.so != nil:
			if c.Dyn == nil {
				continue
			}
			so := f.ref.so
			if kube.EffectiveAnno(ctx, so, annoKEDAPausedReplicas) != "" ||
				kube.EffectiveAnno(ctx, so, annoAutoscalerRunawayPaused) != "" {
				continue
			}
			ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "so/"+so.GetNamespace()+"/"+so.GetName())
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: ck, Cooldown: autoscalerHealCooldown, Now: now})
			switch {
			case unverifiable:
				c.IncError(ctx)
				return
			case !proceed:
				continue
			}
			patch, err := kube.MergePatchAnnos(map[string]any{
				annoAutoscalerRunawayPaused: now.UTC().Format(time.RFC3339),
				annoKEDAPausedReplicas:      strconv.Itoa(int(f.desired)),
			})
			if err != nil {
				c.RefundGrant(ctx, now)
				c.IncError(ctx)
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           so,
				Action:        "pause-runaway-scaledobject",
				Now:           now,
				BudgetGranted: true,
				FluxKind:      "scaledobject",
				FluxKey:       "scaledobject/" + so.GetNamespace() + "/" + so.GetName(),
				Policy:        c.Policy,
			}, func(pctx context.Context) error {
				_, err := c.Dyn.Resource(k8smeta.GVRKedaScaledObject).Namespace(so.GetNamespace()).Patch(
					pctx, so.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
					log.V(1).Info("WARN: ScaledObject runaway pause patch skipped",
						"scaledobject", so.GetNamespace()+"/"+so.GetName(), "error", perr)
					continue
				}
				c.IncError(ctx)
				log.Error(perr, "ScaledObject runaway pause patch failed",
					"scaledobject", so.GetNamespace()+"/"+so.GetName())
				continue
			}
			if !executed {
				continue
			}
			c.Heals.Stamp(ck, now)
			kube.RecordAnnoPatch(ctx, so, patch)
			dirtyKEDA = true
			paused++
			log.Info("ACTION: paused runaway KEDA ScaledObject",
				"scaledobject", so.GetNamespace()+"/"+so.GetName(),
				"target", f.ref.ns+"/"+f.ref.kind+"/"+f.ref.name, "pausedReplicas", f.desired)

		case f.ref.hpa != nil:
			hpa := f.ref.hpa
			// Never patch a KEDA-managed HPA directly (e.g. when ScaledObject
			// listing returned 403/unavailable) — KEDA immediately reverts HPA
			// spec changes; only pause the owning ScaledObject.
			if isKEDAManagedHPA(hpa) {
				continue
			}
			if kube.EffectiveAnno(ctx, hpa, annoAutoscalerRunawayPaused) != "" {
				continue
			}
			var prevPolicy string
			if hpa.Spec.Behavior != nil && hpa.Spec.Behavior.ScaleUp != nil && hpa.Spec.Behavior.ScaleUp.SelectPolicy != nil {
				if *hpa.Spec.Behavior.ScaleUp.SelectPolicy == autoscalingv2.DisabledPolicySelect {
					continue
				}
				prevPolicy = string(*hpa.Spec.Behavior.ScaleUp.SelectPolicy)
			}
			ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "hpa/"+hpa.Namespace+"/"+hpa.Name)
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: ck, Cooldown: autoscalerHealCooldown, Now: now})
			switch {
			case unverifiable:
				c.IncError(ctx)
				return
			case !proceed:
				continue
			}
			annos := map[string]any{
				annoAutoscalerRunawayPaused: now.UTC().Format(time.RFC3339),
			}
			if prevPolicy != "" {
				annos[annoAutoscalerRunawayPrevSelectPolicy] = prevPolicy
			}
			patch, err := kube.MergePatchAnnosWithFields(
				annos,
				map[string]any{
					"spec": map[string]any{
						"behavior": map[string]any{
							"scaleUp": map[string]any{
								"selectPolicy": string(autoscalingv2.DisabledPolicySelect),
							},
						},
					},
				},
			)
			if err != nil {
				c.RefundGrant(ctx, now)
				c.IncError(ctx)
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           hpa,
				Action:        "pause-runaway-hpa",
				Now:           now,
				BudgetGranted: true,
				FluxKind:      "horizontalpodautoscaler",
				FluxKey:       "hpa/" + hpa.Namespace + "/" + hpa.Name,
				Policy:        c.Policy,
			}, func(pctx context.Context) error {
				_, err := c.CS.AutoscalingV2().HorizontalPodAutoscalers(hpa.Namespace).Patch(
					pctx, hpa.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
					log.V(1).Info("WARN: HPA runaway pause patch skipped",
						"hpa", hpa.Namespace+"/"+hpa.Name, "error", perr)
					continue
				}
				c.IncError(ctx)
				log.Error(perr, "HPA runaway pause patch failed",
					"hpa", hpa.Namespace+"/"+hpa.Name)
				continue
			}
			if !executed {
				continue
			}
			c.Heals.Stamp(ck, now)
			kube.RecordAnnoPatch(ctx, hpa, patch)
			dirtyHPA = true
			paused++
			log.Info("ACTION: disabled scaleUp on runaway HPA",
				"hpa", hpa.Namespace+"/"+hpa.Name,
				"target", f.ref.ns+"/"+f.ref.kind+"/"+f.ref.name, "desired", f.desired)
		}
	}
	if dirtyKEDA {
		c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRKedaScaledObject)
	}
	if dirtyHPA {
		c.InvalidateHPAs(ctx)
	}
}

func (c *autoscalerRunawayBreakerCheck) targetRecovered(
	ns, kind, name string,
	now time.Time,
	depByKey map[string]*appsv1.Deployment,
	stsByKey map[string]*appsv1.StatefulSet,
	depPods, stsPods map[string][]*corev1.Pod,
	pendingLive map[string]bool,
) (recovered bool, readyCount int, desired int32, known bool) {
	var wPods []*corev1.Pod
	switch kind {
	case "Deployment":
		dep := depByKey[ns+"/"+name]
		if dep == nil {
			return false, 0, 0, false
		}
		desired = ptr.Deref(dep.Spec.Replicas, 1)
		wPods = depPods[ns+"/"+name]
	case "StatefulSet":
		sts := stsByKey[ns+"/"+name]
		if sts == nil {
			return false, 0, 0, false
		}
		desired = ptr.Deref(sts.Spec.Replicas, 1)
		wPods = stsPods[ns+"/"+name]
	default:
		return false, 0, 0, false
	}
	readyCount, failingCount := c.countReadyAndFailingPods(wPods, now, pendingLive)
	recovered = desired <= 0 || (len(wPods) > 0 && readyCount*2 >= int(desired) && failingCount == 0)
	return recovered, readyCount, desired, true
}

func (c *autoscalerRunawayBreakerCheck) maybeAutoUnpauseScalers(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	hpas []autoscalingv2.HorizontalPodAutoscaler,
	sos []unstructured.Unstructured,
	depByKey map[string]*appsv1.Deployment,
	stsByKey map[string]*appsv1.StatefulSet,
	depPods, stsPods map[string][]*corev1.Pod,
	pendingLive map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)

	dirtyHPA := false
	for i := range hpas {
		hpa := &hpas[i]
		if hpa.DeletionTimestamp != nil || kube.EffectiveAnno(ctx, hpa, annoAutoscalerRunawayPaused) == "" {
			continue
		}
		ref := hpa.Spec.ScaleTargetRef
		recovered, readyCount, desired, known := c.targetRecovered(hpa.Namespace, ref.Kind, ref.Name, now, depByKey, stsByKey, depPods, stsPods, pendingLive)
		if !known || !recovered {
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "restore/hpa/"+hpa.Namespace+"/"+hpa.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: ck, Now: now, SkipPartitionGuard: true})
		switch {
		case unverifiable:
			c.IncError(ctx)
			return
		case !proceed:
			continue
		}

		var restorePolicy any
		if prev := kube.EffectiveAnno(ctx, hpa, annoAutoscalerRunawayPrevSelectPolicy); prev != "" {
			restorePolicy = prev
		}
		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{
				annoAutoscalerRunawayPaused:           nil,
				annoAutoscalerRunawayPrevSelectPolicy: nil,
			},
			map[string]any{
				"spec": map[string]any{
					"behavior": map[string]any{
						"scaleUp": map[string]any{
							"selectPolicy": restorePolicy,
						},
					},
				},
			},
		)
		if err != nil {
			c.RefundFleetBudget(ctx, now)
			c.IncError(ctx)
			continue
		}
		executed, perr := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
			CS:            c.CS,
			Obj:           hpa,
			Action:        "unpause-recovered-hpa",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "horizontalpodautoscaler",
			FluxKey:       "hpa/" + hpa.Namespace + "/" + hpa.Name,
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			_, err := c.CS.AutoscalingV2().HorizontalPodAutoscalers(hpa.Namespace).Patch(
				pctx, hpa.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
				log.V(1).Info("WARN: HPA runaway unpause patch skipped",
					"hpa", hpa.Namespace+"/"+hpa.Name, "error", perr)
				continue
			}
			c.IncError(ctx)
			log.Error(perr, "HPA runaway unpause patch failed",
				"hpa", hpa.Namespace+"/"+hpa.Name)
			continue
		}
		if !executed {
			continue
		}
		kube.RecordAnnoPatch(ctx, hpa, patch)
		dirtyHPA = true
		log.Info("ACTION: restored scaleUp on recovered HPA after autoscaler runaway",
			"hpa", hpa.Namespace+"/"+hpa.Name, "ready", readyCount, "desired", desired)
	}
	if dirtyHPA {
		c.InvalidateHPAs(ctx)
	}

	dirtyKEDA := false
	for i := range sos {
		so := &sos[i]
		if so.GetDeletionTimestamp() != nil || kube.EffectiveAnno(ctx, so, annoAutoscalerRunawayPaused) == "" {
			continue
		}
		if c.Dyn == nil {
			continue
		}
		name, ok := k8smeta.NestedString(so.Object, "spec", "scaleTargetRef", "name")
		if !ok || name == "" {
			continue
		}
		kind, _ := k8smeta.NestedString(so.Object, "spec", "scaleTargetRef", "kind")
		if kind == "" {
			kind = "Deployment"
		}
		recovered, readyCount, desired, known := c.targetRecovered(so.GetNamespace(), kind, name, now, depByKey, stsByKey, depPods, stsPods, pendingLive)
		if !known || !recovered {
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "restore/so/"+so.GetNamespace()+"/"+so.GetName())
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: ck, Now: now, SkipPartitionGuard: true})
		switch {
		case unverifiable:
			c.IncError(ctx)
			return
		case !proceed:
			continue
		}

		patch, err := kube.MergePatchAnnos(map[string]any{
			annoAutoscalerRunawayPaused: nil,
			annoKEDAPausedReplicas:      nil,
		})
		if err != nil {
			c.RefundFleetBudget(ctx, now)
			c.IncError(ctx)
			continue
		}
		executed, perr := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
			CS:            c.CS,
			Obj:           so,
			Action:        "unpause-recovered-scaledobject",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "scaledobject",
			FluxKey:       "scaledobject/" + so.GetNamespace() + "/" + so.GetName(),
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			_, err := c.Dyn.Resource(k8smeta.GVRKedaScaledObject).Namespace(so.GetNamespace()).Patch(
				pctx, so.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
				log.V(1).Info("WARN: ScaledObject runaway unpause patch skipped",
					"scaledobject", so.GetNamespace()+"/"+so.GetName(), "error", perr)
				continue
			}
			c.IncError(ctx)
			log.Error(perr, "ScaledObject runaway unpause patch failed",
				"scaledobject", so.GetNamespace()+"/"+so.GetName())
			continue
		}
		if !executed {
			continue
		}
		kube.RecordAnnoPatch(ctx, so, patch)
		dirtyKEDA = true
		log.Info("ACTION: unpaused recovered KEDA ScaledObject after autoscaler runaway",
			"scaledobject", so.GetNamespace()+"/"+so.GetName(), "ready", readyCount, "desired", desired)
	}
	if dirtyKEDA {
		c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRKedaScaledObject)
	}
}
