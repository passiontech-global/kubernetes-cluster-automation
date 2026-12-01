// autoscaler_runaway_breaker_heal.go — Warning Event emission, runaway pause, and recovery unpause helpers for autoscaler-runaway-breaker.
// Split from autoscaler_runaway_breaker.go.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *autoscalerRunawayBreakerCheck) emitRunawayEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []autoscalerRunawayFinding,
) {
	emitted := 0
	for _, f := range findings {
		if emitted >= autoscalerMaxEventsPerSweep {
			log.Info("SKIP rest: autoscaler-runaway-breaker event cap reached",
				"cap", autoscalerMaxEventsPerSweep)
			break
		}
		cooldownKey := "runaway." + f.ref.ns + "." + f.ref.kind + "." + f.ref.name
		note := fmt.Sprintf(
			"%s %s/%s (%s) surged %d->%d replicas within %s while Ready=%d/%d (<30%%) and %d/%d pods in CrashLoopBackOff/OOMKilled/Pending",
			f.ref.kind, f.ref.ns, f.ref.name, f.ref.scaler,
			f.minDesired, f.desired, autoscalerSurgeWindow,
			f.readyPods, f.desired, f.failingPods, f.totalPods)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, autoscalerEventCooldown, now, kube.WarningEvent{
			Namespace: f.ref.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.ref.kind,
				Namespace:  f.ref.ns,
				Name:       f.ref.name,
				UID:        f.uid,
			},
			Reason:            autoscalerEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerRunawayBreaker),
		}) {
			emitted++
		}
	}
}

func (c *autoscalerRunawayBreakerCheck) maybePauseRunawayDeployments(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []autoscalerRunawayFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)
	paused := 0
	dirty := false
	for _, f := range findings {
		if paused >= autoscalerMaxBreaksPerSweep {
			log.Info("SKIP rest: autoscaler-runaway-breaker pause cap reached",
				"cap", autoscalerMaxBreaksPerSweep)
			break
		}
		if f.dep == nil || f.dep.Spec.Paused {
			continue
		}
		if kube.EffectiveAnno(ctx, f.dep, annoAutoscalerRunawayExempt) == "true" {
			continue
		}
		optIn := strings.EqualFold(kube.EffectiveAnno(ctx, f.dep, annoAutoscalerRunawayOptIn), "true")
		if !c.breakEnabled && !optIn {
			continue
		}
		if probefw.IsProtectedSystemNamespace(f.dep.Namespace) || probefw.IsDBQuorumWorkload(f.dep.Spec.Template.Labels) {
			log.Info("skip autoscaler runaway pause on protected/DB workload",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, f.dep.Namespace+"/"+f.dep.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, ck, autoscalerHealCooldown, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
			return
		case !proceed:
			continue
		}

		if !heal.FluxPatchGate(autoscalerRunawayRestoreMode, f.dep, "deployment/"+f.dep.Namespace+"/"+f.dep.Name, now) {
			heal.RefundGrant(now)
			log.Info("DEFER: FluxPatchGate denied runaway pause patch",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoAutoscalerRunawayPaused: now.UTC().Format(time.RFC3339)},
			map[string]any{"spec": map[string]any{"paused": true}},
		)
		if err != nil {
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           f.dep,
			Action:        "pause-runaway-deployment",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.AppsV1().Deployments(f.dep.Namespace).Patch(
				pctx, f.dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("WARN: Deployment runaway pause patch forbidden",
					"deployment", f.dep.Namespace+"/"+f.dep.Name, "error", perr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(perr, "Deployment runaway pause patch failed",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}
		if !executed {
			continue
		}

		c.Heals.Stamp(ck, now)
		kube.RecordAnnoPatch(ctx, f.dep, patch)
		dirty = true
		paused++
		log.Info("ACTION: paused runaway autoscaled Deployment",
			"deployment", f.dep.Namespace+"/"+f.dep.Name,
			"scaler", f.ref.scaler, "desired", f.desired)
	}
	if dirty {
		c.InvalidateDeployments(ctx)
	}
}

func (c *autoscalerRunawayBreakerCheck) maybeAutoUnpauseDeployments(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	deps []appsv1.Deployment,
	depPods map[string][]*corev1.Pod,
	pendingLive map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)
	dirty := false
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil || !dep.Spec.Paused {
			continue
		}
		if kube.EffectiveAnno(ctx, dep, annoAutoscalerRunawayPaused) == "" {
			continue
		}

		desired := ptr.Deref(dep.Spec.Replicas, 1)
		wPods := depPods[dep.Namespace+"/"+dep.Name]
		readyCount, failingCount := c.countReadyAndFailingPods(wPods, now, pendingLive)
		recovered := desired <= 0 || (len(wPods) > 0 && readyCount*2 >= int(desired) && failingCount == 0)
		if !recovered {
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "restore/"+dep.Namespace+"/"+dep.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, nil, ck, 0, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
			return
		case !proceed:
			continue
		}

		if !heal.FluxPatchGate(autoscalerRunawayRestoreMode, dep, "deployment/"+dep.Namespace+"/"+dep.Name, now) {
			heal.RefundGrant(now)
			log.Info("DEFER: FluxPatchGate denied runaway restore unpause patch",
				"deployment", dep.Namespace+"/"+dep.Name)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoAutoscalerRunawayPaused: nil},
			map[string]any{"spec": map[string]any{"paused": false}},
		)
		if err != nil {
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           dep,
			Action:        "unpause-recovered-deployment",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("WARN: Deployment runaway unpause patch forbidden",
					"deployment", dep.Namespace+"/"+dep.Name, "error", perr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(perr, "Deployment runaway unpause patch failed",
				"deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if !executed {
			continue
		}

		kube.RecordAnnoPatch(ctx, dep, patch)
		dirty = true
		log.Info("ACTION: auto-unpaused recovered Deployment after autoscaler runaway",
			"deployment", dep.Namespace+"/"+dep.Name,
			"ready", readyCount, "desired", desired)
	}
	if dirty {
		c.InvalidateDeployments(ctx)
	}
}
