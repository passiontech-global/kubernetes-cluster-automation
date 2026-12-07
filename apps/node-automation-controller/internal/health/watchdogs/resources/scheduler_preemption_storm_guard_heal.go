// scheduler_preemption_storm_guard_heal.go — opt-in batch Job/CronJob suspend
// breaker with TTL auto-resume for scheduler-preemption-storm-guard.
package resources

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *schedPreemptGuardCheck) reconcileBatchResumes(
	ctx context.Context, sc *probefw.SweepContext,
) {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerPreemptionStormGuard)
	jobs, jobsErr := deps.AllJobs(ctx)
	cronJobs, cjErr := deps.AllCronJobs(ctx)
	stillHeld := false
	if jobsErr == nil {
		dirty := false
		for i := range jobs {
			j := &jobs[i]
			resumed := resumeBatchObject(ctx, deps, log, j, j.Spec.Suspend, "Job", j.Namespace, j.Name, "resume-preemption-storm-job", now)
			if resumed {
				dirty = true
			} else if j.Spec.Suspend != nil && *j.Spec.Suspend && kube.EffectiveAnno(ctx, j, schedPreemptAnnoPauseUntil) != "" {
				stillHeld = true
			}
		}
		if dirty {
			deps.InvalidateJobs(ctx)
		}
	}
	if cjErr == nil {
		dirty := false
		for i := range cronJobs {
			cj := &cronJobs[i]
			resumed := resumeBatchObject(ctx, deps, log, cj, cj.Spec.Suspend, "CronJob", cj.Namespace, cj.Name, "resume-preemption-storm-cronjob", now)
			if resumed {
				dirty = true
			} else if cj.Spec.Suspend != nil && *cj.Spec.Suspend && kube.EffectiveAnno(ctx, cj, schedPreemptAnnoPauseUntil) != "" {
				stillHeld = true
			}
		}
		if dirty {
			deps.InvalidateCronJobs(ctx)
		}
	}
	c.resumeClean = jobsErr == nil && cjErr == nil && !stillHeld
}

func (c *schedPreemptGuardCheck) reconcileBatchSuspends(
	ctx context.Context, sc *probefw.SweepContext, pauseTargets map[string]schedPreemptOwner,
) {
	if len(pauseTargets) == 0 {
		return
	}
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerPreemptionStormGuard)
	jobs, _ := deps.AllJobs(ctx)
	cronJobs, _ := deps.AllCronJobs(ctx)

	jobByKey := make(map[string]*batchv1.Job, len(jobs))
	for i := range jobs {
		jobByKey[jobs[i].Namespace+"/"+jobs[i].Name] = &jobs[i]
	}
	cjByKey := make(map[string]*batchv1.CronJob, len(cronJobs))
	for i := range cronJobs {
		cjByKey[cronJobs[i].Namespace+"/"+cronJobs[i].Name] = &cronJobs[i]
	}
	keys := make([]string, 0, len(pauseTargets))
	for k := range pauseTargets {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	jobsDirty, cjDirty := false, false
	suspendJob := func(j *batchv1.Job) {
		if j != nil && j.DeletionTimestamp == nil && (j.Spec.Suspend == nil || !*j.Spec.Suspend) &&
			suspendBatchObject(ctx, deps, log, j, "Job", j.Namespace, j.Name, "suspend-preemption-storm-job", now) {
			jobsDirty = true
		}
	}
	suspendCJ := func(cj *batchv1.CronJob) {
		if cj != nil && cj.DeletionTimestamp == nil && (cj.Spec.Suspend == nil || !*cj.Spec.Suspend) &&
			suspendBatchObject(ctx, deps, log, cj, "CronJob", cj.Namespace, cj.Name, "suspend-preemption-storm-cronjob", now) {
			cjDirty = true
		}
	}
	for _, k := range keys {
		tgt := pauseTargets[k]
		if probefw.IsProtectedSystemNamespace(tgt.ns) ||
			probefw.IsCoreSystemNamespace(tgt.ns) ||
			probefw.IsK0smotronHostedCPNamespace(tgt.ns) {
			continue
		}
		switch tgt.kind {
		case "Job":
			if j := jobByKey[tgt.ns+"/"+tgt.name]; j != nil {
				suspendJob(j)
				if ctrl := metav1.GetControllerOf(j); ctrl != nil && ctrl.Kind == "CronJob" {
					suspendCJ(cjByKey[j.Namespace+"/"+ctrl.Name])
				}
			}
		case "CronJob":
			suspendCJ(cjByKey[tgt.ns+"/"+tgt.name])
		}
	}
	if jobsDirty {
		c.resumeClean = false
		deps.InvalidateJobs(ctx)
	}
	if cjDirty {
		c.resumeClean = false
		deps.InvalidateCronJobs(ctx)
	}
}

func resumeBatchObject(
	ctx context.Context, deps *probefw.Deps, log logr.Logger, obj metav1.Object, suspend *bool,
	kind, ns, name, action string, now time.Time,
) bool {
	if suspend == nil || !*suspend {
		return false
	}
	until, ok := kube.AnnoTimeCtx(ctx, obj, schedPreemptAnnoPauseUntil)
	if !ok || now.Before(until) {
		return false
	}
	// M14: do not unsuspend a Job while scheduler-watchdog's preemption pause TTL is still active.
	if kind == "Job" && kube.PreemptionPauseHeldByOther(ctx, obj, schedPreemptAnnoPauseUntil, now) {
		return false
	}
	// M10: respect cluster-wide maintenance hold before unsuspending.
	proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Now: now})
	if unverifiable {
		deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	patchBytes, err := schedPreemptSuspendPatch(false, "")
	if err != nil {
		return false
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS: deps.CS, Obj: obj, Action: action, Now: now, Policy: deps.Policy,
	}, func(pctx context.Context) error {
		if kind == "CronJob" {
			_, err := deps.CS.BatchV1().CronJobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		}
		_, err := deps.CS.BatchV1().Jobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !schedPreemptAbsorbPatchErr(perr) {
			deps.IncError(ctx)
			log.Error(perr, "failed to auto-resume batch workload after preemption pause TTL", "kind", kind, "target", ns+"/"+name)
		}
		return false
	}
	if !executed {
		return false
	}
	probefw.MergeAnnoPatchLocally(ctx, obj, patchBytes)
	log.Info("ACTION: auto-resumed batch workload after preemption pause TTL expired", "kind", kind, "target", ns+"/"+name)
	return true
}

func suspendBatchObject(
	ctx context.Context, deps *probefw.Deps, log logr.Logger, obj metav1.Object,
	kind, ns, name, action string, now time.Time,
) bool {
	healKey := probefw.SelfHealKey(CheckNameSchedulerPreemptionStormGuard, kind+"/"+ns+"/"+name)
	proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &deps.Heals, Key: healKey, Cooldown: schedPreemptHealCooldown, Now: now})
	if unverifiable {
		deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	targetKey := ns + "." + kind + "." + name
	if allowed, reason := deps.TryAcquireTarget(ctx, CheckNameSchedulerPreemptionStormGuard, targetKey, now); !allowed {
		deps.RefundGrant(ctx, now)
		log.Info("DEFER: scheduler-preemption-storm-guard target circuit open",
			"kind", kind, "target", ns+"/"+name, "reason", reason)
		return false
	}

	untilStamp := now.Add(schedPreemptPauseTTL).UTC().Format(time.RFC3339)
	patchBytes, err := schedPreemptSuspendPatch(true, untilStamp)
	if err != nil {
		deps.RefundTarget(ctx, CheckNameSchedulerPreemptionStormGuard, targetKey, now)
		deps.RefundGrant(ctx, now)
		return false
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS: deps.CS, Obj: obj, Action: action, Now: now, Policy: deps.Policy,
		FluxKind: strings.ToLower(kind), FluxKey: ns + "/" + name,
		BudgetGranted: true, TargetModule: CheckNameSchedulerPreemptionStormGuard, TargetKey: targetKey,
	}, func(pctx context.Context) error {
		if kind == "CronJob" {
			_, err := deps.CS.BatchV1().CronJobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		}
		_, err := deps.CS.BatchV1().Jobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !schedPreemptAbsorbPatchErr(perr) {
			deps.IncError(ctx)
			log.Error(perr, "failed to suspend preemption-storm batch workload", "kind", kind, "target", ns+"/"+name)
		}
		return false
	}
	if !executed {
		return false
	}
	deps.Heals.Stamp(healKey, now)
	probefw.MergeAnnoPatchLocally(ctx, obj, patchBytes)
	log.Info("ACTION: suspended batch preemptor during preemption storm",
		"kind", kind, "target", ns+"/"+name, "pauseUntil", untilStamp)
	return true
}

func schedPreemptSuspendPatch(suspend bool, untilStamp string) ([]byte, error) {
	var annoVal any
	if untilStamp != "" {
		annoVal = untilStamp
	}
	payload, err := kube.MergePatchAnnos(map[string]any{
		schedPreemptAnnoPauseUntil: annoVal,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte(fmt.Sprintf(`{"spec":{"suspend":%t},`, suspend)), payload[1:]...), nil
}

func schedPreemptAbsorbPatchErr(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsConflict(err)
}
