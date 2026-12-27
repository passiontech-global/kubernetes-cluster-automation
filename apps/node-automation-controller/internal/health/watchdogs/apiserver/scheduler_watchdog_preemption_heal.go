// scheduler_watchdog_preemption_heal.go — Job suspend, Deployment replica trim, and TTL restore for preemption loops.
// Split from scheduler_watchdog_preemption.go.
package apiserver

import (
	"context"
	"strconv"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (p *schedulerWatchdogCheck) remediatePreemptionLoops(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	active []*preemptionLoopTarget,
	nsByName map[string]*corev1.Namespace,
	jobByKey map[string]*batchv1.Job,
	depByKey map[string]*appsv1.Deployment,
	runningByDep map[string]int,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerWatchdog)
	for _, t := range active {
		key := t.ns + "/" + t.workload
		switch t.kind {
		case "Job":
			job := jobByKey[key]
			if job == nil || job.DeletionTimestamp != nil {
				continue
			}
			if isSystemPreemptionTarget(t.ns, nsByName, job.Labels) {
				log.Info("skip preemption breaker on system Job (alert+Event only)", "job", key)
				continue
			}
			if job.Spec.Suspend != nil && *job.Spec.Suspend {
				continue
			}
			p.suspendPreemptingJob(ctx, d, log, now, job)

		case "Deployment":
			dep := depByKey[key]
			if dep == nil || dep.DeletionTimestamp != nil {
				continue
			}
			if isSystemPreemptionTarget(t.ns, nsByName, dep.Labels) {
				log.Info("skip preemption breaker on system Deployment (alert+Event only)", "deployment", key)
				continue
			}
			p.trimPreemptingDeployment(ctx, d, log, now, dep, runningByDep[key])

		default:
			// StatefulSets and other kinds: alert + Event ONLY.
			log.V(1).Info("preemption loop on non-remediable kind (alert+Event only)",
				"kind", t.kind, "workload", key)
		}
	}
}

func (p *schedulerWatchdogCheck) suspendPreemptingJob(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	job *batchv1.Job,
) {
	healKey := probefw.SelfHealKey(CheckNameSchedulerWatchdog, "preemption-job/"+job.Namespace+"/"+job.Name)
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: schedulerPreemptionHealCooldown, Now: now})
	if unverifiable {
		d.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	targetKey := "Job/" + job.Namespace + "/" + job.Name
	allowed, reason := d.TryAcquireTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
	if !allowed {
		d.RefundGrant(ctx, now)
		log.Info("DEFER: preemption job suspend circuit open", "job", job.Namespace+"/"+job.Name, "reason", reason)
		return
	}

	until := now.Add(schedulerPreemptionBreakerTTL).UTC().Format(time.RFC3339)
	patch, err := kube.MergePatchAnnosWithFields(
		map[string]any{annoPreemptionSuspendedUntil: until},
		map[string]any{"spec": map[string]any{"suspend": true}},
	)
	if err != nil {
		d.RefundGrant(ctx, now)
		d.RefundTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
		d.IncError(ctx)
		return
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            d.CS,
		Obj:           job,
		Action:        "suspend-preempting-job",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "job",
		FluxKey:       "job/" + job.Namespace + "/" + job.Name,
		TargetModule:  CheckNameSchedulerWatchdog,
		TargetKey:     targetKey,
		Policy:        d.Policy,
	}, func(pctx context.Context) error {
		_, err := d.CS.BatchV1().Jobs(job.Namespace).Patch(
			pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
		)
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			d.IncError(ctx)
		}
		log.Error(perr, "suspend preempting Job failed", "job", job.Namespace+"/"+job.Name)
		return
	}
	if !executed {
		return
	}
	d.Heals.Stamp(healKey, now)
	p.preemptionRestoreDue = true
	kube.RecordAnnoPatch(ctx, job, patch)
	d.InvalidateJobs(ctx)
	log.Info("ACTION: suspended preempting Job with 30m TTL",
		"job", job.Namespace+"/"+job.Name, "until", until)
}

func (p *schedulerWatchdogCheck) trimPreemptingDeployment(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	dep *appsv1.Deployment,
	runningPods int,
) {
	specReplicas := ptr.Deref(dep.Spec.Replicas, 1)
	readyReplicas := dep.Status.ReadyReplicas
	if readyReplicas >= specReplicas {
		return
	}
	floorReplicas := max(readyReplicas, int32(runningPods), 1)
	if floorReplicas >= specReplicas {
		return
	}

	wKey := dep.Namespace + "/Deployment/" + dep.Name
	if !kube.TryReserveWorkloadKey(ctx, wKey) {
		log.Info("SKIP: preemption deployment trim — workload already disrupted this sweep",
			"deployment", dep.Namespace+"/"+dep.Name)
		return
	}

	healKey := probefw.SelfHealKey(CheckNameSchedulerWatchdog, "preemption-deploy/"+dep.Namespace+"/"+dep.Name)
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: schedulerPreemptionHealCooldown, Now: now})
	if unverifiable {
		kube.ReleaseWorkloadKey(ctx, wKey)
		d.IncError(ctx)
		return
	}
	if !proceed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return
	}

	targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
	allowed, reason := d.TryAcquireTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
	if !allowed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		d.RefundGrant(ctx, now)
		log.Info("DEFER: preemption deployment trim circuit open",
			"deployment", dep.Namespace+"/"+dep.Name, "reason", reason)
		return
	}

	origReplicas := specReplicas
	if prevOrigStr := kube.EffectiveAnno(ctx, dep, annoPreemptionOrigReplicas); prevOrigStr != "" {
		if prevOrig, err := strconv.ParseInt(prevOrigStr, 10, 32); err == nil && prevOrig > 0 {
			origReplicas = int32(prevOrig)
		}
	}
	until := now.Add(schedulerPreemptionBreakerTTL).UTC().Format(time.RFC3339)
	patch, err := kube.MergePatchAnnosWithFields(
		map[string]any{
			annoPreemptionOrigReplicas:    strconv.Itoa(int(origReplicas)),
			annoPreemptionTrimmedReplicas: strconv.Itoa(int(floorReplicas)),
			annoPreemptionSuspendedUntil:  until,
		},
		map[string]any{"spec": map[string]any{"replicas": floorReplicas}},
	)
	if err != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		d.RefundGrant(ctx, now)
		d.RefundTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
		d.IncError(ctx)
		return
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            d.CS,
		Obj:           dep,
		Action:        "trim-preempting-deployment",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "deployment",
		FluxKey:       "deployment/" + dep.Namespace + "/" + dep.Name,
		TargetModule:  CheckNameSchedulerWatchdog,
		TargetKey:     targetKey,
		Policy:        d.Policy,
	}, func(pctx context.Context) error {
		_, err := d.CS.AppsV1().Deployments(dep.Namespace).Patch(
			pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
		)
		return err
	})
	if perr != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			d.IncError(ctx)
		}
		log.Error(perr, "trim preempting Deployment failed", "deployment", dep.Namespace+"/"+dep.Name)
		return
	}
	if !executed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return
	}

	d.Heals.Stamp(healKey, now)
	p.preemptionRestoreDue = true
	kube.RecordAnnoPatch(ctx, dep, patch)
	d.InvalidateDeployments(ctx)
	log.Info("ACTION: trimmed Pending surplus replicas on preempting Deployment",
		"deployment", dep.Namespace+"/"+dep.Name,
		"from", specReplicas, "to", floorReplicas, "orig", origReplicas, "until", until)
}

func (p *schedulerWatchdogCheck) reconcilePreemptionRestores(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	jobs []batchv1.Job,
	deps []appsv1.Deployment,
	activeKeys map[string]bool,
) bool {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerWatchdog)
	stillPending := false

	// Jobs: clear annotation on manual resume, or auto-unsuspend when 30m TTL expires.
	dirtyJobs := false
	for i := range jobs {
		job := &jobs[i]
		if job.DeletionTimestamp != nil {
			continue
		}
		untilStr := kube.EffectiveAnno(ctx, job, annoPreemptionSuspendedUntil)
		if untilStr == "" {
			continue
		}
		key := job.Namespace + "/Job/" + job.Name
		targetKey := "Job/" + job.Namespace + "/" + job.Name

		// Manual resume: spec.suspend is false/nil while TTL annotation lingers -> clear annotation.
		if job.Spec.Suspend == nil || !*job.Spec.Suspend {
			patch, err := kube.MergePatchAnnos(map[string]any{annoPreemptionSuspendedUntil: nil})
			if err != nil {
				stillPending = true
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     d.CS,
				Obj:    job,
				Action: "clear-preemption-job-anno",
				Now:    now,
				Policy: d.Policy,
			}, func(pctx context.Context) error {
				_, err := d.CS.BatchV1().Jobs(job.Namespace).Patch(
					pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				stillPending = true
				log.V(1).Info("WARN: clear Job preemption annotation failed", "job", job.Namespace+"/"+job.Name, "error", perr)
				continue
			}
			if !executed {
				stillPending = true
				continue
			}
			kube.RecordAnnoPatch(ctx, job, patch)
			dirtyJobs = true
			if !activeKeys[key] {
				d.RecordTargetHealthy(ctx, CheckNameSchedulerWatchdog, targetKey)
			}
			continue
		}

		if activeKeys[key] {
			stillPending = true
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			stillPending = true
			continue
		}
		// M14: do not unsuspend a Job while scheduler-preemption-storm-guard's TTL pause is still active.
		if kube.PreemptionPauseHeldByOther(ctx, job, annoPreemptionSuspendedUntil, now) {
			stillPending = true
			continue
		}

		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameSchedulerWatchdog, "restore-job/"+job.Namespace+"/"+job.Name), Now: now, SkipPartitionGuard: true})
		if unverifiable {
			stillPending = true
			d.IncError(ctx)
			break
		}
		if !proceed {
			stillPending = true
			continue
		}
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
		if !allowed {
			stillPending = true
			d.RefundFleetBudget(ctx, now)
			continue
		}
		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoPreemptionSuspendedUntil: nil},
			map[string]any{"spec": map[string]any{"suspend": false}},
		)
		if err != nil {
			stillPending = true
			d.RefundFleetBudget(ctx, now)
			d.RefundTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
			CS:            d.CS,
			Obj:           job,
			Action:        "restore-preempting-job",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "job",
			FluxKey:       "job/" + job.Namespace + "/" + job.Name,
			TargetModule:  CheckNameSchedulerWatchdog,
			TargetKey:     targetKey,
			Policy:        d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.CS.BatchV1().Jobs(job.Namespace).Patch(
				pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			stillPending = true
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "restore preempting Job failed", "job", job.Namespace+"/"+job.Name)
			continue
		}
		if !executed {
			stillPending = true
			continue
		}
		kube.RecordAnnoPatch(ctx, job, patch)
		dirtyJobs = true
		d.RecordTargetHealthy(ctx, CheckNameSchedulerWatchdog, targetKey)
		log.Info("ACTION: auto-restored preempting Job after TTL", "job", job.Namespace+"/"+job.Name)
	}
	if dirtyJobs {
		d.InvalidateJobs(ctx)
	}

	// Deployments: auto-restore original replicas after 30m TTL (or clear stale annos if manually restored).
	dirtyDeps := false
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		origStr := kube.EffectiveAnno(ctx, dep, annoPreemptionOrigReplicas)
		untilStr := kube.EffectiveAnno(ctx, dep, annoPreemptionSuspendedUntil)
		trimmedStr := kube.EffectiveAnno(ctx, dep, annoPreemptionTrimmedReplicas)
		if origStr == "" && untilStr == "" && trimmedStr == "" {
			continue
		}
		key := dep.Namespace + "/Deployment/" + dep.Name
		targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name

		origReplicas, origOK := parsePositiveInt32(origStr)
		trimmedReplicas, trimmedOK := parsePositiveInt32(trimmedStr)
		currentReplicas := ptr.Deref(dep.Spec.Replicas, 1)

		// Clear bookkeeping annotations without modifying spec.replicas when:
		//  - orphaned TTL annotation (!origOK),
		//  - manual restore (currentReplicas >= origReplicas), or
		//  - external/HPA scale change diverged from trimmedReplicas (or scaled to 0).
		if !origOK || currentReplicas >= origReplicas || (trimmedOK && currentReplicas != trimmedReplicas) || currentReplicas == 0 {
			patch, err := kube.MergePatchAnnos(map[string]any{
				annoPreemptionOrigReplicas:    nil,
				annoPreemptionTrimmedReplicas: nil,
				annoPreemptionSuspendedUntil:  nil,
			})
			if err != nil {
				stillPending = true
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     d.CS,
				Obj:    dep,
				Action: "clear-preemption-deploy-anno",
				Now:    now,
				Policy: d.Policy,
			}, func(pctx context.Context) error {
				_, err := d.CS.AppsV1().Deployments(dep.Namespace).Patch(
					pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil || !executed {
				stillPending = true
			} else {
				kube.RecordAnnoPatch(ctx, dep, patch)
				dirtyDeps = true
				if !activeKeys[key] {
					d.RecordTargetHealthy(ctx, CheckNameSchedulerWatchdog, targetKey)
				}
			}
			continue
		}

		if activeKeys[key] {
			stillPending = true
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			stillPending = true
			continue
		}

		if !kube.TryReserveWorkloadKey(ctx, key) {
			stillPending = true
			continue
		}
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameSchedulerWatchdog, "restore-deploy/"+dep.Namespace+"/"+dep.Name), Now: now, SkipPartitionGuard: true})
		if unverifiable {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			d.IncError(ctx)
			break
		}
		if !proceed {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			continue
		}
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
		if !allowed {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			d.RefundFleetBudget(ctx, now)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{
				annoPreemptionOrigReplicas:    nil,
				annoPreemptionTrimmedReplicas: nil,
				annoPreemptionSuspendedUntil:  nil,
			},
			map[string]any{"spec": map[string]any{"replicas": origReplicas}},
		)
		if err != nil {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			d.RefundFleetBudget(ctx, now)
			d.RefundTarget(ctx, CheckNameSchedulerWatchdog, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
			CS:            d.CS,
			Obj:           dep,
			Action:        "restore-preempting-deployment",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "deployment",
			FluxKey:       "deployment/" + dep.Namespace + "/" + dep.Name,
			TargetModule:  CheckNameSchedulerWatchdog,
			TargetKey:     targetKey,
			Policy:        d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "restore preempting Deployment failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if !executed {
			stillPending = true
			kube.ReleaseWorkloadKey(ctx, key)
			continue
		}
		kube.RecordAnnoPatch(ctx, dep, patch)
		dirtyDeps = true
		d.RecordTargetHealthy(ctx, CheckNameSchedulerWatchdog, targetKey)
		log.Info("ACTION: auto-restored Deployment replicas after preemption breaker TTL",
			"deployment", dep.Namespace+"/"+dep.Name, "replicas", origReplicas)
	}
	if dirtyDeps {
		d.InvalidateDeployments(ctx)
	}
	return stillPending
}

func parsePositiveInt32(s string) (int32, bool) {
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 32)
	if err != nil || v <= 0 {
		return 0, false
	}
	return int32(v), true
}
