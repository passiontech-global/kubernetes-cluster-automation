// scheduler_watchdog_preemption.go — W10-4 PriorityClass preemption loop
// attribution, metric/event reporting, and opt-in breaker remediation
// (Job suspend / Deployment pending-surplus trim with 30m TTL restore).
// Split out of scheduler_watchdog.go.
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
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

const (
	schedulerPreemptionLoopWindow     = 10 * time.Minute
	schedulerPreemptionLoopMinVictims = 5

	schedulerPreemptionEventReason   = "PreemptionLoopDetected"
	schedulerPreemptionEventCooldown = 30 * time.Minute
	schedulerPreemptionHealCooldown  = 30 * time.Minute
	schedulerPreemptionBreakerTTL    = 30 * time.Minute

	annoPreemptionSuspendedUntil  = "passiontech.dev/preemption-suspended-until"
	annoPreemptionOrigReplicas    = "passiontech.dev/preemption-orig-replicas"
	annoPreemptionTrimmedReplicas = "passiontech.dev/preemption-trimmed-replicas"
	labelPlatformTier             = "platform.passiontech.dev/tier"
	platformTierSystem            = "system"
)

var (
	preemptorPodNSRe   = regexp.MustCompile(`(?i)preempted\s+by\s+(?:pod\s+)?([a-z0-9.-]+)/([a-z0-9.-]+)`)
	preemptorPodNameRe = regexp.MustCompile(`(?i)preempted\s+by\s+pod\s+([a-z0-9.-]+)`)
	preemptorNodeRe    = regexp.MustCompile(`(?i)\bon\s+node\s+([a-z0-9.-]+)`)
)

type preemptionLoopTarget struct {
	ns        string
	kind      string
	workload  string
	victims   int
	samplePod *corev1.Pod
}

func (p *schedulerWatchdogCheck) scanPreemptionLoops(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	preemptedEvents []corev1.Event,
	pods []corev1.Pod,
	rep *probefw.SweepReport,
) {
	p.preemptionEventCooldown.PruneExpired(now, schedulerPreemptionEventCooldown)

	// Index candidate Pending/Unschedulable pods (never touch SchedulingGated pods).
	pendingByKey := make(map[string]*corev1.Pod)
	nominatedByNode := make(map[string][]*corev1.Pod)
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodPending ||
			pod.Spec.NodeName != "" ||
			len(pod.Spec.SchedulingGates) > 0 {
			continue
		}
		if pod.Spec.Priority != nil && *pod.Spec.Priority <= 0 {
			continue
		}
		if !podIsUnschedulableOrNominating(pod) {
			continue
		}
		pendingByKey[pod.Namespace+"/"+pod.Name] = pod
		if pod.Status.NominatedNodeName != "" && podIsExplicitHighPriority(pod) {
			nominatedByNode[pod.Status.NominatedNodeName] = append(nominatedByNode[pod.Status.NominatedNodeName], pod)
		}
	}

	// Attribute recent Preempted events (<=10m) to Pending/Unschedulable preemptor pods.
	victimsByPod := make(map[string]int)
	if len(pendingByKey) > 0 {
		for i := range preemptedEvents {
			ev := &preemptedEvents[i]
			d := now.Sub(kube.EventTime(ev))
			if d < 0 || d > schedulerPreemptionLoopWindow {
				continue
			}
			preemptor := attributePreemptorPod(ev, pendingByKey, nominatedByNode)
			if preemptor == nil {
				continue
			}
			cnt := 1
			if ev.Count > 1 && !ev.FirstTimestamp.IsZero() {
				fd := now.Sub(ev.FirstTimestamp.Time)
				if fd >= 0 && fd <= schedulerPreemptionLoopWindow {
					cnt = int(ev.Count)
				}
			}
			victimsByPod[preemptor.Namespace+"/"+preemptor.Name] += cnt
		}
	}

	var rss []metav1.PartialObjectMetadata
	if len(victimsByPod) > 0 {
		var rsErr error
		rss, rsErr = p.AllReplicaSets(ctx)
		if rsErr != nil {
			log.Info("WARN: replicasets list failed — preemption loop owner normalization degraded", "error", rsErr)
		}
	}
	rsOwnerByKey := indexReplicaSetOwners(rss)

	// Aggregate victim counts per normalized owner (namespace, kind, workload).
	targetsByKey := make(map[string]*preemptionLoopTarget)
	for podKey, cnt := range victimsByPod {
		pod := pendingByKey[podKey]
		ns, kind, workload := normalizePreemptorOwner(pod, rsOwnerByKey)
		tKey := ns + "/" + kind + "/" + workload
		t, ok := targetsByKey[tKey]
		if !ok {
			t = &preemptionLoopTarget{
				ns:        ns,
				kind:      kind,
				workload:  workload,
				samplePod: pod,
			}
			targetsByKey[tKey] = t
		}
		t.victims += cnt
	}

	var active []*preemptionLoopTarget
	activeKeys := make(map[string]bool)
	for k, t := range targetsByKey {
		if t.victims < schedulerPreemptionLoopMinVictims {
			continue
		}
		active = append(active, t)
		activeKeys[k] = true
	}
	slices.SortFunc(active, func(a, b *preemptionLoopTarget) int {
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		return cmp.Compare(a.workload, b.workload)
	})

	// Load Jobs/Deployments when loops are active (for Event ObjectReference + remediation)
	// or when breaker is enabled (for TTL auto-restore / manual-resume cleanup).
	var jobs []batchv1.Job
	var deps []appsv1.Deployment
	var jobByKey map[string]*batchv1.Job
	var depByKey map[string]*appsv1.Deployment
	needWorkloads := len(active) > 0 || p.preemptionBreakerEnabled
	if needWorkloads {
		var err error
		jobs, err = p.AllJobs(ctx)
		if err != nil {
			log.Info("WARN: jobs list failed during preemption loop check", "error", err)
		} else {
			jobByKey = make(map[string]*batchv1.Job, len(jobs))
			for i := range jobs {
				jobByKey[jobs[i].Namespace+"/"+jobs[i].Name] = &jobs[i]
			}
		}
		deps, err = p.AllDeployments(ctx)
		if err != nil {
			log.Info("WARN: deployments list failed during preemption loop check", "error", err)
		} else {
			depByKey = make(map[string]*appsv1.Deployment, len(deps))
			for i := range deps {
				depByKey[deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
			}
		}
	}

	var stss []appsv1.StatefulSet
	var stsByKey map[string]*appsv1.StatefulSet
	if len(active) > 0 {
		var err error
		stss, err = p.AllStatefulSets(ctx)
		if err != nil {
			log.Info("WARN: statefulsets list failed during preemption loop check", "error", err)
		} else {
			stsByKey = make(map[string]*appsv1.StatefulSet, len(stss))
			for i := range stss {
				stsByKey[stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
			}
		}
	}

	for _, t := range active {
		rep.Emit(preemptionLoopActiveGauge,
			t.ns+"/"+t.kind+"/"+t.workload,
			[]string{t.ns, t.workload, t.kind},
			fmt.Sprintf("preemption loop: %s %s/%s (%d victims in %s)",
				t.kind, t.ns, t.workload, t.victims, schedulerPreemptionLoopWindow))

		regarding := preemptionRegardingRef(t, jobByKey, depByKey, stsByKey)
		cdKey := "preemptionloop." + t.ns + "." + t.kind + "." + t.workload
		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.preemptionEventCooldown, cdKey,
			schedulerPreemptionEventCooldown, now, kube.WarningEvent{
				Namespace:         t.ns,
				Regarding:         regarding,
				Reason:            schedulerPreemptionEventReason,
				Note:              fmt.Sprintf("PriorityClass preemption loop detected: %s %s/%s caused %d Preempted events in %s", t.kind, t.ns, t.workload, t.victims, schedulerPreemptionLoopWindow),
				ReportingInstance: cmp.Or(p.Name, CheckNameSchedulerWatchdog),
			})
	}

	if !p.preemptionBreakerEnabled {
		return
	}

	// Build system namespace lookup for safe remediation filtering.
	nsByName := make(map[string]*corev1.Namespace)
	if namespaces, err := p.AllNamespaces(ctx); err == nil {
		for i := range namespaces {
			nsByName[namespaces[i].Name] = &namespaces[i]
		}
	} else {
		log.Info("WARN: namespaces list failed — preemption breaker remediation fail-closed", "error", err)
		return
	}

	// Count Running pods per Deployment so we NEVER scale below Running pods.
	runningByDep := countRunningPodsByDeployment(pods, rsOwnerByKey)

	p.reconcilePreemptionRestores(ctx, log, now, jobs, deps, activeKeys)
	p.remediatePreemptionLoops(ctx, log, now, active, nsByName, jobByKey, depByKey, runningByDep)
}

func podIsUnschedulableOrNominating(pod *corev1.Pod) bool {
	if pod.Status.NominatedNodeName != "" {
		return true
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
			return true
		}
	}
	return false
}

func podIsExplicitHighPriority(pod *corev1.Pod) bool {
	if pod.Spec.Priority != nil && *pod.Spec.Priority > 0 {
		return true
	}
	return pod.Spec.PriorityClassName != ""
}

func attributePreemptorPod(
	ev *corev1.Event,
	pendingByKey map[string]*corev1.Pod,
	nominatedByNode map[string][]*corev1.Pod,
) *corev1.Pod {
	if ev.Related != nil && ev.Related.Kind == "Pod" && ev.Related.Name != "" {
		ns := ev.Related.Namespace
		if ns == "" {
			ns = ev.Namespace
		}
		if p := pendingByKey[ns+"/"+ev.Related.Name]; p != nil {
			return p
		}
	}
	if m := preemptorPodNSRe.FindStringSubmatch(ev.Message); m != nil {
		if p := pendingByKey[m[1]+"/"+m[2]]; p != nil {
			return p
		}
	}
	if m := preemptorPodNameRe.FindStringSubmatch(ev.Message); m != nil {
		if p := pendingByKey[ev.Namespace+"/"+m[1]]; p != nil {
			return p
		}
	}
	if m := preemptorNodeRe.FindStringSubmatch(ev.Message); m != nil {
		cands := nominatedByNode[m[1]]
		if len(cands) == 1 {
			return cands[0]
		}
		if len(cands) > 1 {
			best := cands[0]
			for _, c := range cands[1:] {
				bp := ptr.Deref(best.Spec.Priority, 0)
				cp := ptr.Deref(c.Spec.Priority, 0)
				if cp > bp || (cp == bp && c.Namespace+"/"+c.Name < best.Namespace+"/"+best.Name) {
					best = c
				}
			}
			return best
		}
	}
	return nil
}

func indexReplicaSetOwners(rss []metav1.PartialObjectMetadata) map[string]metav1.OwnerReference {
	out := make(map[string]metav1.OwnerReference, len(rss))
	for i := range rss {
		if ctrl := metav1.GetControllerOf(&rss[i]); ctrl != nil {
			out[rss[i].Namespace+"/"+rss[i].Name] = *ctrl
		}
	}
	return out
}

func normalizePreemptorOwner(pod *corev1.Pod, rsOwners map[string]metav1.OwnerReference) (ns, kind, workload string) {
	ns = pod.Namespace
	if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Name != "" {
		if ctrl.Kind == "ReplicaSet" {
			if owner, ok := rsOwners[ns+"/"+ctrl.Name]; ok && owner.Name != "" {
				return ns, owner.Kind, owner.Name
			}
			if depName := kube.DeploymentFromReplicaSetName(ctrl.Name); depName != "" {
				return ns, "Deployment", depName
			}
			return ns, "ReplicaSet", ctrl.Name
		}
		return ns, ctrl.Kind, ctrl.Name
	}
	// Never emit ephemeral pod names into Prometheus labels.
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		if v := pod.Labels[k]; v != "" {
			return ns, "Pod", v
		}
	}
	if gen := strings.TrimRight(pod.GenerateName, "-"); gen != "" {
		return ns, "Pod", gen
	}
	return ns, "Pod", "_standalone"
}

func countRunningPodsByDeployment(pods []corev1.Pod, rsOwners map[string]metav1.OwnerReference) map[string]int {
	counts := make(map[string]int)
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		ns, kind, workload := normalizePreemptorOwner(pod, rsOwners)
		if kind == "Deployment" {
			counts[ns+"/"+workload]++
		}
	}
	return counts
}

func preemptionRegardingRef(
	t *preemptionLoopTarget,
	jobByKey map[string]*batchv1.Job,
	depByKey map[string]*appsv1.Deployment,
	stsByKey map[string]*appsv1.StatefulSet,
) corev1.ObjectReference {
	key := t.ns + "/" + t.workload
	switch t.kind {
	case "Job":
		if j := jobByKey[key]; j != nil {
			return corev1.ObjectReference{
				APIVersion: "batch/v1",
				Kind:       "Job",
				Namespace:  j.Namespace,
				Name:       j.Name,
				UID:        j.UID,
			}
		}
	case "Deployment":
		if d := depByKey[key]; d != nil {
			return corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Namespace:  d.Namespace,
				Name:       d.Name,
				UID:        d.UID,
			}
		}
	case "StatefulSet":
		if s := stsByKey[key]; s != nil {
			return corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "StatefulSet",
				Namespace:  s.Namespace,
				Name:       s.Name,
				UID:        s.UID,
			}
		}
	}
	if t.samplePod != nil {
		return corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  t.samplePod.Namespace,
			Name:       t.samplePod.Name,
			UID:        t.samplePod.UID,
		}
	}
	return corev1.ObjectReference{
		Kind:      t.kind,
		Namespace: t.ns,
		Name:      t.workload,
	}
}

func isSystemPreemptionTarget(ns string, nsByName map[string]*corev1.Namespace, labels map[string]string) bool {
	if probefw.IsProtectedSystemNamespace(ns) {
		return true
	}
	if nsObj := nsByName[ns]; nsObj != nil && nsObj.Labels[labelPlatformTier] == platformTierSystem {
		return true
	}
	return labels[labelPlatformTier] == platformTierSystem
}

func (p *schedulerWatchdogCheck) remediatePreemptionLoops(
	ctx context.Context,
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
			p.suspendPreemptingJob(ctx, log, now, job)

		case "Deployment":
			dep := depByKey[key]
			if dep == nil || dep.DeletionTimestamp != nil {
				continue
			}
			if isSystemPreemptionTarget(t.ns, nsByName, dep.Labels) {
				log.Info("skip preemption breaker on system Deployment (alert+Event only)", "deployment", key)
				continue
			}
			p.trimPreemptingDeployment(ctx, log, now, dep, runningByDep[key])

		default:
			// StatefulSets and other kinds: alert + Event ONLY.
			log.V(1).Info("preemption loop on non-remediable kind (alert+Event only)",
				"kind", t.kind, "workload", key)
		}
	}
}

func (p *schedulerWatchdogCheck) suspendPreemptingJob(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	job *batchv1.Job,
) {
	healKey := probefw.SelfHealKey(CheckNameSchedulerWatchdog, "preemption-job/"+job.Namespace+"/"+job.Name)
	proceed, unverifiable := p.HealAllowed(ctx, log, &p.Heals, healKey, schedulerPreemptionHealCooldown, now)
	if unverifiable {
		metrics.IncError(p.Name)
		return
	}
	if !proceed {
		return
	}

	targetKey := "Job/" + job.Namespace + "/" + job.Name
	allowed, reason := heal.TryAcquireTarget(CheckNameSchedulerWatchdog, targetKey, now)
	if !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: preemption job suspend circuit open", "job", job.Namespace+"/"+job.Name, "reason", reason)
		return
	}

	until := now.Add(schedulerPreemptionBreakerTTL).UTC().Format(time.RFC3339)
	patch, err := kube.MergePatchAnnosWithFields(
		map[string]any{annoPreemptionSuspendedUntil: until},
		map[string]any{"spec": map[string]any{"suspend": true}},
	)
	if err != nil {
		heal.RefundGrant(now)
		heal.RefundTarget(CheckNameSchedulerWatchdog, targetKey, now)
		metrics.IncError(p.Name)
		return
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           job,
		Action:        "suspend-preempting-job",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "job",
		FluxKey:       "job/" + job.Namespace + "/" + job.Name,
		TargetModule:  CheckNameSchedulerWatchdog,
		TargetKey:     targetKey,
	}, func(pctx context.Context) error {
		_, err := p.CS.BatchV1().Jobs(job.Namespace).Patch(
			pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
		)
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			metrics.IncError(p.Name)
		}
		log.Error(perr, "suspend preempting Job failed", "job", job.Namespace+"/"+job.Name)
		return
	}
	if !executed {
		return
	}
	p.Heals.Stamp(healKey, now)
	kube.RecordAnnoPatch(ctx, job, patch)
	p.InvalidateJobs(ctx)
	log.Info("ACTION: suspended preempting Job with 30m TTL",
		"job", job.Namespace+"/"+job.Name, "until", until)
}

func (p *schedulerWatchdogCheck) trimPreemptingDeployment(
	ctx context.Context,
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
	proceed, unverifiable := p.HealAllowed(ctx, log, &p.Heals, healKey, schedulerPreemptionHealCooldown, now)
	if unverifiable {
		kube.ReleaseWorkloadKey(ctx, wKey)
		metrics.IncError(p.Name)
		return
	}
	if !proceed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return
	}

	targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
	allowed, reason := heal.TryAcquireTarget(CheckNameSchedulerWatchdog, targetKey, now)
	if !allowed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		heal.RefundGrant(now)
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
		heal.RefundGrant(now)
		heal.RefundTarget(CheckNameSchedulerWatchdog, targetKey, now)
		metrics.IncError(p.Name)
		return
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           dep,
		Action:        "trim-preempting-deployment",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "deployment",
		FluxKey:       "deployment/" + dep.Namespace + "/" + dep.Name,
		TargetModule:  CheckNameSchedulerWatchdog,
		TargetKey:     targetKey,
	}, func(pctx context.Context) error {
		_, err := p.CS.AppsV1().Deployments(dep.Namespace).Patch(
			pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
		)
		return err
	})
	if perr != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			metrics.IncError(p.Name)
		}
		log.Error(perr, "trim preempting Deployment failed", "deployment", dep.Namespace+"/"+dep.Name)
		return
	}
	if !executed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return
	}

	p.Heals.Stamp(healKey, now)
	kube.RecordAnnoPatch(ctx, dep, patch)
	p.InvalidateDeployments(ctx)
	log.Info("ACTION: trimmed Pending surplus replicas on preempting Deployment",
		"deployment", dep.Namespace+"/"+dep.Name,
		"from", specReplicas, "to", floorReplicas, "orig", origReplicas, "until", until)
}

func (p *schedulerWatchdogCheck) reconcilePreemptionRestores(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	jobs []batchv1.Job,
	deps []appsv1.Deployment,
	activeKeys map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerWatchdog)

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
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    job,
				Action: "clear-preemption-job-anno",
				Now:    now,
			}, func(pctx context.Context) error {
				_, err := p.CS.BatchV1().Jobs(job.Namespace).Patch(
					pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				log.V(1).Info("WARN: clear Job preemption annotation failed", "job", job.Namespace+"/"+job.Name, "error", perr)
				continue
			}
			if executed {
				kube.RecordAnnoPatch(ctx, job, patch)
				dirtyJobs = true
				if !activeKeys[key] {
					heal.RecordTargetHealthy(CheckNameSchedulerWatchdog, targetKey)
				}
			}
			continue
		}

		if activeKeys[key] {
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			continue
		}

		proceed, unverifiable := p.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameSchedulerWatchdog, "restore-job/"+job.Namespace+"/"+job.Name), 0, now)
		if unverifiable {
			metrics.IncError(p.Name)
			return
		}
		if !proceed {
			continue
		}
		allowed, _ := heal.TryAcquireTarget(CheckNameSchedulerWatchdog, targetKey, now)
		if !allowed {
			heal.RefundGrant(now)
			continue
		}
		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoPreemptionSuspendedUntil: nil},
			map[string]any{"spec": map[string]any{"suspend": false}},
		)
		if err != nil {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameSchedulerWatchdog, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            p.CS,
			Obj:           job,
			Action:        "restore-preempting-job",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "job",
			FluxKey:       "job/" + job.Namespace + "/" + job.Name,
			TargetModule:  CheckNameSchedulerWatchdog,
			TargetKey:     targetKey,
		}, func(pctx context.Context) error {
			_, err := p.CS.BatchV1().Jobs(job.Namespace).Patch(
				pctx, job.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				metrics.IncError(p.Name)
			}
			log.Error(perr, "restore preempting Job failed", "job", job.Namespace+"/"+job.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, job, patch)
			dirtyJobs = true
			heal.RecordTargetHealthy(CheckNameSchedulerWatchdog, targetKey)
			log.Info("ACTION: auto-restored preempting Job after TTL", "job", job.Namespace+"/"+job.Name)
		}
	}
	if dirtyJobs {
		p.InvalidateJobs(ctx)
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
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    dep,
				Action: "clear-preemption-deploy-anno",
				Now:    now,
			}, func(pctx context.Context) error {
				_, err := p.CS.AppsV1().Deployments(dep.Namespace).Patch(
					pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr == nil && executed {
				kube.RecordAnnoPatch(ctx, dep, patch)
				dirtyDeps = true
				if !activeKeys[key] {
					heal.RecordTargetHealthy(CheckNameSchedulerWatchdog, targetKey)
				}
			}
			continue
		}

		if activeKeys[key] {
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			continue
		}

		if !kube.TryReserveWorkloadKey(ctx, key) {
			continue
		}
		proceed, unverifiable := p.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameSchedulerWatchdog, "restore-deploy/"+dep.Namespace+"/"+dep.Name), 0, now)
		if unverifiable {
			kube.ReleaseWorkloadKey(ctx, key)
			metrics.IncError(p.Name)
			return
		}
		if !proceed {
			kube.ReleaseWorkloadKey(ctx, key)
			continue
		}
		allowed, _ := heal.TryAcquireTarget(CheckNameSchedulerWatchdog, targetKey, now)
		if !allowed {
			kube.ReleaseWorkloadKey(ctx, key)
			heal.RefundGrant(now)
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
			kube.ReleaseWorkloadKey(ctx, key)
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameSchedulerWatchdog, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            p.CS,
			Obj:           dep,
			Action:        "restore-preempting-deployment",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "deployment",
			FluxKey:       "deployment/" + dep.Namespace + "/" + dep.Name,
			TargetModule:  CheckNameSchedulerWatchdog,
			TargetKey:     targetKey,
		}, func(pctx context.Context) error {
			_, err := p.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			kube.ReleaseWorkloadKey(ctx, key)
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				metrics.IncError(p.Name)
			}
			log.Error(perr, "restore preempting Deployment failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if !executed {
			kube.ReleaseWorkloadKey(ctx, key)
			continue
		}
		kube.RecordAnnoPatch(ctx, dep, patch)
		dirtyDeps = true
		heal.RecordTargetHealthy(CheckNameSchedulerWatchdog, targetKey)
		log.Info("ACTION: auto-restored Deployment replicas after preemption breaker TTL",
			"deployment", dep.Namespace+"/"+dep.Name, "replicas", origReplicas)
	}
	if dirtyDeps {
		p.InvalidateDeployments(ctx)
	}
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
