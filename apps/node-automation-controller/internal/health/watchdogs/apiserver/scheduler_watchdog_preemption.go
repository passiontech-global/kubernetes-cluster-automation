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
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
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
			d := now.Sub(k8sevents.EventTime(ev))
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
			schedulerPreemptionEventCooldown, now, k8sevents.WarningEvent{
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
