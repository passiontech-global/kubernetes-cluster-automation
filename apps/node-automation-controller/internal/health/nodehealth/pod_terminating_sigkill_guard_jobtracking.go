// pod_terminating_sigkill_guard_jobtracking.go — Wave 14A.2 Batch Job
// batch.kubernetes.io/job-tracking finalizer wedge detection + default-ON
// guarded finalizer strip, and IndexedJob partial-completion deadlock detection
// inside pod-terminating-sigkill-guard.
//
// Emits node_automation_job_tracking_wedge{namespace,kind,name,reason} +
// cooldown-deduped Warning Events (JobTrackingWedged).
// Default-ON remediation (NODE_AUTOMATION_JOB_TRACKING_STRIP_ENABLED=true):
// after 2 consecutive sweeps + live Jobs.Get confirming owner Job is NotFound,
// strips batch.kubernetes.io/job-tracking from Pod.metadata.finalizers via
// merge patch carrying metadata.resourceVersion precondition (cap 5/sweep,
// full dry-run, HealAllowed, maintenance mutex, and fleet heal budget).
package nodehealth

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	jobTrackingFinalizer        = "batch.kubernetes.io/job-tracking"
	jobTrackingCompletionIndex  = "batch.kubernetes.io/job-completion-index"
	jobTrackingOrphanMinAge     = 10 * time.Minute
	indexedJobStallMinAge       = 30 * time.Minute
	jobTrackingConfirmSweeps    = 2
	jobTrackingMaxStripPerSweep = 5
	jobTrackingEventReason      = "JobTrackingWedged"
	jobTrackingReasonOrphan     = "job_tracking_orphan"
	jobTrackingReasonIndexed    = "indexed_job_stalled"
)

var jobTrackingWedgeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_job_tracking_wedge",
	Help: "1 while a Pod holds batch.kubernetes.io/job-tracking for a deleted Job (>=10m) or an IndexedJob is stalled at partial completions (>=30m).",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(jobTrackingWedgeGauge)
}

type jobTrackingFinding struct {
	kind    string
	ns      string
	name    string
	reason  string
	uid     types.UID
	apiVer  string
	pod     *corev1.Pod
	jobName string
	detail  string
}

func (c *podTerminatingSigkillGuardCheck) scanJobTrackingAndIndexedDeadlocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	jtRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	jobs, err := c.AllJobs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list jobs: %w", err))
		}
		jtRep.CarryLedgerTo(&c.jobTrackingEmitted, "job list error", summaryRep, nil)
		return
	}

	jobByKey := make(map[string]*batchv1.Job, len(jobs))
	for i := range jobs {
		jobByKey[jobs[i].Namespace+"/"+jobs[i].Name] = &jobs[i]
	}

	podsByJob := map[string][]*corev1.Pod{}
	liveFS := map[string]bool{}
	liveStreaks := map[string]bool{}
	var findings []jobTrackingFinding

	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		jobOwner := podJobOwnerName(pod)
		if jobOwner != "" {
			podsByJob[pod.Namespace+"/"+jobOwner] = append(podsByJob[pod.Namespace+"/"+jobOwner], pod)
		}
		if jobOwner == "" || !slices.Contains(pod.Finalizers, jobTrackingFinalizer) {
			continue
		}
		if jobByKey[pod.Namespace+"/"+jobOwner] != nil {
			continue
		}
		var aged bool
		if pod.DeletionTimestamp != nil && !pod.DeletionTimestamp.IsZero() {
			aged = now.Sub(pod.DeletionTimestamp.Time) >= jobTrackingOrphanMinAge
		} else {
			fsKey := "jt-fin/" + pod.Namespace + "/" + pod.Name
			liveFS[fsKey] = true
			aged = probefw.Persisted(&c.jobTrackingFirstSeen, fsKey, now, jobTrackingOrphanMinAge, log)
		}
		if !aged {
			continue
		}
		findings = append(findings, jobTrackingFinding{
			kind:    "Pod",
			ns:      pod.Namespace,
			name:    pod.Name,
			reason:  jobTrackingReasonOrphan,
			uid:     pod.UID,
			apiVer:  "v1",
			pod:     pod,
			jobName: jobOwner,
			detail:  fmt.Sprintf("finalizer %s pinned while owner Job %s/%s is NotFound", jobTrackingFinalizer, pod.Namespace, jobOwner),
		})
	}

	for i := range jobs {
		job := &jobs[i]
		if job.DeletionTimestamp != nil || kube.JobTerminal(job) {
			continue
		}
		if job.Spec.CompletionMode == nil || *job.Spec.CompletionMode != batchv1.IndexedCompletion ||
			job.Spec.Completions == nil || *job.Spec.Completions <= 0 {
			continue
		}
		if job.Status.Succeeded >= *job.Spec.Completions {
			continue
		}
		since := job.CreationTimestamp.Time
		if job.Status.StartTime != nil && !job.Status.StartTime.IsZero() {
			since = job.Status.StartTime.Time
		}
		if since.IsZero() || now.Sub(since) < indexedJobStallMinAge {
			continue
		}
		stuckIdx := findStuckIndexedJobPod(podsByJob[job.Namespace+"/"+job.Name], now, indexedJobStallMinAge)
		if stuckIdx == "" && job.Status.Failed == 0 {
			continue
		}
		detail := fmt.Sprintf("IndexedJob succeeded=%d/%d >=30m (stuck index=%s failed=%d)",
			job.Status.Succeeded, *job.Spec.Completions, cmp.Or(stuckIdx, "unknown"), job.Status.Failed)
		findings = append(findings, jobTrackingFinding{
			kind:   "Job",
			ns:     job.Namespace,
			name:   job.Name,
			reason: jobTrackingReasonIndexed,
			uid:    job.UID,
			apiVer: "batch/v1",
			detail: detail,
		})
	}

	slices.SortFunc(findings, func(a, b jobTrackingFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		return cmp.Compare(a.name, b.name)
	})

	events := 0
	var stripCands []jobTrackingFinding
	for _, f := range findings {
		tupleKey := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		jtRep.Flag(jobTrackingWedgeGauge, tupleKey, []string{f.ns, f.kind, f.name, f.reason})
		summaryRep.Find(fmt.Sprintf("%s:%s/%s(%s)", f.reason, f.ns, f.name, f.detail))
		if events < podTerminatingMaxEventsPerSweep {
			cdKey := "jobtrack." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, podTerminatingEventCooldown, now, kube.WarningEvent{
				Namespace: f.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVer,
					Kind:       f.kind,
					Namespace:  f.ns,
					Name:       f.name,
					UID:        f.uid,
				},
				Reason:            jobTrackingEventReason,
				Note:              fmt.Sprintf("%s %s/%s: %s", f.kind, f.ns, f.name, f.detail),
				ReportingInstance: cmp.Or(c.Name, CheckNamePodTerminatingSigkillGuard),
				Now:               now,
			}) {
				events++
			}
		}

		if f.reason == jobTrackingReasonOrphan && f.pod != nil {
			sk := f.ns + "/" + f.name
			liveStreaks[sk] = true
			if c.jobTrackingStreak.Hit(sk) >= jobTrackingConfirmSweeps {
				stripCands = append(stripCands, f)
			}
		}
	}

	c.jobTrackingFirstSeen.Prune(func(k string) bool { return liveFS[k] })
	c.jobTrackingStreak.Prune(func(k string) bool { return liveStreaks[k] })

	if c.jobTrackingStripEnabled && len(stripCands) > 0 {
		c.stripOrphanJobTrackingFinalizers(ctx, log, now, stripCands)
	}
}

func podJobOwnerName(pod *corev1.Pod) string {
	for _, ref := range pod.OwnerReferences {
		if ref.Kind == "Job" && ref.Name != "" {
			return ref.Name
		}
	}
	return ""
}

func findStuckIndexedJobPod(pods []*corev1.Pod, now time.Time, minAge time.Duration) string {
	for _, p := range pods {
		idx := p.Annotations[jobTrackingCompletionIndex]
		if idx == "" {
			idx = p.Labels[jobTrackingCompletionIndex]
		}
		if p.Status.Phase == corev1.PodPending && !p.CreationTimestamp.IsZero() && now.Sub(p.CreationTimestamp.Time) >= minAge {
			return cmp.Or(idx, p.Name)
		}
		for _, cs := range allContainerStatuses(p) {
			if w := cs.State.Waiting; w != nil {
				switch w.Reason {
				case "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError":
					return cmp.Or(idx, p.Name)
				}
			}
		}
	}
	return ""
}

func (c *podTerminatingSigkillGuardCheck) stripOrphanJobTrackingFinalizers(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cands []jobTrackingFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePodTerminatingSigkillGuard)
	stripped := 0
	for _, f := range cands {
		if stripped >= jobTrackingMaxStripPerSweep {
			break
		}
		ck := probefw.SelfHealKey(CheckNamePodTerminatingSigkillGuard, "jobtracking/"+f.ns+"/"+f.name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: ck, Cooldown: podTerminatingHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		// Live Jobs.Get fail-closed check: only strip when owner Job is confirmed NotFound.
		_, jobErr := c.CS.BatchV1().Jobs(f.ns).Get(ctx, f.jobName, metav1.GetOptions{})
		if !apierrors.IsNotFound(jobErr) {
			heal.RefundGrant(now)
			log.Info("ABORT: job-tracking finalizer strip deferred (owner Job still present or unreadable)",
				"pod", f.ns+"/"+f.name, "job", f.jobName, "error", jobErr)
			continue
		}

		livePod, podErr := c.CS.CoreV1().Pods(f.ns).Get(ctx, f.name, metav1.GetOptions{})
		if podErr != nil || !slices.Contains(livePod.Finalizers, jobTrackingFinalizer) {
			heal.RefundGrant(now)
			continue
		}
		remaining := make([]string, 0, len(livePod.Finalizers)-1)
		for _, fin := range livePod.Finalizers {
			if fin != jobTrackingFinalizer {
				remaining = append(remaining, fin)
			}
		}
		patchDoc := map[string]any{
			"metadata": map[string]any{
				"resourceVersion": livePod.ResourceVersion,
				"finalizers":      remaining,
			},
		}
		payload, merr := json.Marshal(patchDoc)
		if merr != nil {
			heal.RefundGrant(now)
			c.IncError(ctx)
			continue
		}

		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           livePod,
			Action:        "strip-job-tracking-finalizer",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.CoreV1().Pods(f.ns).Patch(pctx, f.name, types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) && !apierrors.IsForbidden(perr) {
				c.IncError(ctx)
				log.Error(perr, "strip job-tracking finalizer patch failed", "pod", f.ns+"/"+f.name)
			}
			continue
		}
		if !executed {
			continue
		}
		c.Heals.Stamp(ck, now)
		c.InvalidatePods(ctx)
		stripped++
		log.Info("PATCH: stripped orphaned batch.kubernetes.io/job-tracking finalizer",
			"pod", f.ns+"/"+f.name, "missingJob", f.jobName)
	}
}
