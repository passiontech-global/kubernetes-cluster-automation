// quota_pressure_gc.go — health check "quota-pressure-gc" (P11):
// consumes the sweep-memoized AllResourceQuotas census and triggers on-demand,
// strictly bounded namespace garbage collection whenever any non-system
// namespace exceeds >=85% of hard quota on pods/count/pods,
// secrets/count/secrets, or jobs.batch/count/jobs:
//
//  1. Reaps strictly terminal Succeeded/Failed/Evicted pods older than 15m
//     (UID-preconditioned, cap 25/ns/sweep, SharedCensus.MarkPodDeleted).
//  2. Reaps strictly terminal Succeeded/Failed Jobs without active owner
//     retention constraints or TTLSecondsAfterFinished (cap 20/ns/sweep).
//  3. Reaps status=superseded sh.helm.release.v1.* Secrets beyond the latest 3
//     per release (strictly preserving deployed, pending-*, and failed,
//     cap 20/ns/sweep).
//
// Guardrails:
//   - Default-ON (NODE_AUTOMATION_QUOTA_PRESSURE_GC_ENABLED=true).
//   - NEVER increases quotas, NEVER deletes Running/Pending pods or active
//     Helm Secrets.
//   - 15m per-namespace cooldown + heal.Gate + dry-run / self-heal wrappers.
package resources

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameQuotaPressureGC is the registry check ID for P11.
	CheckNameQuotaPressureGC = "quota-pressure-gc"

	envQuotaPressureGCEnabled = "NODE_AUTOMATION_QUOTA_PRESSURE_GC_ENABLED"

	quotaPressureThreshold       = 0.85
	quotaPressurePodMinAge       = 15 * time.Minute
	quotaPressureNSCooldown      = 15 * time.Minute
	quotaPressurePodCapPerNS     = 25
	quotaPressureJobCapPerNS     = 20
	quotaPressureSecretCapPerNS  = 20
	quotaPressureHelmKeepPerRel  = 3
	quotaPressureEventCooldown   = 30 * time.Minute
	quotaPressureEventMaxSweep   = 10
	quotaPressureEventReason     = "QuotaPressureGCTriggered"
	quotaPressureHelmReleaseType = corev1.SecretType("helm.sh/release.v1")
)

var quotaPressureWatchedResources = map[corev1.ResourceName]bool{
	corev1.ResourcePods:                     true,
	corev1.ResourceName("count/pods"):       true,
	corev1.ResourceSecrets:                  true,
	corev1.ResourceName("count/secrets"):    true,
	corev1.ResourceName("jobs.batch"):       true,
	corev1.ResourceName("count/jobs"):       true,
	corev1.ResourceName("count/jobs.batch"): true,
}

var quotaPressureGCGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_quota_pressure_gc",
	Help: "1 while a non-system namespace exceeds >=85% ResourceQuota utilization on pods, secrets, or jobs.",
}, []string{"namespace", "resource"})

func init() {
	ctrlmetrics.Registry.MustRegister(quotaPressureGCGauge)
}

type quotaPressureGCCheck struct {
	gcEnabled  bool
	nsCooldown state.CooldownSet
}

// NewQuotaPressureGC constructs the quota-pressure-gc health check, resolving
// NODE_AUTOMATION_QUOTA_PRESSURE_GC_ENABLED (default true) once at setup.
func NewQuotaPressureGC(d *probefw.Deps) probefw.Check {
	c := &quotaPressureGCCheck{
		gcEnabled: envx.Gate(envQuotaPressureGCEnabled, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameQuotaPressureGC,
		Gauge:         quotaPressureGCGauge,
		WhyPrefix:     "namespace quota pressure (>=85%): ",
		EventCooldown: quotaPressureEventCooldown,
		EventMaxSweep: quotaPressureEventMaxSweep,
		Run:           c.run,
	})
}

type quotaPressureHit struct {
	resource string
	used     float64
	hard     float64
	ratio    float64
}

func (c *quotaPressureGCCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	deps := sc.Deps
	if deps.Policy != nil {
		ctx = heal.WithPolicy(ctx, deps.Policy)
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameQuotaPressureGC)
	c.nsCooldown.PruneExpired(sc.Now, quotaPressureNSCooldown)

	quotas, err := deps.AllResourceQuotas(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("quota-pressure-gc skipped (403 resourcequotas)", "error", err)
			return sc.CarryFinish("resourcequotas list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list resourcequotas: %w", err)}
	}

	hitsByNS := collectQuotaPressureHits(quotas)
	if len(hitsByNS) == 0 {
		return sc.Finish()
	}

	for _, ns := range slices.Sorted(maps.Keys(hitsByNS)) {
		hits := hitsByNS[ns]
		for _, h := range hits {
			tupleKey := ns + "/" + h.resource
			detail := fmt.Sprintf("%s %s %.0f/%.0f (%.0f%%)", ns, h.resource, h.used, h.hard, h.ratio*100)
			sc.Emit(tupleKey, []string{ns, h.resource}, detail)
		}
	}

	if !c.gcEnabled {
		return sc.Finish()
	}

	allPods, podErr := deps.AllPods(ctx)
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			sc.Log.V(1).Info("quota-pressure-gc pod list skipped (403)", "error", podErr)
		} else {
			sc.Report.InfraErr(fmt.Errorf("list pods: %w", podErr))
			return sc.Finish()
		}
	}
	allJobs, jobErr := deps.AllJobs(ctx)
	if jobErr != nil {
		if apierrors.IsForbidden(jobErr) {
			sc.Log.V(1).Info("quota-pressure-gc job list skipped (403)", "error", jobErr)
		} else {
			sc.Report.InfraErr(fmt.Errorf("list jobs: %w", jobErr))
			return sc.Finish()
		}
	}
	allCronJobs, cronErr := deps.AllCronJobs(ctx)
	liveCronJobs := map[string]bool{}
	if cronErr == nil {
		for i := range allCronJobs {
			if allCronJobs[i].DeletionTimestamp == nil {
				liveCronJobs[allCronJobs[i].Namespace+"/"+allCronJobs[i].Name] = true
			}
		}
	}
	allHelmSecrets, helmErr := deps.AllHelmReleaseSecretMeta(ctx)
	if helmErr != nil && !apierrors.IsForbidden(helmErr) {
		deps.IncError(ctx)
		sc.Log.Info("WARN: list helm release secret metadata failed in quota-pressure-gc", "error", helmErr)
	} else if apierrors.IsForbidden(helmErr) {
		sc.Log.V(1).Info("quota-pressure-gc helm release secret metadata list skipped (403)", "error", helmErr)
	}

	podsByNS := make(map[string][]*corev1.Pod)
	for i := range allPods {
		p := &allPods[i]
		if hitsByNS[p.Namespace] != nil {
			podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
		}
	}
	jobsByNS := make(map[string][]*batchv1.Job)
	for i := range allJobs {
		j := &allJobs[i]
		if hitsByNS[j.Namespace] != nil {
			jobsByNS[j.Namespace] = append(jobsByNS[j.Namespace], j)
		}
	}
	helmSecretsByNS := make(map[string][]*corev1.Secret)
	for i := range allHelmSecrets {
		s := &allHelmSecrets[i]
		if hitsByNS[s.Namespace] != nil {
			helmSecretsByNS[s.Namespace] = append(helmSecretsByNS[s.Namespace], s)
		}
	}

	for _, ns := range slices.Sorted(maps.Keys(hitsByNS)) {
		c.gcNamespace(ctx, sc, ns, podsByNS[ns], jobsByNS[ns], helmSecretsByNS[ns], liveCronJobs, cronErr == nil)
	}

	return sc.Finish()
}

func collectQuotaPressureHits(quotas []corev1.ResourceQuota) map[string][]quotaPressureHit {
	out := make(map[string][]quotaPressureHit)
	for i := range quotas {
		rq := &quotas[i]
		if rq.DeletionTimestamp != nil ||
			probefw.IsProtectedSystemNamespace(rq.Namespace) ||
			probefw.IsCoreSystemNamespace(rq.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(rq.Namespace) {
			continue
		}
		for resName := range quotaPressureWatchedResources {
			hardQ, ok := rq.Status.Hard[resName]
			if !ok || hardQ.IsZero() {
				hardQ, ok = rq.Spec.Hard[resName]
				if !ok || hardQ.IsZero() {
					continue
				}
			}
			usedQ := rq.Status.Used[resName]
			hard := hardQ.AsApproximateFloat64()
			used := usedQ.AsApproximateFloat64()
			if hard <= 0 {
				continue
			}
			ratio := used / hard
			if ratio < quotaPressureThreshold {
				continue
			}
			out[rq.Namespace] = append(out[rq.Namespace], quotaPressureHit{
				resource: string(resName),
				used:     used,
				hard:     hard,
				ratio:    ratio,
			})
		}
	}
	for ns := range out {
		slices.SortFunc(out[ns], func(a, b quotaPressureHit) int {
			return strings.Compare(a.resource, b.resource)
		})
	}
	return out
}

func (c *quotaPressureGCCheck) gcNamespace(
	ctx context.Context,
	sc *probefw.SweepContext,
	ns string,
	nsPods []*corev1.Pod,
	nsJobs []*batchv1.Job,
	nsHelmSecrets []*corev1.Secret,
	liveCronJobs map[string]bool,
	cronJobsKnown bool,
) {
	deps := sc.Deps
	if c.nsCooldown.CooledDown(ns, quotaPressureNSCooldown, sc.Now) {
		return
	}

	podTargets := selectTerminalQuotaPods(nsPods, sc.Now)
	jobTargets := selectTerminalQuotaJobs(nsJobs, liveCronJobs, cronJobsKnown, sc.Now)
	secretTargets := selectSupersededHelmTargets(nsHelmSecrets)

	if len(podTargets) == 0 && len(jobTargets) == 0 && len(secretTargets) == 0 {
		return
	}

	proceed, unverifiable := deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Heals:    &c.nsCooldown,
		Key:      ns,
		Cooldown: quotaPressureNSCooldown,
		Now:      sc.Now,
	})
	if unverifiable {
		deps.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	delPods := reapQuotaPods(ctx, sc, podTargets)
	delJobs := reapQuotaJobs(ctx, sc, jobTargets)
	delSecrets := reapQuotaHelmSecrets(ctx, sc, secretTargets)

	totalDeleted := delPods + delJobs + delSecrets
	if totalDeleted == 0 {
		deps.RefundGrant(ctx, sc.Now)
		return
	}
	c.nsCooldown.Stamp(ns, sc.Now)
	emitQuotaGCEvent(ctx, sc, ns, delPods, delJobs, delSecrets)
}

type quotaPodTarget struct {
	pod      *corev1.Pod
	termTime time.Time
}

func selectTerminalQuotaPods(pods []*corev1.Pod, now time.Time) []quotaPodTarget {
	var out []quotaPodTarget
	for _, pod := range pods {
		if pod == nil || pod.DeletionTimestamp != nil {
			continue
		}
		if !isStrictlyTerminalPod(pod) {
			continue
		}
		termTime := quotaPodTerminalTime(pod)
		if termTime.IsZero() || now.Sub(termTime) <= quotaPressurePodMinAge {
			continue
		}
		out = append(out, quotaPodTarget{pod: pod, termTime: termTime})
	}
	return out
}

func isStrictlyTerminalPod(pod *corev1.Pod) bool {
	if pod.Status.Phase == corev1.PodRunning || pod.Status.Phase == corev1.PodPending {
		return false
	}
	return pod.Status.Phase == corev1.PodSucceeded ||
		pod.Status.Phase == corev1.PodFailed ||
		pod.Status.Reason == "Evicted"
}

func quotaPodTerminalTime(pod *corev1.Pod) time.Time {
	var latest time.Time
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() {
			if cs.State.Terminated.FinishedAt.After(latest) {
				latest = cs.State.Terminated.FinishedAt.Time
			}
		}
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() {
			if cs.State.Terminated.FinishedAt.After(latest) {
				latest = cs.State.Terminated.FinishedAt.Time
			}
		}
	}
	if !latest.IsZero() {
		return latest
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionFalse && !cond.LastTransitionTime.IsZero() {
			return cond.LastTransitionTime.Time
		}
	}
	if pod.Status.StartTime != nil && !pod.Status.StartTime.IsZero() {
		return pod.Status.StartTime.Time
	}
	return pod.CreationTimestamp.Time
}

func selectTerminalQuotaJobs(
	jobs []*batchv1.Job,
	liveCronJobs map[string]bool,
	cronJobsKnown bool,
	now time.Time,
) []*batchv1.Job {
	var out []*batchv1.Job
	for _, job := range jobs {
		if job == nil || job.DeletionTimestamp != nil || job.Status.Active > 0 {
			continue
		}
		if !isStrictlyTerminalJob(job) {
			continue
		}
		if job.Spec.TTLSecondsAfterFinished != nil {
			continue
		}
		if hasActiveJobOwnerRetention(job, liveCronJobs, cronJobsKnown) {
			continue
		}
		termTime := quotaJobTerminalTime(job)
		if termTime.IsZero() || now.Sub(termTime) <= quotaPressurePodMinAge {
			continue
		}
		out = append(out, job)
	}
	return out
}

func quotaJobTerminalTime(job *batchv1.Job) time.Time {
	if job.Status.CompletionTime != nil && !job.Status.CompletionTime.IsZero() {
		return job.Status.CompletionTime.Time
	}
	for _, c := range job.Status.Conditions {
		if c.Status == corev1.ConditionTrue && (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && !c.LastTransitionTime.IsZero() {
			return c.LastTransitionTime.Time
		}
	}
	if job.Status.StartTime != nil && !job.Status.StartTime.IsZero() {
		return job.Status.StartTime.Time
	}
	return job.CreationTimestamp.Time
}

func isStrictlyTerminalJob(job *batchv1.Job) bool {
	for _, c := range job.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		if c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed {
			return true
		}
	}
	return false
}

func hasActiveJobOwnerRetention(job *batchv1.Job, liveCronJobs map[string]bool, cronJobsKnown bool) bool {
	for _, ref := range job.OwnerReferences {
		if ref.Kind != "CronJob" {
			// Non-CronJob controller (e.g. Workflow/Pipeline/Helm hook) owns retention.
			return true
		}
		if !cronJobsKnown || liveCronJobs[job.Namespace+"/"+ref.Name] {
			return true
		}
	}
	return false
}

type quotaHelmSecretTarget struct {
	secret  *corev1.Secret
	version int
}

var errQuotaForbiddenBreak = errors.New("quota gc forbidden break")

func selectSupersededHelmTargets(secrets []*corev1.Secret) []quotaHelmSecretTarget {
	if len(secrets) == 0 {
		return nil
	}
	byRelease := make(map[string][]quotaHelmSecretTarget)
	for _, s := range secrets {
		if s == nil || s.DeletionTimestamp != nil {
			continue
		}
		if (s.Type != "" && s.Type != quotaPressureHelmReleaseType) || !strings.HasPrefix(s.Name, "sh.helm.release.v1.") || s.Labels["owner"] != "helm" {
			continue
		}
		if s.Labels["status"] != "superseded" {
			continue
		}
		rel, ver, ok := parseHelmReleaseIdentity(s)
		if !ok {
			continue
		}
		cp := *s
		cp.Data = nil
		byRelease[rel] = append(byRelease[rel], quotaHelmSecretTarget{secret: &cp, version: ver})
	}

	var out []quotaHelmSecretTarget
	for _, rel := range slices.Sorted(maps.Keys(byRelease)) {
		items := byRelease[rel]
		if len(items) <= quotaPressureHelmKeepPerRel {
			continue
		}
		slices.SortFunc(items, func(a, b quotaHelmSecretTarget) int {
			return cmp.Compare(a.version, b.version)
		})
		excess := len(items) - quotaPressureHelmKeepPerRel
		out = append(out, items[:excess]...)
	}
	return out
}

func parseHelmReleaseIdentity(s *corev1.Secret) (string, int, bool) {
	rel := s.Labels["name"]
	verStr := s.Labels["version"]
	if rel != "" && verStr != "" {
		if v, err := strconv.Atoi(verStr); err == nil {
			return rel, v, true
		}
	}
	rest, ok := strings.CutPrefix(s.Name, "sh.helm.release.v1.")
	if !ok {
		return "", 0, false
	}
	idx := strings.LastIndex(rest, ".v")
	if idx <= 0 {
		return "", 0, false
	}
	v, err := strconv.Atoi(rest[idx+2:])
	if err != nil {
		return "", 0, false
	}
	if rel == "" {
		rel = rest[:idx]
	}
	return rel, v, true
}

func reapQuotaPods(ctx context.Context, sc *probefw.SweepContext, targets []quotaPodTarget) int {
	if len(targets) == 0 {
		return 0
	}
	deps := sc.Deps
	baseOnError := reap.DeleteErrorHandler("pod",
		func(t quotaPodTarget) string { return t.pod.Namespace + "/" + t.pod.Name },
		func() { deps.IncError(ctx) })
	forbidden := false
	deleted, _, _ := reap.Sweep(ctx, sc.Log, targets, reap.Options[quotaPodTarget]{
		Cap: quotaPressurePodCapPerNS,
		Less: func(a, b quotaPodTarget) bool {
			if !a.termTime.Equal(b.termTime) {
				return a.termTime.Before(b.termTime)
			}
			return a.pod.Name < b.pod.Name
		},
		Delete: func(dctx context.Context, t quotaPodTarget) error {
			if forbidden {
				return errQuotaForbiddenBreak
			}
			err := reap.DeleteObjectAdapter(dctx, heal.MutationOpts{
				CS:     deps.CS,
				Obj:    t.pod,
				Action: "quota-gc-terminal-pod",
				Now:    sc.Now,
				Policy: deps.Policy,
			}, func(actx context.Context) error {
				return deps.CS.CoreV1().Pods(t.pod.Namespace).Delete(actx, t.pod.Name,
					kube.UIDDeleteOptions(t.pod.UID, ""))
			})
			if err == nil {
				deps.Census.MarkPodDeleted(t.pod.UID)
				kube.MarkPodDeleted(ctx, t.pod.UID)
			}
			return err
		},
		LogTarget: func(log logr.Logger, t quotaPodTarget) {
			log.Info("DELETE: quota-pressure-gc reaped terminal pod",
				"pod", t.pod.Namespace+"/"+t.pod.Name, "phase", t.pod.Status.Phase)
		},
		OnError: func(log logr.Logger, t quotaPodTarget, err error) {
			if errors.Is(err, errQuotaForbiddenBreak) {
				return
			}
			if apierrors.IsForbidden(err) {
				forbidden = true
				log.V(1).Info("SKIP: quota-pressure-gc pod delete forbidden (403) — stopping namespace pod deletes",
					"pod", t.pod.Namespace+"/"+t.pod.Name, "error", err)
				return
			}
			baseOnError(log, t, err)
		},
	})
	return deleted
}

func reapQuotaJobs(ctx context.Context, sc *probefw.SweepContext, targets []*batchv1.Job) int {
	if len(targets) == 0 {
		return 0
	}
	deps := sc.Deps
	baseOnError := reap.DeleteErrorHandler("job",
		func(job *batchv1.Job) string { return job.Namespace + "/" + job.Name },
		func() { deps.IncError(ctx) })
	forbidden := false
	deleted, _, _ := reap.Sweep(ctx, sc.Log, targets, reap.Options[*batchv1.Job]{
		Cap: quotaPressureJobCapPerNS,
		Less: func(a, b *batchv1.Job) bool {
			if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
				return a.CreationTimestamp.Before(&b.CreationTimestamp)
			}
			return a.Name < b.Name
		},
		Delete: func(dctx context.Context, job *batchv1.Job) error {
			if forbidden {
				return errQuotaForbiddenBreak
			}
			return reap.DeleteObjectAdapter(dctx, heal.MutationOpts{
				CS:     deps.CS,
				Obj:    job,
				Action: "quota-gc-terminal-job",
				Now:    sc.Now,
				Policy: deps.Policy,
			}, func(actx context.Context) error {
				return deps.CS.BatchV1().Jobs(job.Namespace).Delete(actx, job.Name,
					kube.UIDDeleteOptions(job.UID, metav1.DeletePropagationBackground))
			})
		},
		LogTarget: func(log logr.Logger, job *batchv1.Job) {
			log.Info("DELETE: quota-pressure-gc reaped terminal job",
				"job", job.Namespace+"/"+job.Name)
		},
		OnError: func(log logr.Logger, job *batchv1.Job, err error) {
			if errors.Is(err, errQuotaForbiddenBreak) {
				return
			}
			if apierrors.IsForbidden(err) {
				forbidden = true
				log.V(1).Info("SKIP: quota-pressure-gc job delete forbidden (403) — stopping namespace job deletes",
					"job", job.Namespace+"/"+job.Name, "error", err)
				return
			}
			baseOnError(log, job, err)
		},
	})
	if deleted > 0 {
		deps.InvalidateJobs(ctx)
	}
	return deleted
}

func reapQuotaHelmSecrets(ctx context.Context, sc *probefw.SweepContext, targets []quotaHelmSecretTarget) int {
	if len(targets) == 0 {
		return 0
	}
	deps := sc.Deps
	baseOnError := reap.DeleteErrorHandler("secret",
		func(t quotaHelmSecretTarget) string { return t.secret.Namespace + "/" + t.secret.Name },
		func() { deps.IncError(ctx) })
	forbidden := false
	deleted, _, _ := reap.Sweep(ctx, sc.Log, targets, reap.Options[quotaHelmSecretTarget]{
		Cap: quotaPressureSecretCapPerNS,
		Delete: func(dctx context.Context, t quotaHelmSecretTarget) error {
			if forbidden {
				return errQuotaForbiddenBreak
			}
			return reap.DeleteObjectAdapter(dctx, heal.MutationOpts{
				CS:     deps.CS,
				Obj:    t.secret,
				Action: "quota-gc-superseded-helm-secret",
				Now:    sc.Now,
				Policy: deps.Policy,
			}, func(actx context.Context) error {
				return deps.CS.CoreV1().Secrets(t.secret.Namespace).Delete(actx, t.secret.Name,
					kube.UIDDeleteOptions(t.secret.UID, ""))
			})
		},
		LogTarget: func(log logr.Logger, t quotaHelmSecretTarget) {
			log.Info("DELETE: quota-pressure-gc reaped superseded helm release secret",
				"secret", t.secret.Namespace+"/"+t.secret.Name, "version", t.version)
		},
		OnError: func(log logr.Logger, t quotaHelmSecretTarget, err error) {
			if errors.Is(err, errQuotaForbiddenBreak) {
				return
			}
			if apierrors.IsForbidden(err) {
				forbidden = true
				log.V(1).Info("SKIP: quota-pressure-gc helm secret delete forbidden (403) — stopping namespace secret deletes",
					"secret", t.secret.Namespace+"/"+t.secret.Name, "error", err)
				return
			}
			baseOnError(log, t, err)
		},
	})
	return deleted
}

func emitQuotaGCEvent(ctx context.Context, sc *probefw.SweepContext, ns string, pods, jobs, secrets int) {
	if sc.Events == nil || sc.Events.Capped() {
		return
	}
	sc.Events.Emit(ctx, "quota-pressure-gc/"+ns, k8sevents.WarningEvent{
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       ns,
		},
		Reason:            quotaPressureEventReason,
		Note:              fmt.Sprintf("Namespace %s exceeded >=85%% ResourceQuota; reaped %d terminal pods, %d terminal jobs, %d superseded Helm secrets", ns, pods, jobs, secrets),
		ReportingInstance: sc.Check.CheckName(),
	})
}
