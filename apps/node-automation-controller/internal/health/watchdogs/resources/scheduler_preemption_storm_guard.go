// scheduler_preemption_storm_guard.go — health check "scheduler-preemption-storm-guard" (13A.3):
// lightweight watchdog scanning recent Preempted Events and Pending Pods to
// detect scheduler preemption ping-pong loops and failed preemption loops.
//
// Reads:
//   - Uses existing sweep-memoized AllEvents + AllPods (zero extra API lists
//     when detect-only).
//
// Detection:
//   - Scans Preempted Events within a 15m window, aggregating per
//     (victimOwner, preemptorOwner) to detect preemption ping-pong (>= 3
//     preemptions in window -> preemption_ping_pong).
//   - Detects failed_preemption_loop: Pending pod still PodScheduled=False
//     >= 10m after triggering >= 2 Preempted events.
//   - Emits node_automation_scheduler_preemption_storm_guard{namespace,workload,reason}
//     and cooldown-deduped Warning Events (SchedulerPreemptionStorm).
//
// Remediation (detect-only by default):
//   - Opt-in via NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED=true:
//     pauses ONLY batch Job / CronJob preemptors (spec.suspend=true + TTL
//     annotation passiontech.dev/preemption-pause-until, auto-resumed on expiry)
//     via heal.PatchObject (NEVER pauses system namespaces, Deployments, or
//     StatefulSets).
//
// SYMBOL HYGIENE: every package-private symbol uses the schedPreempt* prefix.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameSchedulerPreemptionStormGuard is the registry check name for 13A.3.
	CheckNameSchedulerPreemptionStormGuard = "scheduler-preemption-storm-guard"

	schedPreemptReasonPingPong   = "preemption_ping_pong"
	schedPreemptReasonFailedLoop = "failed_preemption_loop"

	schedPreemptWindow            = 15 * time.Minute
	schedPreemptPingPongMinCount  = 3
	schedPreemptFailedLoopMinHits = 2
	schedPreemptFailedLoopMinAge  = 10 * time.Minute
	schedPreemptPauseTTL          = 15 * time.Minute
	schedPreemptHealCooldown      = 15 * time.Minute
	schedPreemptEventCooldown     = 30 * time.Minute
	schedPreemptEventReason       = "SchedulerPreemptionStorm"

	schedPreemptAnnoPauseUntil = "passiontech.dev/preemption-pause-until"
)

var schedPreemptStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_scheduler_preemption_storm_guard",
	Help: "1 while a workload triggers a scheduler preemption ping-pong (>=3 in 15m) or failed preemption loop (Pending >=10m after >=2 preemptions).",
}, []string{"namespace", "workload", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(schedPreemptStormGauge)
}

type schedPreemptGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewSchedulerPreemptionStormGuardCheck constructs the
// scheduler-preemption-storm-guard check, resolving
// NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED once at construction.
func NewSchedulerPreemptionStormGuardCheck(d *probefw.Deps) probefw.Check {
	return &schedPreemptGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED", false),
	}
}

type schedPreemptOwner struct {
	ns   string
	kind string
	name string
}

func (o schedPreemptOwner) key() string {
	return o.ns + "/" + o.kind + "/" + o.name
}

type schedPreemptFinding struct {
	owner  schedPreemptOwner
	reason string
	detail string
}

func (c *schedPreemptGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, schedPreemptEventCooldown)

	var rep probefw.SweepReport
	events, evErr := c.AllEvents(ctx)
	if evErr != nil {
		return c.handleListErr(&rep, "event", evErr)
	}
	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		return c.handleListErr(&rep, "pod", podErr)
	}

	podByKey := make(map[string]*corev1.Pod, len(pods))
	ownerByGenPrefix := map[string]schedPreemptOwner{}
	for i := range pods {
		p := &pods[i]
		podByKey[p.Namespace+"/"+p.Name] = p
		if p.GenerateName != "" {
			if ref := metav1.GetControllerOf(p); ref != nil {
				ownerByGenPrefix[p.Namespace+"/"+p.GenerateName] = schedPreemptOwner{
					ns: p.Namespace, kind: ref.Kind, name: ref.Name,
				}
			}
		}
	}

	type pairKey struct {
		victim    string
		preemptor string
	}
	pairCounts := map[pairKey]int{}
	pairOwners := map[pairKey]struct {
		victim    schedPreemptOwner
		preemptor schedPreemptOwner
	}{}
	preemptsByPod := map[string]int{}
	preemptsByOwner := map[string]int{}

	for i := range events {
		ev := &events[i]
		if ev.Reason != "Preempted" {
			continue
		}
		ts := schedPreemptEventTime(ev)
		if ts.IsZero() || now.Sub(ts) > schedPreemptWindow {
			continue
		}
		count := max(int(ev.Count), 1)

		vNS := ev.InvolvedObject.Namespace
		vName := ev.InvolvedObject.Name
		vOwner := schedPreemptResolvePodKey(vNS, vName, podByKey, ownerByGenPrefix)

		pNS, pName := schedPreemptExtractPreemptor(ev)
		var pOwner schedPreemptOwner
		if pName != "" {
			if pNS == "" {
				pNS = vNS
			}
			preemptsByPod[pNS+"/"+pName] += count
			pOwner = schedPreemptResolvePodKey(pNS, pName, podByKey, ownerByGenPrefix)
			preemptsByOwner[pOwner.key()] += count
		}

		pk := pairKey{victim: vOwner.key(), preemptor: pOwner.key()}
		pairCounts[pk] += count
		pairOwners[pk] = struct {
			victim    schedPreemptOwner
			preemptor schedPreemptOwner
		}{victim: vOwner, preemptor: pOwner}
	}

	findingsMap := map[string]schedPreemptFinding{}
	batchPauseTargets := map[string]schedPreemptOwner{}

	for pk, cnt := range pairCounts {
		if cnt < schedPreemptPingPongMinCount {
			continue
		}
		owners := pairOwners[pk]
		target := owners.preemptor
		if target.name == "" {
			target = owners.victim
		}
		fKey := target.ns + "/" + target.name + "/" + schedPreemptReasonPingPong
		findingsMap[fKey] = schedPreemptFinding{
			owner:  target,
			reason: schedPreemptReasonPingPong,
			detail: fmt.Sprintf("%d preemptions against %s in %s", cnt, owners.victim.name, schedPreemptWindow),
		}
		if owners.preemptor.kind == "Job" || owners.preemptor.kind == "CronJob" {
			batchPauseTargets[owners.preemptor.key()] = owners.preemptor
		}
	}

	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodPending {
			continue
		}
		since, unscheduled := schedPreemptPodScheduledFalseSince(p)
		if !unscheduled || since.IsZero() || now.Sub(since) < schedPreemptFailedLoopMinAge {
			continue
		}
		pOwner := schedPreemptResolvePod(p, ownerByGenPrefix)
		hits := max(preemptsByPod[p.Namespace+"/"+p.Name], preemptsByOwner[pOwner.key()])
		if hits < schedPreemptFailedLoopMinHits {
			continue
		}
		fKey := pOwner.ns + "/" + pOwner.name + "/" + schedPreemptReasonFailedLoop
		findingsMap[fKey] = schedPreemptFinding{
			owner:  pOwner,
			reason: schedPreemptReasonFailedLoop,
			detail: fmt.Sprintf("pod %s unscheduled %s after %d preemptions", p.Name, now.Sub(since).Round(time.Minute), hits),
		}
		if pOwner.kind == "Job" || pOwner.kind == "CronJob" {
			batchPauseTargets[pOwner.key()] = pOwner
		}
	}

	findings := make([]schedPreemptFinding, 0, len(findingsMap))
	for _, f := range findingsMap {
		findings = append(findings, f)
	}
	slices.SortFunc(findings, func(a, b schedPreemptFinding) int {
		if d := cmp.Compare(a.owner.ns, b.owner.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.owner.name, b.owner.name); d != 0 {
			return d
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		key := f.owner.ns + "/" + f.owner.name + "/" + f.reason
		rep.Emit(schedPreemptStormGauge, key, []string{f.owner.ns, f.owner.name, f.reason},
			fmt.Sprintf("%s/%s (%s: %s)", f.owner.ns, f.owner.name, f.reason, f.detail))
		c.emitWarning(ctx, log, now, f)
	}

	if c.healEnabled {
		c.reconcileBatchPauses(ctx, log, batchPauseTargets, now)
	}

	return rep.Result(&c.emitted, schedPreemptStormGauge.DeleteLabelValues,
		"scheduler preemption storm: ", ", ")
}

func (c *schedPreemptGuardCheck) handleListErr(rep *probefw.SweepReport, what string, err error) probefw.Result {
	if apierrors.IsForbidden(err) {
		rep.CarryLedger(&c.emitted, what+" list forbidden (403)")
	} else {
		rep.CarryAsInfra(&c.emitted, what+" list error", fmt.Errorf("list %ss: %w", what, err))
	}
	return rep.Result(&c.emitted, schedPreemptStormGauge.DeleteLabelValues,
		"scheduler preemption storm: ", ", ")
}

func (c *schedPreemptGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f schedPreemptFinding) {
	evNs := cmp.Or(f.owner.ns, "default")
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
		probefw.SelfHealKey(CheckNameSchedulerPreemptionStormGuard, "ev/"+f.owner.ns+"/"+f.owner.name+"/"+f.reason),
		schedPreemptEventCooldown, now, kube.WarningEvent{
			Name:      kube.TruncatedEventName("sched-preempt-"+f.owner.name, f.owner.ns+"/"+f.owner.name+"/"+f.reason, now),
			Namespace: evNs, Reason: schedPreemptEventReason,
			Note: fmt.Sprintf("Scheduler preemption storm on %s %s/%s (%s): %s",
				f.owner.kind, f.owner.ns, f.owner.name, f.reason, f.detail),
			Regarding:         corev1.ObjectReference{Kind: f.owner.kind, Namespace: f.owner.ns, Name: f.owner.name},
			ReportingInstance: c.Name,
		})
}

func (c *schedPreemptGuardCheck) reconcileBatchPauses(
	ctx context.Context, log logr.Logger, pauseTargets map[string]schedPreemptOwner, now time.Time,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSchedulerPreemptionStormGuard)
	jobs, jobsErr := c.AllJobs(ctx)
	cronJobs, cjErr := c.AllCronJobs(ctx)
	if jobsErr == nil {
		dirty := false
		for i := range jobs {
			j := &jobs[i]
			if c.resumeBatchObject(ctx, log, j, j.Spec.Suspend, "Job", j.Namespace, j.Name, "resume-preemption-storm-job", now) {
				dirty = true
			}
		}
		if dirty {
			c.InvalidateJobs(ctx)
		}
	}
	if cjErr == nil {
		dirty := false
		for i := range cronJobs {
			cj := &cronJobs[i]
			if c.resumeBatchObject(ctx, log, cj, cj.Spec.Suspend, "CronJob", cj.Namespace, cj.Name, "resume-preemption-storm-cronjob", now) {
				dirty = true
			}
		}
		if dirty {
			c.InvalidateCronJobs(ctx)
		}
	}
	if len(pauseTargets) == 0 {
		return
	}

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
			c.suspendBatchObject(ctx, log, j, "Job", j.Namespace, j.Name, "suspend-preemption-storm-job", now) {
			jobsDirty = true
		}
	}
	suspendCJ := func(cj *batchv1.CronJob) {
		if cj != nil && cj.DeletionTimestamp == nil && (cj.Spec.Suspend == nil || !*cj.Spec.Suspend) &&
			c.suspendBatchObject(ctx, log, cj, "CronJob", cj.Namespace, cj.Name, "suspend-preemption-storm-cronjob", now) {
			cjDirty = true
		}
	}
	for _, k := range keys {
		tgt := pauseTargets[k]
		if probefw.IsProtectedSystemNamespace(tgt.ns) || probefw.IsCoreSystemNamespace(tgt.ns) {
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
		c.InvalidateJobs(ctx)
	}
	if cjDirty {
		c.InvalidateCronJobs(ctx)
	}
}

func (c *schedPreemptGuardCheck) resumeBatchObject(
	ctx context.Context, log logr.Logger, obj metav1.Object, suspend *bool,
	kind, ns, name, action string, now time.Time,
) bool {
	if suspend == nil || !*suspend {
		return false
	}
	until, ok := kube.AnnoTimeCtx(ctx, obj, schedPreemptAnnoPauseUntil)
	if !ok || now.Before(until) {
		return false
	}
	patchBytes, err := schedPreemptSuspendPatch(false, "")
	if err != nil {
		return false
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS: c.CS, Obj: obj, Action: action, Now: now,
	}, func(pctx context.Context) error {
		if kind == "CronJob" {
			_, err := c.CS.BatchV1().CronJobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		}
		_, err := c.CS.BatchV1().Jobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !schedPreemptAbsorbPatchErr(perr) {
			metrics.IncError(c.Name)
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

func (c *schedPreemptGuardCheck) suspendBatchObject(
	ctx context.Context, log logr.Logger, obj metav1.Object,
	kind, ns, name, action string, now time.Time,
) bool {
	healKey := probefw.SelfHealKey(CheckNameSchedulerPreemptionStormGuard, kind+"/"+ns+"/"+name)
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, schedPreemptHealCooldown, now)
	if unverifiable {
		metrics.IncError(c.Name)
		return false
	}
	if !proceed {
		return false
	}
	targetKey := ns + "." + kind + "." + name
	if allowed, reason := heal.TryAcquireTarget(CheckNameSchedulerPreemptionStormGuard, targetKey, now); !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: scheduler-preemption-storm-guard target circuit open",
			"kind", kind, "target", ns+"/"+name, "reason", reason)
		return false
	}

	untilStamp := now.Add(schedPreemptPauseTTL).UTC().Format(time.RFC3339)
	patchBytes, err := schedPreemptSuspendPatch(true, untilStamp)
	if err != nil {
		heal.RefundTarget(CheckNameSchedulerPreemptionStormGuard, targetKey, now)
		heal.RefundGrant(now)
		return false
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS: c.CS, Obj: obj, Action: action, Now: now,
		BudgetGranted: true, TargetModule: CheckNameSchedulerPreemptionStormGuard, TargetKey: targetKey,
	}, func(pctx context.Context) error {
		if kind == "CronJob" {
			_, err := c.CS.BatchV1().CronJobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		}
		_, err := c.CS.BatchV1().Jobs(ns).Patch(pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !schedPreemptAbsorbPatchErr(perr) {
			metrics.IncError(c.Name)
			log.Error(perr, "failed to suspend preemption-storm batch workload", "kind", kind, "target", ns+"/"+name)
		}
		return false
	}
	if !executed {
		return false
	}
	c.Heals.Stamp(healKey, now)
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

func schedPreemptEventTime(ev *corev1.Event) time.Time {
	best := ev.LastTimestamp.Time
	if ev.EventTime.Time.After(best) {
		best = ev.EventTime.Time
	}
	if ev.CreationTimestamp.Time.After(best) {
		best = ev.CreationTimestamp.Time
	}
	return best
}

func schedPreemptExtractPreemptor(ev *corev1.Event) (ns, name string) {
	if ev.Related != nil && ev.Related.Kind == "Pod" && ev.Related.Name != "" {
		ns = ev.Related.Namespace
		if ns == "" {
			ns = ev.InvolvedObject.Namespace
		}
		return ns, ev.Related.Name
	}
	fields := strings.Fields(ev.Message)
	for i := 0; i < len(fields)-1; i++ {
		if !strings.EqualFold(fields[i], "by") {
			continue
		}
		idx := i + 1
		if strings.EqualFold(fields[idx], "pod") && idx+1 < len(fields) {
			idx++
		}
		tok := strings.Trim(fields[idx], ".,;()")
		low := strings.ToLower(tok)
		if tok == "" || low == "a" || low == "higher" || low == "another" {
			continue
		}
		if pNS, pName, ok := strings.Cut(tok, "/"); ok {
			return pNS, pName
		}
		return ev.InvolvedObject.Namespace, tok
	}
	return "", ""
}

func schedPreemptResolvePodKey(
	ns, name string,
	podByKey map[string]*corev1.Pod,
	ownerByGenPrefix map[string]schedPreemptOwner,
) schedPreemptOwner {
	if p := podByKey[ns+"/"+name]; p != nil {
		return schedPreemptResolvePod(p, ownerByGenPrefix)
	}
	full := ns + "/" + name
	bestLen := 0
	var bestOwner schedPreemptOwner
	for genKey, owner := range ownerByGenPrefix {
		if len(genKey) > bestLen && strings.HasPrefix(full, genKey) {
			bestLen = len(genKey)
			bestOwner = owner
		}
	}
	if bestLen > 0 {
		return bestOwner
	}
	return schedPreemptOwner{ns: ns, kind: "Pod", name: schedPreemptInferPrefix(name)}
}

func schedPreemptResolvePod(p *corev1.Pod, _ map[string]schedPreemptOwner) schedPreemptOwner {
	if ref := metav1.GetControllerOf(p); ref != nil && ref.Name != "" {
		return schedPreemptOwner{ns: p.Namespace, kind: ref.Kind, name: ref.Name}
	}
	return schedPreemptOwner{ns: p.Namespace, kind: "Pod", name: p.Name}
}

func schedPreemptInferPrefix(podName string) string {
	if idx := strings.LastIndex(podName, "-"); idx > 0 {
		return podName[:idx]
	}
	return podName
}

func schedPreemptPodScheduledFalseSince(p *corev1.Pod) (time.Time, bool) {
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodScheduled {
			if cond.Status != corev1.ConditionFalse {
				return time.Time{}, false
			}
			if !cond.LastTransitionTime.IsZero() {
				return cond.LastTransitionTime.Time, true
			}
			return p.CreationTimestamp.Time, true
		}
	}
	return time.Time{}, false
}
