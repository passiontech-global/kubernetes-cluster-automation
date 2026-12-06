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

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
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
	schedPreemptMaxEventsSweep    = 20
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
	resumeClean   bool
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
			if kind, name := probefw.ResolvePodWorkloadOwner(p, nil); name != "" {
				ownerByGenPrefix[p.Namespace+"/"+p.GenerateName] = schedPreemptOwner{ns: p.Namespace, kind: kind, name: name}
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
		count := schedPreemptEventCount(ev, now)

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

	pairKeys := make([]pairKey, 0, len(pairCounts))
	for pk := range pairCounts {
		pairKeys = append(pairKeys, pk)
	}
	slices.SortFunc(pairKeys, func(a, b pairKey) int {
		if d := cmp.Compare(a.preemptor, b.preemptor); d != 0 {
			return d
		}
		return cmp.Compare(a.victim, b.victim)
	})
	for _, pk := range pairKeys {
		cnt := pairCounts[pk]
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

	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, schedPreemptEventCooldown, schedPreemptMaxEventsSweep, cmp.Or(c.Name, CheckNameSchedulerPreemptionStormGuard), now)
	for _, f := range findings {
		key := f.owner.ns + "/" + f.owner.name + "/" + f.reason
		rep.Emit(schedPreemptStormGauge, key, []string{f.owner.ns, f.owner.name, f.reason},
			fmt.Sprintf("%s/%s (%s: %s)", f.owner.ns, f.owner.name, f.reason, f.detail))
		if !em.Capped() {
			c.emitWarning(ctx, em, now, f)
		}
	}

	// M14: always reconcile TTL auto-resumes even when c.healEnabled is false so
	// toggling the heal flag off never strands previously paused Jobs/CronJobs.
	// Once a sweep confirms zero Jobs/CronJobs remain suspended with our TTL
	// annotation while healing is disabled, skip further AllJobs/AllCronJobs
	// lists until healing is enabled again.
	if c.healEnabled || !c.resumeClean {
		c.reconcileBatchResumes(ctx, log, now)
	}
	if c.healEnabled && len(batchPauseTargets) > 0 {
		c.reconcileBatchSuspends(ctx, log, batchPauseTargets, now)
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

func (c *schedPreemptGuardCheck) emitWarning(ctx context.Context, em *k8sevents.EventEmitter, now time.Time, f schedPreemptFinding) {
	evNs := cmp.Or(f.owner.ns, "default")
	em.Emit(ctx,
		probefw.SelfHealKey(CheckNameSchedulerPreemptionStormGuard, "ev/"+f.owner.ns+"/"+f.owner.name+"/"+f.reason),
		k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("sched-preempt-"+f.owner.name, f.owner.ns+"/"+f.owner.name+"/"+f.reason, now),
			Namespace: evNs, Reason: schedPreemptEventReason,
			Note: fmt.Sprintf("Scheduler preemption storm on %s %s/%s (%s): %s",
				f.owner.kind, f.owner.ns, f.owner.name, f.reason, f.detail),
			Regarding: corev1.ObjectReference{Kind: f.owner.kind, Namespace: f.owner.ns, Name: f.owner.name},
		})
}

func schedPreemptEventTime(ev *corev1.Event) time.Time {
	best := ev.LastTimestamp.Time
	if ev.EventTime.Time.After(best) {
		best = ev.EventTime.Time
	}
	if ev.Series != nil && ev.Series.LastObservedTime.Time.After(best) {
		best = ev.Series.LastObservedTime.Time
	}
	if ev.CreationTimestamp.Time.After(best) {
		best = ev.CreationTimestamp.Time
	}
	return best
}

func schedPreemptEventCount(ev *corev1.Event, now time.Time) int {
	if ev.Count > 1 {
		if !ev.FirstTimestamp.IsZero() {
			fd := now.Sub(ev.FirstTimestamp.Time)
			if fd >= 0 && fd <= schedPreemptWindow {
				return int(ev.Count)
			}
		}
		return 1
	}
	if ev.Series != nil && ev.Series.Count > 1 {
		start := ev.EventTime.Time
		if start.IsZero() {
			start = ev.CreationTimestamp.Time
		}
		if !start.IsZero() {
			sd := now.Sub(start)
			if sd >= 0 && sd <= schedPreemptWindow {
				return int(ev.Series.Count)
			}
		}
		return 1
	}
	return 1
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
	if kind, name := probefw.ResolvePodWorkloadOwner(p, nil); name != "" {
		return schedPreemptOwner{ns: p.Namespace, kind: kind, name: name}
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
