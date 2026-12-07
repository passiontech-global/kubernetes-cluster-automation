// scheduler_watchdog.go — the scheduler-watchdog check (cp-freeze-heal):
// detects a stopped kube-scheduler (Pending pods with no
// PodScheduled condition while Ready uncordoned workers exist) and
// reports node_automation_scheduler_frozen. Detect-only — restarting
// the scheduler is the platform's job.
//
// preemption-cascade-signal adds the second scheduler fault signature: a
// PriorityClass preemption cascade (a high-priority pod preempts
// victims that preempt their own victims — the Monzo/Zalando domino
// eviction shape) reads as a burst of reason=Preempted events;
// >15 inside 5m raises node_automation_scheduler_preemption_storm
// and fails the check so the storm is paged, while
// descheduler-storm-gate reads the same signal to keep the
// descheduler from amplifying the cascade.
package apiserver

import (
	"context"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// schedulerWatchdogCheck is the cp-freeze-heal scheduler-watchdog — a stopped
// kube-scheduler detected via Pending pods with no PodScheduled
// condition while Ready uncordoned workers exist, plus PriorityClass
// preemption storm & loop detection / opt-in breaker.
type schedulerWatchdogCheck struct {
	*probefw.Deps

	preemptionBreakerEnabled bool
	preemptionRestoreDue     bool

	emittedPreemptionLoop   state.GaugeLedger[string]
	preemptionEventCooldown state.CooldownSet
}

// NewSchedulerWatchdogCheck builds the cp-freeze-heal watchdog and resolves
// NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED once at construction.
func NewSchedulerWatchdogCheck(d *probefw.Deps) probefw.Check {
	return &schedulerWatchdogCheck{
		Deps:                     d,
		preemptionBreakerEnabled: envx.Gate("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", false),
		preemptionRestoreDue:     true,
	}
}

const (
	// cp-freeze-heal — scheduler-watchdog knobs.
	CheckNameSchedulerWatchdog = "scheduler-watchdog"
	schedulerPendingMinAge     = 5 * time.Minute

	// preemption-cascade-signal — preemption-cascade knobs: an ordinary scheduler
	// emits a handful of Preempted events during placement churn;
	// more than the ceiling inside the window is a domino cascade —
	// each preempted victim requeues and preempts its own victims.
	schedulerPreemptionWindow = 5 * time.Minute
	schedulerPreemptionMax    = 15
)

var (
	// cp-freeze-heal — the scheduler-freeze signal: 1 while unscheduled
	// Pending pods accumulate past the fuse despite Ready uncordoned
	// workers. A plain gauge — the freeze is cluster-wide, not
	// per-object.
	schedulerFrozenGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_scheduler_frozen",
		Help: "1 while unscheduled Pending pods accumulate past 5m despite Ready uncordoned workers.",
	})

	// preemption-cascade-signal — the preemption-cascade signal: 1 while
	// reason=Preempted events outpace the ceiling — the same plain
	// cluster-wide shape as the freeze gauge.
	schedulerPreemptionStormGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_scheduler_preemption_storm",
		Help: "1 while reason=Preempted events exceed 15 in 5m — a PriorityClass preemption cascade.",
	})

	// W10-4 — PriorityClass preemption loop attributed to an unschedulable
	// high-priority workload (bounded labels: namespace, workload, kind).
	preemptionLoopActiveGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_preemption_loop_active",
		Help: "1 while a Pending/Unschedulable high-priority workload drives >=5 Preempted events in 10m.",
	}, []string{"namespace", "workload", "kind"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		schedulerFrozenGauge,
		schedulerPreemptionStormGauge,
		preemptionLoopActiveGauge)
}

// ---------------------------------------------------------------------------
// cp-freeze-heal — scheduler-watchdog
// ---------------------------------------------------------------------------

// checkSchedulerFrozen detects a stopped kube-scheduler: unscheduled
// pods accumulate (Pending >=5m, no nodeName, and — the freeze tell —
// no PodScheduled condition at all, because a live scheduler writes a
// PodScheduled=False verdict within seconds) while Ready uncordoned
// workers exist to place them on. Detect-only — restarting the
// scheduler is the platform's job; this check makes the freeze
// visible on node_automation_scheduler_frozen.
//
// The preemption-cascade-signal preemption-cascade signal folds into the same sweep:
// a burst of reason=Preempted events (>15 in 5m) is a PriorityClass
// domino eviction storm, reported on
// node_automation_scheduler_preemption_storm — the freeze signal is
// about a DEAD scheduler, the storm signal about a scheduler that is
// too busy evicting to place anything. An events-list failure is
// tolerated (WARN + InfraErr) — the freeze half still judges on its
// own evidence, and an inconclusive storm signal must not read as
// "no storm".
func (p *schedulerWatchdogCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	var rep probefw.SweepReport

	// preemption-cascade-signal — PriorityClass preemption cascade. The count reads the
	// sweep's shared event census (EventsWithReason filters the
	// reason client-side — the apiserver cannot field-select reasons
	// on most versions anyway, so this is the same filter the
	// per-check LIST did) instead of paying a second cluster-wide
	// events LIST per sweep, then windows it on the last-observed
	// event clock.
	preemptedEvents, evErr := p.EventsWithReason(ctx, k8sevents.PreemptedEventReason)
	if evErr != nil {
		log.Info("WARN: preempted events list failed — preemption-storm signal inconclusive",
			"error", evErr)
		rep.InfraErr(fmt.Errorf("list preempted events: %w", evErr))
	} else {
		preempted := 0
		for i := range preemptedEvents {
			if d := now.Sub(k8sevents.EventTime(&preemptedEvents[i])); d >= 0 && d <= schedulerPreemptionWindow {
				preempted++
			}
		}
		if preempted > schedulerPreemptionMax {
			schedulerPreemptionStormGauge.Set(1)
			rep.Find(fmt.Sprintf(
				"preemption storm: %d Preempted events in %s (>%d)",
				preempted, schedulerPreemptionWindow, schedulerPreemptionMax))
		} else {
			schedulerPreemptionStormGauge.Set(0)
		}
	}

	nodes, err := p.AllNodes(ctx)
	if err != nil {
		if evErr != nil {
			rep.CarryLedger(&p.emittedPreemptionLoop, "events list error")
		} else {
			rep.CarryLedger(&p.emittedPreemptionLoop, "nodes list error")
		}
		rep.Close(&p.emittedPreemptionLoop, preemptionLoopActiveGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list nodes: %w", err))
		return rep.Verdict("scheduler fault signatures: ", ", ")
	}
	schedulable := false
	for i := range nodes {
		if kube.NodeReady(&nodes[i]) && !nodes[i].Spec.Unschedulable &&
			!kube.IsControlPlane(&nodes[i]) {
			schedulable = true
			break
		}
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&p.emittedPreemptionLoop, "pods list error")
		rep.Close(&p.emittedPreemptionLoop, preemptionLoopActiveGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list pending pods: %w", err))
		return rep.Verdict("scheduler fault signatures: ", ", ")
	}
	if evErr != nil {
		rep.CarryLedger(&p.emittedPreemptionLoop, "events list error")
	} else {
		p.scanPreemptionLoops(ctx, log, now, preemptedEvents, pods, &rep)
	}
	rep.Close(&p.emittedPreemptionLoop, preemptionLoopActiveGauge.DeleteLabelValues)
	pending := 0
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase != corev1.PodPending ||
			pod.Spec.NodeName != "" ||
			// SchedulingGates block placement BY DESIGN (a gated
			// pod stays Pending until its gate controller removes
			// the gate) — a frozen scheduler must not be inferred
			// from pods the scheduler is forbidden to touch.
			len(pod.Spec.SchedulingGates) > 0 ||
			!k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, now, schedulerPendingMinAge) {
			continue
		}
		scheduled := false
		for _, c := range pod.Status.Conditions {
			if c.Type == corev1.PodScheduled {
				scheduled = true
				break
			}
		}
		if !scheduled {
			pending++
			// Only record the finding while a schedulable worker
			// exists — with every worker cordoned/NotReady the
			// pending pods are explained by capacity, not a frozen
			// scheduler, and Verdict must read Pass to match the
			// schedulerFrozenGauge=0 below.
			if schedulable {
				rep.Find(pod.Namespace + "/" + pod.Name)
			}
		}
	}
	// Nowhere to schedule (or nothing stuck pending) — the freeze
	// signal is ambiguous, and a "(0 pods pending >=5m...)" verdict
	// would misread an all-clear as a stuck scheduler; the
	// preemption-storm finding above still reports either way.
	if !schedulable || pending == 0 {
		schedulerFrozenGauge.Set(0)
		return rep.Verdict("scheduler fault signatures: ", ", ")
	}
	schedulerFrozenGauge.Set(1)
	return rep.Verdict(fmt.Sprintf(
		"scheduler fault signatures (%d pods pending >=%s unscheduled with no PodScheduled condition despite Ready workers): ",
		pending, schedulerPendingMinAge), ", ")
}
