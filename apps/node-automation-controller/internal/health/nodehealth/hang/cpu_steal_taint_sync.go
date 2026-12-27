// cpu_steal_taint_sync.go — the cpu-steal-taint-sync check: mirrors
// the node-agent's CPUStealPressure and CPUThermalThrottled latches
// into soft PreferNoSchedule taints so the scheduler drains NEW pods
// off hypervisor-throttled or thermally throttled workers, and lifts
// each taint once its condition clears for good.
package hang

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// cpuStealTaintSyncCheck is the CPUStealPressure and
// CPUThermalThrottled taint mirror.
type cpuStealTaintSyncCheck struct {
	// thermalClear and thermalEmitted mirror the clear-window and
	// emitted-gauge ledgers for CPUThermalThrottled under
	// annoFirstSeenCPUThermalClear (CPUStealPressure uses
	// ManagedCheck's built-in FirstSeen/Emitted ledgers).
	thermalClear   state.FirstSeenLedger
	thermalEmitted state.GaugeLedger[string]
}

// NewCPUStealTaintSyncCheck builds the cpu-steal taint sync check —
// its state is the clear-window ledgers and emitted-gauge ledgers.
func NewCPUStealTaintSyncCheck(d *probefw.Deps) probefw.Check {
	c := &cpuStealTaintSyncCheck{}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:   CheckNameCPUStealTaintSync,
		Gauge:  cpuStealTaintedGauge,
		Delete: cpuStealTaintedGauge.DeleteLabelValues,
		Run:    c.run,
	})
}

const (
	CheckNameCPUStealTaintSync = "cpu-steal-taint-sync"

	// cpu-steal-taint-sync knobs.
	cpuStealCondMinAge  = 5 * time.Minute
	cpuStealClearMinAge = 10 * time.Minute
	cpuStealMinHealthy  = 2
	// cpuStealTaintCool is the heal-gate cooldown on the taint
	// mutation — a node that keeps re-pressuring inside the window
	// does not re-spend a budget grant every sweep.
	cpuStealTaintCool = 15 * time.Minute

	// cpuStealCond is the NodeCondition the node-agent latches while
	// hypervisor steal time crosses its threshold — spelled by
	// nodecond (libs/hostkit), the source of truth shared with the
	// agent.
	cpuStealCond corev1.NodeConditionType = nodecond.CPUStealPressure

	// cpuStealTaintValue pairs with kube.TaintCPUSteal — the taint is
	// PreferNoSchedule so it drains new placements without evicting
	// the pods already running on the throttled worker (eviction is
	// NHC's call, not a taint's).
	cpuStealTaintValue = "high"

	// CPUThermalThrottled taint sync knobs — declared locally so
	// kube/annos.go stays untouched across parallel wave-9 edits.
	cpuThermalCondMinAge  = 10 * time.Minute
	cpuThermalClearMinAge = 10 * time.Minute
	cpuThermalTaintCool   = 15 * time.Minute

	cpuThermalCond corev1.NodeConditionType = nodecond.CPUThermalThrottled

	cpuThermalTaintKey           = "passiontech.dev/cpu-thermal-throttled"
	cpuThermalTaintValue         = "true"
	annoFirstSeenCPUThermalClear = "passiontech.dev/first-seen-cpu-thermal-clear"
)

var (
	// Worker nodes carrying the cpu-steal taint.
	cpuStealTaintedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_node_cpu_steal_tainted",
		Help: "1 while the worker carries the passiontech.dev/cpu-steal PreferNoSchedule taint.",
	}, []string{"node"})

	// Worker nodes carrying the cpu-thermal-throttled taint.
	cpuThermalTaintedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cpu_thermal_tainted",
		Help: "1 while the worker carries the passiontech.dev/cpu-thermal-throttled PreferNoSchedule taint.",
	}, []string{"node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		cpuStealTaintedGauge,
		cpuThermalTaintedGauge)
}

// taintSyncAxis parameterizes one condition→taint reconciliation axis
// (CPUStealPressure or CPUThermalThrottled) so both share the exact
// same census, clear-window, heal-gate, breaker, and gauge mechanics.
type taintSyncAxis struct {
	condType      corev1.NodeConditionType
	condMinAge    time.Duration
	clearMinAge   time.Duration
	taintKey      string
	taintValue    string
	cooldown      time.Duration
	healKeyPrefix string
	clearAnnoKey  string
	clearLedger   *state.FirstSeenLedger
	emittedLedger *state.GaugeLedger[string]
	gauge         *prometheus.GaugeVec
	minorityGuard bool
	label         string
	condName      string
	taintAction   string
	untaintAction string
}

// Run reconciles both CPUStealPressure and CPUThermalThrottled taints
// against worker node conditions. Each axis acts only on live-heartbeat
// conditions past its sustain window, preserves healthy headroom, honors
// maintenance/budget/breaker gates, and auto-untaints after its 10m
// clear window.
func (p *cpuStealTaintSyncCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCPUStealTaintSync)
	log := sc.Log
	now := sc.Now
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			var thermalRep probefw.SweepReport
			thermalRep.CarryLedgerTo(&p.thermalEmitted, "node list forbidden (403)", &sc.Report, nil)
			thermalRep.Close(&p.thermalEmitted, cpuThermalTaintedGauge.DeleteLabelValues)
			return sc.CarryFinish("node list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}

	stealRes := p.reconcileAxis(ctx, sc, log, nodes, now, taintSyncAxis{
		condType:      cpuStealCond,
		condMinAge:    cpuStealCondMinAge,
		clearMinAge:   cpuStealClearMinAge,
		taintKey:      kube.TaintCPUSteal,
		taintValue:    cpuStealTaintValue,
		cooldown:      cpuStealTaintCool,
		healKeyPrefix: CheckNameCPUStealTaintSync + "/taint/",
		clearAnnoKey:  kube.AnnoFirstSeenCPUStealClear,
		clearLedger:   sc.Check.FirstSeen(),
		emittedLedger: sc.Check.Emitted(),
		gauge:         cpuStealTaintedGauge,
		label:         "cpu-steal",
		condName:      "CPUStealPressure",
		taintAction:   "taint-cpu-steal",
		untaintAction: "untaint-cpu-steal",
	})
	thermalRes := p.reconcileAxis(ctx, sc, log, nodes, now, taintSyncAxis{
		condType:      cpuThermalCond,
		condMinAge:    cpuThermalCondMinAge,
		clearMinAge:   cpuThermalClearMinAge,
		taintKey:      cpuThermalTaintKey,
		taintValue:    cpuThermalTaintValue,
		cooldown:      cpuThermalTaintCool,
		healKeyPrefix: CheckNameCPUStealTaintSync + "/thermal-taint/",
		clearAnnoKey:  annoFirstSeenCPUThermalClear,
		clearLedger:   &p.thermalClear,
		emittedLedger: &p.thermalEmitted,
		gauge:         cpuThermalTaintedGauge,
		minorityGuard: true,
		label:         "cpu-thermal",
		condName:      "CPUThermalThrottled",
		taintAction:   "taint-cpu-thermal",
		untaintAction: "untaint-cpu-thermal",
	})

	return combineTaintResults(stealRes, thermalRes)
}

func combineTaintResults(stealRes, thermalRes probefw.Result) probefw.Result {
	if thermalRes.Pass {
		return stealRes
	}
	if stealRes.Pass {
		return thermalRes
	}
	why := stealRes.Why
	if thermalRes.Why != "" {
		if why != "" {
			why += "; " + thermalRes.Why
		} else {
			why = thermalRes.Why
		}
	}
	return probefw.Result{
		Infra: cmp.Or(stealRes.Infra, thermalRes.Infra),
		Why:   why,
	}
}

func (p *cpuStealTaintSyncCheck) reconcileAxis(ctx context.Context, sc *probefw.SweepContext, log logr.Logger,
	nodes []corev1.Node, now time.Time, axis taintSyncAxis) probefw.Result {

	// Condition census — the heal guard counts OTHER healthy workers
	// (and, when minorityGuard is set, total/tainted workers), so it
	// needs the whole fleet's state before tainting anyone.
	sustained := map[string]time.Duration{}
	condTrue := map[string]bool{}
	totalWorkers := 0
	taintedCount := 0
	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		totalWorkers++
		if kube.HasTaint(n.Spec.Taints, axis.taintKey) {
			taintedCount++
		}
		c := kube.NodeCondition(n, axis.condType)
		if c == nil || c.Status != corev1.ConditionTrue {
			continue
		}
		// Latch is nodereporter-owned: a frozen or absent heartbeat
		// means the reporter is wedged and the True a zombie — never
		// taint on it. The latch reads as cleared (the untaint path's
		// own 10m clear window still applies before the taint lifts).
		if !kube.CondHeartbeatLive(c, nodeHangCondHeartbeatMaxAge, now) {
			continue
		}
		condTrue[n.Name] = true
		if age, ok := k8sevents.AgeSince(c.LastTransitionTime.Time, now); ok &&
			age >= axis.condMinAge {
			sustained[n.Name] = age
		}
	}

	clearKeep := map[string]bool{}
	nodesDirty := false
	var rep probefw.SweepReport
	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		tainted := kube.HasTaint(n.Spec.Taints, axis.taintKey)
		// annoPatch delivers this node's first-seen merge patch —
		// the durable half of the clear window below: the window
		// gates the untaint remediation, so the stamp lives on the
		// Node for a restarted operator to resume (a restart that
		// re-armed the window would keep an already-quiet worker
		// tainted a full extra 10m).
		annoPatch := sc.Deps.PersistedNodeMergePatchFunc(CheckNameCPUStealTaintSync, n, "stamp-clear-window", now)
		if condTrue[n.Name] {
			// Condition still active — the clear clock re-arms.
			clearKeep[n.Name] = false
			if tainted {
				_ = heal.ClearPersistedFirstSeen(ctx, logr.Discard(),
					axis.clearLedger, n, axis.clearAnnoKey,
					n.Name, annoPatch)
			}
			if age, ok := sustained[n.Name]; ok {
				rep.Find(fmt.Sprintf("%s(%s)", n.Name, age.Truncate(time.Minute)))
				healthy := p.healthyWorkersFor(nodes, n.Name, now, axis.taintKey, axis.condType)
				canTaint := !tainted && healthy >= cpuStealMinHealthy
				if axis.minorityGuard {
					canTaint = canTaint && (taintedCount+1)*2 < totalWorkers
				}
				if canTaint {
					// The taint is a scheduling mutation on a live
					// node — the shared heal gate (cooldown →
					// maintenance mutex → fleet budget) runs BEFORE
					// the per-target circuit so a maintenance hold
					// defers without burning breaker credit.
					proceed, unverifiable := sc.Deps.HealAllowed(ctx, log, heal.GateOpts{Action: axis.taintAction, Heals: &sc.Deps.Heals, Key: axis.healKeyPrefix + n.Name, Cooldown: axis.cooldown, Now: now})
					switch {
					case unverifiable:
						rep.InfraErr(fmt.Errorf(
							"maintenance verdict unverifiable — %s taint %s deferred", axis.label, n.Name))
					case !proceed:
						log.Info("heal gate deferred "+axis.label+" taint",
							"node", n.Name)
					default:
						breakerKey := axis.label + "/" + n.Name
						// Per-target non-convergent circuit breaker, namespaced by axis so
						// CPU steal and CPU thermal circuits do not collide.
						if allowed, reason := sc.Deps.TryAcquireTarget(ctx,
							CheckNameCPUStealTaintSync, breakerKey, now); !allowed {
							sc.Deps.RefundGrantForAction(ctx, axis.taintAction, now)
							log.Info("DEFER: heal target circuit open — taint skipped",
								"node", n.Name, "axis", axis.label, "reason", reason)
						} else {
							executed, err := p.applyMutation(ctx, sc.Deps, n, axis.taintAction, now,
								true, func(ctx context.Context) error {
									return kube.TaintNode(ctx, sc.Deps.CS, n.Name,
										axis.taintKey, axis.taintValue,
										corev1.TaintEffectPreferNoSchedule)
								})
							if err != nil {
								sc.Deps.RefundTarget(ctx, CheckNameCPUStealTaintSync, breakerKey, now)
								if apierrors.IsForbidden(err) {
									log.Info("SKIP: "+axis.label+" taint forbidden (403)", "node", n.Name, "error", err)
								} else {
									sc.Deps.IncError(ctx)
									log.Error(err, axis.label+" taint failed", "node", n.Name)
								}
							} else if !executed {
								sc.Deps.RefundTarget(ctx, CheckNameCPUStealTaintSync, breakerKey, now)
							} else {
								nodesDirty = true
								sc.Deps.Heals.Stamp(axis.healKeyPrefix+n.Name, now)
								tainted = true
								taintedCount++
								log.Info("TAINT: worker under sustained "+axis.condName+" — PreferNoSchedule",
									"node", n.Name, "for", age.Truncate(time.Minute))
							}
						}
					}
				}
			}
		} else {
			clearKeep[n.Name] = true
			if tainted {
				if heal.FirstSeenPersisted(ctx, logr.Discard(), axis.clearLedger,
					n, axis.clearAnnoKey, n.Name,
					axis.clearMinAge, now, annoPatch) {
					proceed, unverifiable := sc.Deps.HealAllowed(ctx, log, heal.GateOpts{
						Scope:              heal.ScopeClusterWideOnly,
						SkipBudget:         true,
						SkipPartitionGuard: true,
						Key:                CheckNameCPUStealTaintSync + "/untaint/" + axis.label + "/" + n.Name,
						Now:                now,
					})
					switch {
					case unverifiable:
						sc.Deps.IncError(ctx)
						log.Info("WARN: maintenance verdict unverifiable — "+axis.label+" untaint deferred",
							"node", n.Name)
					case !proceed:
						log.Info("DEFER: maintenance hold deferred "+axis.label+" untaint",
							"node", n.Name)
					default:
						executed, err := p.applyMutation(ctx, sc.Deps, n, axis.untaintAction, now,
							false, func(ctx context.Context) error {
								return kube.UntaintNode(ctx, sc.Deps.CS, n.Name, axis.taintKey)
							})
						if err != nil {
							if apierrors.IsForbidden(err) {
								log.Info("SKIP: "+axis.label+" untaint forbidden (403)", "node", n.Name, "error", err)
							} else {
								sc.Deps.IncError(ctx)
								log.Error(err, axis.label+" untaint failed", "node", n.Name)
							}
						} else if executed {
							nodesDirty = true
							tainted = false
							taintedCount--
							_ = heal.ClearPersistedFirstSeen(ctx,
								logr.Discard(), axis.clearLedger, n,
								axis.clearAnnoKey, n.Name,
								annoPatch)
							sc.Deps.RecordTargetHealthy(ctx, CheckNameCPUStealTaintSync, axis.label+"/"+n.Name)
							log.Info("UNTAINT: "+axis.condName+" cleared — worker back in the pool",
								"node", n.Name)
						}
					}
				}
			}
		}
		if tainted {
			rep.Flag(axis.gauge, n.Name, []string{n.Name})
		}
	}
	if nodesDirty {
		sc.Deps.InvalidateNodes(ctx) // node taints changed
	}
	axis.clearLedger.Prune(func(k string) bool { return clearKeep[k] })
	return rep.Result(axis.emittedLedger, axis.gauge.DeleteLabelValues,
		fmt.Sprintf("workers under sustained %s >=%s: ",
			axis.condName, axis.condMinAge), ", ")
}

func (p *cpuStealTaintSyncCheck) applyMutation(ctx context.Context, d *probefw.Deps, obj metav1.Object,
	action string, now time.Time, budgetGranted bool,
	fn func(context.Context) error) (bool, error) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCPUStealTaintSync)
	return heal.PatchObject(ctx, heal.MutationOpts{
		CS:            d.CS,
		Obj:           obj,
		Action:        action,
		Now:           now,
		BudgetGranted: budgetGranted,
		Policy:        d.Policy,
	}, fn)
}

// stealHealthyWorkers counts the Ready, schedulable, unpressured,
// steal-untainted workers excluding `exclude` — the fleet headroom
// that must stay >=cpuStealMinHealthy before another taint is safe.
// A zombie CPUStealPressure (frozen heartbeat) is NOT pressure
// evidence and its node still counts as absorbable headroom.
func (p *cpuStealTaintSyncCheck) stealHealthyWorkers(nodes []corev1.Node, exclude string, now time.Time) int {
	return p.healthyWorkersFor(nodes, exclude, now, kube.TaintCPUSteal, cpuStealCond)
}

// healthyWorkersFor counts Ready, schedulable workers excluding
// `exclude`, the control plane, workers carrying taintKey, and workers
// with a live-heartbeat True condType.
func (p *cpuStealTaintSyncCheck) healthyWorkersFor(nodes []corev1.Node, exclude string,
	now time.Time, taintKey string, condType corev1.NodeConditionType) int {
	n := 0
	for i := range nodes {
		w := &nodes[i]
		if w.Name == exclude || kube.IsControlPlane(w) ||
			!kube.NodeReady(w) || w.Spec.Unschedulable ||
			kube.HasTaint(w.Spec.Taints, taintKey) {
			continue
		}
		if c := kube.NodeCondition(w, condType); c != nil &&
			c.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(c, nodeHangCondHeartbeatMaxAge, now) {
			continue // active condition at any age is not healthy headroom
		}
		n++
	}
	return n
}
