// node_condition_sweeper.go — the node-condition-sweeper check:
// clears watchdog-managed NodeConditions stuck True with a frozen
// lastHeartbeatTime — the reporter that owns them is dead or wedged
// and can never reconcile the zombie itself. 2026-11-07: a
// nodereporter Cycle wedge before syncConditions left
// KubeletPLEGUnhealthy=True on every cicd/production worker long
// after the host latch cleared; each stamped pre-cordon held until
// the conditions were patched by hand — this check is that hand.
//
// A second group rides the same patch: agent-stamped ACTION
// conditions (LocalRemediationInProgress) whose heartbeat is the
// episode timer, not a reporter liveness stamp — a frozen heartbeat
// there is the NORMAL episode end, and the cluster-side consumers
// already stop trusting it at the 3m lease. Sweeping it only
// garbage-collects the stale True so kubectl describe stops showing
// a finished remediation as in-progress.
package hang

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type bootSnapshot struct {
	bootID string
	seenAt time.Time
}

// nodeCondSweepCheck is the zombie-condition sweeper — tracks each
// node's last observed BootID in RAM so OS reboots can clear
// pre-reboot KernelDeadlock / stale hang latches on Ready nodes.
type nodeCondSweepCheck struct {
	mu            sync.Mutex
	lastBootID    map[string]bootSnapshot
	counterLedger state.CounterSeriesLedger
}

// NewNodeConditionSweeperCheck builds the check.
func NewNodeConditionSweeperCheck(d *probefw.Deps) probefw.Check {
	c := &nodeCondSweepCheck{}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameNodeCondSweeper,
		WhyPrefix: "zombie node conditions cleared: ",
		Run:       c.run,
	})
}

const CheckNameNodeCondSweeper = "node-condition-sweeper"

// nodeCondSweepHeartbeatMaxAge is the sweeper's zombie TTL — how
// long a managed condition may sit True with a frozen heartbeat
// before the sweeper calls its writer dead. Deliberately LARGER than
// the reporters' own ~2m re-stamp cadence, the 900s (15m) hardware/
// runtime condition thresholds and the 1200s (20m) WatchdogStale
// window inside the Medik8s NodeHealthCheck: the sweeper must lose
// to NHC/SNR/FAR remediation, never preempt it — and a node that
// just went NotReady keeps its conditions for the rescue path
// (Run skips NotReady nodes outright).
const nodeCondSweepHeartbeatMaxAge = 25 * time.Minute

// nodeCondRemediationSweepMaxAge is the zombie TTL for the
// action-heartbeat group (nodeCondRemediationConds): the condition's
// own trust lease is 3m (nodecoord.LocalRemediationLease /
// heal.localRemediationLease), so a heartbeat frozen past 10m is
// unambiguously an ended episode — long enough to never race a live
// remediation's next stamp, short enough that a finished episode
// stops reading as in-progress within one incident review.
const nodeCondRemediationSweepMaxAge = 10 * time.Minute

// kuredRebootInProgressMaxAge is how old weave.works/kured-reboot-in-progress
// may sit on a Ready node without an active kured lock or reboot taint
// before the sweeper clears it — well above kured's lockTtl (30m) +
// drainTimeout (10m).
const kuredRebootInProgressMaxAge = 2 * time.Hour

const (
	kuredDaemonSetNS   = "kube-system"
	kuredDaemonSetName = "kured"
)

// nodeCondSweptConds is the sweeper's allowlist — every condition
// nodereporter owns and re-stamps lastHeartbeatTime on while alive
// (nodecond.HeartbeatSweptNames in libs/hostkit, the single source of
// truth shared with the agent: the 41 latch-backed conditions
// (incl. InodePressure, agent-latched since inode-pressure) plus the
// ReadonlyFilesystem mount monitor — a superset of the old
// precordon-hang + clock-skew lists). Kubelet-owned types (Ready,
// MemoryPressure/DiskPressure) are never touched, as is
// KernelDeadlock, the permanent latch whose frozen heartbeat means
// nothing. The sweeper only reconciles conditions whose writer is a
// node agent that re-stamps lastHeartbeatTime every ~2m while alive.
var nodeCondSweptConds = kube.CondTypes(nodecond.HeartbeatSweptNames)

// nodeCondRemediationConds is the sweeper's second group —
// conditions node-host-agent stamps on ACTION (nodecoord
// StampLocalRemediation/StampPodHealed), deliberately NOT in
// HeartbeatSweptNames: nodereporter does not own or re-stamp them,
// so their frozen heartbeat is episode expiry, not a dead writer.
// The 3m consumer lease already ignores them; this sweep only
// reconciles the stale True object itself.
var nodeCondRemediationConds = kube.CondTypes(
	[]string{nodecond.CondLocalRemediation})

var nodeCondSweepsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_node_condition_sweeps_total",
	Help: "Agent-managed node conditions cleared after their heartbeat froze (dead writer or expired remediation episode).",
}, []string{"node", "condition"})

func init() {
	ctrlmetrics.Registry.MustRegister(nodeCondSweepsTotal)
}

// condZombie reports a managed condition that is True but unverifiable:
// its heartbeat is dead (zero or older than maxAge — the group's own
// re-stamp cadence decides what "dead" means) AND the True is old
// enough that a live writer would have re-stamped by now. A fresh
// True with no heartbeat yet is left alone — a foreign writer that
// just set it may legitimately not stamp heartbeats.
func condZombie(c *corev1.NodeCondition, now time.Time, maxAge time.Duration) bool {
	if c.Status != corev1.ConditionTrue {
		return false
	}
	if kube.CondHeartbeatLive(c, maxAge, now) {
		return false
	}
	return !c.LastTransitionTime.IsZero() &&
		now.Sub(c.LastTransitionTime.Time) >= maxAge
}

func (p *nodeCondSweepCheck) bootSnapshot(node string) (bootSnapshot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.lastBootID[node]
	return s, ok
}

func (p *nodeCondSweepCheck) recordBootID(node, bootID string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastBootID == nil {
		p.lastBootID = map[string]bootSnapshot{}
	}
	p.lastBootID[node] = bootSnapshot{bootID: bootID, seenAt: now}
}

func (p *nodeCondSweepCheck) pruneBootIDs(present map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for node := range p.lastBootID {
		if !present[node] {
			delete(p.lastBootID, node)
		}
	}
}

// Run patches every zombie managed condition back to False —
// nodereporter's strategic-merge shape on the status subresource,
// so a revived reporter's next cycle simply re-evaluates (its latch
// truth reconciles the condition either way; a real hang re-latches
// on the next heartbeat-refresh cycle and precordon re-arms).
//
// When a Ready node's Status.NodeInfo.BootID changes from a previously
// observed BootID, stale pre-reboot KernelDeadlock and pre-reboot
// HeartbeatSweptNames conditions are also cleared immediately. Note on
// node-host-agent interaction: if an unpatched agent already booted and
// ran SeedConditions before this sweep, the agent's in-memory latch
// re-asserts KernelDeadlock until the agent itself is boot-ID aware;
// if the controller sweeps first or the agent is down/slow after
// reboot, clearing here unblocks node-hang-precordon auto-uncordon.
func (p *nodeCondSweepCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("node condition sweeper skipped: node list forbidden (403)", "error", err)
			return probefw.Result{Pass: true}
		}
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeCondSweeper)
	nodesDirty := false
	present := make(map[string]bool, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		present[n.Name] = true
		// A NotReady node is mid-rescue — NHC/SNR/FAR own its
		// conditions now; sweeping them would erase the evidence
		// the remediation path reads (and we preserve lastBootID
		// from before the reboot so the post-reboot Ready transition
		// still observes the BootID change).
		readyCond := kube.NodeCondition(n, corev1.NodeReady)
		if readyCond != nil && readyCond.Status != corev1.ConditionTrue {
			continue
		}
		type staleCond struct {
			cond   corev1.NodeCondition
			fail   bool
			reboot bool
		}
		var stale []staleCond
		seenTypes := map[corev1.NodeConditionType]bool{}
		collect := func(conds []corev1.NodeConditionType, maxAge time.Duration, why string, fail bool) {
			for _, t := range conds {
				c := kube.NodeCondition(n, t)
				if c == nil || !condZombie(c, now, maxAge) {
					continue
				}
				hbAge := "never stamped"
				if !c.LastHeartbeatTime.IsZero() {
					hbAge = fmt.Sprintf("frozen %s",
						now.Sub(c.LastHeartbeatTime.Time).Round(time.Second))
				}
				seenTypes[c.Type] = true
				stale = append(stale, staleCond{
					cond: corev1.NodeCondition{
						Type:   c.Type,
						Status: corev1.ConditionFalse,
						Reason: "StaleConditionCleared",
						Message: fmt.Sprintf("heartbeat %s — %s; cleared by %s",
							hbAge, why, CheckNameNodeCondSweeper),
						LastHeartbeatTime:  metav1.NewTime(now),
						LastTransitionTime: metav1.NewTime(now),
					},
					fail: fail,
				})
			}
		}
		collect(nodeCondSweptConds, nodeCondSweepHeartbeatMaxAge,
			"owning reporter presumed dead", true)
		collect(nodeCondRemediationConds, nodeCondRemediationSweepMaxAge,
			"remediation episode expired", false)

		curBootID := n.Status.NodeInfo.BootID
		prevBoot, hasPrevBoot := p.bootSnapshot(n.Name)
		if curBootID != "" && hasPrevBoot && prevBoot.bootID != "" && prevBoot.bootID != curBootID {
			readyTransitionedPostBoot := readyCond != nil &&
				readyCond.Status == corev1.ConditionTrue &&
				!readyCond.LastTransitionTime.IsZero() &&
				readyCond.LastTransitionTime.After(prevBoot.seenAt)
			rebootCutoff := prevBoot.seenAt
			if readyTransitionedPostBoot {
				rebootCutoff = readyCond.LastTransitionTime.Time
			}
			rebootCond := func(typ corev1.NodeConditionType) corev1.NodeCondition {
				return corev1.NodeCondition{
					Type:   typ,
					Status: corev1.ConditionFalse,
					Reason: "NodeRebooted",
					Message: "node rebooted (bootID changed) — stale pre-reboot condition cleared by " +
						CheckNameNodeCondSweeper,
					LastHeartbeatTime:  metav1.NewTime(now),
					LastTransitionTime: metav1.NewTime(now),
				}
			}
			if kd := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.KernelDeadlock)); kd != nil &&
				kd.Status == corev1.ConditionTrue {
				postBoot := !kd.LastTransitionTime.IsZero() &&
					kd.LastTransitionTime.After(rebootCutoff)
				if !postBoot {
					seenTypes[kd.Type] = true
					stale = append(stale, staleCond{
						cond:   rebootCond(kd.Type),
						reboot: true,
					})
				}
			}
			for _, t := range nodeCondSweptConds {
				if seenTypes[t] {
					continue
				}
				c := kube.NodeCondition(n, t)
				if c == nil || c.Status != corev1.ConditionTrue {
					continue
				}
				condTime := c.LastHeartbeatTime.Time
				if condTime.IsZero() {
					condTime = c.LastTransitionTime.Time
				}
				if condTime.IsZero() {
					continue
				}
				if !condTime.After(rebootCutoff) {
					seenTypes[c.Type] = true
					stale = append(stale, staleCond{
						cond:   rebootCond(c.Type),
						reboot: true,
					})
				}
			}
		}

		if len(stale) == 0 {
			if curBootID != "" {
				p.recordBootID(n.Name, curBootID, now)
			}
			continue
		}
		conds := make([]corev1.NodeCondition, len(stale))
		for j, s := range stale {
			conds[j] = s.cond
		}
		payload, err := json.Marshal(map[string]any{
			"status": map[string]any{"conditions": conds},
		})
		if err != nil {
			sc.Deps.IncError(ctx)
			log.Error(err, "condition sweeper patch marshal failed", "node", n.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "clear-zombie-node-condition",
			Now:    now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			_, err := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name,
				types.StrategicMergePatchType, payload, metav1.PatchOptions{}, "status")
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.Info("SKIP: condition sweeper patch forbidden (403)", "node", n.Name, "error", perr)
				continue
			}
			sc.Deps.IncError(ctx)
			log.Error(perr, "condition sweeper patch failed", "node", n.Name)
			continue
		}
		if !executed {
			continue
		}
		if curBootID != "" {
			p.recordBootID(n.Name, curBootID, now)
		}
		nodesDirty = true
		for _, s := range stale {
			nodeCondSweepsTotal.WithLabelValues(n.Name, string(s.cond.Type)).Inc()
			p.counterLedger.Mark(n.Name, n.Name, string(s.cond.Type))
			switch {
			case s.fail:
				sc.Report.Find(n.Name + ":" + string(s.cond.Type))
				log.Info("CONDITION CLEARED: zombie True with frozen heartbeat",
					"node", n.Name, "condition", s.cond.Type)
			case s.reboot:
				log.Info("ACTION: cleared stale pre-reboot condition after bootID change",
					"node", n.Name, "condition", s.cond.Type, "bootID", curBootID)
			default:
				log.Info("REMEDIATION CONDITION CLEARED: expired remediation episode",
					"node", n.Name, "condition", s.cond.Type)
			}
		}
	}
	p.pruneBootIDs(present)
	if p.sweepStaleKuredAnnotations(ctx, sc.Deps, log, nodes, now) {
		nodesDirty = true
	}
	p.counterLedger.Reconcile(present, nodeCondSweepsTotal.DeleteLabelValues)
	if nodesDirty {
		sc.Deps.InvalidateNodes(ctx) // node status/annotations changed — drop the node census, arm a CS re-read
	}
	return sc.Finish()
}

// sweepStaleKuredAnnotations clears weave.works/kured-reboot-in-progress
// timestamps stranded on Ready nodes past kuredRebootInProgressMaxAge
// when neither the node nor the kube-system/kured DaemonSet holds an
// active reboot lock or reboot taint for that node. Fails closed on API
// errors or unparseable/unscoped locks, and silently auto-heals without
// failing the node-condition-sweeper check.
func (p *nodeCondSweepCheck) sweepStaleKuredAnnotations(
	ctx context.Context, d *probefw.Deps, log logr.Logger, nodes []corev1.Node, now time.Time,
) bool {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeCondSweeper)
	var (
		dsChecked  bool
		dsLockRaw  string
		nodesDirty bool
	)
	for i := range nodes {
		n := &nodes[i]
		if !kube.NodeReady(n) {
			continue
		}
		raw := kube.EffectiveAnno(ctx, n, nodecond.KuredRebootInProgressAnno)
		if raw == "" {
			continue
		}
		ts, ok := nodecond.ParseAnnoTime(raw)
		if !ok || now.Sub(ts) < kuredRebootInProgressMaxAge {
			continue
		}
		if kube.EffectiveAnno(ctx, n, nodecond.KuredLockAnno) != "" ||
			kube.HasTaint(n.Spec.Taints, nodecond.KuredRebootTaintKey) {
			continue
		}
		if !dsChecked {
			ds, err := d.DaemonSet(ctx, kuredDaemonSetNS, kuredDaemonSetName)
			switch {
			case err != nil:
				if apierrors.IsForbidden(err) {
					log.Info("SKIP: kured DaemonSet lookup forbidden (403) — skipping stale kured annotation sweep",
						"error", err)
					return nodesDirty
				}
				log.Info("WARN: kured DaemonSet lookup failed — skipping stale kured annotation sweep",
					"error", err)
				d.IncError(ctx)
				return nodesDirty
			case ds == nil:
				dsLockRaw = ""
			default:
				dsLockRaw = ds.Annotations[nodecond.KuredLockAnno]
			}
			dsChecked = true
		}
		if kuredLockBlocksNode(dsLockRaw, n.Name) {
			continue
		}
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodecond.KuredRebootInProgressAnno: nil,
		})
		if err != nil {
			d.IncError(ctx)
			log.Error(err, "kured-reboot-in-progress annotation patch marshal failed",
				"node", n.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     d.CS,
			Obj:    n,
			Action: "clear-stale-kured-anno",
			Now:    now,
			Policy: d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.CS.CoreV1().Nodes().Patch(pctx, n.Name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.Info("SKIP: kured-reboot-in-progress annotation patch forbidden (403)",
					"node", n.Name, "error", perr)
				continue
			}
			d.IncError(ctx)
			log.Error(perr, "kured-reboot-in-progress annotation patch failed",
				"node", n.Name)
			continue
		}
		if !executed {
			continue
		}
		kube.RecordAnnoPatch(ctx, n, payload)
		nodesDirty = true
		nodeCondSweepsTotal.WithLabelValues(n.Name, "kured-reboot-in-progress").Inc()
		p.counterLedger.Mark(n.Name, n.Name, "kured-reboot-in-progress")
		log.Info("ACTION: cleared stale kured-reboot-in-progress annotation",
			"node", n.Name, "staleSince", ts.Format(time.RFC3339))
	}
	return nodesDirty
}

// kuredLockBlocksNode checks whether the kured DaemonSet's lock annotation
// applies to nodeName (matching maintenance.kuredLockNodeID JSON parsing).
// Fails closed on unparseable or unscoped lock payloads.
func kuredLockBlocksNode(raw, nodeName string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "{") {
		var lock struct {
			NodeID string `json:"nodeID,case:ignore"`
		}
		if err := json.Unmarshal([]byte(raw), &lock); err != nil || lock.NodeID == "" {
			return true
		}
		return lock.NodeID == nodeName
	}
	if strings.ContainsAny(raw, " \t\n\r\"'{}[](),:;") {
		return true
	}
	return raw == nodeName
}
