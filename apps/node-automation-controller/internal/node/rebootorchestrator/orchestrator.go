// orchestrator.go — P13 Coordinated Graceful Drain & Maintenance Reboot
// Orchestrator: 5-state machine driving at most ONE node reboot at a time
// across the cluster using a singleton coordination.k8s.io/v1 Lease
// (node-ops/node-reboot-orchestrator), PDB-respecting policy/v1 Eviction,
// nonce-authenticated reboot request annotations, and post-reboot BootID + 5m
// clean condition soak before uncordoning.
package rebootorchestrator

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// State machine stages persisted on the singleton Lease and node lock.
	StateEligible  = "ELIGIBLE"
	StateLocked    = "LOCKED_AND_CORDONED"
	StateDraining  = "DRAINING"
	StateRebooting = "REBOOTING"
	StateSoaking   = "SOAKING"
	StateComplete  = "COMPLETE"

	// Lease annotation keys storing durable orchestrator progress across restarts.
	leaseAnnoState        = "passiontech.dev/reboot-state"
	leaseAnnoStateSince   = "passiontech.dev/reboot-state-since"
	leaseAnnoDrainStarted = "passiontech.dev/reboot-drain-started"
	leaseAnnoSoakStarted  = "passiontech.dev/reboot-soak-started"
	leaseAnnoNonce        = "passiontech.dev/reboot-nonce"
	leaseAnnoBootID       = "passiontech.dev/reboot-boot-id"
	leaseAnnoTrigger      = "passiontech.dev/reboot-trigger"

	kuredDaemonSetNS   = "kube-system"
	kuredDaemonSetName = "kured"

	condHeartbeatMaxAge = 10 * time.Minute
	drainBlockedBackoff = 30 * time.Minute
	leaseDurationSec    = int32(1800)
	mirrorPodAnno       = "kubernetes.io/config.mirror"
)

// TriggerConditions lists the NodeConditionTypes that make a node eligible for
// coordinated maintenance reboot when sustained.
var TriggerConditions = []corev1.NodeConditionType{
	corev1.NodeConditionType(nodecond.NodeRebootRequired),
	corev1.NodeConditionType(nodecond.GPURowRemapPending),
	corev1.NodeConditionType(nodecond.DiskPreFail),
	corev1.NodeConditionType(nodecond.KernelSlabLeak),
	corev1.NodeConditionType(nodecond.CgroupDyingLeak),
	corev1.NodeConditionType(nodecond.FilesystemReadOnly),
}

var (
	rebootTransitionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_reboot_orchestrator_transitions_total",
		Help: "Total reboot orchestrator state transitions by state and node.",
	}, []string{"state", "node"})

	rebootActiveNodeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_reboot_orchestrator_active_node",
		Help: "1 while the named node holds the singleton maintenance reboot Lease in the named state.",
	}, []string{"node", "state"})

	rebootDrainBlocksTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_reboot_orchestrator_drain_blocks_total",
		Help: "Total reboot orchestrator drain aborts caused by PDB deadlock or drain timeout.",
	}, []string{"node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		rebootTransitionsTotal,
		rebootActiveNodeGauge,
		rebootDrainBlocksTotal,
	)
}

// Orchestrator drives the single-node-at-a-time coordinated reboot lifecycle.
type Orchestrator struct {
	cs         kubernetes.Interface
	dyn        dynamic.Interface
	nodeReader kube.CachedNodeReader
	verdict    *maintenance.Verdict
	queue      string
	now        shared.Clock
	cfg        config

	statefulDrainSafe func() bool
	policy            *heal.Policy
	nonceFn           func() string

	nodeCooldowns state.CooldownSet
	drainBackoffs state.CooldownSet
	activeGauge   state.GaugeLedger[string]
}

func newOrchestrator(d shared.Deps, cfg config, hooks Hooks) *Orchestrator {
	now := hooks.Now
	if now == nil {
		now = shared.SystemClock
	}
	if cfg.LeaseNS == "" {
		cfg.LeaseNS = defaultLeaseNamespace
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = defaultCooldown
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultDrainTimeout
	}
	if cfg.RebootTimeout <= 0 {
		cfg.RebootTimeout = defaultRebootTimeout
	}
	if cfg.SoakDuration <= 0 {
		cfg.SoakDuration = defaultSoakDuration
	}
	if cfg.TriggerMinAge <= 0 {
		cfg.TriggerMinAge = defaultTriggerMinAge
	}
	queue := cmp.Or(d.Name, "node-reboot-orchestrator")
	verdict := hooks.Maintenance
	if verdict == nil {
		verdict = d.Maintenance
	}
	if verdict == nil {
		verdict = &maintenance.Verdict{
			NodeReader:      d.CachedClient(),
			FreezeNamespace: cfg.LeaseNS,
		}
	}
	return &Orchestrator{
		cs:                d.CS,
		dyn:               d.Dyn,
		nodeReader:        d.CachedClient(),
		verdict:           verdict,
		queue:             queue,
		now:               now,
		cfg:               cfg,
		statefulDrainSafe: hooks.StatefulDrainSafe,
		policy:            hooks.Policy,
		nonceFn:           defaultNonce,
	}
}

func defaultNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (o *Orchestrator) nowTime() time.Time {
	if o.now != nil {
		return o.now.Now()
	}
	return time.Now()
}

func (o *Orchestrator) isStatefulDrainSafe() bool {
	if o.statefulDrainSafe != nil {
		return o.statefulDrainSafe()
	}
	if fn := defaultStatefulDrainSafe.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return true
}

func (o *Orchestrator) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	now := o.nowTime()
	ctx = heal.WithModuleIfUnset(ctx, o.queue)
	if o.policy != nil {
		ctx = heal.WithPolicy(ctx, o.policy)
	}
	o.activeGauge.Begin()
	defer o.activeGauge.Prune(rebootActiveNodeGauge.DeleteLabelValues)

	o.nodeCooldowns.PruneExpired(now, o.cfg.Cooldown)
	o.drainBackoffs.PruneExpired(now, drainBlockedBackoff)

	lease, leaseForbidden, err := o.getLease(ctx, log)
	if err != nil {
		return err
	}
	if leaseForbidden {
		return nil
	}

	nodes, err := kube.ListNodesCached(ctx, o.nodeReader, o.cs)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}

	if lease != nil && lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" {
		return o.driveActiveLease(ctx, log, lease, nodes, now)
	}
	return o.selectAndStartEligible(ctx, log, lease, nodes, now)
}

func (o *Orchestrator) getLease(ctx context.Context, log logr.Logger) (lease *coordinationv1.Lease, forbidden bool, err error) {
	l, err := o.cs.CoordinationV1().Leases(o.cfg.LeaseNS).Get(ctx, defaultLeaseName, metav1.GetOptions{})
	if err == nil {
		return l, false, nil
	}
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if apierrors.IsForbidden(err) {
		log.Info("WARN: reboot-orchestrator Lease GET forbidden (403 RBAC) — degrading gracefully",
			"namespace", o.cfg.LeaseNS, "lease", defaultLeaseName, "error", err)
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("get reboot-orchestrator lease %s/%s: %w", o.cfg.LeaseNS, defaultLeaseName, err)
}

func (o *Orchestrator) checkSafetyGates(ctx context.Context, targetNode string, nodes []corev1.Node, now time.Time) (ok bool, reason string, err error) {
	pol := heal.ResolvePolicy(ctx, o.policy)
	if frozen, why := pol.PartitionFrozen(); frozen {
		return false, "partition_guard_frozen: " + why, nil
	}
	if !o.isStatefulDrainSafe() {
		return false, "stateful_drain_unsafe", nil
	}
	if o.verdict != nil {
		scope, verr := o.verdict.Scope(ctx, o.cs, o.dyn, now)
		if verr != nil {
			return false, "", fmt.Errorf("maintenance verdict unverifiable: %w", verr)
		}
		if scope.ClusterWide {
			return false, "maintenance_cluster_wide: " + scope.Why, nil
		}
		if targetNode == "" {
			if scope.Held {
				return false, "maintenance_active: " + scope.Why, nil
			}
		} else {
			for n := range scope.Nodes {
				if n != targetNode {
					return false, "maintenance_other_node: " + scope.Why, nil
				}
			}
			// During active drain/lock, targetNode itself is cordoned by this
			// orchestrator (SignalNodeCordon). Any non-cordon hold on targetNode
			// (medik8s remediation, kured lock, emergency freeze) must still abort.
			if scope.Nodes[targetNode] && scope.Signal != maintenance.SignalNodeCordon {
				return false, "maintenance_target_node: " + scope.Why, nil
			}
		}
	}
	kuredHolder, err := o.kuredLockHolder(ctx)
	if err != nil {
		return false, "", err
	}
	if kuredHolder != "" {
		return false, "kured_lock_active: " + kuredHolder, nil
	}
	medik8sEv, err := maintenance.Medik8sRemediationEvidenceWithClock(ctx, o.dyn, now)
	if err != nil {
		return false, "", err
	}
	if len(medik8sEv) > 0 {
		return false, "medik8s_remediation_active: " + medik8sEv[0], nil
	}
	planName, err := o.activeAutopilotPlan(ctx)
	if err != nil {
		return false, "", err
	}
	if planName != "" {
		return false, "autopilot_plan_active: " + planName, nil
	}
	_ = nodes
	return true, "", nil
}

func (o *Orchestrator) kuredLockHolder(ctx context.Context) (string, error) {
	ds, err := o.cs.AppsV1().DaemonSets(kuredDaemonSetNS).Get(ctx, kuredDaemonSetName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return "", nil
		}
		return "", fmt.Errorf("get kured daemonset: %w", err)
	}
	raw := ds.Annotations[nodecond.KuredLockAnno]
	if raw == "" {
		return "", nil
	}
	if nodeID, ok := nodecond.ParseKuredLockNodeID(raw); ok {
		return nodeID, nil
	}
	return raw, nil
}

func (o *Orchestrator) activeAutopilotPlan(ctx context.Context) (string, error) {
	if o.dyn == nil {
		return "", errors.New("dynamic client unset — autopilot plan check unverifiable")
	}
	plans, err := kube.ListAllUnstructured(ctx, o.dyn.Resource(k8smeta.AutopilotPlanGVR),
		metav1.ListOptions{Limit: kube.DefaultListPageSize})
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return "", nil
		}
		return "", fmt.Errorf("list autopilot plans: %w", err)
	}
	for i := range plans.Items {
		st, _ := k8smeta.NestedString(plans.Items[i].Object, "status", "state")
		if st != "Schedulable" && st != "Completed" {
			return plans.Items[i].GetName(), nil
		}
	}
	return "", nil
}

func controlPlaneHealthyQuorum(nodes []corev1.Node) (cpCount int, healthy bool) {
	healthyCount := 0
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		cpCount++
		etcdCond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.EtcdQuorumDegraded))
		etcdBad := etcdCond != nil && etcdCond.Status == corev1.ConditionTrue
		if kube.NodeReady(n) && !etcdBad {
			healthyCount++
		}
	}
	return cpCount, cpCount >= 3 && healthyCount == cpCount
}

func (o *Orchestrator) nodeEligible(ctx context.Context, n *corev1.Node, cpCount int, cpHealthy bool, now time.Time) (trigger string, ok bool) {
	if n == nil || kube.IsVirtualNode(n) {
		return "", false
	}
	if !kube.NodeReady(n) || n.Spec.Unschedulable || strings.TrimSpace(n.Status.NodeInfo.BootID) == "" {
		return "", false
	}
	if nodecond.EvaluateCoordAnnos(n.Annotations, now).Active {
		return "", false
	}
	if ts, ok := kube.ParseAnnoTime(n.Annotations[nodecond.AnnoLocalRemediationUntil]); ok && ts.After(now) {
		return "", false
	}
	if kube.IsControlPlane(n) {
		if !o.cfg.AllowCP || !cpHealthy || cpCount < 3 {
			return "", false
		}
	}
	if kube.NodeHasOutOfServiceTaint(n) || hasMedik8sTaint(n) {
		return "", false
	}
	if o.inCooldown(ctx, n, now) || o.drainBackoffs.CooledDown(n.Name, drainBlockedBackoff, now) {
		return "", false
	}
	return o.sustainedTrigger(n, now)
}

func hasMedik8sTaint(n *corev1.Node) bool {
	for _, t := range n.Spec.Taints {
		if strings.HasPrefix(t.Key, "remediation.medik8s.io/") {
			return true
		}
	}
	return false
}

func (o *Orchestrator) inCooldown(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if o.nodeCooldowns.CooledDown(n.Name, o.cfg.Cooldown, now) {
		return true
	}
	if ts, ok := kube.AnnoTimeCtx(ctx, n, kube.AnnoLastRebootOrchestrated); ok {
		return now.Sub(ts) < o.cfg.Cooldown
	}
	return false
}

func (o *Orchestrator) sustainedTrigger(n *corev1.Node, now time.Time) (string, bool) {
	for _, ct := range TriggerConditions {
		c := kube.NodeCondition(n, ct)
		if c == nil || c.Status != corev1.ConditionTrue || c.LastTransitionTime.IsZero() {
			continue
		}
		if now.Sub(c.LastTransitionTime.Time) < o.cfg.TriggerMinAge {
			continue
		}
		if !kube.CondHeartbeatLive(c, condHeartbeatMaxAge, now) {
			continue
		}
		return string(ct), true
	}
	return "", false
}

func (o *Orchestrator) anyTriggerActive(n *corev1.Node) string {
	for _, ct := range TriggerConditions {
		c := kube.NodeCondition(n, ct)
		if c != nil && c.Status == corev1.ConditionTrue {
			return string(ct)
		}
	}
	return ""
}

func (o *Orchestrator) recordState(nodeName, st string) {
	rebootTransitionsTotal.WithLabelValues(st, nodeName).Inc()
	if st == StateComplete {
		return
	}
	o.setActiveGauge(nodeName, st)
}

func (o *Orchestrator) setActiveGauge(nodeName, st string) {
	o.activeGauge.Set(rebootActiveNodeGauge, 1, nodeName+"\x00"+st, nodeName, st)
}

func nodeObjRef(n *corev1.Node) corev1.ObjectReference {
	return corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       n.Name,
		UID:        n.UID,
	}
}
