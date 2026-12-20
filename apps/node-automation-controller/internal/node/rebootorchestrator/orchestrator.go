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
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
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

func (o *Orchestrator) selectAndStartEligible(
	ctx context.Context,
	log logr.Logger,
	existingLease *coordinationv1.Lease,
	nodes []corev1.Node,
	now time.Time,
) error {
	safe, why, err := o.checkSafetyGates(ctx, "", nodes, now)
	if err != nil {
		return err
	}
	if !safe {
		log.V(1).Info("SKIP reboot-orchestrator: safety gate blocked new selection", "reason", why)
		return nil
	}

	cpCount, cpHealthy := controlPlaneHealthyQuorum(nodes)
	sorted := slices.Clone(nodes)
	slices.SortFunc(sorted, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var candidate *corev1.Node
	var trigger string
	for i := range sorted {
		n := &sorted[i]
		if t, ok := o.nodeEligible(ctx, n, cpCount, cpHealthy, now); ok {
			candidate = n
			trigger = t
			break
		}
	}
	if candidate == nil {
		return nil
	}

	// Re-confirm live node state before acquiring the cluster-wide singleton Lease.
	live, err := o.cs.CoreV1().Nodes().Get(ctx, candidate.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get candidate node %s: %w", candidate.Name, err)
	}
	if _, ok := o.nodeEligible(ctx, live, cpCount, cpHealthy, now); !ok {
		return nil
	}

	nonce := o.nonceFn()
	bootID := live.Status.NodeInfo.BootID
	annos := map[string]string{
		leaseAnnoState:        StateDraining,
		leaseAnnoStateSince:   now.UTC().Format(time.RFC3339),
		leaseAnnoDrainStarted: now.UTC().Format(time.RFC3339),
		leaseAnnoNonce:        nonce,
		leaseAnnoBootID:       bootID,
		leaseAnnoTrigger:      trigger,
	}

	lease, acquired, err := o.acquireLease(ctx, log, existingLease, live, annos, now)
	if err != nil || !acquired {
		return err
	}
	o.recordState(live.Name, StateLocked)

	cordoned, err := o.cordonAndLockNode(ctx, live, StateLocked, trigger, now)
	if err != nil {
		// Release Lease on cordon failure so the cluster is not wedged.
		o.releaseLeaseBestEffort(ctx, log, lease, live, now)
		return err
	}
	if !cordoned {
		// Release Lease when cordon/lock was suppressed (rate-limit, partition
		// freeze, target breaker, dry-run) so the next tick cannot drain or
		// reboot an uncordoned, unlocked node.
		o.releaseLeaseBestEffort(ctx, log, lease, live, now)
		return nil
	}
	o.recordState(live.Name, StateDraining)

	log.Info("reboot-orchestrator LOCKED & CORDONED -> DRAINING",
		"node", live.Name, "trigger", trigger, "bootID", bootID)

	return o.runDrainPass(ctx, log, lease, live, now)
}

func (o *Orchestrator) acquireLease(
	ctx context.Context,
	log logr.Logger,
	existing *coordinationv1.Lease,
	node *corev1.Node,
	annos map[string]string,
	now time.Time,
) (*coordinationv1.Lease, bool, error) {
	mt := metav1.NewMicroTime(now)
	if existing == nil {
		desired := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:        defaultLeaseName,
				Namespace:   o.cfg.LeaseNS,
				Annotations: annos,
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To(node.Name),
				LeaseDurationSeconds: ptr.To(leaseDurationSec),
				AcquireTime:          &mt,
				RenewTime:            &mt,
			},
		}
		var created *coordinationv1.Lease
		executed, err := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     o.cs,
			Obj:    node,
			Action: "reboot-orchestrator-acquire-lease",
			Now:    now,
			Policy: o.policy,
		}, func(cctx context.Context) error {
			var cerr error
			created, cerr = o.cs.CoordinationV1().Leases(o.cfg.LeaseNS).Create(cctx, desired, metav1.CreateOptions{})
			return cerr
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("WARN: reboot-orchestrator Lease CREATE forbidden (403 RBAC) — degrading gracefully",
					"node", node.Name, "error", err)
				return nil, false, nil
			}
			if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("create reboot-orchestrator lease: %w", err)
		}
		return created, executed, nil
	}

	updated := existing.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	for k, v := range annos {
		updated.Annotations[k] = v
	}
	updated.Spec.HolderIdentity = ptr.To(node.Name)
	updated.Spec.LeaseDurationSeconds = ptr.To(leaseDurationSec)
	updated.Spec.AcquireTime = &mt
	updated.Spec.RenewTime = &mt

	var saved *coordinationv1.Lease
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     o.cs,
		Obj:    node,
		Action: "reboot-orchestrator-acquire-lease",
		Now:    now,
		Policy: o.policy,
	}, func(pctx context.Context) error {
		var uerr error
		saved, uerr = o.cs.CoordinationV1().Leases(o.cfg.LeaseNS).Update(pctx, updated, metav1.UpdateOptions{})
		return uerr
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: reboot-orchestrator Lease UPDATE forbidden (403 RBAC) — degrading gracefully",
				"node", node.Name, "error", err)
			return nil, false, nil
		}
		if apierrors.IsConflict(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("update reboot-orchestrator lease: %w", err)
	}
	return saved, executed, nil
}

func (o *Orchestrator) updateLeaseState(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	updates map[string]string,
	now time.Time,
) (*coordinationv1.Lease, bool, error) {
	updated := lease.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	for k, v := range updates {
		if v == "" {
			delete(updated.Annotations, k)
		} else {
			updated.Annotations[k] = v
		}
	}
	mt := metav1.NewMicroTime(now)
	updated.Spec.RenewTime = &mt

	var saved *coordinationv1.Lease
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     o.cs,
		Obj:    node,
		Action: "reboot-orchestrator-update-lease",
		Now:    now,
		Policy: o.policy,
	}, func(pctx context.Context) error {
		var uerr error
		saved, uerr = o.cs.CoordinationV1().Leases(o.cfg.LeaseNS).Update(pctx, updated, metav1.UpdateOptions{})
		return uerr
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: reboot-orchestrator Lease UPDATE forbidden (403 RBAC) — degrading gracefully",
				"error", err)
			return lease, false, nil
		}
		return lease, false, err
	}
	if !executed {
		return lease, false, nil
	}
	return saved, true, nil
}

func (o *Orchestrator) renewLeaseIfNeeded(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	if lease.Spec.RenewTime != nil && now.Sub(lease.Spec.RenewTime.Time) < 5*time.Minute {
		return nil
	}
	_, _, err := o.updateLeaseState(ctx, log, lease, node, nil, now)
	return err
}

func (o *Orchestrator) releaseLeaseBestEffort(ctx context.Context, log logr.Logger, lease *coordinationv1.Lease, node *corev1.Node, now time.Time) {
	if lease == nil {
		return
	}
	var obj metav1.Object = lease
	if node != nil {
		obj = node
	}
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:     o.cs,
		Obj:    obj,
		Action: "reboot-orchestrator-release-lease",
		Now:    now,
		Policy: o.policy,
	}, func(dctx context.Context) error {
		return o.cs.CoordinationV1().Leases(o.cfg.LeaseNS).Delete(dctx, defaultLeaseName, kube.UIDDeleteOptions(lease.UID, ""))
	})
	if err != nil && !apierrors.IsNotFound(err) {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: reboot-orchestrator Lease DELETE forbidden (403 RBAC) — degrading gracefully", "error", err)
			return
		}
		log.Error(err, "failed to release reboot-orchestrator lease")
		metrics.IncError(o.queue)
		return
	}
	_ = executed
	o.activeGauge.Begin()
}

func (o *Orchestrator) cordonAndLockNode(ctx context.Context, node *corev1.Node, stateName, trigger string, now time.Time) (bool, error) {
	lockVal, err := json.Marshal(map[string]string{
		"state":   stateName,
		"trigger": trigger,
		"since":   now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return false, err
	}
	payload, err := kube.MergePatchAnnosWithFields(
		map[string]any{kube.AnnoRebootOrchestratorLock: string(lockVal)},
		map[string]any{"spec": map[string]any{"unschedulable": true}},
	)
	if err != nil {
		return false, err
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     o.cs,
		Obj:    node,
		Action: "reboot-orchestrator-cordon-lock",
		Now:    now,
		Policy: o.policy,
	}, func(pctx context.Context) error {
		_, err := o.cs.CoreV1().Nodes().Patch(pctx, node.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		return false, fmt.Errorf("cordon/lock node %s: %w", node.Name, perr)
	}
	return executed, nil
}

func (o *Orchestrator) patchNodeAnnos(ctx context.Context, node *corev1.Node, action string, annos map[string]any, unschedulable *bool, now time.Time) (bool, error) {
	var payload []byte
	var err error
	if unschedulable != nil {
		payload, err = kube.MergePatchAnnosWithFields(annos, map[string]any{
			"spec": map[string]any{"unschedulable": *unschedulable},
		})
	} else {
		payload, err = kube.MergePatchAnnos(annos)
	}
	if err != nil {
		return false, err
	}
	return heal.PatchObject(ctx, heal.MutationOpts{
		CS:     o.cs,
		Obj:    node,
		Action: action,
		Now:    now,
		Policy: o.policy,
	}, func(pctx context.Context) error {
		_, err := o.cs.CoreV1().Nodes().Patch(pctx, node.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
}

func (o *Orchestrator) driveActiveLease(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	nodes []corev1.Node,
	now time.Time,
) error {
	targetName := *lease.Spec.HolderIdentity
	live, err := o.cs.CoreV1().Nodes().Get(ctx, targetName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		log.Info("reboot-orchestrator target node vanished — releasing singleton Lease", "node", targetName)
		o.releaseLeaseBestEffort(ctx, log, lease, nil, now)
		return nil
	}
	if err != nil {
		return fmt.Errorf("get active reboot node %s: %w", targetName, err)
	}

	st := lease.Annotations[leaseAnnoState]
	if st == "" {
		st = StateDraining
	}
	o.setActiveGauge(targetName, st)

	switch st {
	case StateLocked, StateDraining:
		safe, why, serr := o.checkSafetyGates(ctx, targetName, nodes, now)
		if serr != nil {
			return serr
		}
		if !safe {
			log.Info("ABORT reboot-orchestrator pre-reboot: safety gate tripped",
				"node", targetName, "state", st, "reason", why)
			unschedulable := false
			executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-clear-lock", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
			}, &unschedulable, now)
			if perr != nil {
				return fmt.Errorf("abort clear lock/uncordon on %s: %w", targetName, perr)
			}
			if !executed {
				return nil
			}
			o.releaseLeaseBestEffort(ctx, log, lease, live, now)
			return nil
		}
		if kube.IsControlPlane(live) {
			cpCount, cpHealthy := controlPlaneHealthyQuorum(nodes)
			if !o.cfg.AllowCP || !cpHealthy || cpCount < 3 {
				log.Info("ABORT reboot-orchestrator: control-plane quorum/policy check failed", "node", targetName)
				unschedulable := false
				executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-cp", map[string]any{
					kube.AnnoRebootOrchestratorLock: nil,
				}, &unschedulable, now)
				if perr != nil {
					return fmt.Errorf("abort cp clear lock/uncordon on %s: %w", targetName, perr)
				}
				if !executed {
					return nil
				}
				o.releaseLeaseBestEffort(ctx, log, lease, live, now)
				return nil
			}
		}
		return o.runDrainPass(ctx, log, lease, live, now)

	case StateRebooting:
		return o.runRebootingPass(ctx, log, lease, live, now)

	case StateSoaking:
		return o.runSoakingPass(ctx, log, lease, live, now)

	default:
		log.Info("WARN: unknown reboot-orchestrator state — resetting Lease", "node", targetName, "state", st)
		o.releaseLeaseBestEffort(ctx, log, lease, live, now)
		return nil
	}
}

func (o *Orchestrator) runDrainPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateDraining)

	evictable, remaining, err := o.listNodeDrainPods(ctx, node.Name)
	if err != nil {
		return fmt.Errorf("list pods on %s for drain: %w", node.Name, err)
	}

	if len(evictable) == 0 && remaining == 0 {
		return o.enterRebootingState(ctx, log, lease, node, now)
	}

	pdbRefused := false
	for i := range evictable {
		pod := &evictable[i]
		evicted, refused, _, eerr := heal.EvictPodNotFound(ctx, o.cs, nil, "", pod, now)
		if eerr != nil {
			log.Error(eerr, "pod eviction error during node drain", "node", node.Name, "pod", pod.Namespace+"/"+pod.Name)
			metrics.IncError(o.queue)
			continue
		}
		if refused && !evicted {
			pdbRefused = true
		}
	}

	drainStarted := now
	if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoDrainStarted]); perr == nil {
		drainStarted = ts
	}
	if now.Sub(drainStarted) >= o.cfg.DrainTimeout {
		return o.abortDrainTimeout(ctx, log, lease, node, remaining, pdbRefused, now)
	}

	// Renew Lease timestamp so heartbeat stays fresh while draining.
	if _, _, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
		leaseAnnoState: StateDraining,
	}, now); uerr != nil {
		return uerr
	}
	return nil
}

func (o *Orchestrator) listNodeDrainPods(ctx context.Context, nodeName string) (evictable []corev1.Pod, remaining int, err error) {
	err = kube.ListEach(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
		Limit:         kube.DefaultListPageSize,
	}, kube.Pods(o.cs, metav1.NamespaceAll), func(items []corev1.Pod) error {
		for i := range items {
			p := &items[i]
			if p.Spec.NodeName != nodeName {
				continue
			}
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if p.Annotations[mirrorPodAnno] != "" || isDaemonSetPod(p) {
				continue
			}
			remaining++
			if p.DeletionTimestamp == nil {
				evictable = append(evictable, *p)
			}
		}
		return nil
	})
	return evictable, remaining, err
}

func isDaemonSetPod(p *corev1.Pod) bool {
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

func (o *Orchestrator) abortDrainTimeout(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	remaining int,
	pdbRefused bool,
	now time.Time,
) error {
	rebootDrainBlocksTotal.WithLabelValues(node.Name).Inc()
	o.drainBackoffs.Stamp(node.Name, now)

	msg := fmt.Sprintf("Drain timed out after %s on node %s (%d non-DaemonSet pod(s) remaining, pdbRefused=%t); aborting reboot orchestration and releasing Lease",
		o.cfg.DrainTimeout, node.Name, remaining, pdbRefused)
	log.Info("ABORT DRAIN: "+msg, "node", node.Name)

	_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
		Namespace:         "default",
		Name:              k8sevents.TruncatedEventName("reboot-drain-blocked", node.Name, now),
		Regarding:         nodeObjRef(node),
		Reason:            "RebootDrainBlocked",
		Note:              msg,
		ReportingInstance: o.queue,
		Now:               now,
	})

	pol := heal.ResolvePolicy(ctx, o.policy)
	forensics := heal.CaptureNodeForensics(ctx, o.cs, "reboot_drain_blocked", node, node.Name, now, map[string]string{
		"drain_timeout":  o.cfg.DrainTimeout.String(),
		"remaining_pods": strconv.Itoa(remaining),
		"pdb_refused":    strconv.FormatBool(pdbRefused),
	})
	pol.Escalate(ctx, heal.EscalationEvent{
		SourceModule:      o.queue,
		Severity:          "critical",
		GuardrailReason:   "reboot_drain_blocked",
		TargetKind:        "Node",
		TargetName:        node.Name,
		EvidenceSummary:   msg,
		ManualRunbookHint: fmt.Sprintf("Inspect PodDisruptionBudgets blocking eviction on node %s before retrying reboot", node.Name),
		Forensics:         forensics,
		Node:              node,
	})

	unschedulable := false
	executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-abort-drain", map[string]any{
		kube.AnnoRebootOrchestratorLock: nil,
		kube.AnnoRebootRequestNonce:     nil,
		kube.AnnoRebootRequestBootID:    nil,
	}, &unschedulable, now)
	if perr != nil {
		return fmt.Errorf("clear reboot-orchestrator lock on drain abort for %s: %w", node.Name, perr)
	}
	if !executed {
		return nil
	}
	o.releaseLeaseBestEffort(ctx, log, lease, node, now)
	return nil
}

func (o *Orchestrator) enterRebootingState(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	nonce := lease.Annotations[leaseAnnoNonce]
	if nonce == "" {
		nonce = o.nonceFn()
	}
	bootID := lease.Annotations[leaseAnnoBootID]
	if bootID == "" {
		bootID = node.Status.NodeInfo.BootID
	}

	_, leaseExecuted, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
		leaseAnnoState:      StateRebooting,
		leaseAnnoStateSince: now.UTC().Format(time.RFC3339),
		leaseAnnoNonce:      nonce,
		leaseAnnoBootID:     bootID,
	}, now)
	if uerr != nil {
		return uerr
	}
	if !leaseExecuted {
		return nil
	}
	executed, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-stamp-nonce", map[string]any{
		kube.AnnoRebootRequestNonce:  nonce,
		kube.AnnoRebootRequestBootID: bootID,
	}, nil, now)
	if err != nil {
		return fmt.Errorf("stamp reboot request nonce on %s: %w", node.Name, err)
	}
	if !executed {
		return nil
	}
	o.recordState(node.Name, StateRebooting)
	log.Info("reboot-orchestrator REBOOTING: stamped nonce-authenticated reboot request",
		"node", node.Name, "bootID", bootID)
	return nil
}

func (o *Orchestrator) runRebootingPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateRebooting)
	recordedBootID := lease.Annotations[leaseAnnoBootID]
	curBootID := node.Status.NodeInfo.BootID

	if recordedBootID != "" && curBootID != "" && curBootID != recordedBootID && kube.NodeReady(node) {
		log.Info("reboot-orchestrator BootID changed + Ready=True -> SOAKING",
			"node", node.Name, "prevBootID", recordedBootID, "newBootID", curBootID)
		_, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-clear-request-nonce", map[string]any{
			kube.AnnoRebootRequestNonce:  nil,
			kube.AnnoRebootRequestBootID: nil,
		}, nil, now)
		if err != nil {
			return fmt.Errorf("clear reboot request annotations on %s: %w", node.Name, err)
		}
		soakStart := ""
		if o.anyTriggerActive(node) == "" {
			soakStart = now.UTC().Format(time.RFC3339)
		}
		updatedLease, executed, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoState:       StateSoaking,
			leaseAnnoStateSince:  now.UTC().Format(time.RFC3339),
			leaseAnnoSoakStarted: soakStart,
			leaseAnnoBootID:      curBootID,
		}, now)
		if uerr != nil {
			return uerr
		}
		if !executed {
			return nil
		}
		o.recordState(node.Name, StateSoaking)
		_ = updatedLease
		return nil
	}

	since := now
	if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
		since = ts
	}
	if now.Sub(since) >= o.cfg.RebootTimeout {
		msg := fmt.Sprintf("Reboot timed out after %s waiting for BootID change on node %s (bootID=%s)",
			o.cfg.RebootTimeout, node.Name, curBootID)
		log.Info("ABORT REBOOT: "+msg, "node", node.Name)
		_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
			Namespace:         "default",
			Name:              k8sevents.TruncatedEventName("reboot-timed-out", node.Name, now),
			Regarding:         nodeObjRef(node),
			Reason:            "RebootTimedOut",
			Note:              msg,
			ReportingInstance: o.queue,
			Now:               now,
		})
		heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      o.queue,
			Severity:          "critical",
			GuardrailReason:   "reboot_timed_out",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   msg,
			ManualRunbookHint: "Check node-host-agent reboot execution and host console on " + node.Name,
			Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_timed_out", node, node.Name, now, nil),
			Node:              node,
		})
		executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-timeout-cleanup", map[string]any{
			kube.AnnoRebootOrchestratorLock: nil,
			kube.AnnoRebootRequestNonce:     nil,
			kube.AnnoRebootRequestBootID:    nil,
			kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
		}, nil, now)
		if perr != nil {
			return fmt.Errorf("clear reboot-orchestrator lock on reboot timeout for %s: %w", node.Name, perr)
		}
		if !executed {
			return nil
		}
		o.nodeCooldowns.Stamp(node.Name, now)
		o.releaseLeaseBestEffort(ctx, log, lease, node, now)
		return nil
	}

	// Recover idempotently if enterRebootingState transitioned the Lease to
	// StateRebooting before a transient Node PATCH failure prevented stamping
	// AnnoRebootRequestNonce / AnnoRebootRequestBootID onto the Node.
	if recordedBootID != "" && curBootID == recordedBootID {
		leaseNonce := lease.Annotations[leaseAnnoNonce]
		if leaseNonce != "" &&
			(node.Annotations[kube.AnnoRebootRequestNonce] != leaseNonce ||
				node.Annotations[kube.AnnoRebootRequestBootID] != recordedBootID) {
			executed, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-stamp-nonce", map[string]any{
				kube.AnnoRebootRequestNonce:  leaseNonce,
				kube.AnnoRebootRequestBootID: recordedBootID,
			}, nil, now)
			if err != nil {
				return fmt.Errorf("re-stamp reboot request nonce on %s: %w", node.Name, err)
			}
			if executed {
				o.recordState(node.Name, StateRebooting)
				log.Info("reboot-orchestrator REBOOTING: re-stamped nonce-authenticated reboot request",
					"node", node.Name, "bootID", recordedBootID)
			}
		}
	}

	return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
}

func (o *Orchestrator) runSoakingPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateSoaking)
	if !kube.NodeReady(node) {
		soakEntry := now
		if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
			soakEntry = ts
		}
		if now.Sub(soakEntry) >= 3*o.cfg.SoakDuration {
			msg := fmt.Sprintf("Node %s remained NotReady during post-reboot soak for %s; keeping cordoned and releasing Lease",
				node.Name, now.Sub(soakEntry).Truncate(time.Second))
			log.Info("ABORT SOAK: "+msg, "node", node.Name)
			_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
				Namespace:         "default",
				Name:              k8sevents.TruncatedEventName("reboot-soak-not-ready", node.Name, now),
				Regarding:         nodeObjRef(node),
				Reason:            "RebootSoakNotReadyTimedOut",
				Note:              msg,
				ReportingInstance: o.queue,
				Now:               now,
			})
			heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "critical",
				GuardrailReason:   "reboot_soak_not_ready_timed_out",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate why cordoned node %s went NotReady during post-reboot soak", node.Name),
				Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_soak_not_ready_timed_out", node, node.Name, now, nil),
				Node:              node,
			})
			executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-soak-notready-abort", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
				kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
			}, nil, now)
			if perr != nil {
				return fmt.Errorf("clear reboot-orchestrator lock on soak NotReady abort for %s: %w", node.Name, perr)
			}
			if !executed {
				return nil
			}
			o.nodeCooldowns.Stamp(node.Name, now)
			o.releaseLeaseBestEffort(ctx, log, lease, node, now)
			return nil
		}
		if lease.Annotations[leaseAnnoSoakStarted] != "" {
			_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
				leaseAnnoSoakStarted: "",
			}, now)
			return err
		}
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}
	if activeCond := o.anyTriggerActive(node); activeCond != "" {
		soakEntry := now
		if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
			soakEntry = ts
		}
		if now.Sub(soakEntry) >= 3*o.cfg.SoakDuration {
			msg := fmt.Sprintf("Trigger condition %s persisted after reboot on node %s; keeping cordoned and releasing Lease", activeCond, node.Name)
			log.Info("ABORT SOAK: "+msg, "node", node.Name)
			_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
				Namespace:         "default",
				Name:              k8sevents.TruncatedEventName("reboot-condition-persisted", node.Name, now),
				Regarding:         nodeObjRef(node),
				Reason:            "RebootConditionPersisted",
				Note:              msg,
				ReportingInstance: o.queue,
				Now:               now,
			})
			heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "warning",
				GuardrailReason:   "reboot_condition_persisted",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate persistent %s on cordoned node %s", activeCond, node.Name),
				Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_condition_persisted", node, node.Name, now, nil),
				Node:              node,
			})
			executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-soak-abort", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
				kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
			}, nil, now)
			if perr != nil {
				return fmt.Errorf("clear reboot-orchestrator lock on soak abort for %s: %w", node.Name, perr)
			}
			if !executed {
				return nil
			}
			o.nodeCooldowns.Stamp(node.Name, now)
			o.releaseLeaseBestEffort(ctx, log, lease, node, now)
			return nil
		}
		if lease.Annotations[leaseAnnoSoakStarted] != "" {
			_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
				leaseAnnoSoakStarted: "",
			}, now)
			return err
		}
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}

	soakStartRaw := lease.Annotations[leaseAnnoSoakStarted]
	if soakStartRaw == "" {
		_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoSoakStarted: now.UTC().Format(time.RFC3339),
		}, now)
		return err
	}
	soakStart, err := time.Parse(time.RFC3339, soakStartRaw)
	if err != nil {
		_, _, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoSoakStarted: now.UTC().Format(time.RFC3339),
		}, now)
		return uerr
	}
	if now.Sub(soakStart) < o.cfg.SoakDuration {
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}

	// SOAKING -> COMPLETE: uncordon, clear annotations, stamp cooldown, release Lease.
	unschedulable := false
	executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-complete-uncordon", map[string]any{
		kube.AnnoRebootOrchestratorLock: nil,
		kube.AnnoRebootRequestNonce:     nil,
		kube.AnnoRebootRequestBootID:    nil,
		kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
	}, &unschedulable, now)
	if perr != nil {
		return fmt.Errorf("complete uncordon on %s: %w", node.Name, perr)
	}
	if !executed {
		return nil
	}
	o.nodeCooldowns.Stamp(node.Name, now)
	o.recordState(node.Name, StateComplete)
	o.releaseLeaseBestEffort(ctx, log, lease, node, now)
	log.Info("reboot-orchestrator COMPLETE: post-reboot soak passed -> uncordoned & Lease released",
		"node", node.Name, "bootID", node.Status.NodeInfo.BootID)
	return nil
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
