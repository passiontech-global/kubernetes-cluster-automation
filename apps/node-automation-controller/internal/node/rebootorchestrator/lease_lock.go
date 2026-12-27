// lease_lock.go — singleton reboot Lease acquisition, renewal, release,
// node cordon/lock, and annotation patching helpers for P13 Reboot Orchestrator.
package rebootorchestrator

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func (o *Orchestrator) selectAndStartEligible(
	ctx context.Context,
	log logr.Logger,
	existingLease *coordinationv1.Lease,
	nodes []corev1.Node,
	now time.Time,
) error {
	// Fast-path: check informer-cached nodes for an eligible candidate (and
	// worker fleet capacity >= 2) BEFORE running checkSafetyGates, avoiding
	// 4 redundant uncached API reads every 60s when 0 eligible nodes exist.
	cpCount, cpHealthy := controlPlaneHealthyQuorum(nodes)
	_, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	sorted := slices.Clone(nodes)
	slices.SortFunc(sorted, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var candidate *corev1.Node
	var trigger string
	for i := range sorted {
		n := &sorted[i]
		if !kube.IsControlPlane(n) && readySchedulable < 2 {
			continue
		}
		if t, ok := o.nodeEligible(ctx, n, cpCount, cpHealthy, now); ok {
			candidate = n
			trigger = t
			break
		}
	}
	if candidate == nil {
		return nil
	}

	safe, why, err := o.checkSafetyGates(ctx, "", nodes, now)
	if err != nil {
		return err
	}
	if !safe {
		log.V(1).Info("SKIP reboot-orchestrator: safety gate blocked new selection", "reason", why)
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

	// Acquire singleton Lease in StateLocked BEFORE cordoning/locking the Node
	// so a leader crash between Lease acquire and cordon resumes in StateLocked
	// and enforces cordon+lock before transitioning to StateDraining.
	nonce := o.nonceFn()
	bootID := live.Status.NodeInfo.BootID
	annos := map[string]string{
		leaseAnnoState:      StateLocked,
		leaseAnnoStateSince: now.UTC().Format(time.RFC3339),
		leaseAnnoNonce:      nonce,
		leaseAnnoBootID:     bootID,
		leaseAnnoTrigger:    trigger,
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

	updatedLease, leaseUpdated, uerr := o.updateLeaseState(ctx, log, lease, live, map[string]string{
		leaseAnnoState:        StateDraining,
		leaseAnnoStateSince:   now.UTC().Format(time.RFC3339),
		leaseAnnoDrainStarted: now.UTC().Format(time.RFC3339),
	}, now)
	if uerr != nil {
		return uerr
	}
	if !leaseUpdated {
		return nil
	}
	o.recordState(live.Name, StateDraining)

	log.Info("reboot-orchestrator LOCKED & CORDONED -> DRAINING",
		"node", live.Name, "trigger", trigger, "bootID", bootID)

	return o.runDrainPass(ctx, log, updatedLease, live, now)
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
	executed, perr := heal.PatchObject(heal.WithModuleIfUnset(ctx, "node-reboot-orchestrator"), heal.MutationOpts{
		CS:             o.cs,
		Obj:            node,
		Action:         "reboot-orchestrator-cordon-lock",
		Now:            now,
		DisruptionKind: heal.DisruptionKindNodeCordon,
		Policy:         o.policy,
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
