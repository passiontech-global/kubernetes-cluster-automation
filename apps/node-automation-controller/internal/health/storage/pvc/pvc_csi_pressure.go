// pvc_csi_pressure.go — CSINode allocatable.count volume attachment
// exhaustion (>=90%) detection, default-on PreferNoSchedule taint, and
// <80% hysteresis auto-untaint on recovery.
package pvc

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *pvcLifecycleGuardCheck) scanCSINodeVolumePressure(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	csiRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	csiNodes, err := c.AllCSINodes(ctx)
	switch {
	case err == nil:
	case apierrors.IsForbidden(err):
		log.V(1).Info("csinode list skipped (403)", "error", err)
		csiRep.CarryLedgerTo(&c.csiEmitted, "csinode list forbidden (403)", summaryRep, nil)
		return
	case kube.IsCRDAbsent(err):
		return
	default:
		summaryRep.InfraErr(fmt.Errorf("list csinodes: %w", err))
		csiRep.CarryLedgerTo(&c.csiEmitted, "csinode list error", summaryRep, nil)
		return
	}
	if len(csiNodes) == 0 {
		return
	}

	vas, err := c.AllVolumeAttachments(ctx)
	switch {
	case err == nil:
	case apierrors.IsForbidden(err):
		log.V(1).Info("volumeattachment list skipped (403)", "error", err)
		csiRep.CarryLedgerTo(&c.csiEmitted, "volumeattachment list forbidden (403)", summaryRep, nil)
		return
	case kube.IsCRDAbsent(err):
		return
	default:
		summaryRep.InfraErr(fmt.Errorf("list volumeattachments: %w", err))
		csiRep.CarryLedgerTo(&c.csiEmitted, "volumeattachment list error", summaryRep, nil)
		return
	}

	attached := make(map[string]int, len(vas))
	for i := range vas {
		va := &vas[i]
		if va.DeletionTimestamp != nil || va.Spec.NodeName == "" || va.Spec.Attacher == "" {
			continue
		}
		attached[va.Spec.NodeName+"/"+va.Spec.Attacher]++
	}

	var nodeByName map[string]*corev1.Node
	nodes, nerr := c.AllNodes(ctx)
	if nerr != nil && !apierrors.IsForbidden(nerr) {
		summaryRep.InfraErr(fmt.Errorf("list nodes: %w", nerr))
		log.V(1).Info("WARN: csi-node-pressure node list failed", "error", nerr)
	} else if nerr == nil {
		nodeByName = make(map[string]*corev1.Node, len(nodes))
		for i := range nodes {
			nodeByName[nodes[i].Name] = &nodes[i]
		}
	}

	nodesDirty := false
	for i := range csiNodes {
		cn := &csiNodes[i]
		hasMeasuredDriver := false
		anyAtOrAbove90 := false
		allBelow80 := true
		for _, drv := range cn.Spec.Drivers {
			if drv.Allocatable == nil || drv.Allocatable.Count == nil || *drv.Allocatable.Count <= 0 {
				continue
			}
			hasMeasuredDriver = true
			limit := int(*drv.Allocatable.Count)
			used := attached[cn.Name+"/"+drv.Name]
			if used*100 < 80*limit {
				continue
			}
			allBelow80 = false
			if used*100 < 90*limit {
				continue
			}
			anyAtOrAbove90 = true
			k := cn.Name + "/" + drv.Name
			csiRep.Flag(csiVolumePressureGauge, k, []string{cn.Name, drv.Name})
			summaryRep.Find(fmt.Sprintf("csinode/%s (%d/%d volumes)", k, used, limit))
			probefw.EmitWarningDeduped(ctx, c.CS, log, c.eventCooldown, "csinode/"+k,
				pvcExtEventCooldown, now, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("csinode-pressure."+cn.Name+"."+drv.Name, k, now),
					Namespace: "default",
					Reason:    "CSINodeVolumePressure",
					Note: fmt.Sprintf(
						"CSINode %s driver %s volume attachments %d/%d (>=90%% of allocatable.count)",
						cn.Name, drv.Name, used, limit),
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Node",
						Name:       cn.Name,
					},
					ReportingInstance: c.Name,
				})
		}
		switch {
		case anyAtOrAbove90:
			if c.csiTaintEnabled {
				if node := nodeByName[cn.Name]; node != nil && kube.HasTaint(node.Spec.Taints, csiVolumePressureTaint) {
					continue
				}
				if c.maybeTaintCSIPressureNode(ctx, log, now, cn.Name) {
					nodesDirty = true
				}
			}
		case hasMeasuredDriver && allBelow80:
			if c.csiTaintEnabled {
				if node := nodeByName[cn.Name]; node != nil && kube.HasTaint(node.Spec.Taints, csiVolumePressureTaint) {
					if c.maybeUntaintCSIPressureNode(ctx, log, now, node) {
						nodesDirty = true
					}
				} else {
					c.RecordTargetHealthy(ctx, CheckNamePVCLifecycleGuard, cn.Name)
				}
			}
		}
	}
	if nodesDirty {
		c.InvalidateNodes(ctx)
	}
}

func (c *pvcLifecycleGuardCheck) maybeUntaintCSIPressureNode(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	node *corev1.Node,
) bool {
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "csinode-untaint/"+node.Name)
	if c.csiHeals.CooledDown(ck, csiTaintCooldown, now) {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCLifecycleGuard)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    node,
		Action: "untaint-csinode-volume-pressure",
		Now:    now,
		Policy: c.Policy,
	}, func(pctx context.Context) error {
		return kube.UntaintNode(pctx, c.CS, node.Name, csiVolumePressureTaint)
	})
	switch {
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || apierrors.IsConflict(err):
		return false
	case err != nil:
		c.IncError(ctx)
		log.Error(err, "untaint CSINode volume-pressure node failed", "node", node.Name)
		return false
	case !executed:
		return false
	default:
		c.csiHeals.Stamp(ck, now)
		c.csiHeals.Forget(probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "csinode/"+node.Name))
		c.RecordTargetHealthy(ctx, CheckNamePVCLifecycleGuard, node.Name)
		log.Info("UNTAINT: removed CSINode volume-pressure PreferNoSchedule taint (<80% attachments)",
			"node", node.Name, "taint", csiVolumePressureTaint)
		return true
	}
}

func (c *pvcLifecycleGuardCheck) maybeTaintCSIPressureNode(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeName string,
) bool {
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "csinode/"+nodeName)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Action: "taint-csinode-volume-pressure", Heals: &c.csiHeals, Key: ck, Cooldown: csiTaintCooldown, Now: now})
	switch {
	case unverifiable:
		c.IncError(ctx)
		return false
	case !proceed:
		return false
	}
	nodes, nerr := c.AllNodes(ctx)
	if nerr != nil {
		c.RefundGrantForAction(ctx, "taint-csinode-volume-pressure", now)
		if !apierrors.IsForbidden(nerr) {
			c.IncError(ctx)
		}
		return false
	}
	var nodeObj metav1.Object
	for i := range nodes {
		if nodes[i].Name == nodeName {
			nodeObj = &nodes[i]
			break
		}
	}
	if nodeObj == nil {
		c.RefundGrantForAction(ctx, "taint-csinode-volume-pressure", now)
		return false
	}
	if allowed, reason := c.TryAcquireTarget(ctx, CheckNamePVCLifecycleGuard, nodeName, now); !allowed {
		c.RefundGrantForAction(ctx, "taint-csinode-volume-pressure", now)
		log.Info("DEFER: CSINode volume-pressure target circuit open — taint skipped",
			"node", nodeName, "reason", reason)
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCLifecycleGuard)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           nodeObj,
		Action:        "taint-csinode-volume-pressure",
		Now:           now,
		Policy:        c.Policy,
		BudgetGranted: true,
		TargetModule:  CheckNamePVCLifecycleGuard,
		TargetKey:     nodeName,
	}, func(pctx context.Context) error {
		return kube.TaintNode(pctx, c.CS, nodeName, csiVolumePressureTaint, "true", corev1.TaintEffectPreferNoSchedule)
	})
	switch {
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || apierrors.IsConflict(err):
		return false
	case err != nil:
		c.IncError(ctx)
		log.Error(err, "taint CSINode volume-pressure node failed", "node", nodeName)
		return false
	case !executed:
		return false
	default:
		c.csiHeals.Stamp(ck, now)
		log.Info("ACTION: tainted node PreferNoSchedule for CSI volume attachment exhaustion",
			"node", nodeName, "taint", csiVolumePressureTaint)
		return true
	}
}
