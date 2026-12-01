// pvc_csi_pressure.go — CSINode allocatable.count volume attachment
// exhaustion (>=90%) detection and opt-in PreferNoSchedule taint.
package pvc

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
	case apierrors.IsForbidden(err) || kube.IsCRDAbsent(err):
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
	case apierrors.IsForbidden(err) || kube.IsCRDAbsent(err):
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

	nodesDirty := false
	for i := range csiNodes {
		cn := &csiNodes[i]
		for _, drv := range cn.Spec.Drivers {
			if drv.Allocatable == nil || drv.Allocatable.Count == nil || *drv.Allocatable.Count <= 0 {
				continue
			}
			limit := int(*drv.Allocatable.Count)
			used := attached[cn.Name+"/"+drv.Name]
			if used*100 < 90*limit {
				continue
			}
			k := cn.Name + "/" + drv.Name
			csiRep.Flag(csiVolumePressureGauge, k, []string{cn.Name, drv.Name})
			summaryRep.Find(fmt.Sprintf("csinode/%s (%d/%d volumes)", k, used, limit))
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "csinode/"+k,
				pvcExtEventCooldown, now, kube.WarningEvent{
					Name:      kube.TruncatedEventName("csinode-pressure."+cn.Name+"."+drv.Name, k, now),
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
			if c.csiTaintEnabled && c.maybeTaintCSIPressureNode(ctx, log, now, cn.Name) {
				nodesDirty = true
			}
		}
	}
	if nodesDirty {
		c.InvalidateNodes(ctx)
	}
}

func (c *pvcLifecycleGuardCheck) maybeTaintCSIPressureNode(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeName string,
) bool {
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "csinode/"+nodeName)
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.csiHeals, ck, csiTaintCooldown, now)
	switch {
	case unverifiable:
		metrics.IncError(c.Name)
		return false
	case !proceed:
		return false
	}
	if allowed, reason := heal.TryAcquireTarget(CheckNamePVCLifecycleGuard, nodeName, now); !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: CSINode volume-pressure target circuit open — taint skipped",
			"node", nodeName, "reason", reason)
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCLifecycleGuard)
	var nodeObj metav1.Object = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: nodeName}}
	if nodes, nerr := c.AllNodes(ctx); nerr == nil {
		for i := range nodes {
			if nodes[i].Name == nodeName {
				nodeObj = &nodes[i]
				break
			}
		}
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           nodeObj,
		Action:        "taint-csinode-volume-pressure",
		Now:           now,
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
		metrics.IncError(c.Name)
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
