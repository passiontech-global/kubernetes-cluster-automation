// pv_released_sc.go — stale Released PV detection and default StorageClass
// anomaly detection (count != 1) for pvc-lifecycle-guard.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const pvReleasedDecommEventReason = "ReleasedPVDecommissionedNode"

func (c *pvcLifecycleGuardCheck) scanReleasedPVs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pvRep *probefw.SweepReport,
	pvDecommRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvs, err := c.AllPersistentVolumes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PersistentVolume list skipped (403)", "error", err)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list persistentvolumes: %w", err))
		}
		pvRep.CarryLedgerTo(&c.pvEmitted, "pv list skipped", summaryRep, nil)
		pvDecommRep.CarryLedgerTo(&c.pvDecommEmitted, "pv list skipped", summaryRep, nil)
		return
	}

	maxAge := c.pvReleasedMaxAge
	if maxAge <= 0 {
		maxAge = pvcLifecycleDefaultReleasedMaxAge
	}

	var releasedPVs []*corev1.PersistentVolume
	for i := range pvs {
		pv := &pvs[i]
		if pv.DeletionTimestamp != nil {
			continue
		}
		if pv.Status.Phase != corev1.VolumeReleased {
			continue
		}
		releasedPVs = append(releasedPVs, pv)
		releasedAt := pv.CreationTimestamp.Time
		if pv.Status.LastPhaseTransitionTime != nil && !pv.Status.LastPhaseTransitionTime.IsZero() {
			releasedAt = pv.Status.LastPhaseTransitionTime.Time
		}
		if releasedAt.IsZero() || now.Sub(releasedAt) <= maxAge {
			continue
		}
		sc := pv.Spec.StorageClassName
		pvRep.Flag(pvReleasedStaleGauge, pv.Name+"/"+sc, []string{pv.Name, sc})
		summaryRep.Find(fmt.Sprintf("pv/%s (released>%s)", pv.Name, maxAge))
	}

	c.scanReleasedPVsDecommissionedNodes(ctx, log, now, releasedPVs, pvDecommRep, summaryRep)
}

func (c *pvcLifecycleGuardCheck) scanReleasedPVsDecommissionedNodes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	releasedPVs []*corev1.PersistentVolume,
	pvDecommRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if len(releasedPVs) == 0 {
		return
	}
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("Node list skipped for Released PV decommissioned-node check (403)", "error", err)
			pvDecommRep.CarryLedgerTo(&c.pvDecommEmitted, "node list forbidden (403)", summaryRep, nil)
			return
		}
		summaryRep.InfraErr(fmt.Errorf("list nodes for released PV audit: %w", err))
		pvDecommRep.CarryLedgerTo(&c.pvDecommEmitted, "node list error", summaryRep, nil)
		return
	}
	if len(nodes) == 0 {
		return
	}
	liveNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		liveNodes[nodes[i].Name] = true
	}

	for _, pv := range releasedPVs {
		pinned := pvPinnedHostnames(pv)
		if len(pinned) == 0 {
			continue
		}
		hasLive := false
		for _, h := range pinned {
			if liveNodes[h] {
				hasLive = true
				break
			}
		}
		if hasLive {
			continue
		}
		sc := cmp.Or(pv.Spec.StorageClassName, "none")
		joined := strings.Join(pinned, ",")
		key := pv.Name + "/" + sc + "/" + joined
		pvDecommRep.Flag(pvReleasedDecommissionedNodeGauge, key, []string{pv.Name, sc, joined})
		summaryRep.Find(fmt.Sprintf("pv/%s (released on decommissioned node %s)", pv.Name, joined))
		note := fmt.Sprintf("Released PV %s (storageClass=%s) is pinned to nonexistent node(s) %s — per-node sweeper cannot reclaim it; safe to delete once claimRef absence is confirmed",
			pv.Name, sc, joined)
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.postureEventCooldown, "pv-released-decomm/"+pv.Name,
			pvcPostureEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("pv-decomm."+pv.Name, pv.Name, now),
				Namespace: "default",
				Reason:    pvReleasedDecommEventReason,
				Note:      note,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolume",
					Name:       pv.Name,
					UID:        pv.UID,
				},
				ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
			})
	}
}

func pvPinnedHostnames(pv *corev1.PersistentVolume) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if pv.Spec.NodeAffinity != nil && pv.Spec.NodeAffinity.Required != nil {
		for _, term := range pv.Spec.NodeAffinity.Required.NodeSelectorTerms {
			for _, expr := range term.MatchExpressions {
				if expr.Key == corev1.LabelHostname && expr.Operator == corev1.NodeSelectorOpIn {
					for _, v := range expr.Values {
						add(v)
					}
				}
			}
		}
	}
	if len(out) == 0 && pv.Spec.Local != nil {
		add(pv.Annotations["volume.kubernetes.io/selected-node"])
	}
	return out
}

func (c *pvcLifecycleGuardCheck) scanDefaultStorageClasses(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	scDefaultRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	scs, err := c.AllStorageClasses(ctx)
	switch {
	case kube.IsCRDAbsent(err):
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("StorageClass list skipped (403)", "error", err)
		scDefaultRep.CarryLedgerTo(&c.scDefaultEmitted, "storageclass list forbidden (403)", summaryRep, nil)
		return
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list storageclasses for default check: %w", err))
		scDefaultRep.CarryLedgerTo(&c.scDefaultEmitted, "storageclass list error", summaryRep, nil)
		return
	}

	defaultCount := 0
	for i := range scs {
		annos := scs[i].Annotations
		if annos["storageclass.kubernetes.io/is-default-class"] == "true" ||
			annos["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
			defaultCount++
		}
	}
	if defaultCount == 1 {
		return
	}

	reason := "multiple_defaults"
	note := fmt.Sprintf("cluster has %d default StorageClasses; expected exactly 1", defaultCount)
	if defaultCount == 0 {
		reason = "zero_defaults"
		note = fmt.Sprintf("cluster has 0 default StorageClasses across %d StorageClasses; expected 1", len(scs))
	}
	scDefaultRep.Flag(storageClassDefaultAnomalyGauge, reason, []string{reason})
	probefw.EmitWarningDeduped(ctx, c.CS, log, c.eventCooldown, "sc-default/"+reason,
		pvcExtEventCooldown, now, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("sc-default."+reason, reason, now),
			Namespace: "default",
			Reason:    "StorageClassDefaultAnomaly",
			Note:      note,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       "default",
			},
			ReportingInstance: c.Name,
		})
}
