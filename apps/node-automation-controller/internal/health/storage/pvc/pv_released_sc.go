// pv_released_sc.go — stale Released PV detection and default StorageClass
// anomaly detection (count != 1) for pvc-lifecycle-guard.
package pvc

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *pvcLifecycleGuardCheck) scanReleasedPVs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pvRep *probefw.SweepReport,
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
		return
	}

	maxAge := c.pvReleasedMaxAge
	if maxAge <= 0 {
		maxAge = pvcLifecycleDefaultReleasedMaxAge
	}

	for i := range pvs {
		pv := &pvs[i]
		if pv.DeletionTimestamp != nil {
			continue
		}
		if pv.Status.Phase != corev1.VolumeReleased {
			continue
		}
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
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "sc-default/"+reason,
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
