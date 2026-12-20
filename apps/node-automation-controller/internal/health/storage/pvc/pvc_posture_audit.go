// pvc_posture_audit.go — P2-2 proactive fsGroup/SELinuxMount large-PVC
// posture audit inside pvc-lifecycle-guard (30m HeavyCadence, strictly
// detect-only — never mutates workload PodTemplate securityContext):
//  1. Active Deployments/StatefulSets mounting Bound PVCs >=50GiB or
//     ReadWriteMany with securityContext.fsGroup != nil and
//     fsGroupChangePolicy != OnRootMismatch ->
//     node_automation_pvc_fsgroup_posture_risk{namespace,kind,name,pvc} +
//     cooldown-deduped FSGroupRecursiveChownRisk Warning Event.
//  2. CSIDriver objects missing spec.seLinuxMount: true (clean no-op on
//     403/absent) -> node_automation_csi_selinux_mount_posture_risk{driver}.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type fsgroupPostureFinding struct {
	ns   string
	kind string
	name string
	pvc  string
	uid  types.UID
	note string
}

func (f fsgroupPostureFinding) key() string {
	return f.ns + "/" + f.kind + "/" + f.name + "/" + f.pvc
}

func (c *pvcLifecycleGuardCheck) scanPostureAudit(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	fsgroupPostureRep *probefw.SweepReport,
	csiSELinuxRep *probefw.SweepReport,
	reclaimDeleteRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	due, _ := c.postureCadence.DueIn(ctx, now)
	if !due {
		for _, f := range c.lastFSGroupPosture {
			fsgroupPostureRep.Flag(pvcFSGroupPostureRiskGauge, f.key(), []string{f.ns, f.kind, f.name, f.pvc})
			summaryRep.Find(fmt.Sprintf("%s/%s/%s (%s fsgroup_posture_risk)", f.ns, f.kind, f.name, f.pvc))
		}
		for _, drv := range c.lastCSISELinuxPosture {
			csiSELinuxRep.Flag(csiSELinuxMountPostureRiskGauge, drv, []string{drv})
			summaryRep.Find(fmt.Sprintf("csidriver/%s (missing_selinux_mount)", drv))
		}
		for _, f := range c.lastReclaimDelete {
			reclaimDeleteRep.Flag(statefulPVReclaimDeleteGauge, f.key(), []string{f.ns, f.pvc, f.pv, f.storageClass})
			summaryRep.Find(fmt.Sprintf("%s/%s (pv=%s sc=%s reclaimPolicy=Delete)", f.ns, f.pvc, f.pv, f.storageClass))
		}
		return
	}

	fsgroupFindings, fsgroupSkipped, fsgroupErr := c.auditFSGroupPosture(ctx, log, fsgroupPostureRep, summaryRep)
	csiDriversMissing, csiSkipped, csiErr := c.auditCSIDriverSELinuxMount(ctx, log, csiSELinuxRep, summaryRep)
	reclaimFindings, reclaimSkipped, reclaimErr := c.auditStatefulPVReclaimDelete(ctx, log, reclaimDeleteRep, summaryRep)

	for _, f := range fsgroupFindings {
		fsgroupPostureRep.Flag(pvcFSGroupPostureRiskGauge, f.key(), []string{f.ns, f.kind, f.name, f.pvc})
		summaryRep.Find(fmt.Sprintf("%s/%s/%s (%s fsgroup_posture_risk)", f.ns, f.kind, f.name, f.pvc))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.postureEventCooldown, "fsgroup-posture/"+f.key(),
			pvcPostureEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("fsgroup-posture."+f.name+"."+f.pvc, f.key(), now),
				Namespace: f.ns,
				Reason:    pvcPostureEventReason,
				Note:      f.note,
				Regarding: corev1.ObjectReference{
					APIVersion: "apps/v1",
					Kind:       f.kind,
					Namespace:  f.ns,
					Name:       f.name,
					UID:        f.uid,
				},
				ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
			})
	}
	for _, drv := range csiDriversMissing {
		csiSELinuxRep.Flag(csiSELinuxMountPostureRiskGauge, drv, []string{drv})
		summaryRep.Find(fmt.Sprintf("csidriver/%s (missing_selinux_mount)", drv))
	}
	c.emitReclaimDeleteFindings(ctx, log, now, reclaimFindings, reclaimDeleteRep, summaryRep)

	if !fsgroupErr && !fsgroupSkipped {
		c.lastFSGroupPosture = fsgroupFindings
	}
	if !csiErr && !csiSkipped {
		c.lastCSISELinuxPosture = csiDriversMissing
	}
	if !reclaimErr && !reclaimSkipped {
		c.lastReclaimDelete = reclaimFindings
	}
	carriedSkip := (fsgroupSkipped && len(c.fsgroupPostureEmitted.Last()) > 0) ||
		(csiSkipped && len(c.csiSELinuxEmitted.Last()) > 0) ||
		(reclaimSkipped && len(c.reclaimDeleteEmitted.Last()) > 0)
	if !fsgroupErr && !csiErr && !reclaimErr && !carriedSkip {
		c.postureCadence.Record(now, probefw.Result{
			Pass: len(c.lastFSGroupPosture) == 0 && len(c.lastCSISELinuxPosture) == 0 && len(c.lastReclaimDelete) == 0,
		})
	}
}

func (c *pvcLifecycleGuardCheck) auditFSGroupPosture(
	ctx context.Context,
	log logr.Logger,
	fsgroupPostureRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) (findings []fsgroupPostureFinding, skipped, infraErr bool) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PVC list skipped for posture audit (403)", "error", err)
			fsgroupPostureRep.CarryLedgerTo(&c.fsgroupPostureEmitted, "pvc list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list pvcs for posture audit: %w", err))
		fsgroupPostureRep.CarryLedgerTo(&c.fsgroupPostureEmitted, "pvc list skipped", summaryRep, nil)
		return nil, false, true
	}

	riskyPVCsByNS := map[string]map[string]*corev1.PersistentVolumeClaim{}
	totalRisky := 0
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		if !isLargeOrRWXBoundPVC(pvc) {
			continue
		}
		if riskyPVCsByNS[pvc.Namespace] == nil {
			riskyPVCsByNS[pvc.Namespace] = map[string]*corev1.PersistentVolumeClaim{}
		}
		riskyPVCsByNS[pvc.Namespace][pvc.Name] = pvc
		totalRisky++
	}
	if totalRisky == 0 {
		return nil, false, false
	}

	deps, depsErr := c.AllDeployments(ctx)
	stss, stssErr := c.AllStatefulSets(ctx)
	if depsErr != nil || stssErr != nil {
		for _, lerr := range []struct {
			kind string
			err  error
		}{{"deployments", depsErr}, {"statefulsets", stssErr}} {
			if lerr.err == nil {
				continue
			}
			if apierrors.IsForbidden(lerr.err) {
				log.V(1).Info("workload list skipped for posture audit (403)", "kind", lerr.kind, "error", lerr.err)
				skipped = true
			} else {
				summaryRep.InfraErr(fmt.Errorf("list %s for posture audit: %w", lerr.kind, lerr.err))
				infraErr = true
			}
		}
		fsgroupPostureRep.CarryLedgerTo(&c.fsgroupPostureEmitted, "workload list skipped", summaryRep, nil)
		return nil, skipped, infraErr
	}

	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil || (dep.Spec.Replicas != nil && *dep.Spec.Replicas <= 0) {
			continue
		}
		if !podSpecNeedsOnRootMismatch(dep.Spec.Template.Spec) {
			continue
		}
		nsRisky := riskyPVCsByNS[dep.Namespace]
		if len(nsRisky) == 0 {
			continue
		}
		for _, claim := range podSpecClaimNames(dep.Spec.Template.Spec) {
			pvc := nsRisky[claim]
			if pvc == nil {
				continue
			}
			findings = append(findings, fsgroupPostureFinding{
				ns:   dep.Namespace,
				kind: "Deployment",
				name: dep.Name,
				pvc:  pvc.Name,
				uid:  dep.UID,
				note: fmt.Sprintf("Deployment %s/%s sets securityContext.fsGroup without fsGroupChangePolicy: OnRootMismatch while mounting %s (%s)",
					dep.Namespace, dep.Name, pvc.Name, pvcRiskReason(pvc)),
			})
		}
	}

	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || (sts.Spec.Replicas != nil && *sts.Spec.Replicas <= 0) {
			continue
		}
		if !podSpecNeedsOnRootMismatch(sts.Spec.Template.Spec) {
			continue
		}
		nsRisky := riskyPVCsByNS[sts.Namespace]
		if len(nsRisky) == 0 {
			continue
		}
		matched := map[string]bool{}
		for _, claim := range podSpecClaimNames(sts.Spec.Template.Spec) {
			pvc := nsRisky[claim]
			if pvc == nil || matched[pvc.Name] {
				continue
			}
			matched[pvc.Name] = true
			findings = append(findings, fsgroupPostureFinding{
				ns:   sts.Namespace,
				kind: "StatefulSet",
				name: sts.Name,
				pvc:  pvc.Name,
				uid:  sts.UID,
				note: fmt.Sprintf("StatefulSet %s/%s sets securityContext.fsGroup without fsGroupChangePolicy: OnRootMismatch while mounting %s (%s)",
					sts.Namespace, sts.Name, pvc.Name, pvcRiskReason(pvc)),
			})
		}
		for _, pvc := range stsMatchingRiskyPVCs(sts, nsRisky) {
			if matched[pvc.Name] {
				continue
			}
			matched[pvc.Name] = true
			findings = append(findings, fsgroupPostureFinding{
				ns:   sts.Namespace,
				kind: "StatefulSet",
				name: sts.Name,
				pvc:  pvc.Name,
				uid:  sts.UID,
				note: fmt.Sprintf("StatefulSet %s/%s sets securityContext.fsGroup without fsGroupChangePolicy: OnRootMismatch while mounting %s (%s)",
					sts.Namespace, sts.Name, pvc.Name, pvcRiskReason(pvc)),
			})
		}
	}

	slices.SortFunc(findings, func(a, b fsgroupPostureFinding) int {
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		if d := cmp.Compare(a.name, b.name); d != 0 {
			return d
		}
		return cmp.Compare(a.pvc, b.pvc)
	})
	return findings, false, false
}

func (c *pvcLifecycleGuardCheck) auditCSIDriverSELinuxMount(
	ctx context.Context,
	log logr.Logger,
	csiSELinuxRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) (missing []string, skipped, infraErr bool) {
	drivers, err := c.AllCSIDrivers(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("CSIDriver list skipped for posture audit", "error", err)
			csiSELinuxRep.CarryLedgerTo(&c.csiSELinuxEmitted, "csidriver list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list csidrivers for posture audit: %w", err))
		csiSELinuxRep.CarryLedgerTo(&c.csiSELinuxEmitted, "csidriver list error", summaryRep, nil)
		return nil, false, true
	}

	for i := range drivers {
		drv := &drivers[i]
		if drv.DeletionTimestamp != nil {
			continue
		}
		if drv.Spec.SELinuxMount != nil && *drv.Spec.SELinuxMount {
			continue
		}
		missing = append(missing, drv.Name)
	}
	slices.Sort(missing)
	return missing, false, false
}

func isLargeOrRWXBoundPVC(pvc *corev1.PersistentVolumeClaim) bool {
	if slices.Contains(pvc.Spec.AccessModes, corev1.ReadWriteMany) ||
		slices.Contains(pvc.Status.AccessModes, corev1.ReadWriteMany) {
		return true
	}
	if qty, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok && qty.Value() >= pvcFSGroupPostureMinBytes {
		return true
	}
	if qty, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; ok && qty.Value() >= pvcFSGroupPostureMinBytes {
		return true
	}
	return false
}

func pvcRiskReason(pvc *corev1.PersistentVolumeClaim) string {
	rwx := slices.Contains(pvc.Spec.AccessModes, corev1.ReadWriteMany) ||
		slices.Contains(pvc.Status.AccessModes, corev1.ReadWriteMany)
	if rwx {
		return "ReadWriteMany"
	}
	return ">=50GiB"
}

func podSpecNeedsOnRootMismatch(spec corev1.PodSpec) bool {
	if spec.SecurityContext == nil || spec.SecurityContext.FSGroup == nil {
		return false
	}
	if spec.SecurityContext.FSGroupChangePolicy != nil &&
		*spec.SecurityContext.FSGroupChangePolicy == corev1.FSGroupChangeOnRootMismatch {
		return false
	}
	return true
}

func podSpecClaimNames(spec corev1.PodSpec) []string {
	seen := map[string]bool{}
	var out []string
	for i := range spec.Volumes {
		pvc := spec.Volumes[i].PersistentVolumeClaim
		if pvc == nil || pvc.ClaimName == "" || seen[pvc.ClaimName] {
			continue
		}
		seen[pvc.ClaimName] = true
		out = append(out, pvc.ClaimName)
	}
	return out
}

func stsMatchingRiskyPVCs(sts *appsv1.StatefulSet, nsRisky map[string]*corev1.PersistentVolumeClaim) []*corev1.PersistentVolumeClaim {
	if len(sts.Spec.VolumeClaimTemplates) == 0 {
		return nil
	}
	var out []*corev1.PersistentVolumeClaim
	for _, pvc := range nsRisky {
		prefix, _, ok := parseOrphanSTSPVCName(pvc.Name)
		if !ok {
			continue
		}
		if stsMatchesPVCPrefix(sts, prefix) {
			out = append(out, pvc)
		}
	}
	return out
}
