// pvc_lifecycle_guard_populator.go — VolumePopulator (Pending PVCs with
// spec.dataSourceRef whose populator CRD/controller is missing or unready >=10m)
// and storage.k8s.io/v1 CSIStorageCapacity (zero capacity or orphaned for
// deleted nodes) detection for pvc-lifecycle-guard.
//
// Detect-only: emits node_automation_pvc_populator_missing and
// node_automation_csi_storage_capacity_issue gauges plus cooldown-deduped
// Warning Events (VolumePopulatorMissing, CSIStorageCapacityIssue).
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	pvcPopulatorMissingReason     = "populator_missing"
	pvcPopulatorEventReason       = "VolumePopulatorMissing"
	csiCapacityReasonZero         = "zero_capacity"
	csiCapacityReasonOrphanedNode = "orphaned_node"
	csiStorageCapacityEventReason = "CSIStorageCapacityIssue"
)

var pvcGVRVolumePopulator = schema.GroupVersionResource{
	Group:    "populator.storage.k8s.io",
	Version:  "v1beta1",
	Resource: "volumepopulators",
}

func (c *pvcLifecycleGuardCheck) scanVolumePopulators(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	popRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list pvcs: %w", err))
		}
		popRep.CarryLedgerTo(&c.populatorEmitted, "pvc list skipped", summaryRep, nil)
		return
	}

	var candidates []*corev1.PersistentVolumeClaim
	liveSeen := map[string]bool{}
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimPending {
			continue
		}
		if !isExternalVolumePopulatorRef(pvc.Spec.DataSourceRef) {
			continue
		}
		key := pvc.Namespace + "/" + pvc.Name
		if probefw.ConditionAgeOrPersisted(&c.populatorSeen, key, pvc.CreationTimestamp.Time, now, pvcPendingDeadlockMinAge, liveSeen, log) {
			candidates = append(candidates, pvc)
		}
	}
	c.populatorSeen.Prune(func(k string) bool { return liveSeen[k] })

	if len(candidates) == 0 {
		return
	}

	// Query VolumePopulator CRs (when Dyn is available) and Pods lazily only when
	// aged Pending PVCs with external dataSourceRef exist.
	registeredPopulators := map[string]bool{}
	populatorCRDStatus := "absent"
	if c.Dyn != nil {
		vps, vpErr := c.SafeAllUnstructured(ctx, pvcGVRVolumePopulator)
		switch {
		case vpErr == nil:
			populatorCRDStatus = "present"
			for i := range vps {
				if g, k := volumePopulatorSourceKind(&vps[i]); k != "" {
					registeredPopulators[strings.ToLower(g)+"/"+strings.ToLower(k)] = true
				}
			}
		case kube.IsCRDAbsent(vpErr):
			populatorCRDStatus = "absent"
		case apierrors.IsForbidden(vpErr):
			populatorCRDStatus = "unknown"
			log.V(1).Info("VolumePopulator list skipped (403)", "error", vpErr)
		default:
			populatorCRDStatus = "unknown"
			summaryRep.InfraErr(fmt.Errorf("list volumepopulators: %w", vpErr))
		}
	}

	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil && !apierrors.IsForbidden(podsErr) {
		summaryRep.InfraErr(fmt.Errorf("list pods: %w", podsErr))
	}

	for _, pvc := range candidates {
		ds := pvc.Spec.DataSourceRef
		apiGroup := ""
		if ds.APIGroup != nil {
			apiGroup = *ds.APIGroup
		}
		srcKey := strings.ToLower(apiGroup) + "/" + strings.ToLower(ds.Kind)
		missing := false
		detail := ""

		switch populatorCRDStatus {
		case "absent":
			if c.Dyn != nil || !hasReadyPopulatorPod(pods, podsErr, apiGroup, ds.Kind) {
				missing = true
				detail = fmt.Sprintf("PVC %s/%s dataSourceRef %s/%s missing VolumePopulator CRD/controller",
					pvc.Namespace, pvc.Name, apiGroup, ds.Kind)
			}
		case "present":
			if !registeredPopulators[srcKey] {
				missing = true
				detail = fmt.Sprintf("PVC %s/%s dataSourceRef %s/%s has no matching VolumePopulator CR",
					pvc.Namespace, pvc.Name, apiGroup, ds.Kind)
			} else if podsErr == nil && !hasReadyPopulatorPod(pods, nil, apiGroup, ds.Kind) {
				missing = true
				detail = fmt.Sprintf("PVC %s/%s dataSourceRef %s/%s populator controller pod missing or unready",
					pvc.Namespace, pvc.Name, apiGroup, ds.Kind)
			}
		case "unknown":
			if podsErr == nil && !hasReadyPopulatorPod(pods, nil, apiGroup, ds.Kind) {
				missing = true
				detail = fmt.Sprintf("PVC %s/%s dataSourceRef %s/%s populator controller pod missing or unready",
					pvc.Namespace, pvc.Name, apiGroup, ds.Kind)
			}
		}

		if !missing {
			continue
		}
		pvcKey := pvc.Namespace + "/" + pvc.Name
		popRep.Flag(pvcPopulatorMissingGauge, pvcKey+"/"+pvcPopulatorMissingReason,
			[]string{pvc.Namespace, pvc.Name, pvcPopulatorMissingReason})
		summaryRep.Find(fmt.Sprintf("pvc/%s (%s)", pvcKey, pvcPopulatorMissingReason))

		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "populator/"+pvcKey,
			pvcExtEventCooldown, now, k8sevents.WarningEvent{
				Namespace: pvc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  pvc.Namespace,
					Name:       pvc.Name,
					UID:        pvc.UID,
				},
				Reason:            pvcPopulatorEventReason,
				Note:              detail,
				ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
			})
	}
}

func isExternalVolumePopulatorRef(ref *corev1.TypedObjectReference) bool {
	if ref == nil {
		return false
	}
	group := ""
	if ref.APIGroup != nil {
		group = *ref.APIGroup
	}
	if group == "" && ref.Kind == "PersistentVolumeClaim" {
		return false
	}
	if group == "snapshot.storage.k8s.io" && ref.Kind == "VolumeSnapshot" {
		return false
	}
	return true
}

func volumePopulatorSourceKind(vp *unstructured.Unstructured) (group, kind string) {
	if g, ok := k8smeta.NestedString(vp.Object, "sourceKind", "group"); ok {
		group = g
	}
	if k, ok := k8smeta.NestedString(vp.Object, "sourceKind", "kind"); ok {
		kind = k
	}
	if kind != "" {
		return group, kind
	}
	group, _ = k8smeta.NestedString(vp.Object, "spec", "sourceKind", "group")
	kind, _ = k8smeta.NestedString(vp.Object, "spec", "sourceKind", "kind")
	return group, kind
}

func hasReadyPopulatorPod(pods []corev1.Pod, podsErr error, apiGroup, kind string) bool {
	if podsErr != nil {
		return true
	}
	kindLower := strings.ToLower(kind)
	groupLower := strings.ToLower(strings.TrimSpace(apiGroup))
	groupHyphen := strings.ReplaceAll(groupLower, ".", "-")
	matchGroup := strings.Contains(groupLower, ".")
	for i := range pods {
		p := &pods[i]
		if !probefw.PodRunningReady(p) {
			continue
		}
		nameLower := strings.ToLower(p.Name)
		if strings.Contains(nameLower, "populator") ||
			(kindLower != "" && strings.Contains(nameLower, kindLower)) ||
			(matchGroup && (strings.Contains(nameLower, groupLower) || strings.Contains(nameLower, groupHyphen))) {
			return true
		}
		for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
			v := strings.ToLower(p.Labels[k])
			if strings.Contains(v, "populator") ||
				(kindLower != "" && strings.Contains(v, kindLower)) ||
				(matchGroup && (strings.Contains(v, groupLower) || strings.Contains(v, groupHyphen))) {
				return true
			}
		}
	}
	return false
}

func (c *pvcLifecycleGuardCheck) scanCSIStorageCapacities(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	capRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	capacities, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	},
		func(pctx context.Context, opts metav1.ListOptions) ([]storagev1.CSIStorageCapacity, string, error) {
			page, err := c.CS.StorageV1().CSIStorageCapacities(metav1.NamespaceAll).List(pctx, opts)
			if err != nil {
				return nil, "", err
			}
			return page.Items, page.GetContinue(), nil
		})
	switch {
	case err == nil:
	case apierrors.IsForbidden(err):
		log.V(1).Info("CSIStorageCapacity list skipped (403)", "error", err)
		capRep.CarryLedgerTo(&c.capacityEmitted, "csistoragecapacity list forbidden (403)", summaryRep, nil)
		return
	case kube.IsCRDAbsent(err):
		return
	default:
		summaryRep.InfraErr(fmt.Errorf("list csistoragecapacities: %w", err))
		capRep.CarryLedgerTo(&c.capacityEmitted, "csistoragecapacity list error", summaryRep, nil)
		return
	}

	if len(capacities) == 0 {
		return
	}

	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil && !apierrors.IsForbidden(nodeErr) {
		summaryRep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
	}
	liveNodeNames := make(map[string]bool, len(nodes))
	for i := range nodes {
		liveNodeNames[nodes[i].Name] = true
	}

	for i := range capacities {
		csc := &capacities[i]
		if csc.DeletionTimestamp != nil {
			continue
		}
		if csc.Capacity != nil && csc.Capacity.Value() <= 0 {
			c.flagCSIStorageCapacity(ctx, log, now, csc, csiCapacityReasonZero,
				fmt.Sprintf("CSIStorageCapacity %s/%s (storageClass=%s) has capacity=0", csc.Namespace, csc.Name, csc.StorageClassName),
				capRep, summaryRep)
		}
		if nodeErr == nil && len(nodes) > 0 && csc.NodeTopology != nil && cscTopologyOrphaned(csc.NodeTopology, nodes, liveNodeNames) {
			c.flagCSIStorageCapacity(ctx, log, now, csc, csiCapacityReasonOrphanedNode,
				fmt.Sprintf("CSIStorageCapacity %s/%s nodeTopology matches no live node", csc.Namespace, csc.Name),
				capRep, summaryRep)
		}
	}
}

func cscTopologyOrphaned(selSpec *metav1.LabelSelector, nodes []corev1.Node, liveNodeNames map[string]bool) bool {
	if selSpec == nil {
		return false
	}
	if hn := selSpec.MatchLabels["kubernetes.io/hostname"]; hn != "" {
		if liveNodeNames[hn] {
			return false
		}
	}
	sel, err := metav1.LabelSelectorAsSelector(selSpec)
	if err != nil {
		return false
	}
	for i := range nodes {
		if sel.Matches(labels.Set(nodes[i].Labels)) {
			return false
		}
	}
	return true
}

func (c *pvcLifecycleGuardCheck) flagCSIStorageCapacity(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	csc *storagev1.CSIStorageCapacity,
	reason string,
	detail string,
	capRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	k := csc.Namespace + "/" + csc.Name + "/" + reason
	capRep.Flag(csiStorageCapacityGauge, k, []string{csc.Namespace, csc.Name, reason})
	summaryRep.Find(fmt.Sprintf("csistoragecapacity/%s/%s (%s)", csc.Namespace, csc.Name, reason))

	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "csc/"+k,
		pvcExtEventCooldown, now, k8sevents.WarningEvent{
			Namespace: csc.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "storage.k8s.io/v1",
				Kind:       "CSIStorageCapacity",
				Namespace:  csc.Namespace,
				Name:       csc.Name,
				UID:        csc.UID,
			},
			Reason:            csiStorageCapacityEventReason,
			Note:              detail,
			ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
		})
}
