// pvc_lifecycle_guard_zone_affinity.go — Wave 14A.2 detect-only audit of
// Pending Pods stranded by zone-bound PersistentVolume spec.nodeAffinity
// constraints inside pvc-lifecycle-guard.
//
// Filters non-terminating Pending Pods stuck >=10m with PodScheduled=False
// mentioning "volume node affinity conflict", traces Pod -> PVC -> Bound PV ->
// spec.nodeAffinity zone selector, and classifies:
//   - zone_zero_nodes: cluster has 0 Nodes matching required PV zone(s);
//   - zone_all_cordoned: matching zone Nodes exist but all are Unschedulable;
//   - node_taint_mismatch: schedulable zone Nodes exist but Pod lacks taint
//     tolerations for every uncordoned node in those zone(s).
//
// Emits node_automation_pv_zone_affinity_stranded{namespace,pod,pv,zone,reason}
// + cooldown-deduped Warning Events (PVZoneAffinityStranded). Detect-only.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	pvZoneAffinityMinAge      = 10 * time.Minute
	pvZoneAffinityEventReason = "PVZoneAffinityStranded"
	pvZoneReasonZeroNodes     = "zone_zero_nodes"
	pvZoneReasonAllCordoned   = "zone_all_cordoned"
	pvZoneReasonTaintMismatch = "node_taint_mismatch"
	pvZoneConflictToken       = "volume node affinity conflict"
)

func (c *pvcLifecycleGuardCheck) scanPVZoneAffinityStranding(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	zoneRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list pvcs for zone affinity: %w", err))
		}
		zoneRep.CarryLedgerTo(&c.zoneAffinityEmitted, "pvc list skipped", summaryRep, nil)
		return
	}
	pvcByKey := make(map[string]*corev1.PersistentVolumeClaim)
	for i := range pvcs {
		if pvcs[i].Spec.VolumeName != "" {
			pvcByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
		}
	}
	if len(pvcByKey) == 0 {
		return
	}

	pvs, err := c.AllPersistentVolumes(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list pvs for zone affinity: %w", err))
		}
		zoneRep.CarryLedgerTo(&c.zoneAffinityEmitted, "pv list skipped", summaryRep, nil)
		return
	}
	pvZonesByName := make(map[string][]string)
	for i := range pvs {
		if zones := pvRequiredZones(&pvs[i]); len(zones) > 0 {
			pvZonesByName[pvs[i].Name] = zones
		}
	}
	if len(pvZonesByName) == 0 {
		return
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list pods for zone affinity: %w", err))
		}
		zoneRep.CarryLedgerTo(&c.zoneAffinityEmitted, "pod list skipped", summaryRep, nil)
		return
	}
	type strandedCandidate struct {
		pod    *corev1.Pod
		pvName string
		zones  []string
	}
	var candidates []strandedCandidate
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
			continue
		}
		if !podHasVolumeNodeAffinityConflict(pod, now, pvZoneAffinityMinAge) {
			continue
		}
		for _, claimName := range kube.PodClaimedPVCs(pod) {
			pvc := pvcByKey[pod.Namespace+"/"+claimName]
			if pvc == nil {
				continue
			}
			zones := pvZonesByName[pvc.Spec.VolumeName]
			if len(zones) == 0 {
				continue
			}
			candidates = append(candidates, strandedCandidate{
				pod:    pod,
				pvName: pvc.Spec.VolumeName,
				zones:  zones,
			})
		}
	}
	if len(candidates) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list nodes for zone affinity: %w", err))
		}
		zoneRep.CarryLedgerTo(&c.zoneAffinityEmitted, "node list skipped", summaryRep, nil)
		return
	}
	nodesByZone := map[string][]*corev1.Node{}
	for i := range nodes {
		n := &nodes[i]
		z := nodeTopologyZone(n)
		if z != "" {
			nodesByZone[z] = append(nodesByZone[z], n)
		}
	}

	for _, cand := range candidates {
		pod := cand.pod
		reason := classifyPVZoneStranding(pod, cand.zones, nodesByZone)
		if reason == "" {
			continue
		}
		zoneLabel := strings.Join(cand.zones, ",")
		tupleKey := pod.Namespace + "/" + pod.Name + "/" + cand.pvName + "/" + reason
		zoneRep.Flag(pvZoneAffinityStrandedGauge, tupleKey, []string{pod.Namespace, pod.Name, cand.pvName, zoneLabel, reason})
		summaryRep.Find(fmt.Sprintf("pv_zone_affinity:%s/%s(pv=%s,zone=%s,reason=%s)",
			pod.Namespace, pod.Name, cand.pvName, zoneLabel, reason))

		cdKey := "pvzone." + pod.Namespace + "." + pod.Name + "." + cand.pvName + "." + reason
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, pvcExtEventCooldown, now, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: pvZoneAffinityEventReason,
			Note: fmt.Sprintf("Pod %s/%s Pending >=10m due to PV %s nodeAffinity zone(s) [%s] (%s)",
				pod.Namespace, pod.Name, cand.pvName, zoneLabel, reason),
			ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
			Now:               now,
		})
	}
}

func podHasVolumeNodeAffinityConflict(pod *corev1.Pod, now time.Time, minAge time.Duration) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type != corev1.PodScheduled || cond.Status != corev1.ConditionFalse {
			continue
		}
		if !strings.Contains(strings.ToLower(cond.Message), pvZoneConflictToken) &&
			!strings.Contains(strings.ToLower(cond.Reason), pvZoneConflictToken) {
			return false
		}
		since := cond.LastTransitionTime.Time
		if since.IsZero() {
			since = pod.CreationTimestamp.Time
		}
		return !since.IsZero() && now.Sub(since) >= minAge
	}
	return false
}

func nodeTopologyZone(n *corev1.Node) string {
	if z := n.Labels[corev1.LabelTopologyZone]; z != "" {
		return z
	}
	return n.Labels[corev1.LabelFailureDomainBetaZone]
}

func pvRequiredZones(pv *corev1.PersistentVolume) []string {
	if pv.Spec.NodeAffinity == nil || pv.Spec.NodeAffinity.Required == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, term := range pv.Spec.NodeAffinity.Required.NodeSelectorTerms {
		for _, req := range term.MatchExpressions {
			if (req.Key == corev1.LabelTopologyZone || req.Key == corev1.LabelFailureDomainBetaZone) &&
				req.Operator == corev1.NodeSelectorOpIn {
				for _, z := range req.Values {
					if z != "" {
						seen[z] = true
					}
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	zones := make([]string, 0, len(seen))
	for z := range seen {
		zones = append(zones, z)
	}
	slices.Sort(zones)
	return zones
}

func classifyPVZoneStranding(pod *corev1.Pod, zones []string, nodesByZone map[string][]*corev1.Node) string {
	var matching []*corev1.Node
	for _, z := range zones {
		matching = append(matching, nodesByZone[z]...)
	}
	if len(matching) == 0 {
		return pvZoneReasonZeroNodes
	}
	var schedulable []*corev1.Node
	for _, n := range matching {
		if !n.Spec.Unschedulable {
			schedulable = append(schedulable, n)
		}
	}
	if len(schedulable) == 0 {
		return pvZoneReasonAllCordoned
	}
	for _, n := range schedulable {
		if podToleratesNodeTaints(pod, n) {
			return ""
		}
	}
	return pvZoneReasonTaintMismatch
}

func podToleratesNodeTaints(pod *corev1.Pod, node *corev1.Node) bool {
	for i := range node.Spec.Taints {
		t := &node.Spec.Taints[i]
		if t.Effect != corev1.TaintEffectNoSchedule && t.Effect != corev1.TaintEffectNoExecute {
			continue
		}
		if !podToleratesSingleTaint(pod.Spec.Tolerations, t) {
			return false
		}
	}
	return true
}

func podToleratesSingleTaint(tolerations []corev1.Toleration, taint *corev1.Taint) bool {
	for i := range tolerations {
		t := &tolerations[i]
		if t.Effect != "" && t.Effect != taint.Effect {
			continue
		}
		switch t.Operator {
		case corev1.TolerationOpExists:
			if t.Key == "" || t.Key == taint.Key {
				return true
			}
		case "", corev1.TolerationOpEqual:
			if t.Key == taint.Key && t.Value == taint.Value {
				return true
			}
		}
	}
	return false
}
