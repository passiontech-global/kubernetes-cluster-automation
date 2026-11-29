// pvc_lifecycle_extensions.go — Wave 7 extensions for pvc-lifecycle-guard:
//  1. Default StorageClass count != 1 anomaly (multiple_defaults | zero_defaults).
//  2. Deployment(RollingUpdate) + RWO/RWOP PVC Multi-Attach deadlock >= 10m on live node
//     with opt-in old-pod UID deletion (NODE_AUTOMATION_RWO_DEADLOCK_HEAL_ENABLED).
//  3. CSINode allocatable.count volume attachment exhaustion >= 90%
//     with opt-in PreferNoSchedule taint (NODE_AUTOMATION_CSINODE_TAINT_ENABLED).
package pvc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	pvcExtEventCooldown     = 30 * time.Minute
	rwoDeadlockMinAge       = 10 * time.Minute
	rwoDeadlockHealCooldown = 15 * time.Minute
	csiTaintCooldown        = 30 * time.Minute
	csiVolumePressureTaint  = "passiontech.dev/csi-volume-pressure"

	orphanSTSPVCMinAge     = 7 * 24 * time.Hour
	orphanSTSPVCCooldown   = time.Hour
	orphanSTSPVCMaxDeletes = 10
	annoOrphanSTSPVCGC     = "passiontech.dev/orphan-sts-pvc-gc"
)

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
		pvcExtEventCooldown, now, kube.WarningEvent{
			Name:      kube.TruncatedEventName("sc-default."+reason, reason, now),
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

func isRWOPVC(pvc *corev1.PersistentVolumeClaim) bool {
	for _, m := range pvc.Spec.AccessModes {
		if m == corev1.ReadWriteOnce || m == corev1.ReadWriteOncePod {
			return true
		}
	}
	return false
}

func (c *pvcLifecycleGuardCheck) scanRWORollingUpdateDeadlocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rwoRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		rwoRep.CarryLedgerTo(&c.rwoEmitted, "pvc list skipped", summaryRep, nil)
		return
	}

	var pendRWO []*corev1.PersistentVolumeClaim
	for i := range pvcs {
		p := &pvcs[i]
		if p.DeletionTimestamp != nil || !isRWOPVC(p) {
			continue
		}
		if p.Status.Phase == corev1.ClaimBound {
			// Also include Bound PVCs: an RWO PVC already Bound on an old pod's node
			// stays Bound while the RollingUpdate replacement Pending pod Multi-Attaches.
			pendRWO = append(pendRWO, p)
		}
	}
	if len(pendRWO) == 0 {
		c.rwoSeen.Prune(func(string) bool { return false })
		return
	}

	pods, podsErr := c.AllPods(ctx)
	events, eventsErr := c.AllEvents(ctx)
	deps, depsErr := c.AllDeployments(ctx)
	rss, rssErr := c.AllReplicaSets(ctx)
	nodes, nodesErr := c.AllNodes(ctx)
	if podsErr != nil || eventsErr != nil || depsErr != nil || rssErr != nil || nodesErr != nil {
		for _, lerr := range []error{podsErr, eventsErr, depsErr, rssErr, nodesErr} {
			if lerr != nil && !apierrors.IsForbidden(lerr) {
				summaryRep.InfraErr(fmt.Errorf("rwo deadlock census: %w", lerr))
				break
			}
		}
		rwoRep.CarryLedgerTo(&c.rwoEmitted, "rwo deadlock census skipped", summaryRep, nil)
		return
	}

	liveReadyNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		if kube.NodeReady(&nodes[i]) {
			liveReadyNodes[nodes[i].Name] = true
		}
	}

	rollingDeps := map[string]*appsv1.Deployment{}
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil {
			continue
		}
		if d.Spec.Strategy.Type == "" || d.Spec.Strategy.Type == appsv1.RollingUpdateDeploymentStrategyType {
			rollingDeps[d.Namespace+"/"+d.Name] = d
		}
	}

	rsToDep := map[string]string{}
	for i := range rss {
		rs := &rss[i]
		for _, ref := range rs.OwnerReferences {
			if ref.Kind == "Deployment" && ref.Name != "" {
				rsToDep[rs.Namespace+"/"+rs.Name] = rs.Namespace + "/" + ref.Name
				break
			}
		}
	}

	multiAttachByPod := map[string]*corev1.Event{}
	for i := range events {
		ev := &events[i]
		if ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		msgLower := strings.ToLower(ev.Message)
		if ev.Reason != "FailedAttachVolume" && !strings.Contains(msgLower, "multi-attach") {
			continue
		}
		if !strings.Contains(msgLower, "multi-attach") && !strings.Contains(msgLower, "already exclusively attached") {
			continue
		}
		ns := ev.InvolvedObject.Namespace
		if ns == "" {
			ns = ev.Namespace
		}
		pk := ns + "/" + ev.InvolvedObject.Name
		if prev, ok := multiAttachByPod[pk]; !ok || kube.EventTime(ev).After(kube.EventTime(prev)) {
			multiAttachByPod[pk] = ev
		}
	}

	podsByPVC := map[string][]*corev1.Pod{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			podsByPVC[pod.Namespace+"/"+claim] = append(podsByPVC[pod.Namespace+"/"+claim], pod)
		}
	}

	podDep := func(pod *corev1.Pod) string {
		for _, ref := range pod.OwnerReferences {
			if ref.Kind == "ReplicaSet" && ref.Name != "" {
				return rsToDep[pod.Namespace+"/"+ref.Name]
			}
		}
		return ""
	}

	rwoKeep := map[string]bool{}
	for _, pvc := range pendRWO {
		pvcKey := pvc.Namespace + "/" + pvc.Name
		claimPods := podsByPVC[pvcKey]
		if len(claimPods) < 2 {
			continue
		}
		var newPod *corev1.Pod
		var multiEv *corev1.Event
		var depKey string
		for _, pod := range claimPods {
			if pod.Status.Phase != corev1.PodPending {
				continue
			}
			ev := multiAttachByPod[pod.Namespace+"/"+pod.Name]
			if ev == nil {
				continue
			}
			dk := podDep(pod)
			if dk == "" || rollingDeps[dk] == nil {
				continue
			}
			newPod, multiEv, depKey = pod, ev, dk
			break
		}
		if newPod == nil {
			continue
		}

		// Find an older pod from the same Deployment still holding the PVC on a live node.
		var oldPod *corev1.Pod
		for _, pod := range claimPods {
			if pod.UID == newPod.UID && pod.Name == newPod.Name {
				continue
			}
			if pod.Spec.NodeName == "" || !liveReadyNodes[pod.Spec.NodeName] {
				continue
			}
			if podDep(pod) != depKey {
				continue
			}
			if oldPod == nil || pod.CreationTimestamp.Before(&oldPod.CreationTimestamp) {
				oldPod = pod
			}
		}
		if oldPod == nil {
			continue
		}

		evAt := multiEv.FirstTimestamp.Time
		if evAt.IsZero() {
			evAt = kube.EventTime(multiEv)
		}
		persisted := false
		if !evAt.IsZero() && now.Sub(evAt) >= rwoDeadlockMinAge {
			persisted = true
		} else {
			rwoKeep[pvcKey] = true
			persisted = probefw.Persisted(&c.rwoSeen, pvcKey, now, rwoDeadlockMinAge, log)
		}
		if !persisted {
			continue
		}

		dep := rollingDeps[depKey]
		rwoRep.Flag(rwoRollingUpdateDeadlockGauge, pvcKey, []string{pvc.Namespace, dep.Name, pvc.Name})
		summaryRep.Find(fmt.Sprintf("pvc/%s (rwo_rollingupdate_deadlock dep=%s)", pvcKey, dep.Name))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "rwo/"+pvcKey,
			pvcExtEventCooldown, now, kube.WarningEvent{
				Name:      kube.TruncatedEventName("rwo-deadlock."+pvc.Name, pvcKey, now),
				Namespace: pvc.Namespace,
				Reason:    "RWORollingUpdateDeadlock",
				Note: fmt.Sprintf(
					"Deployment %s/%s RollingUpdate is deadlocked on RWO/RWOP PVC %s: pod %s Multi-Attach blocked by pod %s on live node %s",
					dep.Namespace, dep.Name, pvc.Name, newPod.Name, oldPod.Name, oldPod.Spec.NodeName),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  pvc.Namespace,
					Name:       pvc.Name,
					UID:        pvc.UID,
				},
				ReportingInstance: c.Name,
			})

		if c.rwoHealEnabled {
			c.maybeDeleteOldRWOPod(ctx, log, now, dep.Name, oldPod)
		}
	}
	c.rwoSeen.Prune(func(k string) bool { return rwoKeep[k] })
}

func (c *pvcLifecycleGuardCheck) maybeDeleteOldRWOPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	depName string,
	oldPod *corev1.Pod,
) {
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "rwo/"+oldPod.Namespace+"/"+depName)
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.rwoHeals, ck, rwoDeadlockHealCooldown, now)
	switch {
	case unverifiable:
		metrics.IncError(c.Name)
		return
	case !proceed:
		return
	}
	deleted, err := heal.DeletePod(ctx, c.CS, &c.rwoHeals, ck, oldPod, now)
	if err != nil {
		if apierrors.IsForbidden(err) {
			heal.RefundGrant(now)
			kube.ReleaseWorkloadDisruption(ctx, oldPod)
			log.V(1).Info("WARN: RWO deadlock pod delete forbidden", "pod", oldPod.Namespace+"/"+oldPod.Name)
			return
		}
		metrics.IncError(c.Name)
		log.Error(err, "RWO deadlock old pod delete failed", "pod", oldPod.Namespace+"/"+oldPod.Name)
		return
	}
	if !deleted {
		heal.RefundGrant(now)
		return
	}
	log.Info("ACTION: deleted old RWO-holding pod to unblock Deployment RollingUpdate",
		"pod", oldPod.Namespace+"/"+oldPod.Name, "deployment", depName, "node", oldPod.Spec.NodeName)
}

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
	err := kube.TaintNode(ctx, c.CS, nodeName, csiVolumePressureTaint, "true", corev1.TaintEffectPreferNoSchedule)
	switch {
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err):
		heal.RefundTarget(CheckNamePVCLifecycleGuard, nodeName, now)
		heal.RefundGrant(now)
		return false
	case err != nil:
		metrics.IncError(c.Name)
		log.Error(err, "taint CSINode volume-pressure node failed", "node", nodeName)
		return false
	default:
		c.csiHeals.Stamp(ck, now)
		log.Info("ACTION: tainted node PreferNoSchedule for CSI volume attachment exhaustion",
			"node", nodeName, "taint", csiVolumePressureTaint)
		return true
	}
}

type parsedSTSPVC struct {
	pvc    *corev1.PersistentVolumeClaim
	prefix string
	ord    int
}

// parseOrphanSTSPVCName parses Bound PVC names shaped as <tpl>-<sts>-<ord>.
func parseOrphanSTSPVCName(name string) (prefix string, ord int, ok bool) {
	idx := strings.LastIndexByte(name, '-')
	if idx <= 0 || idx >= len(name)-1 {
		return "", 0, false
	}
	prefix = name[:idx]
	// Require at least <tpl>-<sts> before -<ord>.
	if !strings.ContainsRune(prefix, '-') {
		return "", 0, false
	}
	ordStr := name[idx+1:]
	parsed, err := strconv.Atoi(ordStr)
	if err != nil || parsed < 0 || strconv.Itoa(parsed) != ordStr {
		return "", 0, false
	}
	return prefix, parsed, true
}

func stsMatchesPVCPrefix(sts *appsv1.StatefulSet, prefix string) bool {
	for i := range sts.Spec.VolumeClaimTemplates {
		if sts.Spec.VolumeClaimTemplates[i].Name+"-"+sts.Name == prefix {
			return true
		}
	}
	return false
}

func stsOwnerRefName(pvc *corev1.PersistentVolumeClaim) string {
	for _, ref := range pvc.OwnerReferences {
		if ref.Kind == "StatefulSet" && ref.Name != "" {
			return ref.Name
		}
	}
	return ""
}

func hasExplicitSTSProvenance(pvc *corev1.PersistentVolumeClaim) (stsName string, ok bool) {
	if owner := stsOwnerRefName(pvc); owner != "" {
		return owner, true
	}
	if podName := pvc.Labels["statefulset.kubernetes.io/pod-name"]; podName != "" {
		if idx := strings.LastIndexByte(podName, '-'); idx > 0 {
			return podName[:idx], true
		}
		return "", true
	}
	if pvc.Labels["apps.kubernetes.io/pod-index"] != "" ||
		pvc.Labels["controller-revision-hash"] != "" {
		return "", true
	}
	return "", false
}

func guessSTSNameFromPrefix(prefix string) string {
	if _, rest, ok := strings.Cut(prefix, "-"); ok && rest != "" {
		return rest
	}
	return prefix
}

func (c *pvcLifecycleGuardCheck) scanOrphanStatefulSetPVCs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	orphanRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		orphanRep.CarryLedgerTo(&c.orphanSTSEmitted, "pvc list skipped", summaryRep, nil)
		return
	}
	var candidates []parsedSTSPVC
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		prefix, ord, ok := parseOrphanSTSPVCName(pvc.Name)
		if !ok {
			continue
		}
		candidates = append(candidates, parsedSTSPVC{pvc: pvc, prefix: prefix, ord: ord})
	}
	if len(candidates) == 0 {
		c.orphanSTSSeen.Prune(func(string) bool { return false })
		return
	}

	stss, stsErr := c.AllStatefulSets(ctx)
	pods, podsErr := c.AllPods(ctx)
	if stsErr != nil || podsErr != nil {
		for _, lerr := range []error{stsErr, podsErr} {
			if lerr != nil && !apierrors.IsForbidden(lerr) {
				summaryRep.InfraErr(fmt.Errorf("orphan sts pvc census: %w", lerr))
				break
			}
		}
		orphanRep.CarryLedgerTo(&c.orphanSTSEmitted, "orphan sts pvc census skipped", summaryRep, nil)
		return
	}

	mountedPVCs := map[string]bool{}
	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			mountedPVCs[pod.Namespace+"/"+claim] = true
		}
	}

	stsByNS := map[string][]*appsv1.StatefulSet{}
	for i := range stss {
		s := &stss[i]
		stsByNS[s.Namespace] = append(stsByNS[s.Namespace], s)
	}

	seenKeep := map[string]bool{}
	gcDeletes := 0

	for _, cand := range candidates {
		pvc := cand.pvc
		pvcKey := pvc.Namespace + "/" + pvc.Name
		if mountedPVCs[pvcKey] {
			continue
		}

		var ownerSTS *appsv1.StatefulSet
		if ownerRef := stsOwnerRefName(pvc); ownerRef != "" {
			for _, s := range stsByNS[pvc.Namespace] {
				if s.Name == ownerRef {
					ownerSTS = s
					break
				}
			}
		}
		if ownerSTS == nil {
			for _, s := range stsByNS[pvc.Namespace] {
				if stsMatchesPVCPrefix(s, cand.prefix) {
					ownerSTS = s
					break
				}
			}
		}

		var stsName string
		reason := "sts_absent"
		if ownerSTS != nil {
			stsName = ownerSTS.Name
			if ownerSTS.DeletionTimestamp == nil {
				var replicas int32 = 1
				if ownerSTS.Spec.Replicas != nil {
					replicas = *ownerSTS.Spec.Replicas
				}
				if cand.ord < int(replicas) {
					continue
				}
				reason = fmt.Sprintf("ord_%d>=replicas_%d", cand.ord, replicas)
			} else {
				reason = "sts_terminating"
			}
		} else {
			provSTS, ok := hasExplicitSTSProvenance(pvc)
			if !ok {
				continue
			}
			stsName = provSTS
			if stsName == "" {
				stsName = guessSTSNameFromPrefix(cand.prefix)
			}
		}

		seenKeep[pvcKey] = true
		if !probefw.Persisted(&c.orphanSTSSeen, pvcKey, now, orphanSTSPVCMinAge, log) {
			continue
		}

		orphanRep.Flag(orphanSTSPVCGauge, pvcKey, []string{pvc.Namespace, pvc.Name, stsName})
		summaryRep.Find(fmt.Sprintf("pvc/%s (orphan_sts_pvc sts=%s %s)", pvcKey, stsName, reason))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "orphan-sts-pvc/"+pvcKey,
			pvcExtEventCooldown, now, kube.WarningEvent{
				Name:      kube.TruncatedEventName("orphan-sts-pvc."+pvc.Name, pvcKey, now),
				Namespace: pvc.Namespace,
				Reason:    "OrphanStatefulSetPVC",
				Note: fmt.Sprintf(
					"Bound PVC %s/%s has no live mounting pod and owning StatefulSet %s condition (%s) >=%s",
					pvc.Namespace, pvc.Name, stsName, reason, orphanSTSPVCMinAge),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  pvc.Namespace,
					Name:       pvc.Name,
					UID:        pvc.UID,
				},
				ReportingInstance: c.Name,
			})

		if !c.orphanSTSPVCGCEnabled || gcDeletes >= orphanSTSPVCMaxDeletes {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, annoOrphanSTSPVCGC)), "true") {
			continue
		}
		if c.maybeGCOrphanSTSPVC(ctx, log, now, cand, ownerSTS) {
			gcDeletes++
		}
	}
	c.orphanSTSSeen.Prune(func(k string) bool { return seenKeep[k] })
}

func (c *pvcLifecycleGuardCheck) maybeGCOrphanSTSPVC(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cand parsedSTSPVC,
	snapshotOwner *appsv1.StatefulSet,
) bool {
	pvc := cand.pvc
	pvcKey := pvc.Namespace + "/" + pvc.Name
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "orphan-sts-pvc/"+pvcKey)
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.orphanSTSHeals, ck, orphanSTSPVCCooldown, now)
	switch {
	case unverifiable:
		metrics.IncError(c.Name)
		return false
	case !proceed:
		return false
	}

	// Live-confirm PVC state, Pod mount absence, and StatefulSet absence/replicas.
	livePVC, err := c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Get(ctx, pvc.Name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			metrics.IncError(c.Name)
		}
		heal.RefundGrant(now)
		return false
	}
	if livePVC.DeletionTimestamp != nil || livePVC.Status.Phase != corev1.ClaimBound ||
		!strings.EqualFold(strings.TrimSpace(livePVC.Annotations[annoOrphanSTSPVCGC]), "true") {
		heal.RefundGrant(now)
		return false
	}

	nsPods, err := c.CS.CoreV1().Pods(pvc.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		metrics.IncError(c.Name)
		heal.RefundGrant(now)
		return false
	}
	for i := range nsPods.Items {
		pod := &nsPods.Items[i]
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			if claim == pvc.Name {
				heal.RefundGrant(now)
				return false
			}
		}
	}

	if snapshotOwner != nil {
		liveSTS, gerr := c.CS.AppsV1().StatefulSets(pvc.Namespace).Get(ctx, snapshotOwner.Name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(gerr):
		case gerr != nil:
			metrics.IncError(c.Name)
			heal.RefundGrant(now)
			return false
		case liveSTS.DeletionTimestamp == nil:
			var replicas int32 = 1
			if liveSTS.Spec.Replicas != nil {
				replicas = *liveSTS.Spec.Replicas
			}
			if cand.ord < int(replicas) {
				heal.RefundGrant(now)
				return false
			}
		}
	} else {
		nsSTSs, lerr := c.CS.AppsV1().StatefulSets(pvc.Namespace).List(ctx, metav1.ListOptions{})
		if lerr != nil {
			metrics.IncError(c.Name)
			heal.RefundGrant(now)
			return false
		}
		ownerRef := stsOwnerRefName(livePVC)
		for i := range nsSTSs.Items {
			s := &nsSTSs.Items[i]
			if s.DeletionTimestamp != nil || (s.Name != ownerRef && !stsMatchesPVCPrefix(s, cand.prefix)) {
				continue
			}
			var replicas int32 = 1
			if s.Spec.Replicas != nil {
				replicas = *s.Spec.Replicas
			}
			if cand.ord < int(replicas) {
				heal.RefundGrant(now)
				return false
			}
		}
	}

	if err := c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Delete(
		ctx, pvc.Name, kube.UIDDeleteOptions(livePVC.UID, metav1.DeletePropagationBackground)); err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			heal.RefundGrant(now)
			return false
		}
		metrics.IncError(c.Name)
		log.Error(err, "GC orphan StatefulSet PVC failed", "pvc", pvcKey)
		return false
	}
	kube.MarkPVCDeleted(ctx, livePVC.UID)
	c.orphanSTSHeals.Stamp(ck, now)
	log.Info("ACTION: deleted orphaned StatefulSet PVC past 7d window", "pvc", pvcKey)
	return true
}
