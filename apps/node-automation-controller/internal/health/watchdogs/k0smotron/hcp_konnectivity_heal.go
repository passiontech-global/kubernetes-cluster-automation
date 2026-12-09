// hcp_konnectivity_heal.go — fenced single-pod Konnectivity recovery, PDB/rollout
// safety gates, and KCP heal stamp helpers extracted from hcp_konnectivity.go.
package k0smotron

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *HCPGuardianCheck) hasRecentKonnRemovedLog(uid types.UID, now time.Time) bool {
	ts, ok := c.konnRemovedLogAt[uid]
	if !ok || ts.IsZero() {
		return false
	}
	return now.Sub(ts) <= konnLogCorrobWindow
}

func (c *HCPGuardianCheck) attemptKonnPodHeal(
	ctx context.Context,
	log logr.Logger,
	tgt hcpKonnClusterTarget,
	pod *corev1.Pod,
	probedPods []*corev1.Pod,
	samples []string,
	results map[string]map[types.UID]error,
	failedNodes []string,
	readyPassByNode map[string][]*corev1.Pod,
	pausedClusters map[string]bool,
	now time.Time,
	unhealthyRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) bool {
	recordOutcome := func(outcome string) {
		hcpKonnHealsTotal.WithLabelValues(tgt.clusterKey, pod.Name, outcome).Inc()
	}

	// Fence 1: At least 1 healthy sibling passed the same failed node X,
	// deleting this pod must NOT orphan any sample node this pod currently
	// reaches (every sampleNode where pod passed must have >= 1 OTHER Ready
	// sibling in readyPassByNode), AND matching PDBs allow >= 1 disruption.
	hasPassingSibling := false
	for _, nodeName := range failedNodes {
		for _, sib := range readyPassByNode[nodeName] {
			if sib.UID != pod.UID {
				hasPassingSibling = true
				break
			}
		}
		if hasPassingSibling {
			break
		}
	}
	orphansReachedNode := false
	var orphanedNodes []string
	for _, sampleNode := range samples {
		perPod := results[sampleNode]
		if perPod == nil || perPod[pod.UID] != nil {
			continue
		}
		hasOtherReady := false
		for _, sib := range readyPassByNode[sampleNode] {
			if sib.UID != pod.UID {
				hasOtherReady = true
				break
			}
		}
		if !hasOtherReady {
			orphansReachedNode = true
			orphanedNodes = append(orphanedNodes, sampleNode)
		}
	}
	if !hasPassingSibling || orphansReachedNode {
		log.Info("k0smotron HCP Konnectivity heal blocked: quorum/split-brain fence",
			"cluster", tgt.clusterKey, "pod", pod.Name, "failedNodes", failedNodes, "orphanedNodes", orphanedNodes)
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}
	pdbOK, pdbErr := c.konnPDBAllowsPod(ctx, pod)
	if pdbErr != nil {
		log.Error(pdbErr, "k0smotron HCP Konnectivity heal blocked: PDB check failed",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		unhealthyRep.InfraErr(fmt.Errorf("cluster %s read PDBs for %s/%s: %w", tgt.clusterKey, pod.Namespace, pod.Name, pdbErr))
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}
	if !pdbOK {
		log.Info("k0smotron HCP Konnectivity heal blocked: PDB disruptionsAllowed < 1",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}

	// Fence 2: Pod age >= 10m.
	if pod.CreationTimestamp.IsZero() || now.Sub(pod.CreationTimestamp.Time) < konnMinPodAge {
		log.Info("k0smotron HCP Konnectivity heal blocked: pod younger than 10m",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedAge)
		return false
	}

	// Fence 3: No StatefulSet rollout active.
	rolloutBlocked, stsErr := c.konnStatefulSetRollingOut(ctx, pod, tgt.kcp)
	if stsErr != nil {
		log.Error(stsErr, "k0smotron HCP Konnectivity heal blocked: StatefulSet read failed",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		unhealthyRep.InfraErr(fmt.Errorf("cluster %s read StatefulSets for %s/%s: %w", tgt.clusterKey, pod.Namespace, pod.Name, stsErr))
		recordOutcome(konnOutcomeBlockedRollout)
		return false
	}
	if rolloutBlocked {
		log.Info("k0smotron HCP Konnectivity heal blocked: StatefulSet rollout active",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedRollout)
		return false
	}

	// Fence 4: CAPI unpaused & self-heal disabled opt-out.
	if kube.IsCAPIObjOrClusterPaused(ctx, tgt.kcp, pausedClusters, tgt.clusterName) {
		log.Info("k0smotron HCP Konnectivity heal blocked: CAPI Cluster/KCP paused",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}
	if heal.ObjectSelfHealMode(ctx, tgt.kcp) == "disabled" || heal.ObjectSelfHealMode(ctx, pod) == "disabled" {
		log.Info("k0smotron HCP Konnectivity heal blocked: self-heal disabled opt-out",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}

	healCtx := heal.WithModuleIfUnset(ctx, CheckNameHCPGuardian)
	if c.Policy != nil {
		healCtx = heal.WithPolicy(healCtx, c.Policy)
	}
	pol := heal.ResolvePolicy(healCtx, c.Policy)

	// Fence 5: Maintenance / PartitionGuard (check without burning fleet budget).
	proceedMaint, unverifiable := c.HealAllowed(healCtx, log, heal.GateOpts{
		Scope:      heal.ScopeClusterWideOnly,
		SkipBudget: true,
		Now:        now,
	})
	if unverifiable {
		c.IncError(healCtx)
	}
	if unverifiable || !proceedMaint {
		log.Info("k0smotron HCP Konnectivity heal blocked: maintenance/partition guard",
			"cluster", tgt.clusterKey, "pod", pod.Name, "unverifiable", unverifiable)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}

	// Fence 6: 30m per-CP durable cooldown (passiontech.dev/hcp-konn-heal-last).
	if heal.PersistedCooledDown(ctx, &c.konnCPCooldown, tgt.kcp, kube.AnnoLastHCPKonnHeal, tgt.clusterKey, konnHealCPCooldown, now) {
		log.Info("k0smotron HCP Konnectivity heal blocked: 30m per-CP cooldown active",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedBreaker)
		return false
	}

	// Per-cluster shadow mode (HCP_KONNECTIVITY_DRY_RUN_CLUSTERS) OR module/audit dry-run.
	kcpNS, kcpName := "", ""
	if tgt.kcp != nil {
		kcpNS = tgt.kcp.GetNamespace()
		kcpName = tgt.kcp.GetName()
	}
	isClusterDryRun := c.isKonnDryRunCluster(kcpNS, tgt.clusterKey, tgt.clusterName, kcpName)
	isAudit := heal.ObjectSelfHealMode(ctx, tgt.kcp) == "audit" || heal.ObjectSelfHealMode(ctx, pod) == "audit"
	if isClusterDryRun || isAudit || pol.IsDryRunContext(healCtx) {
		if isAudit || pol.IsDryRunContext(healCtx) {
			pol.CheckDryRunAt(healCtx, c.CS, pod, "delete-pod", now)
		} else if isClusterDryRun {
			pol.CheckDryRunAt(heal.WithForceDryRun(healCtx), c.CS, pod, "delete-pod", now)
		}
		note := fmt.Sprintf("DRY-RUN: would UID-delete k0smotron HCP pod %s/%s due to differential Konnectivity failure on %s",
			pod.Namespace, pod.Name, strings.Join(failedNodes, ","))
		log.Info(note, "cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeDryRun)
		emitter.Emit(ctx, "konn-dryrun/"+tgt.clusterKey+"/"+pod.Name, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: eventReasonKonnDryRun,
			Note:   note,
		})
		return false
	}

	// Fence 7: Policy TargetBreaker + fleet HealAllowed budget + UID-preconditioned DeletePodHeal.
	if c.CS == nil {
		return false
	}
	breakerTarget := "hcp-konn/" + pod.Namespace + "/" + pod.Name
	outcome := c.DeletePodHealOutcome(healCtx, log, probefw.PodHealOpts{
		Check:             CheckNameHCPGuardian,
		HealKey:           tgt.clusterKey,
		TargetKey:         breakerTarget,
		Pod:               pod,
		Heals:             &c.konnCPCooldown,
		Now:               now,
		Scope:             heal.ScopeClusterWideOnly,
		UseTargetBreaker:  true,
		SkipDefaultMetric: true,
		RefundOnForbidden: true,
	})
	if outcome != probefw.DeleteApplied {
		switch outcome {
		case probefw.DeleteTargetCircuitOpen, probefw.DeleteUnverifiable, probefw.DeleteSkipped:
			recordOutcome(konnOutcomeBlockedBreaker)
		}
		return false
	}

	// Note: heal.DeletePod already stamped c.konnCPCooldown[tgt.clusterKey];
	// also persist durable AnnoLastHCPKonnHeal on the K0smotronControlPlane.
	c.stampKCPKonnHeal(healCtx, log, tgt.kcp, now)
	delete(c.konnDiffStreak, pod.UID)
	recordOutcome(konnOutcomeHealed)

	note := fmt.Sprintf("UID-deleted k0smotron HCP pod %s/%s (uid=%s) after differential Konnectivity failure on %s",
		pod.Namespace, pod.Name, pod.UID, strings.Join(failedNodes, ","))
	log.Info("HEAL: "+note, "cluster", tgt.clusterKey, "siblings", len(probedPods)-1)
	emitter.Emit(ctx, "konn-heal/"+tgt.clusterKey+"/"+pod.Name, k8sevents.WarningEvent{
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason: eventReasonKonnHealed,
		Note:   note,
	})
	c.escalateIssue(ctx, now, "konn/"+pod.Namespace+"/"+pod.Name, "warning", reasonKonnPoisoned,
		"Pod", pod.Namespace, pod.Name, note,
		fmt.Sprintf("Verify new %s/%s kmc pod re-establishes Konnectivity agent connections", pod.Namespace, pod.Name))
	return true
}

func (c *HCPGuardianCheck) isKonnDryRunCluster(ns, clusterKey, clusterName, kcpName string) bool {
	if len(c.konnDryRunClusters) == 0 {
		return false
	}
	if c.konnDryRunClusters[clusterKey] ||
		(clusterName != "" && c.konnDryRunClusters[clusterName]) ||
		(kcpName != "" && c.konnDryRunClusters[kcpName]) {
		return true
	}
	if ns != "" {
		if c.konnDryRunClusters[ns] {
			return true
		}
		if shortNS, ok := strings.CutPrefix(ns, defaultKMCNamespacePrefix); ok && shortNS != "" && c.konnDryRunClusters[shortNS] {
			return true
		}
	}
	return false
}

func (c *HCPGuardianCheck) stampKCPKonnHeal(ctx context.Context, log logr.Logger, kcp *unstructured.Unstructured, now time.Time) {
	if kcp == nil || c.Dyn == nil {
		return
	}
	gvr := kcpGVRForObject(kcp)
	if serr := heal.StampPersisted(ctx, kcp,
		func(sctx context.Context, data []byte) error {
			_, perr := c.Dyn.Resource(gvr).Namespace(kcp.GetNamespace()).Patch(
				sctx, kcp.GetName(), types.MergePatchType, data, metav1.PatchOptions{},
			)
			return perr
		},
		kube.AnnoLastHCPKonnHeal, nil, "", now); serr != nil {
		log.Error(serr, "stamp KCP konn heal annotation",
			"kcp", kcp.GetNamespace()+"/"+kcp.GetName())
	}
}

func kcpGVRForObject(kcp *unstructured.Unstructured) schema.GroupVersionResource {
	av := kcp.GetAPIVersion()
	for _, gvr := range k8smeta.K0smotronControlPlaneGVRs {
		if gvr.GroupVersion().String() == av {
			return gvr
		}
	}
	return k8smeta.GVRK0smotronControlPlane
}

func (c *HCPGuardianCheck) konnPDBAllowsPod(ctx context.Context, pod *corev1.Pod) (bool, error) {
	all, err := c.AllPDBs(ctx)
	if err != nil {
		return false, err
	}
	for i := range all {
		pdb := &all[i]
		if pdb.Namespace != pod.Namespace {
			continue
		}
		if !pdbMatchesPod(pdb, pod) {
			continue
		}
		if pdb.Status.DisruptionsAllowed < 1 {
			return false, nil
		}
	}
	return true, nil
}

func pdbMatchesPod(pdb *policyv1.PodDisruptionBudget, pod *corev1.Pod) bool {
	sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
	if err != nil {
		// Unparseable selector fails closed.
		return true
	}
	if sel.Empty() {
		return false
	}
	return sel.Matches(labels.Set(pod.Labels))
}

func (c *HCPGuardianCheck) konnStatefulSetRollingOut(ctx context.Context, pod *corev1.Pod, kcp *unstructured.Unstructured) (bool, error) {
	all, err := c.AllStatefulSets(ctx)
	if err != nil {
		return true, err
	}
	var matched []*appsv1.StatefulSet
	ownerSTSName := ""
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Kind == "StatefulSet" {
		ownerSTSName = ref.Name
	}
	for i := range all {
		sts := &all[i]
		if sts.Namespace != pod.Namespace {
			continue
		}
		if ownerSTSName != "" {
			if sts.Name == ownerSTSName {
				matched = append(matched, sts)
			}
			continue
		}
		if kcp != nil && (sts.Name == "kmc-"+kcp.GetName() || sts.Name == kcp.GetName()) {
			matched = append(matched, sts)
			continue
		}
		if sts.Spec.Selector != nil {
			if sel, err := metav1.LabelSelectorAsSelector(sts.Spec.Selector); err == nil && !sel.Empty() && sel.Matches(labels.Set(pod.Labels)) {
				matched = append(matched, sts)
			}
		}
	}
	if ownerSTSName != "" && len(matched) == 0 {
		return true, nil
	}
	for _, sts := range matched {
		if sts.DeletionTimestamp != nil {
			return true, nil
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		} else if sts.Status.Replicas > 0 {
			desired = sts.Status.Replicas
		}
		if sts.Status.ObservedGeneration != sts.Generation ||
			sts.Status.UpdateRevision != sts.Status.CurrentRevision ||
			sts.Status.ReadyReplicas != desired {
			return true, nil
		}
	}
	return false, nil
}
