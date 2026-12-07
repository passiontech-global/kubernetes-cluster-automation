// autoscaler_cloud_node_guard.go — P1-1 cloud node lifecycle guard
// integrated into autoscaler-nodeclaim-guard:
//  1. Stranded Cluster Autoscaler scale-down taints
//     (ToBeDeletedByClusterAutoscaler, DeletionCandidateOfClusterAutoscaler)
//     >30m -> StaleAutoscalerTaint Warning Event + gauge.
//  2. Stuck node.cloudprovider.kubernetes.io/uninitialized taint >15m or
//     missing spec.providerID when sibling nodes carry providerID
//     -> CloudNodeUninitialized Warning Event + gauge.
//  3. Dual cluster-autoscaler + karpenter Deployments (readyReplicas > 0)
//     coexisting without disjoint Karpenter NodePool taint isolation
//     -> DualAutoscalerConflict Warning Event + gauge.
//  4. Zombie NotReady Node (Ready=False/Unknown >6h, expired
//     kube-node-lease Lease, 0 Running pods, spec.providerID != "")
//     -> zombie_cloud_node (strictly detect-only — NEVER auto-delete Node!).
//
// Opt-in untaint (NODE_AUTOMATION_STALE_CA_TAINT_REAP_ENABLED=true):
// untaints stranded CA scale-down taint ONLY when no Ready cluster-autoscaler
// pod exists OR the taint is >2h old while pods remain scheduled, capped at
// 1 node/sweep via HealAllowed + heal.PatchObject + kube.UntaintNode.
package autoscaler

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	cloudNodeCATaintToBeDeleted      = "ToBeDeletedByClusterAutoscaler"
	cloudNodeCATaintDeletionCand     = "DeletionCandidateOfClusterAutoscaler"
	cloudNodeUninitTaintKey          = "node.cloudprovider.kubernetes.io/uninitialized"
	cloudNodeLeaseNS                 = "kube-node-lease"
	cloudNodeDefaultLeaseDuration    = 40 * time.Second
	cloudNodeStaleCATaintMinAge      = 30 * time.Minute
	cloudNodeStaleCATaintReapMinAge  = 2 * time.Hour
	cloudNodeStaleCAReapCooldown     = 30 * time.Minute
	cloudNodeCAStatusMaxAge          = 15 * time.Minute
	cloudNodeUninitMinAge            = 15 * time.Minute
	cloudNodeZombieNotReadyMinAge    = 6 * time.Hour
	cloudNodeEventCooldown           = 30 * time.Minute
	cloudNodeReasonStaleCATaint      = "stale_autoscaler_taint"
	cloudNodeReasonUninitialized     = "cloud_node_uninitialized"
	cloudNodeReasonDualAutoscaler    = "dual_autoscaler_conflict"
	cloudNodeReasonZombie            = "zombie_cloud_node"
	cloudNodeEventStaleCATaint       = "StaleAutoscalerTaint"
	cloudNodeEventUninitialized      = "CloudNodeUninitialized"
	cloudNodeEventDualAutoscaler     = "DualAutoscalerConflict"
	cloudNodeEventZombie             = "ZombieCloudNode"
	cloudNodeMinValidUnixEpochSec    = int64(1_000_000_000)
	cloudNodeClusterConflictLabelVal = "cluster"
)

var cloudNodeLifecycleIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cloud_node_lifecycle_issue",
	Help: "1 while a cloud node or autoscaler exhibits a stranded CA taint, uninitialized cloud node, dual-autoscaler conflict, or zombie NotReady node.",
}, []string{"node", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(cloudNodeLifecycleIssueGauge)
}

type cloudNodeCAReapCandidate struct {
	node      *corev1.Node
	taintKeys []string
	maxAge    time.Duration
}

func (c *nodeClaimGuardCheck) scanCloudNodeLifecycle(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) bool {
	var cloudNodeRep probefw.SweepReport

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			cloudNodeRep.CarryLedgerTo(&c.emittedCloudNode, "node list forbidden (403)", rep, nil)
			cloudNodeRep.Close(&c.emittedCloudNode, cloudNodeLifecycleIssueGauge.DeleteLabelValues)
			return false
		}
		cloudNodeRep.CarryLedgerTo(&c.emittedCloudNode, "node list error", rep, nil)
		cloudNodeRep.Close(&c.emittedCloudNode, cloudNodeLifecycleIssueGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list nodes for cloud node guard: %w", err))
		return false
	}

	pods, podErr := c.AllPods(ctx)
	if podErr != nil && !apierrors.IsForbidden(podErr) {
		rep.InfraErr(fmt.Errorf("list pods for cloud node guard: %w", podErr))
	}
	leases, leaseErr := c.AllLeases(ctx)
	if leaseErr != nil && !apierrors.IsForbidden(leaseErr) {
		rep.InfraErr(fmt.Errorf("list leases for cloud node guard: %w", leaseErr))
	}
	deploys, depErr := c.AllDeployments(ctx)
	if depErr != nil && !apierrors.IsForbidden(depErr) {
		rep.InfraErr(fmt.Errorf("list deployments for cloud node guard: %w", depErr))
	}

	leaseByName := make(map[string]*coordinationv1.Lease)
	if leaseErr == nil {
		for i := range leases {
			l := &leases[i]
			if l.Namespace == cloudNodeLeaseNS {
				leaseByName[l.Name] = l
			}
		}
	}

	runningPodsByNode := make(map[string]int)
	scheduledPodsByNode := make(map[string]bool)
	hasReadyCAPod := false
	if podErr == nil {
		for i := range pods {
			pod := &pods[i]
			if pod.DeletionTimestamp == nil && pod.Spec.NodeName != "" {
				if pod.Status.Phase == corev1.PodRunning {
					runningPodsByNode[pod.Spec.NodeName]++
				}
				if cloudNodeIsScheduledWorkloadPod(pod) {
					scheduledPodsByNode[pod.Spec.NodeName] = true
				}
			}
			if pod.DeletionTimestamp == nil &&
				strings.Contains(strings.ToLower(pod.Name), "cluster-autoscaler") &&
				probefw.PodRunningReady(pod) {
				hasReadyCAPod = true
			}
		}
	}

	siblingsHaveProviderID := false
	for i := range nodes {
		if strings.TrimSpace(nodes[i].Spec.ProviderID) != "" {
			siblingsHaveProviderID = true
			break
		}
	}

	sortedNodes := slices.Clone(nodes)
	slices.SortFunc(sortedNodes, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	leaseNow := c.LeasesFetchedAt(ctx)
	var reapCandidates []cloudNodeCAReapCandidate

	for i := range sortedNodes {
		n := &sortedNodes[i]
		// 1. Stranded CA scale-down taints (>30m).
		var staleTaintKeys []string
		var maxTaintAge time.Duration
		for _, t := range n.Spec.Taints {
			if t.Key != cloudNodeCATaintToBeDeleted && t.Key != cloudNodeCATaintDeletionCand {
				continue
			}
			since := cloudNodeCATaintSince(t)
			fsKey := "cloudnode/ca-taint/" + n.Name + "/" + t.Key
			if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, cloudNodeStaleCATaintMinAge, liveFirstSeen, log) {
				continue
			}
			age := cloudNodeStaleCATaintMinAge
			if !since.IsZero() {
				age = now.Sub(since)
			} else if dur, ok := c.firstSeen.Seen(fsKey, now); ok {
				age = dur
			}
			staleTaintKeys = append(staleTaintKeys, t.Key)
			if age > maxTaintAge {
				maxTaintAge = age
			}
		}
		if len(staleTaintKeys) > 0 {
			c.emitCloudNodeFinding(ctx, log, now, &cloudNodeRep, rep,
				n.Name, cloudNodeReasonStaleCATaint,
				fmt.Sprintf("Node %s carries stranded ClusterAutoscaler taint(s) [%s] >=%s",
					n.Name, strings.Join(staleTaintKeys, ", "), cloudNodeStaleCATaintMinAge),
				cloudNodeEventStaleCATaint,
				corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: n.Name, UID: n.UID},
			)
			reapCandidates = append(reapCandidates, cloudNodeCAReapCandidate{
				node:      n,
				taintKeys: staleTaintKeys,
				maxAge:    maxTaintAge,
			})
		}

		// 2. Stuck cloud-controller uninitialized taint (>15m) or missing providerID.
		uninitFlagged := false
		for _, t := range n.Spec.Taints {
			if t.Key != cloudNodeUninitTaintKey {
				continue
			}
			var since time.Time
			if t.TimeAdded != nil && !t.TimeAdded.IsZero() {
				since = t.TimeAdded.Time
			} else if !n.CreationTimestamp.IsZero() {
				since = n.CreationTimestamp.Time
			}
			fsKey := "cloudnode/uninit-taint/" + n.Name
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, cloudNodeUninitMinAge, liveFirstSeen, log) {
				uninitFlagged = true
				c.emitCloudNodeFinding(ctx, log, now, &cloudNodeRep, rep,
					n.Name, cloudNodeReasonUninitialized,
					fmt.Sprintf("Node %s stuck with %s taint >=%s", n.Name, cloudNodeUninitTaintKey, cloudNodeUninitMinAge),
					cloudNodeEventUninitialized,
					corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: n.Name, UID: n.UID},
				)
			}
			break
		}
		if !uninitFlagged && siblingsHaveProviderID && !kube.IsVirtualNode(n) && strings.TrimSpace(n.Spec.ProviderID) == "" {
			since := n.CreationTimestamp.Time
			fsKey := "cloudnode/missing-providerid/" + n.Name
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, cloudNodeUninitMinAge, liveFirstSeen, log) {
				c.emitCloudNodeFinding(ctx, log, now, &cloudNodeRep, rep,
					n.Name, cloudNodeReasonUninitialized,
					fmt.Sprintf("Node %s missing spec.providerID >=%s while sibling nodes carry providerID", n.Name, cloudNodeUninitMinAge),
					cloudNodeEventUninitialized,
					corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: n.Name, UID: n.UID},
				)
			}
		}

		// 4. Zombie NotReady cloud node (detect-only — NEVER auto-delete Node!).
		if podErr == nil && leaseErr == nil && strings.TrimSpace(n.Spec.ProviderID) != "" && !kube.IsVirtualNode(n) {
			if isZombie, detail := c.isZombieCloudNode(log, n, leaseByName[n.Name], runningPodsByNode[n.Name], now, leaseNow, liveFirstSeen); isZombie {
				c.emitCloudNodeFinding(ctx, log, now, &cloudNodeRep, rep,
					n.Name, cloudNodeReasonZombie,
					detail,
					cloudNodeEventZombie,
					corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: n.Name, UID: n.UID},
				)
			}
		} else if podErr != nil || leaseErr != nil {
			key := n.Name + "/" + cloudNodeReasonZombie
			if lv, ok := c.emittedCloudNode.Last()[key]; ok {
				cloudNodeRep.Carry(key, lv)
				rep.Find(fmt.Sprintf("%s (%s)", n.Name, cloudNodeReasonZombie))
			}
		}
	}

	// 3. Dual cluster-autoscaler + karpenter Deployments without disjoint taint isolation.
	if depErr == nil {
		c.checkDualAutoscalerConflict(ctx, log, now, deploys, &cloudNodeRep, rep)
	} else {
		key := cloudNodeClusterConflictLabelVal + "/" + cloudNodeReasonDualAutoscaler
		if lv, ok := c.emittedCloudNode.Last()[key]; ok {
			cloudNodeRep.Carry(key, lv)
			rep.Find(fmt.Sprintf("%s (%s)", cloudNodeClusterConflictLabelVal, cloudNodeReasonDualAutoscaler))
		}
	}

	// Opt-in stranded CA taint reap (capped at 1 node/sweep).
	if c.staleCATaintReapEnabled && podErr == nil && len(reapCandidates) > 0 {
		c.reapStrandedCATaints(ctx, log, now, reapCandidates, hasReadyCAPod, scheduledPodsByNode)
	}

	cloudNodeRep.Close(&c.emittedCloudNode, cloudNodeLifecycleIssueGauge.DeleteLabelValues)
	return true
}

func cloudNodeCATaintSince(t corev1.Taint) time.Time {
	if raw := strings.TrimSpace(t.Value); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec >= cloudNodeMinValidUnixEpochSec {
			return time.Unix(sec, 0).UTC()
		}
	}
	if t.TimeAdded != nil && !t.TimeAdded.IsZero() {
		return t.TimeAdded.Time
	}
	return time.Time{}
}

func cloudNodeIsScheduledWorkloadPod(pod *corev1.Pod) bool {
	if pod.Spec.NodeName == "" || pod.DeletionTimestamp != nil {
		return false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return false
	}
	if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" {
		return false
	}
	return true
}

func (c *nodeClaimGuardCheck) isZombieCloudNode(
	log logr.Logger,
	n *corev1.Node,
	lease *coordinationv1.Lease,
	runningPods int,
	now, leaseNow time.Time,
	liveFirstSeen map[string]bool,
) (bool, string) {
	if runningPods != 0 {
		return false, ""
	}
	if lease == nil || !cloudNodeLeaseExpired(lease, leaseNow) {
		return false, ""
	}
	readyCond := kube.NodeCondition(n, corev1.NodeReady)
	if readyCond == nil || (readyCond.Status != corev1.ConditionFalse && readyCond.Status != corev1.ConditionUnknown) {
		return false, ""
	}
	since := readyCond.LastTransitionTime.Time
	fsKey := "cloudnode/zombie/" + n.Name
	if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, cloudNodeZombieNotReadyMinAge, liveFirstSeen, log) {
		return false, ""
	}
	return true, fmt.Sprintf("Zombie cloud Node %s Ready=%s >=%s with expired kube-node-lease, 0 Running pods, providerID=%s",
		n.Name, readyCond.Status, cloudNodeZombieNotReadyMinAge, n.Spec.ProviderID)
}

func cloudNodeLeaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease.Spec.RenewTime == nil || lease.Spec.RenewTime.IsZero() {
		return true
	}
	dur := cloudNodeDefaultLeaseDuration
	if lease.Spec.LeaseDurationSeconds != nil && *lease.Spec.LeaseDurationSeconds > 0 {
		dur = time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second
	}
	return now.After(lease.Spec.RenewTime.Time.Add(dur))
}

func (c *nodeClaimGuardCheck) checkDualAutoscalerConflict(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	deploys []appsv1.Deployment,
	cloudNodeRep *probefw.SweepReport,
	rep *probefw.SweepReport,
) {
	var caDeploy, karpDeploy *appsv1.Deployment
	for i := range deploys {
		d := &deploys[i]
		if d.DeletionTimestamp != nil || d.Status.ReadyReplicas <= 0 {
			continue
		}
		if caDeploy == nil && isAutoscalerDeployment(d, "cluster-autoscaler") {
			caDeploy = d
		}
		if karpDeploy == nil && isAutoscalerDeployment(d, "karpenter") {
			karpDeploy = d
		}
	}
	if caDeploy == nil || karpDeploy == nil {
		return
	}
	if c.karpenterPoolsTaintIsolated(ctx) {
		return
	}
	c.emitCloudNodeFinding(ctx, log, now, cloudNodeRep, rep,
		cloudNodeClusterConflictLabelVal, cloudNodeReasonDualAutoscaler,
		fmt.Sprintf("Dual autoscalers active without disjoint Karpenter NodePool taint isolation: %s/%s and %s/%s",
			caDeploy.Namespace, caDeploy.Name, karpDeploy.Namespace, karpDeploy.Name),
		cloudNodeEventDualAutoscaler,
		corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  karpDeploy.Namespace,
			Name:       karpDeploy.Name,
			UID:        karpDeploy.UID,
		},
	)
}

func isAutoscalerDeployment(d *appsv1.Deployment, target string) bool {
	if strings.Contains(strings.ToLower(d.Name), target) {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		if strings.Contains(strings.ToLower(d.Labels[k]), target) {
			return true
		}
	}
	return false
}

func (c *nodeClaimGuardCheck) karpenterPoolsTaintIsolated(ctx context.Context) bool {
	if c.Dyn == nil {
		return false
	}
	pools, _, err := kube.ListFirstGVR(ctx, []schema.GroupVersionResource{
		nodeClaimGVRNodePool,
		{Group: "karpenter.sh", Version: "v1beta1", Resource: "nodepools"},
	}, c.SafeAllUnstructured)
	if err != nil {
		return false
	}
	activePools := 0
	for i := range pools {
		np := &pools[i]
		if np.GetDeletionTimestamp() != nil {
			continue
		}
		activePools++
		if !karpenterNodePoolHasTaints(np) {
			return false
		}
	}
	return activePools > 0
}

func karpenterNodePoolHasTaints(np *unstructured.Unstructured) bool {
	for _, field := range []string{"taints", "startupTaints"} {
		items, found, err := unstructured.NestedSlice(np.Object, "spec", "template", "spec", field)
		if err == nil && found && len(items) > 0 {
			return true
		}
	}
	return false
}

func (c *nodeClaimGuardCheck) reapStrandedCATaints(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []cloudNodeCAReapCandidate,
	hasReadyCAPod bool,
	scheduledPodsByNode map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)
	caActive := hasReadyCAPod
	if !caActive {
		caActive = c.hasFreshCAStatusConfigMap(ctx, now) || c.ClusterTopology(ctx).IsHostedControlPlane()
	}
	for _, cand := range candidates {
		// Safety precondition: untaint ONLY when no Ready/off-cluster CA
		// is active OR the taint is >=2h old while non-DaemonSet pods remain scheduled.
		eligible := !caActive ||
			(cand.maxAge >= cloudNodeStaleCATaintReapMinAge && scheduledPodsByNode[cand.node.Name])
		if !eligible {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "ca-taint/"+cand.node.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
			Heals:    &c.Heals,
			Key:      healKey,
			Cooldown: cloudNodeStaleCAReapCooldown,
			Now:      now,
		})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		taintKeys := slices.Clone(cand.taintKeys)
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           cand.node,
			Action:        "untaint-stale-ca-taint",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			for _, tk := range taintKeys {
				if uerr := kube.UntaintNode(pctx, c.CS, cand.node.Name, tk); uerr != nil {
					return uerr
				}
			}
			return nil
		})
		if err != nil {
			if !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) && !apierrors.IsForbidden(err) {
				c.IncError(ctx)
			}
			log.Error(err, "stranded CA taint untaint failed", "node", cand.node.Name, "taints", taintKeys)
			continue
		}
		if !executed {
			continue
		}
		c.Heals.Stamp(healKey, now)
		c.InvalidateNodes(ctx)
		log.Info("UNTAINT: removed stranded ClusterAutoscaler taint(s)",
			"node", cand.node.Name, "taints", taintKeys, "hasReadyCAPod", hasReadyCAPod)
		return // Hard cap: 1 node per sweep.
	}
}

func (c *nodeClaimGuardCheck) hasFreshCAStatusConfigMap(ctx context.Context, now time.Time) bool {
	cm, err := c.GetConfigMap(ctx, nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName)
	if err != nil {
		// Fail closed on non-NotFound errors (e.g. 403/transient) so we do not
		// assume an off-cluster CA is absent when its status ConfigMap is unreadable.
		return !apierrors.IsNotFound(err)
	}
	if cm == nil {
		return false
	}
	ts := parseCAStatusTimestamp(cm.Data["status"])
	if ts.IsZero() {
		for i := range cm.ManagedFields {
			if t := cm.ManagedFields[i].Time; t != nil && t.Time.After(ts) {
				ts = t.Time
			}
		}
	}
	if ts.IsZero() && !cm.CreationTimestamp.IsZero() {
		ts = cm.CreationTimestamp.Time
	}
	if ts.IsZero() {
		return strings.TrimSpace(cm.Data["status"]) != ""
	}
	return now.Sub(ts) <= cloudNodeCAStatusMaxAge
}

func parseCAStatusTimestamp(status string) time.Time {
	const marker = "status at "
	idx := strings.Index(strings.ToLower(status), marker)
	if idx < 0 {
		return time.Time{}
	}
	line := status[idx+len(marker):]
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ":"))
	if mono := strings.Index(line, " m="); mono >= 0 {
		line = strings.TrimSpace(line[:mono])
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05 -0700",
	} {
		if t, err := time.Parse(layout, line); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (c *nodeClaimGuardCheck) emitCloudNodeFinding(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cloudNodeRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	nodeLabel, reason, note, eventReason string,
	regarding corev1.ObjectReference,
) {
	key := nodeLabel + "/" + reason
	cloudNodeRep.Flag(cloudNodeLifecycleIssueGauge, key, []string{nodeLabel, reason})
	summaryRep.Find(fmt.Sprintf("%s (%s)", nodeLabel, reason))

	ns := regarding.Namespace
	if ns == "" {
		ns = "default"
	}
	cdKey := "cloudnode." + reason + "." + nodeLabel
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, cloudNodeEventCooldown, now, k8sevents.WarningEvent{
		Name:              k8sevents.TruncatedEventName("cloudnode."+nodeLabel+"."+reason, key, now),
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            eventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}
