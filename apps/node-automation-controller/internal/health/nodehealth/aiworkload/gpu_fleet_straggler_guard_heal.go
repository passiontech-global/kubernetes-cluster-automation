// gpu_fleet_straggler_guard_heal.go — straggler node taint/untaint reconciliation, zombie GPU workload eval/evict, and events.
// Split from gpu_fleet_straggler_guard.go.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func reconcileStragglerTaints(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	nodeByName map[string]*corev1.Node,
	stragglerReasons map[string]map[string]string,
	liveThrottle map[string]bool,
	liveVRAMZombie map[string]bool,
	dcgmQueryFailed bool,
	taintEnabled bool,
	vramZombieTaintEnabled bool,
) {
	vramTaintAllowed := vramZombieTaintEnabled
	if vramTaintAllowed {
		readyGPUNodes := 0
		vramAffected := 0
		for i := range nodes {
			n := &nodes[i]
			if n.DeletionTimestamp != nil || kube.IsControlPlane(n) || !kube.NodeReady(n) || !gpuNodeAllocatesGPUResource(n) {
				continue
			}
			readyGPUNodes++
			hasVRAMLeak := stragglerReasons[n.Name][gpuStragglerReasonVRAMZombieLeak] != ""
			if hasVRAMLeak || kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
				vramAffected++
			}
		}
		if readyGPUNodes == 0 || vramAffected*100 > readyGPUNodes*gpuVRAMZombieMaxFleetPct {
			if vramAffected > 0 {
				log.Info("VETO: gpu vram_zombie_leak taint aborted — exceeds 20% GPU fleet cap",
					"affectedGPUNodes", vramAffected, "readyGPUNodes", readyGPUNodes)
			}
			vramTaintAllowed = false
		}
	}

	// Taint straggler nodes (vetoed when PartitionGuard is frozen).
	names := make([]string, 0, len(stragglerReasons))
	for n, reasons := range stragglerReasons {
		if gpuStragglerShouldTaintNode(reasons, taintEnabled, vramTaintAllowed) {
			names = append(names, n)
		}
	}
	slices.Sort(names)

	nodesDirty := false
	if frozen, why := heal.ResolvePolicy(ctx, d.Policy).PartitionFrozen(); frozen && len(names) > 0 {
		log.Info("skip gpu straggler taint: partition guard frozen", "reason", why)
		names = nil
	}
	for _, nodeName := range names {
		n := nodeByName[nodeName]
		if n == nil || n.DeletionTimestamp != nil || kube.IsControlPlane(n) {
			continue
		}
		if kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			continue
		}
		healKey := CheckNameGPUFleetStragglerGuard + "/taint/" + nodeName
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Action: "taint-gpu-straggler", Heals: &d.Heals, Key: healKey, Cooldown: gpuStragglerTaintCooldown, Now: now})
		if unverifiable {
			d.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}
		if allowed, reason := d.TryAcquireTarget(ctx, CheckNameGPUFleetStragglerGuard, nodeName, now); !allowed {
			d.RefundGrantForAction(ctx, "taint-gpu-straggler", now)
			log.Info("DEFER: gpu straggler taint target circuit open", "node", nodeName, "reason", reason)
			continue
		}

		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            d.CS,
			Obj:           n,
			Action:        "taint-gpu-straggler",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameGPUFleetStragglerGuard,
			TargetKey:     nodeName,
			Policy:        d.Policy,
		}, func(pctx context.Context) error {
			return kube.TaintNode(pctx, d.CS, n.Name, gpuStragglerTaintKey, gpuStragglerTaintValue, corev1.TaintEffectPreferNoSchedule)
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: gpu straggler taint forbidden (403)", "node", nodeName, "error", err)
				continue
			}
			d.IncError(ctx)
			log.Error(err, "gpu straggler taint failed", "node", nodeName)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		d.Heals.Stamp(healKey, now)
		log.Info("TAINT: GPU straggler node tainted PreferNoSchedule", "node", nodeName)
	}
	if nodesDirty {
		d.InvalidateNodes(ctx)
		nodesDirty = false
	}

	// Auto-remove taint when a previously tainted node recovers cleanly.
	if dcgmQueryFailed {
		return
	}
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || kube.IsControlPlane(n) {
			continue
		}
		if gpuStragglerShouldTaintNode(stragglerReasons[n.Name], taintEnabled, vramZombieTaintEnabled) {
			continue
		}
		// Do not untaint while a throttle or VRAM zombie first-seen window is actively warming up.
		if liveThrottle[n.Name] || (vramZombieTaintEnabled && liveVRAMZombie[n.Name]) {
			continue
		}
		if !kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			d.RecordTargetHealthy(ctx, CheckNameGPUFleetStragglerGuard, n.Name)
			continue
		}
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Key: CheckNameGPUFleetStragglerGuard + "/untaint/" + n.Name, Now: now})
		if unverifiable {
			d.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}

		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     d.CS,
			Obj:    n,
			Action: "untaint-gpu-straggler",
			Now:    now,
			Policy: d.Policy,
		}, func(pctx context.Context) error {
			return kube.UntaintNode(pctx, d.CS, n.Name, gpuStragglerTaintKey)
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: gpu straggler untaint forbidden (403)", "node", n.Name, "error", err)
				continue
			}
			d.IncError(ctx)
			log.Error(err, "gpu straggler untaint failed", "node", n.Name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		d.RecordTargetHealthy(ctx, CheckNameGPUFleetStragglerGuard, n.Name)
		log.Info("UNTAINT: GPU straggler node recovered cleanly — removed PreferNoSchedule taint", "node", n.Name)
	}
	if nodesDirty {
		d.InvalidateNodes(ctx)
	}
}

func (c *gpuFleetStragglerGuardCheck) evaluateZombieGPUWorkloads(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	gpuPods []*corev1.Pod,
	gpuPodsByNode map[string][]*corev1.Pod,
	promConfigured bool,
	utilSamples []promq.Sample,
	utilErr error,
	fbSamples []promq.Sample,
	fbErr error,
	zombieRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	if len(gpuPods) == 0 {
		c.zombieFirstSeen.Prune(func(string) bool { return false })
		c.prevFBUsed = nil
		return
	}
	if utilErr != nil || fbErr != nil {
		if promConfigured {
			if utilErr != nil {
				summaryRep.InfraErr(fmt.Errorf("promql %s: %w", gpuDCGMGPUUtilQuery, utilErr))
			} else {
				summaryRep.InfraErr(fmt.Errorf("promql %s: %w", gpuDCGMFBUsedQuery, fbErr))
			}
			zombieRep.CarryLedgerTo(&c.zombieEmitted, "dcgm promql error", summaryRep, nil)
		}
		return
	}

	utilByPod := gpuCollectPodMetrics(utilSamples, gpuPodsByNode)
	fbByPod := gpuCollectPodMetrics(fbSamples, gpuPodsByNode)

	if c.prevFBUsed == nil {
		c.prevFBUsed = map[string]string{}
	}

	unchangedZero := map[string]bool{}
	nextFB := map[string]string{}
	for _, pod := range gpuPods {
		podKey := pod.Namespace + "/" + pod.Name
		utils := utilByPod[podKey]
		fbs := fbByPod[podKey]
		if len(utils) == 0 || len(fbs) == 0 {
			continue
		}
		allZero := true
		for _, u := range utils {
			if u > 0 {
				allZero = false
				break
			}
		}
		if !allZero {
			continue
		}
		fbSig := gpuFormatMetricSig(fbs)
		nextFB[podKey] = fbSig
		if prev, ok := c.prevFBUsed[podKey]; ok && prev == fbSig {
			unchangedZero[podKey] = true
		} else {
			// Either first observation or FB usage changed: record baseline and
			// restart the 60m zombie clock starting at now.
			unchangedZero[podKey] = false
		}
	}
	c.prevFBUsed = nextFB

	// Prune any pod whose GPU util > 0 or whose FB memory changed, then observe
	// all idle-GPU pods (both newly-baselined and unchanged) so FirstSeen tracks
	// from baseline sweep onward.
	c.zombieFirstSeen.Prune(func(k string) bool { return unchangedZero[k] })

	var rsOwners map[string]metav1.OwnerReference
	nsOptIn := map[string]bool{}
	if len(nextFB) > 0 {
		if rsList, rerr := d.AllReplicaSets(ctx); rerr == nil {
			rsOwners = probefw.IndexReplicaSetOwners(rsList)
		}
		if c.zombieEvictEnabled {
			if nsList, nerr := d.AllNamespaces(ctx); nerr == nil {
				for i := range nsList {
					if strings.EqualFold(strings.TrimSpace(nsList[i].Annotations[gpuStragglerReapZombieKey]), "true") {
						nsOptIn[nsList[i].Name] = true
					}
				}
			}
		}
	}

	slices.SortFunc(gpuPods, func(a, b *corev1.Pod) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	var evictCandidates []*corev1.Pod
	for _, pod := range gpuPods {
		podKey := pod.Namespace + "/" + pod.Name
		if _, tracked := nextFB[podKey]; !tracked {
			continue
		}
		if !probefw.Persisted(&c.zombieFirstSeen, podKey, now, gpuStragglerZombieMinAge, log) {
			continue
		}

		workload := gpuResolveBoundedWorkload(pod, rsOwners)
		nodeName := cmp.Or(pod.Spec.NodeName, "unknown")
		tupleKey := pod.Namespace + "/" + workload + "/" + nodeName
		zombieRep.Flag(gpuZombieWorkloadGauge, tupleKey, []string{pod.Namespace, workload, nodeName})
		summaryRep.Find(fmt.Sprintf("zombie GPU workload %s/%s on %s (>=%s util=0)",
			pod.Namespace, workload, nodeName, gpuStragglerZombieMinAge))

		if em != nil && !em.Capped() {
			cdKey := "gpuzombie." + pod.Namespace + "." + pod.Name
			note := fmt.Sprintf("Pod %s/%s (workload=%s) on node %s held GPU with 0%% utilization and unchanged FB memory for >=%s",
				pod.Namespace, pod.Name, workload, nodeName, gpuStragglerZombieMinAge)
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: gpuStragglerEventZombie,
				Note:   note,
			})
		}

		if c.zombieEvictEnabled && gpuZombieReapOptIn(ctx, pod, nsOptIn) {
			evictCandidates = append(evictCandidates, pod)
		}
	}

	// Evict at most 1 controller-owned opt-in zombie GPU pod per sweep.
	for _, pod := range evictCandidates {
		if metav1.GetControllerOf(pod) == nil {
			log.Info("skip zombie GPU evict: standalone pod never evicted",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameGPUFleetStragglerGuard, targetKey)
		if d.Heals.CooledDown(selfHealKey, gpuStragglerZombieCooldown, now) {
			continue
		}
		outcome := d.DeletePodHealOutcome(ctx, log, probefw.PodHealOpts{
			Check:            CheckNameGPUFleetStragglerGuard,
			TargetKey:        targetKey,
			Pod:              pod,
			Cooldown:         gpuStragglerZombieCooldown,
			Now:              now,
			UseTargetBreaker: true,
		})
		if outcome == probefw.DeleteApplied || outcome == probefw.DeleteDryRun {
			return
		}
	}
}

func gpuZombieReapOptIn(ctx context.Context, pod *corev1.Pod, nsOptIn map[string]bool) bool {
	if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, gpuStragglerReapZombieKey)), "true") {
		return true
	}
	return nsOptIn[pod.Namespace]
}

func gpuCollectPodMetrics(samples []promq.Sample, gpuPodsByNode map[string][]*corev1.Pod) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		var podKey string
		podName := s.Label("exported_pod", "pod")
		ns := s.Label("exported_namespace", "namespace")
		if podName != "" && ns != "" {
			podKey = ns + "/" + podName
		} else if nodeName := s.Label("node", "kubernetes_node", "Hostname", "hostname"); nodeName != "" {
			if nodePods := gpuPodsByNode[nodeName]; len(nodePods) == 1 {
				podKey = nodePods[0].Namespace + "/" + nodePods[0].Name
			}
		}
		if podKey == "" {
			continue
		}
		gpuID := cmp.Or(s.Label("UUID", "gpu", "minor_number"), "0")
		if out[podKey] == nil {
			out[podKey] = map[string]float64{}
		}
		out[podKey][gpuID] = s.Value
	}
	return out
}

func gpuFormatMetricSig(vals map[string]float64) string {
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.FormatFloat(vals[k], 'f', -1, 64))
	}
	return b.String()
}

func gpuResolveBoundedWorkload(pod *corev1.Pod, rsOwners map[string]metav1.OwnerReference) string {
	if _, ownerName := probefw.ResolvePodWorkloadOwner(pod, rsOwners); ownerName != "" {
		return ownerName
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		if v := pod.Labels[k]; v != "" {
			return v
		}
	}
	if gen := strings.TrimRight(pod.GenerateName, "-"); gen != "" {
		return gen
	}
	return "_standalone"
}

func emitNodeStragglerWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	node *corev1.Node,
	nodeName, reason, detail string,
) bool {
	cdKey := "gpustraggler.node." + nodeName + "." + reason
	ref := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       nodeName,
	}
	if node != nil {
		ref.UID = node.UID
	}
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: "default",
		Regarding: ref,
		Reason:    gpuStragglerEventNode,
		Note:      detail,
	})
}
