// gpu_fleet_straggler_guard_runtime.go — Wave 19 (#9):
//   - HeavyCadence posture audit for active multi-GPU pods (>=2 nvidia.com/gpu or
//     amd.com/gpu) missing an emptyDir(Memory) /dev/shm mount (default 64MiB
//     causes NCCL SIGBUS / bus error crashes).
//   - PromQL staleness/freeze detection on dcgm-exporter running on Ready GPU
//     nodes, with strictly opt-in single-pod bounce after >=10m stale
//     (NODE_AUTOMATION_DCGM_EXPORTER_HEAL_ENABLED, default false).
//   - Idle VRAM zombie leak detection (DCGM_FI_DEV_FB_USED > 512 MiB with 0
//     non-system GPU pods scheduled on a Ready GPU node), emitting
//     node_automation_gpu_straggler_node{node,reason="vram_zombie_leak"} with
//     strictly opt-in soft PreferNoSchedule taint
//     (NODE_AUTOMATION_GPU_VRAM_ZOMBIE_TAINT_ENABLED, default false).
//     NEVER invokes nvidia-smi --gpu-reset.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	gpuDCGMExporterHealEnv = "NODE_AUTOMATION_DCGM_EXPORTER_HEAL_ENABLED"
	gpuVRAMZombieTaintEnv  = "NODE_AUTOMATION_GPU_VRAM_ZOMBIE_TAINT_ENABLED"

	gpuShmExemptAnno = "passiontech.dev/gpu-shm-exempt"

	gpuStragglerReasonVRAMZombieLeak = "vram_zombie_leak"
	gpuDCGMReasonTargetDown          = "target_down"
	gpuDCGMReasonMetricsStale        = "metrics_stale"

	gpuEventShmDefault64Mi    = "GPUPodDefaultShm64Mi"
	gpuEventDCGMExporterStale = "GPUDCGMExporterStale"

	gpuDCGMExporterUpQuery    = `up{job=~".*dcgm.*"} == 0`
	gpuDCGMExporterStaleQuery = `time() - max by (node, Hostname, instance) (last_over_time(timestamp(DCGM_FI_DEV_GPU_TEMP)[30m:1m])) > 300`

	gpuDCGMStaleMinAgeSec    = 300.0
	gpuDCGMHealMinAge        = 10 * time.Minute
	gpuDCGMHealCooldown      = 30 * time.Minute
	gpuVRAMZombieMinMiB      = 512.0
	gpuVRAMZombieMinAge      = 10 * time.Minute
	gpuVRAMZombieMaxFleetPct = 20
)

var (
	gpuPodShmDefault64MiGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gpu_pod_shm_default_64mi",
		Help: "1 while an active multi-GPU workload (>=2 GPUs) lacks an emptyDir(Memory) /dev/shm mount (default 64MiB NCCL risk).",
	}, []string{"namespace", "workload"})

	gpuDCGMExporterStaleGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gpu_dcgm_exporter_stale",
		Help: "1 while dcgm-exporter on a Ready GPU node is down or has stale DCGM_FI_DEV_GPU_TEMP metrics (>300s).",
	}, []string{"node", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		gpuPodShmDefault64MiGauge,
		gpuDCGMExporterStaleGauge,
	)
}

func gpuNodeAllocatesGPUResource(n *corev1.Node) bool {
	if n == nil {
		return false
	}
	for _, k := range []corev1.ResourceName{gpuResourceNvidia, gpuResourceAMD} {
		if q, ok := n.Status.Allocatable[k]; ok && q.Value() > 0 {
			return true
		}
		if q, ok := n.Status.Capacity[k]; ok && q.Value() > 0 {
			return true
		}
	}
	return false
}

func gpuPodAllocatedCount(p *corev1.Pod) int64 {
	countFor := func(cs []corev1.Container) int64 {
		var total int64
		for i := range cs {
			for _, res := range []corev1.ResourceName{gpuResourceNvidia, gpuResourceAMD} {
				var cCount int64
				if q, ok := cs[i].Resources.Limits[res]; ok && q.Value() > cCount {
					cCount = q.Value()
				}
				if q, ok := cs[i].Resources.Requests[res]; ok && q.Value() > cCount {
					cCount = q.Value()
				}
				total += cCount
			}
		}
		return total
	}
	total := countFor(p.Spec.Containers)
	for i := range p.Spec.InitContainers {
		if kube.IsNativeSidecarContainer(p.Spec.InitContainers[i]) {
			total += countFor(p.Spec.InitContainers[i : i+1])
		}
	}
	return total
}

func gpuPodHasMemoryBackedShm(p *corev1.Pod) bool {
	memEmptyDirs := map[string]bool{}
	for i := range p.Spec.Volumes {
		v := &p.Spec.Volumes[i]
		if v.EmptyDir != nil && v.EmptyDir.Medium == corev1.StorageMediumMemory {
			memEmptyDirs[v.Name] = true
		}
	}
	if len(memEmptyDirs) == 0 {
		return false
	}
	hasMount := func(cs []corev1.Container) bool {
		for i := range cs {
			for _, vm := range cs[i].VolumeMounts {
				mp := strings.TrimRight(vm.MountPath, "/")
				if mp == "/dev/shm" && memEmptyDirs[vm.Name] {
					return true
				}
			}
		}
		return false
	}
	if hasMount(p.Spec.Containers) {
		return true
	}
	for i := range p.Spec.InitContainers {
		if kube.IsNativeSidecarContainer(p.Spec.InitContainers[i]) && hasMount(p.Spec.InitContainers[i:i+1]) {
			return true
		}
	}
	return false
}

func gpuIsSystemNamespace(ns string) bool {
	switch ns {
	case "kube-system", "gpu-operator", "nvidia-gpu-operator", "amd-gpu-operator", "monitoring", "observability":
		return true
	}
	return false
}

// gpuPodIsActiveNonSystemVRAMUser returns true when a pod scheduled to a node
// may legitimately hold GPU VRAM and is not in a system/GPU-operator namespace.
// Counts Running, Pending (including GPU InitContainers), terminating
// (DeletionTimestamp != nil while flushing checkpoints), and K8s DRA
// ResourceClaim pods so idle VRAM zombie detection never false-fires on
// graceful shutdown, init-container setup, or DRA GPU workloads.
func gpuPodIsActiveNonSystemVRAMUser(p *corev1.Pod) bool {
	if p == nil || p.Spec.NodeName == "" {
		return false
	}
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return false
	}
	if gpuIsSystemNamespace(p.Namespace) {
		return false
	}
	if len(p.Spec.ResourceClaims) > 0 {
		return true
	}
	if gpuPodAllocatesGPU(p) {
		return true
	}
	for i := range p.Spec.InitContainers {
		c := &p.Spec.InitContainers[i]
		for _, res := range []corev1.ResourceName{gpuResourceNvidia, gpuResourceAMD} {
			if q, ok := c.Resources.Requests[res]; ok && q.Value() > 0 {
				return true
			}
			if q, ok := c.Resources.Limits[res]; ok && q.Value() > 0 {
				return true
			}
		}
	}
	return false
}

func gpuIsDCGMExporterPod(p *corev1.Pod) bool {
	if p == nil || p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
		return false
	}
	if strings.Contains(strings.ToLower(p.Name), "dcgm-exporter") {
		return true
	}
	for _, k := range []string{"app", "app.kubernetes.io/name", "k8s-app"} {
		if strings.Contains(strings.ToLower(p.Labels[k]), "dcgm-exporter") {
			return true
		}
	}
	for i := range p.Spec.Containers {
		if strings.Contains(strings.ToLower(p.Spec.Containers[i].Name), "dcgm-exporter") {
			return true
		}
	}
	return false
}

// evaluateMultiGPUShmPosture runs on HeavyCadence to flag active multi-GPU
// pods (>=2 GPUs) lacking an emptyDir(Memory) /dev/shm mount.
func (c *gpuFleetStragglerGuardCheck) evaluateMultiGPUShmPosture(
	ctx context.Context,
	d *probefw.Deps,
	now time.Time,
	gpuPods []*corev1.Pod,
	shmRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	due, _ := c.shmCadence.DueIn(ctx, now)
	if !due {
		if len(c.shmEmitted.Last()) > 0 {
			for k, lv := range c.shmEmitted.Last() {
				shmRep.Carry(k, lv)
			}
		}
		return
	}

	var multiGPUPods []*corev1.Pod
	for _, p := range gpuPods {
		if p == nil || p.DeletionTimestamp != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, p, gpuShmExemptAnno)), "true") {
			continue
		}
		if gpuPodAllocatedCount(p) < 2 {
			continue
		}
		if gpuPodHasMemoryBackedShm(p) {
			continue
		}
		multiGPUPods = append(multiGPUPods, p)
	}

	var rsOwners map[string]metav1.OwnerReference
	if len(multiGPUPods) > 0 {
		if rsList, err := d.AllReplicaSets(ctx); err == nil {
			rsOwners = probefw.IndexReplicaSetOwners(rsList)
		}
	}

	slices.SortFunc(multiGPUPods, func(a, b *corev1.Pod) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	seenWorkload := map[string]bool{}
	for _, p := range multiGPUPods {
		workload := gpuResolveBoundedWorkload(p, rsOwners)
		key := p.Namespace + "/" + workload
		if !seenWorkload[key] {
			seenWorkload[key] = true
			shmRep.Flag(gpuPodShmDefault64MiGauge, key, []string{p.Namespace, workload})
		}
		if em != nil && !em.Capped() {
			em.Emit(ctx, "gpushm."+p.Namespace+"."+workload, k8sevents.WarningEvent{
				Namespace: p.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  p.Namespace,
					Name:       p.Name,
					UID:        p.UID,
				},
				Reason: gpuEventShmDefault64Mi,
				Note: fmt.Sprintf("Multi-GPU pod %s/%s (workload=%s, GPUs=%d) mounts no emptyDir(medium=Memory) at /dev/shm; default 64MiB /dev/shm risks NCCL SIGBUS crashes",
					p.Namespace, p.Name, workload, gpuPodAllocatedCount(p)),
			})
		}
	}
	c.shmCadence.Record(now, probefw.Result{Pass: len(multiGPUPods) == 0})
}

// evaluateDCGMExporterStaleness detects down or stale (>300s) dcgm-exporter
// instances on Ready GPU-allocatable nodes, and bounces at most 1 pod/sweep
// after >=10m stale when NODE_AUTOMATION_DCGM_EXPORTER_HEAL_ENABLED=true.
func (c *gpuFleetStragglerGuardCheck) evaluateDCGMExporterStaleness(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	nodeByName map[string]*corev1.Node,
	nodeByIP map[string]string,
	podByIP map[string]*corev1.Pod,
	promConfigured bool,
	upSamples []promq.Sample,
	upErr error,
	staleSamples []promq.Sample,
	staleErr error,
	dcgmRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	if !promConfigured {
		c.dcgmStaleFirstSeen.Prune(func(string) bool { return false })
		return
	}
	if upErr != nil && staleErr != nil {
		dcgmRep.CarryLedgerTo(&c.dcgmStaleEmitted, "dcgm promql error", summaryRep, nil)
		return
	}
	if upErr != nil {
		dcgmRep.CarryLedgerTo(&c.dcgmStaleEmitted, "dcgm up query error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == gpuDCGMReasonTargetDown
		})
	}
	if staleErr != nil {
		dcgmRep.CarryLedgerTo(&c.dcgmStaleEmitted, "dcgm stale query error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == gpuDCGMReasonMetricsStale
		})
	}

	staleByNode := map[string]map[string]string{} // node -> reason -> detail
	addStale := func(nodeName, reason, detail string) {
		n := nodeByName[nodeName]
		if n == nil || n.DeletionTimestamp != nil || !kube.NodeReady(n) || !gpuNodeAllocatesGPUResource(n) {
			return
		}
		if staleByNode[nodeName] == nil {
			staleByNode[nodeName] = map[string]string{}
		}
		staleByNode[nodeName][reason] = detail
	}

	if upErr == nil {
		for _, s := range upSamples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value != 0 {
				continue
			}
			if nodeName := gpuResolveSampleNode(s, nodeByName, nodeByIP, podByIP); nodeName != "" {
				addStale(nodeName, gpuDCGMReasonTargetDown,
					"dcgm-exporter scrape target down (up==0) on Ready GPU node "+nodeName)
			}
		}
	}
	if staleErr == nil {
		for _, s := range staleSamples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= gpuDCGMStaleMinAgeSec {
				continue
			}
			if nodeName := gpuResolveSampleNode(s, nodeByName, nodeByIP, podByIP); nodeName != "" {
				addStale(nodeName, gpuDCGMReasonMetricsStale,
					fmt.Sprintf("dcgm-exporter DCGM_FI_DEV_GPU_TEMP stale for %.0fs (>300s) on Ready GPU node %s", s.Value, nodeName))
			}
		}
	}

	if upErr == nil && staleErr == nil {
		c.dcgmStaleFirstSeen.Prune(func(nodeName string) bool { return len(staleByNode[nodeName]) > 0 })
	}

	staleNodes := make([]string, 0, len(staleByNode))
	for nodeName := range staleByNode {
		staleNodes = append(staleNodes, nodeName)
	}
	slices.Sort(staleNodes)

	var healNodes []string
	for _, nodeName := range staleNodes {
		reasons := make([]string, 0, len(staleByNode[nodeName]))
		for r := range staleByNode[nodeName] {
			reasons = append(reasons, r)
		}
		slices.Sort(reasons)
		for _, r := range reasons {
			detail := staleByNode[nodeName][r]
			key := nodeName + "/" + r
			dcgmRep.Flag(gpuDCGMExporterStaleGauge, key, []string{nodeName, r})
			summaryRep.Find(detail)
			if em != nil && !em.Capped() {
				ref := corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: nodeName}
				if n := nodeByName[nodeName]; n != nil {
					ref.UID = n.UID
				}
				em.Emit(ctx, "dcgmstale."+nodeName+"."+r, k8sevents.WarningEvent{
					Namespace: "default",
					Regarding: ref,
					Reason:    gpuEventDCGMExporterStale,
					Note:      detail,
				})
			}
		}
		if probefw.Persisted(&c.dcgmStaleFirstSeen, nodeName, now, gpuDCGMHealMinAge, log) {
			healNodes = append(healNodes, nodeName)
		}
	}

	if !c.dcgmExporterHealEnabled || len(healNodes) == 0 {
		return
	}

	if frozen, why := heal.ResolvePolicy(ctx, d.Policy).PartitionFrozen(); frozen {
		log.Info("skip dcgm-exporter bounce: partition guard frozen", "reason", why)
		return
	}

	readyGPUNodes := 0
	for _, n := range nodeByName {
		if n != nil && n.DeletionTimestamp == nil && kube.NodeReady(n) && gpuNodeAllocatesGPUResource(n) {
			readyGPUNodes++
		}
	}
	// Correlated scrape-outage veto: if >=2 or >50% of Ready GPU nodes have
	// stale/down dcgm-exporter simultaneously, treat it as a broken
	// ServiceMonitor / scrape-path outage rather than bouncing healthy pods.
	if len(staleNodes) >= 2 || (readyGPUNodes > 0 && len(staleNodes)*2 > readyGPUNodes) {
		log.Info("VETO: dcgm-exporter bounce aborted — correlated scrape outage detected",
			"staleNodes", len(staleNodes), "readyGPUNodes", readyGPUNodes)
		return
	}

	dcgmPodByNode := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != "" && gpuIsDCGMExporterPod(p) {
			if _, exists := dcgmPodByNode[p.Spec.NodeName]; !exists {
				dcgmPodByNode[p.Spec.NodeName] = p
			}
		}
	}

	// Bounce at most 1 wedged dcgm-exporter pod per sweep.
	for _, nodeName := range healNodes {
		pod := dcgmPodByNode[nodeName]
		if pod == nil {
			continue
		}
		outcome := d.DeletePodHealOutcome(ctx, log, probefw.PodHealOpts{
			Check:            CheckNameGPUFleetStragglerGuard,
			TargetKey:        "dcgm-exporter/" + nodeName,
			Pod:              pod,
			Cooldown:         gpuDCGMHealCooldown,
			Now:              now,
			UseTargetBreaker: true,
		})
		if outcome == probefw.DeleteApplied {
			log.Info("HEAL: bounced stale dcgm-exporter pod",
				"node", nodeName, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
		if outcome == probefw.DeleteDryRun {
			return
		}
	}
}

// evaluateIdleVRAMZombieLeaks flags Ready GPU-allocatable nodes reporting
// DCGM_FI_DEV_FB_USED > 512 MiB for >=10m while zero active non-system GPU
// users (including terminating, Pending GPU initContainer, and DRA
// ResourceClaim pods) are scheduled on that node. NEVER invokes
// nvidia-smi --gpu-reset.
func (c *gpuFleetStragglerGuardCheck) evaluateIdleVRAMZombieLeaks(
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	nodeByIP map[string]string,
	podByIP map[string]*corev1.Pod,
	activeGPUUsersByNode map[string]bool,
	fbSamples []promq.Sample,
	fbErr error,
	addStraggler func(node, reason, detail string),
) map[string]bool {
	if fbErr != nil {
		return nil
	}
	maxMiBByNode := map[string]float64{}
	for _, s := range fbSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= gpuVRAMZombieMinMiB {
			continue
		}
		nodeName := gpuResolveSampleNode(s, nodeByName, nodeByIP, podByIP)
		if nodeName == "" {
			continue
		}
		n := nodeByName[nodeName]
		if n == nil || n.DeletionTimestamp != nil || !kube.NodeReady(n) || !gpuNodeAllocatesGPUResource(n) {
			continue
		}
		if activeGPUUsersByNode[nodeName] {
			continue
		}
		if s.Value > maxMiBByNode[nodeName] {
			maxMiBByNode[nodeName] = s.Value
		}
	}

	liveLeaks := make(map[string]bool, len(maxMiBByNode))
	for nodeName := range maxMiBByNode {
		liveLeaks[nodeName] = true
	}
	c.vramZombieFirstSeen.Prune(func(nodeName string) bool { return liveLeaks[nodeName] })

	for nodeName, usedMiB := range maxMiBByNode {
		if !probefw.Persisted(&c.vramZombieFirstSeen, nodeName, now, gpuVRAMZombieMinAge, log) {
			continue
		}
		addStraggler(nodeName, gpuStragglerReasonVRAMZombieLeak,
			fmt.Sprintf("node %s reports %.0f MiB VRAM used (>512 MiB) for >=%s with 0 active non-system GPU pods scheduled (vram_zombie_leak)",
				nodeName, usedMiB, gpuVRAMZombieMinAge))
	}
	return liveLeaks
}

func gpuStragglerShouldTaintNode(reasons map[string]string, taintEnabled, vramZombieTaintEnabled bool) bool {
	for r := range reasons {
		if r == gpuStragglerReasonVRAMZombieLeak {
			if vramZombieTaintEnabled {
				return true
			}
			continue
		}
		if taintEnabled {
			return true
		}
	}
	return false
}
