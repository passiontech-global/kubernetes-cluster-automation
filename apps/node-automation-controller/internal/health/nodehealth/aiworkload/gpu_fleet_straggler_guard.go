// gpu_fleet_straggler_guard.go — health check "gpu-fleet-straggler-guard"
// (W10-15): detects GPU straggler nodes and zombie allocated GPU workloads,
// cleanly no-oping on clusters without GPU nodes or DCGM metrics.
//
// Straggler node detection:
//   - Fresh GPUPCIeDegraded=True NodeCondition (set by node-host-agent), OR
//   - DCGM PromQL DCGM_FI_DEV_CLOCK_THROTTLE_REASONS (hw slowdown / thermal /
//     power cap bits sustained >= 10m) or DCGM_FI_DEV_ROW_REMAP_FAILURE > 0.
//     Emits node_automation_gpu_straggler_node{node,reason} + Warning Event.
//     Default-ON soft taint (NODE_AUTOMATION_GPU_STRAGGLER_TAINT_ENABLED, default
//     true): applies passiontech.dev/gpu-straggler=true:PreferNoSchedule via
//     heal.PatchObject (maintenance mutex, cooldown, fleet budget, target breaker,
//     dry-run) and auto-removes the taint when the node recovers cleanly (calling
//     heal.RecordTargetHealthy).
//
// Zombie GPU workload detection:
//   - Pods allocating nvidia.com/gpu with DCGM_FI_DEV_GPU_UTIL == 0 AND
//     unchanged DCGM_FI_DEV_FB_USED sustained >= 60m -> emits
//     node_automation_gpu_zombie_workload{namespace,workload,node} (bounded
//     workload label, NEVER raw pod name) + Warning Event.
//   - Strictly opt-in + annotation-gated eviction
//     (NODE_AUTOMATION_GPU_ZOMBIE_EVICT_ENABLED=true AND Pod or Namespace
//     carries passiontech.dev/reap-zombie-gpu: "true"): evicts controller-owned
//     pod via DeletePodHeal (never standalone pods, 60m cooldown, dry-run).
//
// SYMBOL HYGIENE: package-private symbols use the gpuStraggler* prefix.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameGPUFleetStragglerGuard is the registry check name for
	// gpu-fleet-straggler-guard.
	CheckNameGPUFleetStragglerGuard = "gpu-fleet-straggler-guard"

	gpuStragglerTaintEnv       = "NODE_AUTOMATION_GPU_STRAGGLER_TAINT_ENABLED"
	gpuStragglerZombieEvictEnv = "NODE_AUTOMATION_GPU_ZOMBIE_EVICT_ENABLED"

	gpuStragglerTaintKey      = "passiontech.dev/gpu-straggler"
	gpuStragglerTaintValue    = "true"
	gpuStragglerReapZombieKey = "passiontech.dev/reap-zombie-gpu"
	gpuResourceNvidia         = corev1.ResourceName("nvidia.com/gpu")
	gpuResourceAMD            = corev1.ResourceName("amd.com/gpu")

	gpuStragglerCondHeartbeatMaxAge = 10 * time.Minute
	gpuStragglerThrottleMinAge      = 10 * time.Minute
	gpuStragglerZombieMinAge        = 60 * time.Minute
	gpuStragglerTaintCooldown       = 30 * time.Minute
	gpuStragglerZombieCooldown      = 60 * time.Minute
	gpuStragglerEventCooldown       = 30 * time.Minute
	gpuStragglerMaxEvents           = 20

	// DCGM_CLOCKS_THROTTLE_REASON bits indicating power cap, HW slowdown, or thermal throttling:
	// SW_POWER_CAP (0x4) | HW_SLOWDOWN (0x8) | SW_THERMAL (0x20) | HW_THERMAL (0x40) | HW_POWER_BRAKE (0x80).
	gpuStragglerThrottleMask uint64 = 0x4 | 0x8 | 0x20 | 0x40 | 0x80

	gpuStragglerReasonPCIeDegraded       = "pcie_degraded"
	gpuStragglerReasonRDMAFabricDegraded = "rdma_fabric_degraded"
	gpuStragglerReasonGPUFabricDegraded  = "gpu_fabric_degraded"
	gpuStragglerReasonClockThrottle      = "clock_throttle"
	gpuStragglerReasonRowRemapFailure    = "row_remap_failure"

	gpuStragglerEventNode   = "GPUStragglerDetected"
	gpuStragglerEventZombie = "GPUZombieWorkloadDetected"

	gpuDCGMClockThrottleQuery = `DCGM_FI_DEV_CLOCK_THROTTLE_REASONS > 0`
	gpuDCGMRowRemapQuery      = `DCGM_FI_DEV_ROW_REMAP_FAILURE > 0`
	gpuDCGMGPUUtilQuery       = `DCGM_FI_DEV_GPU_UTIL`
	gpuDCGMFBUsedQuery        = `DCGM_FI_DEV_FB_USED`
)

var (
	gpuStragglerNodeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gpu_straggler_node",
		Help: "1 while a GPU node exhibits GPUPCIeDegraded, sustained DCGM clock throttling, or row remap failure.",
	}, []string{"node", "reason"})

	gpuZombieWorkloadGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gpu_zombie_workload",
		Help: "1 while a GPU-allocating workload holds 0% GPU utilization with unchanged framebuffer usage for >=60m.",
	}, []string{"namespace", "workload", "node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		gpuStragglerNodeGauge,
		gpuZombieWorkloadGauge,
	)
}

type gpuFleetStragglerGuardCheck struct {
	taintEnabled            bool
	zombieEvictEnabled      bool
	xidRemediateEnabled     bool
	dcgmExporterHealEnabled bool
	vramZombieTaintEnabled  bool

	zombieFirstSeen     state.FirstSeenLedger
	prevFBUsed          map[string]string
	zombieEmitted       state.GaugeLedger[string]
	shmCadence          probefw.HeavyCadence
	shmEmitted          state.GaugeLedger[string]
	dcgmStaleFirstSeen  state.FirstSeenLedger
	dcgmStaleEmitted    state.GaugeLedger[string]
	vramZombieFirstSeen state.FirstSeenLedger
	xidEvictCooldown    state.CooldownSet
	xidPodCooldown      state.CooldownSet
	xidCordonCooldown   state.CooldownSet
	xidRMACooldown      state.CooldownSet
}

// NewGPUFleetStragglerGuardCheck constructs the gpu-fleet-straggler-guard check,
// resolving NODE_AUTOMATION_GPU_STRAGGLER_TAINT_ENABLED (default true),
// NODE_AUTOMATION_GPU_ZOMBIE_EVICT_ENABLED (default false),
// NODE_AUTOMATION_GPU_XID_REMEDIATE_ENABLED (default false),
// NODE_AUTOMATION_DCGM_EXPORTER_HEAL_ENABLED (default false), and
// NODE_AUTOMATION_GPU_VRAM_ZOMBIE_TAINT_ENABLED (default false) once at construction.
func NewGPUFleetStragglerGuardCheck(d *probefw.Deps) probefw.Check {
	c := &gpuFleetStragglerGuardCheck{
		taintEnabled:            envx.Gate(gpuStragglerTaintEnv, true),
		zombieEvictEnabled:      envx.Gate(gpuStragglerZombieEvictEnv, false),
		xidRemediateEnabled:     envx.Gate(gpuXidRemediateEnv, false),
		dcgmExporterHealEnabled: envx.Gate(gpuDCGMExporterHealEnv, false),
		vramZombieTaintEnabled:  envx.Gate(gpuVRAMZombieTaintEnv, false),
		shmCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameGPUFleetStragglerGuard + "/shm",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameGPUFleetStragglerGuard,
		Gauge:         gpuStragglerNodeGauge,
		WhyPrefix:     "gpu fleet straggler issues: ",
		EventCooldown: gpuStragglerEventCooldown,
		EventMaxSweep: gpuStragglerMaxEvents,
		Run:           c.run,
	})
}

func (c *gpuFleetStragglerGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameGPUFleetStragglerGuard)
	d := sc.Deps
	log := sc.Log
	now := sc.Now

	var zombieRep, shmRep, dcgmRep probefw.SweepReport

	nodes, err := d.AllNodes(ctx)
	if err != nil {
		sc.CarryLedger("node list error")
		zombieRep.CarryLedgerTo(&c.zombieEmitted, "node list error", &sc.Report, nil)
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		shmRep.CarryLedgerTo(&c.shmEmitted, "node list error", &sc.Report, nil)
		shmRep.Close(&c.shmEmitted, gpuPodShmDefault64MiGauge.DeleteLabelValues)
		dcgmRep.CarryLedgerTo(&c.dcgmStaleEmitted, "node list error", &sc.Report, nil)
		dcgmRep.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
		sc.Report.InfraErr(fmt.Errorf("list nodes: %w", err))
		return sc.Report.Result(sc.Check.Emitted(), gpuStragglerNodeGauge.DeleteLabelValues,
			"gpu fleet straggler issues: ", ", ")
	}
	pods, err := d.AllPods(ctx)
	if err != nil {
		sc.CarryLedger("pod list error")
		zombieRep.CarryLedgerTo(&c.zombieEmitted, "pod list error", &sc.Report, nil)
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		shmRep.CarryLedgerTo(&c.shmEmitted, "pod list error", &sc.Report, nil)
		shmRep.Close(&c.shmEmitted, gpuPodShmDefault64MiGauge.DeleteLabelValues)
		dcgmRep.CarryLedgerTo(&c.dcgmStaleEmitted, "pod list error", &sc.Report, nil)
		dcgmRep.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
		sc.Report.InfraErr(fmt.Errorf("list pods: %w", err))
		return sc.Report.Result(sc.Check.Emitted(), gpuStragglerNodeGauge.DeleteLabelValues,
			"gpu fleet straggler issues: ", ", ")
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	nodeByIP := make(map[string]string, len(nodes))
	hasGPUNodes := false
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		for _, addr := range n.Status.Addresses {
			if addr.Address != "" {
				nodeByIP[addr.Address] = n.Name
			}
		}
		if gpuStragglerIsGPUNode(n) || kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			hasGPUNodes = true
		}
	}

	var gpuPods []*corev1.Pod
	gpuPodsByNode := map[string][]*corev1.Pod{}
	activeGPUUsersByNode := map[string]bool{}
	podByIP := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.Status.PodIP != "" {
			podByIP[p.Status.PodIP] = p
		}
		if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning && gpuPodAllocatesGPU(p) {
			gpuPods = append(gpuPods, p)
			if p.Spec.NodeName != "" {
				gpuPodsByNode[p.Spec.NodeName] = append(gpuPodsByNode[p.Spec.NodeName], p)
			}
		}
		if gpuPodIsActiveNonSystemVRAMUser(p) {
			activeGPUUsersByNode[p.Spec.NodeName] = true
		}
	}

	hasGPUFleet := hasGPUNodes || len(gpuPods) > 0
	if !hasGPUFleet {
		// Clean no-op on clusters without GPU nodes or GPU pods (0 PromQL queries).
		c.zombieFirstSeen.Prune(func(string) bool { return false })
		c.dcgmStaleFirstSeen.Prune(func(string) bool { return false })
		c.vramZombieFirstSeen.Prune(func(string) bool { return false })
		c.prevFBUsed = nil
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		shmRep.Close(&c.shmEmitted, gpuPodShmDefault64MiGauge.DeleteLabelValues)
		dcgmRep.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
		return sc.Finish()
	}

	// Query DCGM PromQL signals concurrently when Prometheus is configured.
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "throttle", Query: gpuDCGMClockThrottleQuery, Optional: true},
			{Name: "remap", Query: gpuDCGMRowRemapQuery, Optional: true},
			{Name: "util", Query: gpuDCGMGPUUtilQuery, Optional: true},
			{Name: "fb", Query: gpuDCGMFBUsedQuery, Optional: true},
			{Name: "dcgm_up", Query: gpuDCGMExporterUpQuery, Optional: true},
			{Name: "dcgm_stale", Query: gpuDCGMExporterStaleQuery, Optional: true},
		},
	})
	promConfigured := !sw.Unconfigured
	var (
		throttleSamples, remapSamples, utilSamples, fbSamples, dcgmUpSamples, dcgmStaleSamples []promq.Sample
		throttleErr, remapErr, utilErr, fbErr, dcgmUpErr, dcgmStaleErr                         error
	)
	if sw.Skipped() {
		throttleErr, remapErr, utilErr, fbErr, dcgmUpErr, dcgmStaleErr = sw.Err, sw.Err, sw.Err, sw.Err, sw.Err, sw.Err
	} else {
		throttleSamples, throttleErr = sw.At(0).Samples, sw.At(0).Err
		remapSamples, remapErr = sw.At(1).Samples, sw.At(1).Err
		utilSamples, utilErr = sw.At(2).Samples, sw.At(2).Err
		fbSamples, fbErr = sw.At(3).Samples, sw.At(3).Err
		dcgmUpSamples, dcgmUpErr = sw.At(4).Samples, sw.At(4).Err
		dcgmStaleSamples, dcgmStaleErr = sw.At(5).Samples, sw.At(5).Err
	}

	stragglerReasons := map[string]map[string]string{} // node -> reason -> detail
	addStraggler := func(node, reason, detail string) {
		if stragglerReasons[node] == nil {
			stragglerReasons[node] = map[string]string{}
		}
		stragglerReasons[node][reason] = detail
	}

	// 1) NodeConditions GPUPCIeDegraded / RDMAFabricDegraded / GPUFabricDegraded = True (fresh heartbeat).
	condSpecs := []struct {
		condType string
		reason   string
	}{
		{nodecond.GPUPCIeDegraded, gpuStragglerReasonPCIeDegraded},
		{nodecond.RDMAFabricDegraded, gpuStragglerReasonRDMAFabricDegraded},
		{nodecond.GPUFabricDegraded, gpuStragglerReasonGPUFabricDegraded},
	}
	for i := range nodes {
		n := &nodes[i]
		if !gpuStragglerIsGPUNode(n) {
			continue
		}
		for _, spec := range condSpecs {
			cond := kube.NodeCondition(n, corev1.NodeConditionType(spec.condType))
			if cond == nil || cond.Status != corev1.ConditionTrue {
				continue
			}
			if !kube.CondHeartbeatLive(cond, gpuStragglerCondHeartbeatMaxAge, now) {
				continue
			}
			detail := fmt.Sprintf("node %s %s=True (%s)", n.Name, spec.condType, cmp.Or(cond.Reason, cond.Message, "degraded"))
			addStraggler(n.Name, spec.reason, detail)
		}
	}

	// 2) DCGM PromQL straggler signals.
	dcgmStragglerQueryFailed := false
	liveThrottle := map[string]bool{}
	if throttleErr != nil {
		if hasGPUFleet && promConfigured {
			dcgmStragglerQueryFailed = true
			sc.Report.InfraErr(fmt.Errorf("promql %s: %w", gpuStragglerReasonClockThrottle, throttleErr))
			sc.CarryLedgerWhere("promql error", func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == gpuStragglerReasonClockThrottle
			})
		}
	} else {
		throttledNodes := map[string]uint64{}
		for _, s := range throttleSamples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			mask := uint64(s.Value)
			if mask&gpuStragglerThrottleMask == 0 {
				continue
			}
			nodeName := gpuResolveSampleNode(s, nodeByName, nodeByIP, podByIP)
			if nodeName != "" {
				throttledNodes[nodeName] |= mask & gpuStragglerThrottleMask
			}
		}
		for nodeName, mask := range throttledNodes {
			liveThrottle[nodeName] = true
			if probefw.Persisted(sc.Check.FirstSeen(), nodeName, now, gpuStragglerThrottleMinAge, log) {
				addStraggler(nodeName, gpuStragglerReasonClockThrottle,
					fmt.Sprintf("node %s DCGM clock throttle mask=0x%x sustained >=%s", nodeName, mask, gpuStragglerThrottleMinAge))
			}
		}
	}
	if throttleErr == nil {
		sc.Check.FirstSeen().Prune(func(k string) bool { return liveThrottle[k] })
	}

	if remapErr != nil {
		if hasGPUFleet && promConfigured {
			dcgmStragglerQueryFailed = true
			sc.Report.InfraErr(fmt.Errorf("promql %s: %w", gpuStragglerReasonRowRemapFailure, remapErr))
			sc.CarryLedgerWhere("promql error", func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == gpuStragglerReasonRowRemapFailure
			})
		}
	} else {
		for _, s := range remapSamples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			nodeName := gpuResolveSampleNode(s, nodeByName, nodeByIP, podByIP)
			if nodeName != "" {
				addStraggler(nodeName, gpuStragglerReasonRowRemapFailure,
					fmt.Sprintf("node %s DCGM row remap failure (count=%.0f)", nodeName, s.Value))
			}
		}
	}

	// 2b) Idle VRAM zombie leak detection (>512 MiB used with 0 active non-system GPU users, sustained >=10m).
	var liveVRAMZombie map[string]bool
	if fbErr != nil {
		if hasGPUFleet && promConfigured {
			dcgmStragglerQueryFailed = true
			sc.CarryLedgerWhere("promql error", func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == gpuStragglerReasonVRAMZombieLeak
			})
		}
	} else {
		liveVRAMZombie = c.evaluateIdleVRAMZombieLeaks(log, now, nodeByName, nodeByIP, podByIP, activeGPUUsersByNode, fbSamples, fbErr, addStraggler)
	}

	// Emit straggler gauges & Warning Events deterministically.
	stragglerNodeNames := make([]string, 0, len(stragglerReasons))
	for n := range stragglerReasons {
		stragglerNodeNames = append(stragglerNodeNames, n)
	}
	slices.Sort(stragglerNodeNames)
	for _, nodeName := range stragglerNodeNames {
		reasons := make([]string, 0, len(stragglerReasons[nodeName]))
		for r := range stragglerReasons[nodeName] {
			reasons = append(reasons, r)
		}
		slices.Sort(reasons)
		for _, r := range reasons {
			detail := stragglerReasons[nodeName][r]
			tupleKey := nodeName + "/" + r
			sc.Emit(tupleKey, []string{nodeName, r}, detail)
			if sc.Events != nil && !sc.Events.Capped() {
				emitNodeStragglerWarning(ctx, sc.Events, nodeByName[nodeName], nodeName, r, detail)
			}
		}
	}

	// Reconcile soft taint PreferNoSchedule and auto-untaint on clean recovery.
	if c.taintEnabled || c.vramZombieTaintEnabled {
		reconcileStragglerTaints(ctx, d, log, now, nodes, nodeByName, stragglerReasons, liveThrottle, liveVRAMZombie, dcgmStragglerQueryFailed, c.taintEnabled, c.vramZombieTaintEnabled)
	}

	// 3) Zombie Allocated GPU workload detection & strictly opt-in eviction.
	c.evaluateZombieGPUWorkloads(
		ctx, d, log, now, gpuPods, gpuPodsByNode, promConfigured,
		utilSamples, utilErr, fbSamples, fbErr,
		&zombieRep, &sc.Report, sc.Events,
	)

	// 4) Fatal Xid (GPUHardwareError) fast-evict + Xid 63 (GPURowRemapPending) cordon/reboot/RMA escalation.
	c.reconcileGPUXidRemediations(ctx, d, log, now, nodes, gpuPodsByNode, &sc.Report, sc.Events)

	// 5) Wave 19 (#9): HeavyCadence multi-GPU /dev/shm posture audit & dcgm-exporter staleness guard.
	c.evaluateMultiGPUShmPosture(ctx, d, now, gpuPods, &shmRep, &sc.Report, sc.Events)
	c.evaluateDCGMExporterStaleness(
		ctx, d, log, now, pods, nodeByName, nodeByIP, podByIP, promConfigured,
		dcgmUpSamples, dcgmUpErr, dcgmStaleSamples, dcgmStaleErr,
		&dcgmRep, &sc.Report, sc.Events,
	)

	zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
	shmRep.Close(&c.shmEmitted, gpuPodShmDefault64MiGauge.DeleteLabelValues)
	dcgmRep.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
	return sc.Report.Result(sc.Check.Emitted(), gpuStragglerNodeGauge.DeleteLabelValues,
		"gpu fleet straggler issues: ", ", ")
}

func gpuStragglerIsGPUNode(n *corev1.Node) bool {
	hasFabricRes := func(rl corev1.ResourceList) bool {
		for _, k := range []corev1.ResourceName{gpuResourceNvidia, gpuResourceAMD} {
			if q, ok := rl[k]; ok && q.Value() > 0 {
				return true
			}
		}
		for k, q := range rl {
			ks := string(k)
			if (strings.HasPrefix(ks, "rdma/") || strings.HasPrefix(ks, "mellanox.com/")) && q.Value() > 0 {
				return true
			}
		}
		return false
	}
	if hasFabricRes(n.Status.Capacity) || hasFabricRes(n.Status.Allocatable) {
		return true
	}
	for _, ct := range []string{
		nodecond.GPUPCIeDegraded,
		nodecond.RDMAFabricDegraded,
		nodecond.GPUFabricDegraded,
		nodecond.GPURowRemapPending,
		nodecond.GPUHardwareError,
	} {
		if cond := kube.NodeCondition(n, corev1.NodeConditionType(ct)); cond != nil && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func gpuPodAllocatesGPU(p *corev1.Pod) bool {
	checkContainers := func(cs []corev1.Container) bool {
		for i := range cs {
			for _, res := range []corev1.ResourceName{gpuResourceNvidia, gpuResourceAMD} {
				if q, ok := cs[i].Resources.Requests[res]; ok && q.Value() > 0 {
					return true
				}
				if q, ok := cs[i].Resources.Limits[res]; ok && q.Value() > 0 {
					return true
				}
			}
		}
		return false
	}
	if checkContainers(p.Spec.Containers) {
		return true
	}
	for i := range p.Spec.InitContainers {
		if kube.IsNativeSidecarContainer(p.Spec.InitContainers[i]) {
			if checkContainers(p.Spec.InitContainers[i : i+1]) {
				return true
			}
		}
	}
	return false
}

func gpuResolveSampleNode(s promq.Sample, nodeByName map[string]*corev1.Node, nodeByIP map[string]string, podByIP map[string]*corev1.Pod) string {
	if n := s.Label("node", "kubernetes_node", "Hostname", "hostname"); n != "" {
		if nodeByName[n] != nil {
			return n
		}
		return ""
	}
	if inst := s.Metric["instance"]; inst != "" {
		host := inst
		if h, _, err := net.SplitHostPort(inst); err == nil && h != "" {
			host = h
		}
		if nodeByName[host] != nil {
			return host
		}
		if n := nodeByIP[host]; n != "" && nodeByName[n] != nil {
			return n
		}
		if p := podByIP[host]; p != nil && p.Spec.NodeName != "" && nodeByName[p.Spec.NodeName] != nil {
			return p.Spec.NodeName
		}
	}
	return ""
}
