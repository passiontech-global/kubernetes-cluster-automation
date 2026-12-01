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
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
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

	gpuStragglerReasonPCIeDegraded    = "pcie_degraded"
	gpuStragglerReasonClockThrottle   = "clock_throttle"
	gpuStragglerReasonRowRemapFailure = "row_remap_failure"

	gpuStragglerEventNode   = "GPUStragglerDetected"
	gpuStragglerEventZombie = "GPUZombieWorkloadDetected"

	gpuDCGMClockThrottleQuery = `DCGM_FI_DEV_CLOCK_THROTTLE_REASONS`
	gpuDCGMRowRemapQuery      = `DCGM_FI_DEV_ROW_REMAP_FAILURE`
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
	*probefw.Deps

	taintEnabled       bool
	zombieEvictEnabled bool

	throttleFirstSeen state.FirstSeenLedger
	zombieFirstSeen   state.FirstSeenLedger
	prevFBUsed        map[string]string
	stragglerEmitted  state.GaugeLedger[string]
	zombieEmitted     state.GaugeLedger[string]
	eventCooldown     state.CooldownSet
}

// NewGPUFleetStragglerGuardCheck constructs the gpu-fleet-straggler-guard check,
// resolving NODE_AUTOMATION_GPU_STRAGGLER_TAINT_ENABLED (default true) and
// NODE_AUTOMATION_GPU_ZOMBIE_EVICT_ENABLED (default false) once at construction.
func NewGPUFleetStragglerGuardCheck(d *probefw.Deps) probefw.Check {
	return &gpuFleetStragglerGuardCheck{
		Deps:               d,
		taintEnabled:       envx.Gate(gpuStragglerTaintEnv, true),
		zombieEvictEnabled: envx.Gate(gpuStragglerZombieEvictEnv, false),
	}
}

func (c *gpuFleetStragglerGuardCheck) Run(ctx context.Context) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameGPUFleetStragglerGuard)
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, gpuStragglerEventCooldown)

	var stragglerRep, zombieRep, summaryRep probefw.SweepReport

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		stragglerRep.CarryLedgerTo(&c.stragglerEmitted, "node list error", &summaryRep, nil)
		zombieRep.CarryLedgerTo(&c.zombieEmitted, "node list error", &summaryRep, nil)
		stragglerRep.Close(&c.stragglerEmitted, gpuStragglerNodeGauge.DeleteLabelValues)
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		summaryRep.InfraErr(fmt.Errorf("list nodes: %w", err))
		return summaryRep.Verdict("gpu fleet straggler issues: ", ", ")
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		stragglerRep.CarryLedgerTo(&c.stragglerEmitted, "pod list error", &summaryRep, nil)
		zombieRep.CarryLedgerTo(&c.zombieEmitted, "pod list error", &summaryRep, nil)
		stragglerRep.Close(&c.stragglerEmitted, gpuStragglerNodeGauge.DeleteLabelValues)
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		summaryRep.InfraErr(fmt.Errorf("list pods: %w", err))
		return summaryRep.Verdict("gpu fleet straggler issues: ", ", ")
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
	}

	hasGPUFleet := hasGPUNodes || len(gpuPods) > 0

	// Query DCGM PromQL signals concurrently when Prometheus is configured.
	var (
		throttleSamples, remapSamples, utilSamples, fbSamples []promq.Sample
		throttleErr, remapErr, utilErr, fbErr                 error
	)
	promConfigured := true
	if _, epErr := c.PromEndpointCtx(ctx); epErr != nil {
		promConfigured = false
		throttleErr, remapErr, utilErr, fbErr = epErr, epErr, epErr, epErr
	} else {
		var eg errgroup.Group
		eg.SetLimit(4)
		eg.Go(func() error {
			throttleSamples, throttleErr = c.PromQuery(ctx, gpuDCGMClockThrottleQuery)
			return nil
		})
		eg.Go(func() error {
			remapSamples, remapErr = c.PromQuery(ctx, gpuDCGMRowRemapQuery)
			return nil
		})
		eg.Go(func() error {
			utilSamples, utilErr = c.PromQuery(ctx, gpuDCGMGPUUtilQuery)
			return nil
		})
		eg.Go(func() error {
			fbSamples, fbErr = c.PromQuery(ctx, gpuDCGMFBUsedQuery)
			return nil
		})
		_ = eg.Wait()
	}

	hasDCGMData := len(throttleSamples) > 0 || len(remapSamples) > 0 || len(utilSamples) > 0 || len(fbSamples) > 0
	if !hasGPUFleet && !hasDCGMData {
		// Clean no-op on clusters without GPU nodes or DCGM metrics.
		c.throttleFirstSeen.Prune(func(string) bool { return false })
		c.zombieFirstSeen.Prune(func(string) bool { return false })
		c.prevFBUsed = nil
		stragglerRep.Close(&c.stragglerEmitted, gpuStragglerNodeGauge.DeleteLabelValues)
		zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
		return probefw.Result{Pass: true}
	}

	eventsEmitted := 0
	stragglerReasons := map[string]map[string]string{} // node -> reason -> detail
	addStraggler := func(node, reason, detail string) {
		if stragglerReasons[node] == nil {
			stragglerReasons[node] = map[string]string{}
		}
		stragglerReasons[node][reason] = detail
	}

	// 1) NodeCondition GPUPCIeDegraded=True (fresh heartbeat).
	for i := range nodes {
		n := &nodes[i]
		cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.GPUPCIeDegraded))
		if cond == nil || cond.Status != corev1.ConditionTrue {
			continue
		}
		if !kube.CondHeartbeatLive(cond, gpuStragglerCondHeartbeatMaxAge, now) {
			continue
		}
		detail := fmt.Sprintf("node %s %s=True (%s)", n.Name, nodecond.GPUPCIeDegraded, cmp.Or(cond.Reason, cond.Message, "degraded"))
		addStraggler(n.Name, gpuStragglerReasonPCIeDegraded, detail)
	}

	// 2) DCGM PromQL straggler signals.
	dcgmStragglerQueryFailed := false
	liveThrottle := map[string]bool{}
	if throttleErr != nil {
		if hasGPUFleet && promConfigured {
			dcgmStragglerQueryFailed = true
			summaryRep.InfraErr(fmt.Errorf("promql %s: %w", gpuStragglerReasonClockThrottle, throttleErr))
			stragglerRep.CarryLedgerTo(&c.stragglerEmitted, "promql error", &summaryRep, func(_ string, lv []string) bool {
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
			if probefw.Persisted(&c.throttleFirstSeen, nodeName, now, gpuStragglerThrottleMinAge, log) {
				addStraggler(nodeName, gpuStragglerReasonClockThrottle,
					fmt.Sprintf("node %s DCGM clock throttle mask=0x%x sustained >=%s", nodeName, mask, gpuStragglerThrottleMinAge))
			}
		}
	}
	if throttleErr == nil {
		c.throttleFirstSeen.Prune(func(k string) bool { return liveThrottle[k] })
	}

	if remapErr != nil {
		if hasGPUFleet && promConfigured {
			dcgmStragglerQueryFailed = true
			summaryRep.InfraErr(fmt.Errorf("promql %s: %w", gpuStragglerReasonRowRemapFailure, remapErr))
			stragglerRep.CarryLedgerTo(&c.stragglerEmitted, "promql error", &summaryRep, func(_ string, lv []string) bool {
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
			stragglerRep.Flag(gpuStragglerNodeGauge, tupleKey, []string{nodeName, r})
			summaryRep.Find(detail)
			if eventsEmitted < gpuStragglerMaxEvents {
				if c.emitNodeStragglerWarning(ctx, log, now, nodeByName[nodeName], nodeName, r, detail) {
					eventsEmitted++
				}
			}
		}
	}

	// Reconcile default-ON soft taint PreferNoSchedule and auto-untaint on clean recovery.
	if c.taintEnabled {
		c.reconcileStragglerTaints(ctx, log, now, nodes, nodeByName, stragglerReasons, liveThrottle, dcgmStragglerQueryFailed)
	}

	// 3) Zombie Allocated GPU workload detection & strictly opt-in eviction.
	c.evaluateZombieGPUWorkloads(
		ctx, log, now, gpuPods, gpuPodsByNode, promConfigured,
		utilSamples, utilErr, fbSamples, fbErr,
		&zombieRep, &summaryRep, &eventsEmitted,
	)

	stragglerRep.Close(&c.stragglerEmitted, gpuStragglerNodeGauge.DeleteLabelValues)
	zombieRep.Close(&c.zombieEmitted, gpuZombieWorkloadGauge.DeleteLabelValues)
	return summaryRep.Verdict("gpu fleet straggler issues: ", ", ")
}

func gpuStragglerIsGPUNode(n *corev1.Node) bool {
	if q, ok := n.Status.Capacity[gpuResourceNvidia]; ok && q.Value() > 0 {
		return true
	}
	if q, ok := n.Status.Allocatable[gpuResourceNvidia]; ok && q.Value() > 0 {
		return true
	}
	if q, ok := n.Status.Capacity[gpuResourceAMD]; ok && q.Value() > 0 {
		return true
	}
	if cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.GPUPCIeDegraded)); cond != nil {
		return true
	}
	return false
}

func gpuPodAllocatesGPU(p *corev1.Pod) bool {
	checkContainers := func(cs []corev1.Container) bool {
		for i := range cs {
			if q, ok := cs[i].Resources.Requests[gpuResourceNvidia]; ok && q.Value() > 0 {
				return true
			}
			if q, ok := cs[i].Resources.Limits[gpuResourceNvidia]; ok && q.Value() > 0 {
				return true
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

func (c *gpuFleetStragglerGuardCheck) reconcileStragglerTaints(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	nodeByName map[string]*corev1.Node,
	stragglerReasons map[string]map[string]string,
	liveThrottle map[string]bool,
	dcgmQueryFailed bool,
) {
	// Taint straggler nodes.
	names := make([]string, 0, len(stragglerReasons))
	for n := range stragglerReasons {
		names = append(names, n)
	}
	slices.Sort(names)

	for _, nodeName := range names {
		n := nodeByName[nodeName]
		if n == nil || n.DeletionTimestamp != nil || kube.IsControlPlane(n) {
			continue
		}
		if kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			continue
		}
		healKey := CheckNameGPUFleetStragglerGuard + "/taint/" + nodeName
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, gpuStragglerTaintCooldown, now)
		if unverifiable {
			metrics.IncError(c.Name)
			continue
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameGPUFleetStragglerGuard, nodeName, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: gpu straggler taint target circuit open", "node", nodeName, "reason", reason)
			continue
		}

		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           n,
			Action:        "taint-gpu-straggler",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameGPUFleetStragglerGuard,
			TargetKey:     nodeName,
		}, func(pctx context.Context) error {
			return kube.TaintNode(pctx, c.CS, n.Name, gpuStragglerTaintKey, gpuStragglerTaintValue, corev1.TaintEffectPreferNoSchedule)
		})
		if err != nil {
			metrics.IncError(c.Name)
			log.Error(err, "gpu straggler taint failed", "node", nodeName)
			continue
		}
		if !executed {
			continue
		}
		c.InvalidateNodes(ctx)
		c.Heals.Stamp(healKey, now)
		log.Info("TAINT: GPU straggler node tainted PreferNoSchedule", "node", nodeName)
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
		if len(stragglerReasons[n.Name]) > 0 {
			continue
		}
		// Do not untaint while a throttle first-seen window is actively warming up.
		if liveThrottle[n.Name] {
			continue
		}
		if !kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			heal.RecordTargetHealthy(CheckNameGPUFleetStragglerGuard, n.Name)
			continue
		}
		proceed, unverifiable := c.HealAllowedUpgradeOnly(ctx, log, CheckNameGPUFleetStragglerGuard+"/untaint/"+n.Name, now)
		if unverifiable {
			metrics.IncError(c.Name)
			continue
		}
		if !proceed {
			continue
		}

		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    n,
			Action: "untaint-gpu-straggler",
			Now:    now,
		}, func(pctx context.Context) error {
			return kube.UntaintNode(pctx, c.CS, n.Name, gpuStragglerTaintKey)
		})
		if err != nil {
			metrics.IncError(c.Name)
			log.Error(err, "gpu straggler untaint failed", "node", n.Name)
			continue
		}
		if !executed {
			continue
		}
		c.InvalidateNodes(ctx)
		heal.RecordTargetHealthy(CheckNameGPUFleetStragglerGuard, n.Name)
		log.Info("UNTAINT: GPU straggler node recovered cleanly — removed PreferNoSchedule taint", "node", n.Name)
	}
}

func (c *gpuFleetStragglerGuardCheck) evaluateZombieGPUWorkloads(
	ctx context.Context,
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
	eventsEmitted *int,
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
		if rsList, rerr := c.AllReplicaSets(ctx); rerr == nil {
			rsOwners = make(map[string]metav1.OwnerReference, len(rsList))
			for i := range rsList {
				if ctrl := metav1.GetControllerOf(&rsList[i]); ctrl != nil {
					rsOwners[rsList[i].Namespace+"/"+rsList[i].Name] = *ctrl
				}
			}
		}
		if c.zombieEvictEnabled {
			if nsList, nerr := c.AllNamespaces(ctx); nerr == nil {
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

		if *eventsEmitted < gpuStragglerMaxEvents {
			cdKey := "gpuzombie." + pod.Namespace + "." + pod.Name
			note := fmt.Sprintf("Pod %s/%s (workload=%s) on node %s held GPU with 0%% utilization and unchanged FB memory for >=%s",
				pod.Namespace, pod.Name, workload, nodeName, gpuStragglerZombieMinAge)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, gpuStragglerEventCooldown, now, kube.WarningEvent{
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason:            gpuStragglerEventZombie,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameGPUFleetStragglerGuard),
			}) {
				*eventsEmitted++
			}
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
		if c.Heals.CooledDown(selfHealKey, gpuStragglerZombieCooldown, now) {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameGPUFleetStragglerGuard, targetKey, now); !allowed {
			log.Info("DEFER: zombie GPU evict target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}
		deleted := c.DeletePodHeal(ctx, log, CheckNameGPUFleetStragglerGuard, targetKey, pod, gpuStragglerZombieCooldown, now)
		if !deleted {
			heal.RefundTarget(CheckNameGPUFleetStragglerGuard, targetKey, now)
			if heal.IsDryRunContext(ctx) {
				return
			}
			continue
		}
		return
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
	if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Name != "" {
		if ctrl.Kind == "ReplicaSet" {
			if owner, ok := rsOwners[pod.Namespace+"/"+ctrl.Name]; ok && owner.Name != "" {
				return owner.Name
			}
			if depName := kube.DeploymentFromReplicaSetName(ctrl.Name); depName != "" {
				return depName
			}
		}
		return ctrl.Name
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

func (c *gpuFleetStragglerGuardCheck) emitNodeStragglerWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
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
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, gpuStragglerEventCooldown, now, kube.WarningEvent{
		Namespace:         "default",
		Regarding:         ref,
		Reason:            gpuStragglerEventNode,
		Note:              detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameGPUFleetStragglerGuard),
	})
}
