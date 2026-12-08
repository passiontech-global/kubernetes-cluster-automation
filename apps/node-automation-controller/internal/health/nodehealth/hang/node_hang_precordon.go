// node_hang_precordon.go — the node-hang-precordon check
// (node-hang-precordon/clock-skew-precordon/kubelet-watch-wedge): patches spec.unschedulable onto worker
// nodes carrying a sustained hang latch before NHC/SNR reboots
// them, stamps the cordon, and auto-uncordons once every latch
// clears.
package hang

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// nodeHangCheck is the node-hang pre-cordon watchdog.
type nodeHangCheck struct {
	deps *probefw.Deps
	// hangCounters is the {node} counter-series bookkeeping for the
	// cordon/uncordon vecs via shared state.CounterSeriesLedger.
	hangCounters state.CounterSeriesLedger

	// overloadEvictEnabled gates the guarded stateless pod shedding pass
	// for sustained NodeOverloaded workers (NODE_OVERLOADED_EVICT_ENABLED).
	overloadEvictEnabled bool
	// overloadShedCooldown enforces the 10m per-node shedding cooldown.
	overloadShedCooldown state.CooldownSet

	// numaTaintEnabled gates opt-in short-lived PreferNoSchedule tainting
	// for NUMA TopologyAffinityError bursts (NODE_AUTOMATION_NUMA_TOPOLOGY_TAINT_ENABLED).
	numaTaintEnabled  bool
	numaTaintCooldown state.CooldownSet
	numaEventCooldown state.CooldownSet
	numaEmitted       state.GaugeLedger[string]
}

func resolveNodeHangOpts() (overloadEvict, numaTaint bool) {
	return envx.Gate("NODE_OVERLOADED_EVICT_ENABLED", true), envx.Gate(numaTopologyTaintEnv, false)
}

// NewNodeHangCheck builds the node-hang-precordon watchdog — resolves
// NODE_OVERLOADED_EVICT_ENABLED at construction; ledgers arm lazily on
// first use (zero value ready, the platform/state convention).
func NewNodeHangCheck(d *probefw.Deps) probefw.Check {
	overloadEvict, numaTaint := resolveNodeHangOpts()
	c := &nodeHangCheck{
		deps:                 d,
		overloadEvictEnabled: overloadEvict,
		numaTaintEnabled:     numaTaint,
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameNodeHang,
		WhyPrefix: "nodes hanging with a pre-reboot latch: ",
		Run:       c.run,
	})
}

const (
	// node-hang-precordon — node-hang-precordon knobs.
	CheckNameNodeHang        = "node-hang-precordon"
	nodeHangCondMinAge       = 2 * time.Minute
	nodeHangMaxCordonedRatio = 0.35

	// clock-skew-precordon — clock-skew pre-cordon: the clock conditions get a
	// longer fuse than the hang latches — the NTP daemon needs
	// restart time to resync before the node counts as hanging.
	// ClockSkewDetected (node-hang-extra-conds) is the host-agent's >2s-offset
	// latch (chrony still reports a source, so ClockUnsynchronized
	// never trips) — skewed mTLS/Raft leases harm every pod that
	// lands on the node, same blast radius.
	nodeClockSkewCordonAge = 10 * time.Minute

	// disk-pre-fail-precordon — the DiskPreFail condition (ext4
	// metadata error / NVMe SMART pre-fail) gets its own longer
	// fuse: the disk may still be serving, so the node earns 15
	// minutes of corroboration before new pods are kept off it —
	// longer than the clock fuse because a pre-fail disk often
	// recovers (remount, controller reset) inside that window.
	nodeDiskPreFailCordonAge = 15 * time.Minute

	// network-mount-hung-precordon — NetworkMountHung gets a 5-minute
	// fuse: transient NFS/CIFS/FUSE blips can clear within a couple of
	// agent cycles, whereas a sustained hung mount stalls new pods in
	// D-state ContainerCreating and needs pre-cordon + auto-uncordon.
	nodeNetworkMountHungCordonAge = 5 * time.Minute

	// thin-pool-precordon — StorageThinPoolPressure gets a 5-minute
	// fuse: LVM thin-pool or ZFS capacity exhaustion stalls all
	// container/LocalPV I/O, so the node is pre-cordoned after 5m of
	// sustained pressure before workloads wedge on ENOSPC.
	nodeThinPoolCordonAge = 5 * time.Minute

	// storage-fabric-precordon — StorageFabricDegraded gets a 5-minute
	// fuse: transient iSCSI/NVMe-oF reconnects clear within a couple of
	// agent cycles, whereas a sustained fabric outage stalls block volume
	// I/O on the affected worker, so the node is pre-cordoned after 5m
	// (guarded fleet-wide against shared SAN outages).
	nodeStorageFabricCordonAge = 5 * time.Minute

	// node-overloaded-precordon — sustained NodeOverloaded gets a 15-minute
	// fuse: transient CPU/IO/memory spikes clear on their own, whereas a
	// worker overloaded for >=15m needs pre-cordon (and guarded stateless
	// pod shedding) until load subsides and auto-uncordon lifts it.
	nodeOverloadedCordonAge = 15 * time.Minute

	// daemon-fd-pressure-precordon (P0-5) — DaemonFDPressure gets a
	// 5-minute fuse: 3-tick hysteresis already confirms sustained FD
	// pressure or >1GiB meta.db bloat before asserting, and a 5m fuse
	// stops new pod churn from pushing containerd into EMFILE.
	nodeDaemonFDPressureCordonAge = 5 * time.Minute

	// kubelet-checkpoint-mismatch-precordon (P1-1) — KubeletCheckpointMismatch
	// gets a 5-minute fuse: gives node-host-agent time to heal safe nodes
	// without Guaranteed pods before pre-cordoning nodes with live Guaranteed
	// workloads that require controlled drain.
	nodeKubeletCheckpointMismatchCordonAge = 5 * time.Minute

	// xfs-fragmentation-precordon (P2-1) — XFSFragmentationPressure gets a
	// 15-minute fuse: severe XFS free-space fragmentation triggers phantom
	// ENOSPC despite free blocks/inodes, so pre-cordoning keeps new pods off
	// while preemptive image/log cleanup reclaims contiguous extents.
	nodeXFSFragmentationCordonAge = 15 * time.Minute

	// host-network-problems-precordon (P14) — isolated HostNetworkProblems
	// (NIC TX timeout / sustained CRC) gets a 2-minute fuse, strictly gated
	// behind FleetFaultCorrelator.SharedNetworkFault so single-node dying NICs
	// are cordoned while multi-node/TOR outages are vetoed.
	nodeHostNetworkProblemsCordonAge = 2 * time.Minute

	// Local condition types defined here rather than libs/hostkit/nodecond
	// because libs/hostkit is outside Wave 6 module ownership.
	condKubeletCheckpointMismatch = corev1.NodeConditionType("KubeletCheckpointMismatch")
	condXFSFragmentationPressure  = corev1.NodeConditionType("XFSFragmentationPressure")

	// nodeHangCondHeartbeatMaxAge is how old a condition's
	// lastHeartbeatTime may be before the value stops being cordon
	// evidence: the writer (nodereporter refreshes it every ~2m on
	// a live agent; kubelet refreshes its own conditions on every
	// status post) may be dead and the True a zombie — 2026-11-06
	// all six node-host-agents wedged mid-Cycle during an apiserver
	// flap and a frozen ~70m-old KubeletPLEGUnhealthy latch
	// precordoned half the fleet. 10m tolerates several missed
	// heartbeat refreshes (apiserver flap, agent restart) while
	// still catching a dead writer far inside the observed freeze.
	nodeHangCondHeartbeatMaxAge = 10 * time.Minute

	// nodeHangPreCordonAnno stamps every cordon this check applies so
	// the auto-uncordon path only ever lifts cordons IT created — a
	// kubectl cordon or an NHC fence carries no stamp and is never
	// touched.
	nodeHangPreCordonAnno  = kube.AnnoPreCordonedBy
	nodeHangPreCordonValue = "node-hang-precordon"
)

// nodeHangConds are the NPD/node-agent latches that precede a node
// reboot — patching unschedulable early keeps new pods off the dying
// node. The set lives in nodecond.HangPreCordonNames (libs/hostkit) —
// the single source of truth shared with the node-host-agent, so the
// controller can no longer drift from the names the agent actually
// emits. All members are custom NodeConditionTypes written by the
// node stack (FilesystemReadOnly/KernelHungTasks/KernelSlabLeak/
// KernelResourceExhaustion/CgroupDyingLeak by hostmetrics+workerhygiene,
// KubeletRuntimeStall/KubeletWatchWedge/PodTeardownWedged by
// nodereporter, MemoryPSIThrashing by the PSI monitor;
// InodePressure is the one kubelet-native member — nodefs/imagefs
// inode exhaustion, no agent latch involved; the Cilium*/CalicoFelixDown
// latches are the CNI death signals a pre-reboot node carries;
// NebulaIsolated is the overlay partition latch;
// KubeletPLEGUnhealthy — node-hang-extra-conds — is the PLEG relist stall that
// precedes the kubelet dying outright).
// The clock conditions are deliberately NOT here: they carry their
// own longer fuse (nodeClockSkewCordonAge) and are checked
// separately.
var nodeHangConds = kube.CondTypes(nodecond.HangPreCordonNames)

// nodeClockSkewConds are the clock-health latches on the longer
// fuse (nodecond.ClockSkewPreCordonNames) — ClockUnsynchronized
// (no sync source) and ClockSkewDetected (synchronized but >2s
// offset, node-hang-extra-conds).
var nodeClockSkewConds = kube.CondTypes(nodecond.ClockSkewPreCordonNames)

// nodeDiskPreFailConds is the pre-fail disk latch on its own
// 15-minute fuse (nodecond.DiskPreFailPreCordonNames) — kept out of
// nodeHangConds for the same reason the clock conditions are: the
// fuse differs.
var nodeDiskPreFailConds = kube.CondTypes(nodecond.DiskPreFailPreCordonNames)

// nodeNetworkMountHungConds is the hung network filesystem latch on
// its own 5-minute fuse (nodecond.NetworkMountHungPreCordonNames).
var nodeNetworkMountHungConds = kube.CondTypes(nodecond.NetworkMountHungPreCordonNames)

// nodeThinPoolConds is the storage thin-pool / ZFS pool exhaustion
// latch on its own 5-minute fuse (nodecond.ThinPoolPreCordonNames).
var nodeThinPoolConds = kube.CondTypes(nodecond.ThinPoolPreCordonNames)

// nodeStorageFabricConds is the storage-fabric degradation latch on
// its own 5-minute fuse (nodecond.StorageFabricPreCordonNames).
var nodeStorageFabricConds = kube.CondTypes(nodecond.StorageFabricPreCordonNames)

// nodeOverloadedConds is the sustained PSI load latch on its own
// 15-minute fuse (nodecond.NodeOverloadedPreCordonNames).
var nodeOverloadedConds = kube.CondTypes(nodecond.NodeOverloadedPreCordonNames)

var (
	nodeKubeletCheckpointMismatchConds = []corev1.NodeConditionType{condKubeletCheckpointMismatch}
	nodeXFSFragmentationConds          = []corev1.NodeConditionType{condXFSFragmentationPressure}
	nodeHostNetworkProblemsConds       = []corev1.NodeConditionType{corev1.NodeConditionType(nodecond.HostNetworkProblems)}
)

var (
	// node-hang-precordon — worker nodes patched spec.unschedulable after a
	// sustained hang condition (delivered cordons only).
	nodeHangCordonsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_node_hang_cordons_total",
		Help: "Worker nodes patched spec.unschedulable after a sustained hang condition.",
	}, []string{"node"})

	// node-hang-precordon — worker nodes patched schedulable after the
	// pre-cordon hang latch cleared (delivered uncordons only).
	nodeHangUncordonsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_node_hang_uncordons_total",
		Help: "Worker nodes patched schedulable after the pre-cordon hang latch cleared.",
	}, []string{"node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		nodeHangCordonsTotal,
		nodeHangUncordonsTotal)
}

// ---------------------------------------------------------------------------
// node-hang-precordon — node-hang-precordon
// ---------------------------------------------------------------------------

// nodeHangLatch reports the first hang latch past its cordon fuse on
// the node whose lastHeartbeatTime is still fresh — "" when none
// qualifies. Every nodeHangConds entry fuses at nodeHangCondMinAge;
// the nodeClockSkewConds latches (clock-skew-precordon) get
// nodeClockSkewCordonAge so an NTP daemon restart has time to
// resync before the node counts as hanging, and the
// nodeDiskPreFailConds latch (disk-pre-fail-precordon) gets
// nodeDiskPreFailCordonAge so a recoverable pre-fail disk earns 15
// minutes of corroboration. stale returns the first fused latch the
// heartbeat-freshness gate rejected — a frozen or absent heartbeat
// means the writer may be dead and the True value a zombie, so it
// warns instead of cordoning.
//
// When ignoreNebulaIsolated is true (mesh-wide NebulaIsolated partition,
// >=2 workers and >=50% of workers affected), NebulaIsolated is skipped
// so an upstream overlay outage cannot cordon healthy workers serving
// traffic over underlay (2026-11-27 cicd DataHub UDP/45670 incident).
//
// When ignoreNodeOverloaded is true (small <=2-worker fleet or fleet-wide
// NodeOverloaded with >=2 workers and >=50% of workers affected — e.g.
// correlated hypervisor CPU steal or both workers of a 2-node cluster
// saturated), NodeOverloaded is skipped so cordoning a worker cannot remove
// >=50% of cluster capacity (exceeding nodeHangMaxCordonedRatio=0.35),
// cause 2-node cordon/uncordon ping-pong, or strand local-PV StatefulSets
// on restart. Real pre-reboot hang latches still cordon normally.
// When ignoreStorageFabric is true (single-worker fleet <=1 worker or
// fleet-wide SAN outage with >=2 workers and >=50% of workers affected),
// StorageFabricDegraded is skipped so a shared SAN outage cannot cordon
// the whole cluster.
type nodeHangSuppressOpts struct {
	nebulaIsolated bool
	nodeOverloaded bool
	storageFabric  bool
	sharedStorage  bool
	upstreamNTP    bool
	sharedNetwork  bool
}

func nodeHangLatch(n *corev1.Node, now time.Time, opts nodeHangSuppressOpts) (latch, stale string) {
	fused := func(t corev1.NodeConditionType, fuse time.Duration) *corev1.NodeCondition {
		c := kube.NodeCondition(n, t)
		if c == nil || c.Status != corev1.ConditionTrue ||
			c.LastTransitionTime.IsZero() ||
			now.Sub(c.LastTransitionTime.Time) < fuse {
			return nil
		}
		return c
	}
	skipCond := func(t corev1.NodeConditionType) bool {
		switch string(t) {
		case nodecond.NebulaIsolated:
			return opts.nebulaIsolated || opts.sharedNetwork
		case nodecond.HostNetworkProblems, nodecond.HostNetworkProblem:
			return opts.sharedNetwork
		case nodecond.KernelHungTasks, nodecond.FilesystemReadOnly, nodecond.ReadonlyFilesystem:
			return opts.sharedStorage
		case nodecond.ClockUnsynchronized:
			return opts.upstreamNTP
		case nodecond.CondNetworkMountHung:
			return opts.sharedStorage
		case nodecond.StorageFabricDegraded:
			return opts.storageFabric || opts.sharedStorage
		case nodecond.NodeOverloaded:
			return opts.nodeOverloaded
		}
		return false
	}
	checkBand := func(conds []corev1.NodeConditionType, fuse time.Duration) string {
		for _, t := range conds {
			if skipCond(t) {
				continue
			}
			condFuse := fuse
			if string(t) == nodecond.CondDaemonFDPressure {
				condFuse = nodeDaemonFDPressureCordonAge
			}
			if c := fused(t, condFuse); c != nil {
				if kube.CondHeartbeatLive(c, nodeHangCondHeartbeatMaxAge, now) {
					return string(t)
				}
				if stale == "" {
					stale = string(t)
				}
			}
		}
		return ""
	}
	bands := []struct {
		conds []corev1.NodeConditionType
		fuse  time.Duration
	}{
		{nodeHangConds, nodeHangCondMinAge},
		{nodeClockSkewConds, nodeClockSkewCordonAge},
		{nodeDiskPreFailConds, nodeDiskPreFailCordonAge},
		{nodeNetworkMountHungConds, nodeNetworkMountHungCordonAge},
		{nodeThinPoolConds, nodeThinPoolCordonAge},
		{nodeStorageFabricConds, nodeStorageFabricCordonAge},
		{nodeOverloadedConds, nodeOverloadedCordonAge},
		{nodeKubeletCheckpointMismatchConds, nodeKubeletCheckpointMismatchCordonAge},
		{nodeXFSFragmentationConds, nodeXFSFragmentationCordonAge},
		{nodeHostNetworkProblemsConds, nodeHostNetworkProblemsCordonAge},
	}
	for _, b := range bands {
		if match := checkBand(b.conds, b.fuse); match != "" {
			return match, stale
		}
	}
	return "", stale
}

// nodeHangLatchActive reports whether ANY hang latch is currently
// True on the node — the auto-uncordon guard. Status only, no age
// floor and NO heartbeat-freshness gate: a latch that just
// re-asserted still means the node is hanging, so the pre-cordon
// stays — and a frozen-True zombie latch holds it too, deliberately
// conservative (a dead reporter can't prove the node recovered;
// lifting the cordon on stale data would reschedule onto a node
// that may still be hung).
func nodeHangLatchActive(n *corev1.Node, opts nodeHangSuppressOpts) bool {
	bands := [][]corev1.NodeConditionType{
		nodeHangConds,
		nodeClockSkewConds,
		nodeDiskPreFailConds,
		nodeNetworkMountHungConds,
		nodeThinPoolConds,
		nodeStorageFabricConds,
		nodeOverloadedConds,
		nodeKubeletCheckpointMismatchConds,
		nodeXFSFragmentationConds,
		nodeHostNetworkProblemsConds,
	}
	for _, conds := range bands {
		for _, t := range conds {
			switch string(t) {
			case nodecond.NebulaIsolated:
				if opts.nebulaIsolated || opts.sharedNetwork {
					continue
				}
			case nodecond.HostNetworkProblems, nodecond.HostNetworkProblem:
				if opts.sharedNetwork {
					continue
				}
			case nodecond.KernelHungTasks, nodecond.FilesystemReadOnly, nodecond.ReadonlyFilesystem, nodecond.CondNetworkMountHung:
				if opts.sharedStorage {
					continue
				}
			case nodecond.ClockUnsynchronized:
				if opts.upstreamNTP {
					continue
				}
			case nodecond.StorageFabricDegraded:
				if opts.storageFabric || opts.sharedStorage {
					continue
				}
			case nodecond.NodeOverloaded:
				if opts.nodeOverloaded {
					continue
				}
			}
			if c := kube.NodeCondition(n, t); c != nil &&
				c.Status == corev1.ConditionTrue {
				return true
			}
		}
	}
	return false
}

// checkNodeHangPreCordon patches spec.unschedulable=true onto worker
// nodes carrying a sustained hang latch (any nodeHangConds entry
// >=2m — which includes the HardwareCorrupted/GPUHardwareError/
// InotifyPressure wave conditions — a nodeClockSkewConds latch
// >=10m, a nodeDiskPreFailConds latch >=15m, and a lastHeartbeatTime
// fresh enough that the condition's writer is provably alive —
// a frozen heartbeat warns instead of cordoning) — NHC/SNR will
// reboot the node, but pods keep scheduling onto it until then. The
// cordon is stamped passiontech.dev/precordoned-by=node-hang-precordon and
// the same sweep AUTO-UNCORDONS a stamped node once every latch has
// cleared — transient recovery, or a post-SNR reboot that came back
// healthy but kept spec.unschedulable. A stale stamp on a schedulable
// node (manual uncordon) is dropped so a later deliberate cordon can
// never inherit the auto-uncordon. The 35% cap stops the guard from
// unnoding the fleet during a correlated event (bad kernel rollout,
// storage backend outage).
func (p *nodeHangCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	nodes, err := p.deps.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	corr, corrErr := p.deps.FleetFaultCorrelator(ctx)
	pol := heal.ResolvePolicy(ctx, p.deps.Policy)
	workers, cordoned, nebulaIsolated, nodeOverloaded, storageFabric := 0, 0, 0, 0, 0
	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		workers++
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.NebulaIsolated)); c != nil &&
			c.Status == corev1.ConditionTrue {
			nebulaIsolated++
		}
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.NodeOverloaded)); c != nil &&
			c.Status == corev1.ConditionTrue {
			nodeOverloaded++
		}
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.StorageFabricDegraded)); c != nil &&
			c.Status == corev1.ConditionTrue {
			storageFabric++
		}
	}
	meshWideNebulaIsolated := nebulaIsolated >= 2 && nebulaIsolated*2 >= workers
	if meshWideNebulaIsolated || corr.SharedNetworkFault {
		reason := "correlated_suppression_shared_network"
		hint := "Inspect shared network / TOR / overlay connectivity across affected workers before manually cordoning nodes"
		summary := corr.NetworkEvidence
		if meshWideNebulaIsolated || nebulaIsolated >= 2 {
			reason = "correlated_suppression_nebula_isolated"
			if summary == "" {
				summary = fmt.Sprintf("Correlated NebulaIsolated across %d/%d workers; suppressed node-hang precordon to avoid unnode fleet outage", nebulaIsolated, workers)
			}
		}
		log.Info("correlated network fault — ignoring network latches for node-hang-precordon",
			"nebulaIsolated", nebulaIsolated, "workers", workers, "evidence", summary)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameNodeHang,
			Severity:          "critical",
			GuardrailReason:   reason,
			TargetKind:        "Cluster",
			TargetName:        "workers",
			EvidenceSummary:   summary,
			ManualRunbookHint: hint,
		})
	}
	smallFleetNodeOverloaded := workers <= 2
	fleetWideNodeOverloaded := nodeOverloaded >= 2 && nodeOverloaded*2 >= workers
	if fleetWideNodeOverloaded {
		log.Info("fleet-wide NodeOverloaded — ignoring NodeOverloaded for node-hang-precordon",
			"nodeOverloaded", nodeOverloaded, "workers", workers)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameNodeHang,
			Severity:          "critical",
			GuardrailReason:   "correlated_suppression_node_overloaded",
			TargetKind:        "Cluster",
			TargetName:        "workers",
			EvidenceSummary:   fmt.Sprintf("Correlated NodeOverloaded across %d/%d workers (>=50%%); suppressed node-hang precordon", nodeOverloaded, workers),
			ManualRunbookHint: "Check shared cluster load / upstream saturation across overloaded workers",
		})
	} else if smallFleetNodeOverloaded && nodeOverloaded > 0 {
		log.Info("small fleet (<=2 workers) — ignoring NodeOverloaded for node-hang-precordon",
			"nodeOverloaded", nodeOverloaded, "workers", workers)
	}
	ignoreNodeOverloaded := smallFleetNodeOverloaded || fleetWideNodeOverloaded
	smallFleetStorageFabric := workers <= 1
	fleetWideStorageFabric := storageFabric >= 2 && storageFabric*2 >= workers
	if fleetWideStorageFabric || corr.SharedStorageFault {
		reason := "correlated_suppression_shared_storage"
		summary := corr.StorageEvidence
		if fleetWideStorageFabric || storageFabric >= 2 {
			reason = "correlated_suppression_storage_fabric"
			if summary == "" {
				summary = fmt.Sprintf("Correlated StorageFabricDegraded across %d/%d workers; suppressed node-hang precordon", storageFabric, workers)
			}
		}
		log.Info("correlated storage fault — suppressing storage hang precordon",
			"storageFabric", storageFabric, "workers", workers, "evidence", summary)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameNodeHang,
			Severity:          "critical",
			GuardrailReason:   reason,
			TargetKind:        "Cluster",
			TargetName:        "workers",
			EvidenceSummary:   summary,
			ManualRunbookHint: "Inspect shared NFS/Ceph/iSCSI storage fabric health across affected workers",
		})
	} else if smallFleetStorageFabric && storageFabric > 0 {
		log.Info("single-worker fleet (<=1 worker) — ignoring StorageFabricDegraded for node-hang-precordon",
			"storageFabric", storageFabric, "workers", workers)
	}
	if corr.UpstreamNTPFault {
		log.Info("correlated upstream NTP fault — suppressing ClockUnsynchronized precordon",
			"workers", workers, "evidence", corr.NTPEvidence)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameNodeHang,
			Severity:          "critical",
			GuardrailReason:   "correlated_suppression_upstream_ntp",
			TargetKind:        "Cluster",
			TargetName:        "workers",
			EvidenceSummary:   corr.NTPEvidence,
			ManualRunbookHint: "Inspect upstream NTP/chrony servers before cordoning workers for ClockUnsynchronized",
		})
	}
	for zone, zd := range corr.ZoneFaults {
		log.Info("correlated zone fault — suppressing node-level hang precordon in zone",
			"zone", zone, "evidence", zd.Evidence)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameNodeHang,
			Severity:          "critical",
			GuardrailReason:   "correlated_suppression_zone_fault",
			TargetKind:        "Zone",
			TargetName:        zone,
			EvidenceSummary:   zd.Evidence,
			ManualRunbookHint: "Inspect availability-zone network/power/storage health; zone-gray-failure-guard manages zone-level shedding",
		})
	}
	suppressOpts := nodeHangSuppressOpts{
		nebulaIsolated: meshWideNebulaIsolated,
		nodeOverloaded: ignoreNodeOverloaded,
		storageFabric:  smallFleetStorageFabric || fleetWideStorageFabric,
		sharedStorage:  corr.SharedStorageFault,
		upstreamNTP:    corr.UpstreamNTPFault,
		sharedNetwork:  corr.SharedNetworkFault || corrErr != nil,
	}
	var uncordon, staleStamp []string
	// The full node census backs the counter-series carry-forward —
	// control-plane nodes are skipped by the check logic but still
	// count as "exists" for the retire rule.
	present := make(map[string]bool, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		present[n.Name] = true
		if kube.IsControlPlane(n) {
			continue
		}
		if n.Spec.Unschedulable {
			cordoned++
		}
		// Auto-uncordon / stale-stamp sweep — only nodes THIS check
		// cordoned carry the stamp; everything else is left alone.
		if kube.EffectiveAnno(ctx, n, nodeHangPreCordonAnno) == nodeHangPreCordonValue {
			switch {
			case n.Spec.Unschedulable && !nodeHangLatchActive(n, suppressOpts):
				uncordon = append(uncordon, n.Name)
			case !n.Spec.Unschedulable:
				staleStamp = append(staleStamp, n.Name)
			}
		}
		if _, zf := corr.NodeInFaultedZone(n); zf {
			continue
		}
		latch, stale := nodeHangLatch(n, now, suppressOpts)
		if stale != "" {
			// Stale heartbeat = the condition's writer may be dead —
			// the True value is not cordon evidence, but a dead
			// reporter is itself worth surfacing (the 2026-11-06
			// wedge froze these heartbeats fleet-wide).
			log.Info("WARN: ignoring stale hang condition — "+
				"condition heartbeat frozen, not cordon evidence",
				"node", n.Name, "condition", stale,
				"maxHeartbeatAge", nodeHangCondHeartbeatMaxAge)
		}
		if latch != "" {
			sc.Report.Find(n.Name + ":" + latch)
		}
	}

	// Write passes (node_hang_writes.go) — lift our own cordons
	// first so freed capacity counts toward the 35% ratio, clean
	// stale stamps, then the ratio-capped cordon pass, then guarded
	// stateless pod shedding on sustained NodeOverloaded workers.
	cordoned = p.uncordonCleared(ctx, log, uncordon, cordoned, nodes)
	p.clearStaleStamps(ctx, log, staleStamp, nodes)
	p.cordonLatched(ctx, log, &sc.Report, nodes, workers, cordoned, now)
	p.shedOverloadedNodes(ctx, log, nodes, now)
	numaWhy := p.reconcileNUMATopologyTaints(ctx, log, nodes, now)
	// Complete sweep — retire cordon/uncordon series whose node has
	// now missed two consecutive censuses.
	p.hangCounters.Reconcile(present, func(lv ...string) bool {
		nodeHangCordonsTotal.DeleteLabelValues(lv[0])
		return nodeHangUncordonsTotal.DeleteLabelValues(lv[0])
	})
	res := sc.Finish()
	if numaWhy != "" {
		res.Pass = false
		if res.Why == "" {
			res.Why = numaWhy
		} else {
			res.Why = res.Why + "; " + numaWhy
		}
	}
	return res
}

// uncordonCleared lifts the cordon this check stamped on nodes
// whose latches all cleared (transient recovery, or a post-SNR
// reboot that came back healthy but kept spec.unschedulable). Runs
// BEFORE the cordon pass so freed capacity counts toward the 35%
// ratio. Returns the updated cordoned-worker count.
func (p *nodeHangCheck) uncordonCleared(ctx context.Context, log logr.Logger,
	uncordon []string, cordoned int, nodes []corev1.Node) int {
	if len(uncordon) == 0 {
		return cordoned
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	now := p.deps.Now()
	ds, dsErr := p.deps.DaemonSet(ctx, kuredDaemonSetNS, kuredDaemonSetName)
	if dsErr != nil {
		log.Info("WARN: kured DaemonSet lookup failed — deferring hang precordon uncordon",
			"error", dsErr)
		p.deps.IncError(ctx)
		return cordoned
	}
	var dsLockRaw string
	if ds != nil {
		dsLockRaw = ds.Annotations[nodecond.KuredLockAnno]
	}
	slices.Sort(uncordon)
	nodesDirty := false
	for _, name := range uncordon {
		target := kube.NodeByName(nodes, name)
		if target == nil {
			continue
		}
		if !kube.NodeReady(target) ||
			kube.HasRemediationOrFenceTaint(target) ||
			nodeLocalRemediationActive(ctx, target, now) ||
			nodecond.EvaluateCoord(kube.EffectiveAnnos(ctx, target), nodeTaintKeys(target), now).Active ||
			kuredLockBlocksNode(dsLockRaw, name) {
			log.V(1).Info("DEFER: skip hang precordon uncordon while node not ready or remediation/maintenance lock active", "node", name)
			continue
		}
		ck := probefw.SelfHealKey(CheckNameNodeHang, "uncordon/"+name)
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
			Key:                ck,
			Now:                now,
			Scope:              heal.ScopeNode,
			NodeName:           name,
			Obj:                target,
			SkipBudget:         true,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			p.deps.IncError(ctx)
			if nodesDirty {
				p.deps.InvalidateNodes(ctx)
			}
			return cordoned
		}
		if !proceed {
			continue
		}
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nil, // merge-patch delete — lift our stamp
		})
		if err == nil {
			// The spec half rides ahead of the annotations doc so
			// the cordon lift and the stamp delete land in ONE merge
			// patch — bytes identical to the hand-marshalled shape.
			payload = append([]byte(`{"spec":{"unschedulable":false},`),
				payload[1:]...)
		}
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon uncordon patch marshal failed", "node", name)
			continue
		}
		var obj metav1.Object = target
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    obj,
			Action: "node-hang-uncordon",
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon uncordon patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		if target != nil {
			// Record the stamp lift on the sweep overlay — a later
			// check reading EffectiveAnno must not resurrect the
			// cleared stamp off the pre-patch snapshot.
			kube.RecordAnnoPatch(ctx, target, payload)
		}
		cordoned--
		nodeHangUncordonsTotal.WithLabelValues(name).Inc()
		p.hangCounters.Mark(name, name)
		log.Info("UNCORDON: node hang condition cleared",
			"node", name)
	}
	if nodesDirty {
		p.deps.InvalidateNodes(ctx) // node spec changed — drop the node census, arm a CS re-read
	}
	return cordoned
}

// clearStaleStamps drops the precordon stamp from schedulable
// nodes — a stamp left behind by a manual `kubectl uncordon` is
// ours to clean, otherwise a later deliberate cordon would inherit
// the auto-uncordon.
func (p *nodeHangCheck) clearStaleStamps(ctx context.Context, log logr.Logger,
	staleStamp []string, nodes []corev1.Node) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	now := p.deps.Now()
	slices.Sort(staleStamp)
	nodesDirty := false
	for _, name := range staleStamp {
		target := kube.NodeByName(nodes, name)
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nil,
		})
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon stale-stamp patch marshal failed", "node", name)
			continue
		}
		var obj metav1.Object
		if target != nil {
			obj = target
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    obj,
			Action: "node-hang-clear-stale-stamp",
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon stale-stamp patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		if target != nil {
			kube.RecordAnnoPatch(ctx, target, payload)
		}
		log.Info("CORDON STAMP CLEARED: schedulable node carried a stale pre-cordon annotation",
			"node", name)
	}
	if nodesDirty {
		p.deps.InvalidateNodes(ctx) // node annotations changed — drop the node census, arm a CS re-read
	}
}

// nodeHangLocalRemediationLease matches node-host-agent's
// LocalRemediationLease / heal.localRemediationLease: L3 yields
// precordoning while L1 is actively remediating within its 3m lease.
const nodeHangLocalRemediationLease = 3 * time.Minute

func nodeLocalRemediationActive(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if until, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoLocalRemediationUntil); ok &&
		until.After(now) {
		return true
	}
	if c := kube.NodeCondition(n, nodecond.CondLocalRemediation); c != nil &&
		c.Status == corev1.ConditionTrue &&
		kube.CondHeartbeatLive(c, nodeHangLocalRemediationLease, now) {
		return true
	}
	return false
}

// cordonLatched patches spec.unschedulable=true + the precordon
// stamp onto every latch-positive, still-schedulable worker —
// bounded by the 35% cordoned-worker ratio so the guard cannot
// unnode the fleet during a correlated event (bad kernel rollout,
// storage backend outage). Returns the updated cordoned count.
func (p *nodeHangCheck) cordonLatched(ctx context.Context, log logr.Logger,
	rep *probefw.SweepReport, nodes []corev1.Node, workers, cordoned int,
	now time.Time) int {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	nodesDirty := false
	for _, entry := range rep.Sorted() {
		name, _, _ := strings.Cut(entry, ":")
		target := kube.NodeByName(nodes, name)
		if target == nil || target.Spec.Unschedulable {
			continue
		}
		if nodeLocalRemediationActive(ctx, target, now) {
			log.Info("YIELD: node-host-agent local remediation in flight — precordon deferred",
				"node", name, "condition", entry)
			continue
		}
		// Cap invariant: after this cordon at most
		// max(1, floor(nodeHangMaxCordonedRatio*workers)) workers
		// are cordoned. The post-increment count (cordoned+1) is
		// what must stay inside the ratio — testing the
		// pre-increment count with >= let the fleet reach exactly
		// 35%+one, over-cap by one. The cordoned==0 exception lets
		// the FIRST cordon through regardless of ratio, so a
		// 2-worker cluster (floor(0.35*2)=0) keeps pre-cordon
		// ability: without it a 2-node fleet could never precordon.
		if workers > 0 && cordoned > 0 &&
			float64(cordoned+1)/float64(workers) > nodeHangMaxCordonedRatio {
			log.Info("skip precordon: cordoned-worker ratio at cap — refusing to unnode the fleet",
				"cordoned", cordoned, "workers", workers)
			heal.ResolvePolicy(ctx, p.deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameNodeHang,
				Severity:          "critical",
				GuardrailReason:   "fleet_cordon_cap_35pct",
				TargetKind:        "Node",
				TargetName:        name,
				EvidenceSummary:   fmt.Sprintf("Refusing precordon on %s: %d/%d workers already cordoned (>35%% fleet cap)", name, cordoned, workers),
				ManualRunbookHint: fmt.Sprintf("Inspect cordoned workers and clear hung node %s once capacity recovers", name),
			})
			continue
		}
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nodeHangPreCordonValue,
		})
		if err == nil {
			// Same one-patch shape as the uncordon half — the spec
			// write ahead of the annotations doc keeps the ported
			// byte order.
			payload = append([]byte(`{"spec":{"unschedulable":true},`),
				payload[1:]...)
		}
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon patch marshal failed", "node", name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    target,
			Action: "node-hang-precordon",
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		// Record the landed stamp on the sweep overlay — later
		// checks must see the cordon evidence this pass wrote.
		kube.RecordAnnoPatch(ctx, target, payload)
		cordoned++
		nodeHangCordonsTotal.WithLabelValues(name).Inc()
		p.hangCounters.Mark(name, name)
		log.Info("CORDON: node carrying a sustained hang latch — unschedulable before NHC/SNR reboots it",
			"node", name, "condition", entry)
	}
	if nodesDirty {
		p.deps.InvalidateNodes(ctx) // node spec changed — drop the node census, arm a CS re-read
	}
	return cordoned
}
