// node_hang_precordon.go — the node-hang-precordon check
// (node-hang-precordon/clock-skew-precordon/kubelet-watch-wedge): patches spec.unschedulable onto worker
// nodes carrying a sustained hang latch before NHC/SNR reboots
// them, stamps the cordon, and auto-uncordons once every latch
// clears.
package hang

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

	recoveryPacer *heal.RecoveryPacer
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
		recoveryPacer: heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if d != nil {
					return d.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		}),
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
// When ignoreNodeOverloaded is true (small <=3-worker fleet or fleet-wide
// NodeOverloaded with >=2 workers and >=50% of workers affected — e.g.
// correlated hypervisor CPU steal or most workers of a small cluster
// saturated), NodeOverloaded is skipped so cordoning a worker cannot remove
// >=33% of cluster capacity, cause small-fleet cordon/uncordon ping-pong,
// strand 3-replica LocalPV StatefulSets on restart, or force immediate
// CloudNativePG primary switchovers on 3-node clusters. On >=4-worker fleets,
// workers hosting an active CloudNativePG primary pod also skip
// NodeOverloaded-only precordoning because patching spec.unschedulable=true
// triggers an immediate CNPG primary switchover. Real pre-reboot hang latches
// still cordon normally in all cases.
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

// isCNPGPrimaryPod reports whether pod is an active (non-terminal) CloudNativePG
// primary instance. Patching spec.unschedulable=true onto a node hosting a CNPG
// primary triggers an immediate primary switchover in the CNPG operator, so
// NodeOverloaded-only precordoning skips CNPG primary nodes (real pre-reboot
// hang latches still cordon normally).
func isCNPGPrimaryPod(pod *corev1.Pod) bool {
	if pod.Spec.NodeName == "" ||
		pod.Status.Phase == corev1.PodSucceeded ||
		pod.Status.Phase == corev1.PodFailed {
		return false
	}
	if pod.Labels["cnpg.io/cluster"] == "" && pod.Labels["postgresql.cnpg.io/cluster"] == "" {
		return false
	}
	return strings.EqualFold(pod.Labels["cnpg.io/instanceRole"], "primary") ||
		strings.EqualFold(pod.Labels["role"], "primary")
}

func nodeHasOverloadedCondition(n *corev1.Node, report *nodecond.NodeHealthReport, now time.Time) bool {
	if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.NodeOverloaded)); c != nil {
		return c.Status == corev1.ConditionTrue
	}
	return kube.NodeConditionTrueWithReport(n, report, corev1.NodeConditionType(nodecond.NodeOverloaded), now, nodeHangCondHeartbeatMaxAge)
}

func nodeHangLatch(n *corev1.Node, report *nodecond.NodeHealthReport, now time.Time, opts nodeHangSuppressOpts) (latch, stale string) {
	fused := func(t corev1.NodeConditionType, fuse time.Duration) *corev1.NodeCondition {
		c := kube.NodeConditionWithReport(n, report, t, now, nodeHangCondHeartbeatMaxAge)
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
func nodeHangLatchActive(n *corev1.Node, report *nodecond.NodeHealthReport, now time.Time, opts nodeHangSuppressOpts) bool {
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
			if c := kube.NodeCondition(n, t); c != nil {
				if c.Status == corev1.ConditionTrue {
					return true
				}
				continue
			}
			if kube.NodeConditionTrueWithReport(n, report, t, now, 0) {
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
	_, leaseErr := p.deps.AllNodeHealthReportLeases(ctx)
	leaseReadFailed := leaseErr != nil && !apierrors.IsForbidden(leaseErr)
	if leaseReadFailed {
		log.Info("WARN: NodeHealthReport lease list failed — holding stamped precordons (fail closed)",
			"error", leaseErr)
	}
	reports, _ := p.deps.AllNodeHealthReports(ctx)
	reportFor := func(name string) *nodecond.NodeHealthReport {
		if entry, ok := reports[name]; ok {
			return &entry.Report
		}
		return nil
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
		rep := reportFor(n.Name)
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.NebulaIsolated)); c != nil &&
			c.Status == corev1.ConditionTrue {
			nebulaIsolated++
		} else if c == nil && kube.NodeConditionTrueWithReport(n, rep, corev1.NodeConditionType(nodecond.NebulaIsolated), now, nodeHangCondHeartbeatMaxAge) {
			nebulaIsolated++
		}
		if nodeHasOverloadedCondition(n, rep, now) {
			nodeOverloaded++
		}
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.StorageFabricDegraded)); c != nil &&
			c.Status == corev1.ConditionTrue {
			storageFabric++
		} else if c == nil && kube.NodeConditionTrueWithReport(n, rep, corev1.NodeConditionType(nodecond.StorageFabricDegraded), now, nodeHangCondHeartbeatMaxAge) {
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
	smallFleetNodeOverloaded := workers <= 3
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
		log.Info("small fleet (<=3 workers) — ignoring NodeOverloaded for node-hang-precordon",
			"nodeOverloaded", nodeOverloaded, "workers", workers)
	}
	ignoreNodeOverloaded := smallFleetNodeOverloaded || fleetWideNodeOverloaded
	var cnpgPrimaryNodes map[string]bool
	cnpgPodsLookupFailed := false
	if !ignoreNodeOverloaded && nodeOverloaded > 0 {
		pods, podErr := p.deps.AllPods(ctx)
		if podErr != nil {
			p.deps.IncError(ctx)
			log.Info("WARN: list pods for CNPG primary guard failed — deferring NodeOverloaded precordon",
				"error", podErr)
			cnpgPodsLookupFailed = true
		} else {
			for i := range pods {
				if isCNPGPrimaryPod(&pods[i]) {
					if cnpgPrimaryNodes == nil {
						cnpgPrimaryNodes = map[string]bool{}
					}
					cnpgPrimaryNodes[pods[i].Spec.NodeName] = true
				}
			}
		}
	}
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
		rep := reportFor(n.Name)
		nodeSuppress := suppressOpts
		if cnpgPrimaryNodes[n.Name] {
			nodeSuppress.nodeOverloaded = true
			if nodeHasOverloadedCondition(n, rep, now) {
				log.Info("CNPG primary hosted on worker — ignoring NodeOverloaded for node-hang-precordon",
					"node", n.Name)
			}
		}
		if kube.EffectiveAnno(ctx, n, nodeHangPreCordonAnno) == nodeHangPreCordonValue {
			switch {
			case n.Spec.Unschedulable && !leaseReadFailed && !nodeHangLatchActive(n, rep, now, nodeSuppress):
				uncordon = append(uncordon, n.Name)
			case !n.Spec.Unschedulable:
				staleStamp = append(staleStamp, n.Name)
			}
		}
		if _, zf := corr.NodeInFaultedZone(n); zf {
			continue
		}
		latchSuppress := nodeSuppress
		if cnpgPodsLookupFailed {
			latchSuppress.nodeOverloaded = true
		}
		latch, stale := nodeHangLatch(n, rep, now, latchSuppress)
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
	// stale stamps, then the ratio-capped cordon pass, invalidating
	// the node census once after all three passes so maintenance
	// gate evaluations share the memoized census before guarded
	// stateless pod shedding re-reads post-cordon node state.
	var dirtyUncordon, dirtyStamp, dirtyCordon bool
	cordoned, dirtyUncordon = p.uncordonCleared(ctx, log, uncordon, cordoned, nodes)
	dirtyStamp = p.clearStaleStamps(ctx, log, staleStamp, nodes)
	_, dirtyCordon = p.cordonLatched(ctx, log, &sc.Report, nodes, workers, cordoned, now)
	if dirtyUncordon || dirtyStamp || dirtyCordon {
		p.deps.InvalidateNodes(ctx)
	}
	p.shedOverloadedNodes(ctx, log, nodes, reports, now)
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
