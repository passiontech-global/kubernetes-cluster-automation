// fleet_correlator.go — P04 Unified FleetFaultCorrelator: per-sweep memoized
// correlation across AllNodes detecting SharedStorageFault, UpstreamNTPFault,
// SharedNetworkFault, and ZoneFault(zone) so node-level cordons, evictions, and
// fencing freeze for correlated fleet/infrastructure outages while still
// allowing orthogonal single-node hangs.
package probefw

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CondBGPPeerDown is the BGP peer-down NodeCondition type evaluated by
	// SharedNetworkFault correlation.
	CondBGPPeerDown = "BGPPeerDown"

	fleetCorrelatorWindow          = 10 * time.Minute
	fleetCorrelatorMinWorkers      = 2
	fleetCorrelatorZoneHealthyMaxN = 1
	fleetCorrelatorZoneHealthyMaxD = 5 // <20% degraded
)

type fleetCorrelatorMemoKey struct{}

// ZoneFaultDetail describes a single availability zone exhibiting a
// correlated multi-worker degradation while sibling zones remain healthy.
type ZoneFaultDetail struct {
	Zone            string
	DegradedWorkers []string
	TotalWorkers    int
	HealthySiblings int
	Evidence        string
}

// FleetFaultReport summarizes fleet-wide correlated fault domains computed
// from a cluster Node snapshot.
type FleetFaultReport struct {
	TotalWorkers int

	SharedStorageFault bool
	StorageWorkers     []string
	StorageRemoteWchan bool
	StorageEvidence    string

	UpstreamNTPFault bool
	NTPWorkers       []string
	NTPEvidence      string

	SharedNetworkFault bool
	NetworkWorkers     []string
	NetworkEvidence    string

	ZoneFaults map[string]ZoneFaultDetail
}

// HasZoneFault reports whether zone is currently experiencing a correlated
// multi-worker zone fault while sibling zones remain healthy.
func (r FleetFaultReport) HasZoneFault(zone string) bool {
	if zone == "" || len(r.ZoneFaults) == 0 {
		return false
	}
	_, ok := r.ZoneFaults[zone]
	return ok
}

// NodeInFaultedZone returns n's topology zone and whether that zone is
// currently classified as a correlated ZoneFault.
func (r FleetFaultReport) NodeInFaultedZone(n *corev1.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	z := nodeTopologyZone(n)
	return z, r.HasZoneFault(z)
}

// AnyCorrelatedFault reports whether any correlated fault domain is active.
func (r FleetFaultReport) AnyCorrelatedFault() bool {
	return r.SharedStorageFault || r.UpstreamNTPFault || r.SharedNetworkFault || len(r.ZoneFaults) > 0
}

// FleetFaultCorrelator returns the memoized per-sweep FleetFaultReport computed
// from AllNodes(ctx) and (best-effort) CiliumBGPNodeConfig peer-down states.
func (d *Deps) FleetFaultCorrelator(ctx context.Context) (FleetFaultReport, error) {
	if d == nil {
		return FleetFaultReport{}, nil
	}
	s := sweepSnap(ctx)
	m := s.derivedMemo(fleetCorrelatorMemoKey{})
	val, err := m.get(ctx, func(bool) (any, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		nodes, nerr := d.AllNodes(lctx)
		if nerr != nil {
			return nil, nerr
		}
		var bgpDownNodes map[string]bool
		if d.Dyn != nil {
			if cfgs, _, berr := kube.ListFirstGVR(lctx, k8smeta.CiliumBGPNodeConfigGVRs, d.SafeAllUnstructured); berr == nil {
				bgpDownNodes = bgpDownNodesFromCiliumConfigs(cfgs)
			}
		}
		now := time.Now()
		if d.Now != nil {
			now = d.Now()
		}
		return CorrelateFleetFaultsWithBGP(nodes, bgpDownNodes, now), nil
	})
	if err != nil {
		return FleetFaultReport{}, err
	}
	rep, _ := val.(FleetFaultReport)
	return rep, nil
}

func bgpDownNodesFromCiliumConfigs(cfgs []unstructured.Unstructured) map[string]bool {
	if len(cfgs) == 0 {
		return nil
	}
	var down map[string]bool
	mark := func(node string) {
		if node == "" {
			return
		}
		if down == nil {
			down = make(map[string]bool)
		}
		down[node] = true
	}
	for i := range cfgs {
		cfg := &cfgs[i]
		node := cfg.GetName()
		if node == "" {
			continue
		}
		if cond, ok := k8smeta.ConditionOf(cfg.Object, CondBGPPeerDown); ok && strings.EqualFold(cond.Status, "True") {
			mark(node)
			continue
		}
		instances, ok := k8smeta.NestedSlice(cfg.Object, "status", "bgpInstances")
		if !ok {
			continue
		}
		for _, instRaw := range instances {
			inst, ok := instRaw.(map[string]any)
			if !ok {
				continue
			}
			peers, ok := k8smeta.NestedSlice(inst, "peers")
			if !ok {
				continue
			}
			for _, peerRaw := range peers {
				peerMap, ok := peerRaw.(map[string]any)
				if !ok {
					continue
				}
				sessionState, _ := k8smeta.NestedString(peerMap, "sessionState")
				if !strings.EqualFold(sessionState, "established") {
					mark(node)
					break
				}
			}
			if down[node] {
				break
			}
		}
	}
	return down
}

func nodeTopologyZone(n *corev1.Node) string {
	if n == nil {
		return ""
	}
	if z := strings.TrimSpace(n.Labels[corev1.LabelTopologyZone]); z != "" {
		return z
	}
	return strings.TrimSpace(n.Labels["failure-domain.beta.kubernetes.io/zone"])
}

func isLiveCorrelatedCond(c *corev1.NodeCondition, now time.Time) bool {
	if c == nil || c.Status != corev1.ConditionTrue {
		return false
	}
	if !c.LastHeartbeatTime.IsZero() {
		return now.Sub(c.LastHeartbeatTime.Time) <= fleetCorrelatorWindow &&
			!c.LastHeartbeatTime.Time.After(now.Add(time.Minute))
	}
	if !c.LastTransitionTime.IsZero() {
		return now.Sub(c.LastTransitionTime.Time) <= fleetCorrelatorWindow &&
			!c.LastTransitionTime.Time.After(now.Add(time.Minute))
	}
	return true
}

func hasRemoteStorageEvidence(c *corev1.NodeCondition) bool {
	if c == nil {
		return false
	}
	msg := strings.ToLower(c.Message + " " + c.Reason)
	return strings.Contains(msg, "wchan_class=remote_storage") ||
		strings.Contains(msg, "remote_storage")
}

var sharedStorageFaultConds = []corev1.NodeConditionType{
	corev1.NodeConditionType(nodecond.KernelHungTasks),
	corev1.NodeConditionType(nodecond.CondNetworkMountHung),
	corev1.NodeConditionType(nodecond.StorageFabricDegraded),
	corev1.NodeConditionType(nodecond.FilesystemReadOnly),
	corev1.NodeConditionType(nodecond.ReadonlyFilesystem),
}

var sharedNetworkFaultConds = []corev1.NodeConditionType{
	corev1.NodeConditionType(nodecond.HostNetworkProblems),
	corev1.NodeConditionType(nodecond.HostNetworkProblem),
	corev1.NodeConditionType(nodecond.NebulaIsolated),
	corev1.NodeConditionType(CondBGPPeerDown),
}

var zoneDegradedExtraConds = []corev1.NodeConditionType{
	corev1.NodeMemoryPressure,
	corev1.NodeDiskPressure,
	corev1.NodePIDPressure,
	corev1.NodeNetworkUnavailable,
	corev1.NodeConditionType(nodecond.DiskSlowIO),
	corev1.NodeConditionType(nodecond.FilesystemReadOnly),
	corev1.NodeConditionType(nodecond.ReadonlyFilesystem),
	corev1.NodeConditionType(nodecond.KernelHungTasks),
	corev1.NodeConditionType(nodecond.CondNetworkMountHung),
	corev1.NodeConditionType(nodecond.StorageFabricDegraded),
	corev1.NodeConditionType(nodecond.HostNetworkProblems),
	corev1.NodeConditionType(nodecond.HostNetworkProblem),
	corev1.NodeConditionType(nodecond.NebulaIsolated),
	corev1.NodeConditionType(nodecond.NebulaSlowpath),
	corev1.NodeConditionType(CondBGPPeerDown),
	corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
	corev1.NodeConditionType(nodecond.KubeletRuntimeStall),
	corev1.NodeConditionType(nodecond.NodeOverloaded),
	corev1.NodeConditionType(nodecond.MemoryPSIThrashing),
}

func isWorkerZoneDegraded(n *corev1.Node, now time.Time) bool {
	if !kube.NodeReady(n) {
		return true
	}
	for _, ct := range zoneDegradedExtraConds {
		if isLiveCorrelatedCond(kube.NodeCondition(n, ct), now) {
			return true
		}
	}
	return false
}

// CorrelateFleetFaults computes correlated fault domains across worker nodes
// in nodes at now.
func CorrelateFleetFaults(nodes []corev1.Node, now time.Time) FleetFaultReport {
	return CorrelateFleetFaultsWithBGP(nodes, nil, now)
}

// CorrelateFleetFaultsWithBGP computes correlated fault domains across worker
// nodes in nodes at now, incorporating externally observed BGP peer-down node
// states (e.g., from CiliumBGPNodeConfig CR statuses).
func CorrelateFleetFaultsWithBGP(nodes []corev1.Node, bgpDownNodes map[string]bool, now time.Time) FleetFaultReport {
	if now.IsZero() {
		now = time.Now()
	}

	var rep FleetFaultReport
	storageSeen := map[string]bool{}
	storageCondSet := map[string]bool{}
	ntpSeen := map[string]bool{}
	netSeen := map[string]bool{}
	netCondSet := map[string]bool{}

	type zoneBucket struct {
		total    int
		degraded []string
	}
	zones := map[string]*zoneBucket{}

	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) {
			continue
		}
		rep.TotalWorkers++

		for _, ct := range sharedStorageFaultConds {
			c := kube.NodeCondition(n, ct)
			if !isLiveCorrelatedCond(c, now) {
				continue
			}
			storageSeen[n.Name] = true
			storageCondSet[string(ct)] = true
			if string(ct) == nodecond.KernelHungTasks && hasRemoteStorageEvidence(c) {
				rep.StorageRemoteWchan = true
			}
		}

		if isLiveCorrelatedCond(kube.NodeCondition(n, corev1.NodeConditionType(nodecond.ClockUnsynchronized)), now) {
			ntpSeen[n.Name] = true
		}

		for _, ct := range sharedNetworkFaultConds {
			if isLiveCorrelatedCond(kube.NodeCondition(n, ct), now) {
				netSeen[n.Name] = true
				netCondSet[string(ct)] = true
			}
		}
		if bgpDownNodes[n.Name] {
			netSeen[n.Name] = true
			netCondSet[CondBGPPeerDown] = true
		}

		if z := nodeTopologyZone(n); z != "" {
			b := zones[z]
			if b == nil {
				b = &zoneBucket{}
				zones[z] = b
			}
			b.total++
			if bgpDownNodes[n.Name] || isWorkerZoneDegraded(n, now) {
				b.degraded = append(b.degraded, n.Name)
			}
		}
	}

	if len(storageSeen) >= fleetCorrelatorMinWorkers {
		rep.SharedStorageFault = true
		rep.StorageWorkers = sortedMapKeys(storageSeen)
		conds := sortedMapKeys(storageCondSet)
		extra := ""
		if rep.StorageRemoteWchan {
			extra = " wchan_class=remote_storage"
		}
		rep.StorageEvidence = fmt.Sprintf("SharedStorageFault across %d/%d workers (%s%s): %s",
			len(rep.StorageWorkers), rep.TotalWorkers, strings.Join(conds, ","), extra, strings.Join(rep.StorageWorkers, ","))
	}

	if len(ntpSeen) >= fleetCorrelatorMinWorkers && rep.TotalWorkers > 0 && len(ntpSeen)*5 >= rep.TotalWorkers*2 {
		rep.UpstreamNTPFault = true
		rep.NTPWorkers = sortedMapKeys(ntpSeen)
		rep.NTPEvidence = fmt.Sprintf("UpstreamNTPFault across %d/%d workers (>=40%%) asserting ClockUnsynchronized: %s",
			len(rep.NTPWorkers), rep.TotalWorkers, strings.Join(rep.NTPWorkers, ","))
	}

	if len(netSeen) >= fleetCorrelatorMinWorkers {
		rep.SharedNetworkFault = true
		rep.NetworkWorkers = sortedMapKeys(netSeen)
		conds := sortedMapKeys(netCondSet)
		rep.NetworkEvidence = fmt.Sprintf("SharedNetworkFault across %d/%d workers (%s): %s",
			len(rep.NetworkWorkers), rep.TotalWorkers, strings.Join(conds, ","), strings.Join(rep.NetworkWorkers, ","))
	}

	if len(zones) >= 2 {
		healthyZones := 0
		zoneNames := make([]string, 0, len(zones))
		for z, b := range zones {
			zoneNames = append(zoneNames, z)
			if b.total > 0 && len(b.degraded)*fleetCorrelatorZoneHealthyMaxD < b.total*fleetCorrelatorZoneHealthyMaxN {
				healthyZones++
			}
		}
		slices.Sort(zoneNames)
		for _, z := range zoneNames {
			b := zones[z]
			if len(b.degraded) >= fleetCorrelatorMinWorkers && len(b.degraded)*2 >= b.total && healthyZones >= 1 {
				if rep.ZoneFaults == nil {
					rep.ZoneFaults = make(map[string]ZoneFaultDetail)
				}
				degradedCopy := slices.Clone(b.degraded)
				slices.Sort(degradedCopy)
				rep.ZoneFaults[z] = ZoneFaultDetail{
					Zone:            z,
					DegradedWorkers: degradedCopy,
					TotalWorkers:    b.total,
					HealthySiblings: healthyZones,
					Evidence: fmt.Sprintf("ZoneFault(%s): %d/%d workers degraded while %d sibling zone(s) healthy (%s)",
						z, len(degradedCopy), b.total, healthyZones, strings.Join(degradedCopy, ",")),
				}
			}
		}
	}

	return rep
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
