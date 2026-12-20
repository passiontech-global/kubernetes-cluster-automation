// kubelet_posture_guard.go — detect-only HeavyCadence health check
// "kubelet-posture-guard" (P0-2): inspects Ready worker nodes for two
// kubelet/CNI capacity-sizing hazards using the shared AllNodes snapshot
// (zero extra API calls):
//  1. zero_memory_reservation: Capacity.Memory - Allocatable.Memory < 256MiB
//     (when both > 0), risking kubelet/kernel OOM without system/kube-reserved.
//  2. podcidr_undersized: IPv4 spec.podCIDR / spec.podCIDRs usable IP count
//     ((1<<(32-prefix))-2) < Allocatable.Pods, causing IP exhaustion before
//     the scheduler stops placing pods on the node.
//
// Emits GaugeLedger-managed node_automation_kubelet_posture_risk{node,reason}
// and 6h-deduped KubeletPostureRisk Warning Events. Strictly zero mutation.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameKubeletPostureGuard is the registry check name for kubelet-posture-guard.
	CheckNameKubeletPostureGuard = "kubelet-posture-guard"

	kubeletPostureMinMemReservationBytes = int64(256 << 20) // 256 MiB
	kubeletPostureReasonZeroMemReserve   = "zero_memory_reservation"
	kubeletPostureReasonPodCIDRSmall     = "podcidr_undersized"
	kubeletPostureEventReason            = "KubeletPostureRisk"
	kubeletPostureEventCooldown          = 6 * time.Hour
	kubeletPostureMaxEventsSweep         = 20
)

var kubeletPostureRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_kubelet_posture_risk",
	Help: "1 while a Ready worker node has insufficient memory reservation (<256Mi) or an undersized IPv4 PodCIDR relative to Allocatable.Pods.",
}, []string{"node", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(kubeletPostureRiskGauge)
}

type kubeletPostureGuardCheck struct {
	localhostProfileEmitted state.GaugeLedger[string]
}

// NewKubeletPostureGuardCheck builds the detect-only HeavyCadence
// kubelet-posture-guard check.
func NewKubeletPostureGuardCheck(d *probefw.Deps) probefw.Check {
	c := &kubeletPostureGuardCheck{}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameKubeletPostureGuard,
		Gauge:         kubeletPostureRiskGauge,
		WhyPrefix:     "kubelet posture risk: ",
		EventCooldown: kubeletPostureEventCooldown,
		EventMaxSweep: kubeletPostureMaxEventsSweep,
		HeavyCadence: &probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameKubeletPostureGuard,
		},
		Run: c.run,
	})
}

func (c *kubeletPostureGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}

	sorted := slices.Clone(nodes)
	slices.SortFunc(sorted, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	for i := range sorted {
		n := &sorted[i]
		if !kube.IsWorkerNode(n) || !kube.NodeReady(n) {
			continue
		}
		if detail, bad := checkNodeMemoryReservation(n); bad {
			emitKubeletPostureRisk(ctx, sc, n, kubeletPostureReasonZeroMemReserve, detail)
		}
		if detail, bad := checkNodePodCIDRSize(n); bad {
			emitKubeletPostureRisk(ctx, sc, n, kubeletPostureReasonPodCIDRSmall, detail)
		}
	}

	var profileRep probefw.SweepReport
	c.auditLocalhostSecurityProfiles(ctx, sc, &profileRep)
	profileRep.Close(&c.localhostProfileEmitted, metrics.LocalhostProfileMissing.DeleteLabelValues)

	return sc.Finish()
}

func checkNodeMemoryReservation(n *corev1.Node) (string, bool) {
	capMem := n.Status.Capacity.Memory()
	allocMem := n.Status.Allocatable.Memory()
	if capMem == nil || allocMem == nil {
		return "", false
	}
	capBytes := capMem.Value()
	allocBytes := allocMem.Value()
	if capBytes <= 0 || allocBytes <= 0 {
		return "", false
	}
	reserved := capBytes - allocBytes
	if reserved >= kubeletPostureMinMemReservationBytes {
		return "", false
	}
	return fmt.Sprintf("Node %s memory reservation %dMi < 256Mi (capacity=%s, allocatable=%s)",
		n.Name, reserved>>20, capMem.String(), allocMem.String()), true
}

func checkNodePodCIDRSize(n *corev1.Node) (string, bool) {
	allocPods, ok := n.Status.Allocatable[corev1.ResourcePods]
	if !ok || allocPods.Value() <= 0 {
		return "", false
	}
	cidrs := n.Spec.PodCIDRs
	if len(cidrs) == 0 && n.Spec.PodCIDR != "" {
		cidrs = []string{n.Spec.PodCIDR}
	}
	if len(cidrs) == 0 {
		return "", false
	}

	var totalUsable int64
	var ipv4CIDRs []string
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		ipv4CIDRs = append(ipv4CIDRs, pfx.String())
		hostBits := 32 - pfx.Bits()
		var usable int64
		if hostBits > 0 && hostBits < 32 {
			usable = max(0, (int64(1)<<hostBits)-2)
		} else if hostBits == 32 {
			usable = (int64(1) << 32) - 2
		}
		totalUsable += usable
	}
	if len(ipv4CIDRs) == 0 || totalUsable >= allocPods.Value() {
		return "", false
	}
	return fmt.Sprintf("Node %s IPv4 PodCIDR(s) %s provide %d usable IPs < allocatable pods %d",
		n.Name, strings.Join(ipv4CIDRs, ","), totalUsable, allocPods.Value()), true
}

func emitKubeletPostureRisk(
	ctx context.Context,
	sc *probefw.SweepContext,
	n *corev1.Node,
	reason, note string,
) {
	key := n.Name + "/" + reason
	sc.Emit(key, []string{n.Name, reason}, fmt.Sprintf("%s (%s)", n.Name, reason))
	if sc.Events == nil {
		return
	}
	sc.Events.Emit(ctx, "kubelet-posture/"+key, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("kubelet-posture."+n.Name+"."+reason, key, sc.Now),
		Namespace: "default",
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       n.Name,
			UID:        n.UID,
		},
		Reason:            kubeletPostureEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameKubeletPostureGuard),
		Now:               sc.Now,
	})
}
