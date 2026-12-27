// csi_readonly_volume_guard.go — health check "csi-readonly-volume-guard":
// monitors host-level read-only CSI volume remounts via Prometheus metric
// node_host_agent_csi_volume_readonly{node, pod_uid, pv} (clean no-op when
// Prometheus is unconfigured or metric is absent).
//
// Detect-only by default (NODE_AUTOMATION_RO_VOLUME_EVICT_ENABLED=false).
// When opted in ("true"), PDB-safely evicts ONLY confirmed isolated affected
// controller-owned pods via probefw.Deps.EvictPodV (UID precondition), guarded
// by:
//   - Blast-radius halt: >=3 RO PVCs on one node OR >=2 nodes cluster-wide
//     reporting RO CSI volumes HALTS all evictions and escalates via
//     heal.Escalate.
//   - Skips unowned pods (OwnerReference nil).
//   - Skips DBQuorumLabels pods lacking >=2 healthy Ready siblings.
//   - 1h per-PVC cooldown + max 1 eviction per PVC per 6h (escalates via
//     heal.Escalate on repeat within 6h instead of loop-evicting).
//   - Maintenance mutex and DRY_RUN respected.
//
// SYMBOL HYGIENE: package-private symbols use the csiReadonly* prefix.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCSIReadonlyVolumeGuard is the registry check name for
	// csi-readonly-volume-guard.
	CheckNameCSIReadonlyVolumeGuard = "csi-readonly-volume-guard"

	// EnvCSIReadonlyEvictEnabled opts into PDB-safe eviction of pods with
	// isolated read-only CSI volumes.
	EnvCSIReadonlyEvictEnabled = "NODE_AUTOMATION_RO_VOLUME_EVICT_ENABLED"

	csiReadonlyPromQuery = `node_host_agent_csi_volume_readonly > 0`

	csiReadonlyEventDetected      = "CSIReadonlyVolumeDetected"
	csiReadonlyEventHalted        = "CSIReadonlyEvictionHalted"
	csiReadonlyEventRepeatEsc     = "CSIReadonlyRepeatEvictionEscalated"
	csiReadonlyEventCooldown      = 30 * time.Minute
	csiReadonlyMaxEventsSweep     = 20
	csiReadonlyPVCCooldown        = 1 * time.Hour
	csiReadonlyPVCRepeatWindow    = 6 * time.Hour
	csiReadonlyMaxPVCsPerNodeHalt = 3
	csiReadonlyMinNodesHalt       = 2
	csiReadonlyMinDBReadySib      = 2
	csiReadonlyMaxEvictPerSweep   = 2
)

var (
	csiReadonlyDetectedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_csi_readonly_volume_detected",
		Help: "1 while a pod reports a read-only CSI volume mount.",
	}, []string{"namespace", "pod", "node", "pv"})

	csiReadonlyEvictedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_csi_readonly_evicted_total",
		Help: "Total pods surgically evicted by csi-readonly-volume-guard due to isolated read-only CSI mounts.",
	}, []string{"namespace"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(csiReadonlyDetectedGauge)
	ctrlmetrics.Registry.MustRegister(csiReadonlyEvictedTotal)
}

type csiReadonlyVolumeCheck struct {
	evictEnabled bool
	pvcEvicted6h state.CooldownSet
}

// NewCSIReadonlyVolumeGuardCheck constructs the csi-readonly-volume-guard check,
// resolving NODE_AUTOMATION_RO_VOLUME_EVICT_ENABLED (default false) once at construction.
func NewCSIReadonlyVolumeGuardCheck(d *probefw.Deps) probefw.Check {
	chk := &csiReadonlyVolumeCheck{
		evictEnabled: envx.Gate(EnvCSIReadonlyEvictEnabled, false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCSIReadonlyVolumeGuard,
		Gauge:         csiReadonlyDetectedGauge,
		WhyPrefix:     "read-only CSI volume detected: ",
		EventCooldown: csiReadonlyEventCooldown,
		EventMaxSweep: csiReadonlyMaxEventsSweep,
		Run:           chk.run,
	})
}

type csiReadonlyCandidate struct {
	pod    *corev1.Pod
	node   string
	pv     string
	pvcKey string
	detail string
}

func (c *csiReadonlyVolumeCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCSIReadonlyVolumeGuard)
	c.pvcEvicted6h.PruneExpired(sc.Now, csiReadonlyPVCRepeatWindow)

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "csi_readonly", Query: csiReadonlyPromQuery, Optional: true},
		},
	})
	if sw.Unconfigured {
		sc.Log.V(1).Info("csi-readonly-volume-guard skipped: prometheus unconfigured")
		return sc.CarryFinish("prometheus unconfigured")
	}
	if sw.CircuitOpen || sw.Err != nil {
		sc.Log.V(1).Info("csi-readonly-volume-guard skipped: prometheus unavailable", "error", sw.Err)
		return sc.CarryInfraFinish("prometheus unavailable", sw.Err)
	}
	qres := sw.At(0)
	if qres.Err != nil {
		sc.Log.V(1).Info("csi-readonly-volume-guard promql error", "error", qres.Err)
		return sc.CarryInfraFinish("promql error", qres.Err)
	}

	var activeSamples []int
	for i, s := range qres.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		activeSamples = append(activeSamples, i)
	}
	if len(activeSamples) == 0 {
		return sc.Finish()
	}

	pods, perr := sc.Deps.AllPods(ctx)
	if perr != nil {
		return sc.CarryInfraFinish("list pods error", fmt.Errorf("list pods: %w", perr))
	}
	pvcs, pvcErr := sc.Deps.AllPVCs(ctx)
	if pvcErr != nil {
		return sc.CarryInfraFinish("list pvcs error", fmt.Errorf("list pvcs: %w", pvcErr))
	}
	pvs, pvErr := sc.Deps.AllPersistentVolumes(ctx)
	if pvErr != nil {
		return sc.CarryInfraFinish("list pvs error", fmt.Errorf("list pvs: %w", pvErr))
	}

	podsByUID := make(map[types.UID]*corev1.Pod, len(pods))
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp == nil {
			podsByUID[p.UID] = p
		}
	}

	pvcKeyByPV := make(map[string]string, len(pvcs)+len(pvs))
	for i := range pvcs {
		if pvcs[i].Spec.VolumeName != "" {
			pvcKeyByPV[pvcs[i].Spec.VolumeName] = pvcs[i].Namespace + "/" + pvcs[i].Name
		}
	}
	for i := range pvs {
		pv := &pvs[i]
		if _, exists := pvcKeyByPV[pv.Name]; exists {
			continue
		}
		if pv.Spec.ClaimRef != nil && pv.Spec.ClaimRef.Name != "" {
			ns := pv.Spec.ClaimRef.Namespace
			pvcKeyByPV[pv.Name] = cmp.Or(ns, metav1.NamespaceDefault) + "/" + pv.Spec.ClaimRef.Name
		}
	}

	roNodes := map[string]bool{}
	roPVCsByNode := map[string]map[string]bool{}
	seenTuples := map[string]bool{}
	var candidates []csiReadonlyCandidate

	for _, idx := range activeSamples {
		s := qres.Samples[idx]
		podUID := types.UID(strings.TrimSpace(s.Label("pod_uid", "uid")))
		pvName := strings.TrimSpace(s.Label("pv", "persistentvolume", "volume"))
		nodeName := strings.TrimSpace(s.Label("node", "instance"))

		var pod *corev1.Pod
		if podUID != "" {
			pod = podsByUID[podUID]
		}
		if pod != nil && pod.Spec.NodeName != "" {
			nodeName = pod.Spec.NodeName
		}
		nodeKey := cmp.Or(nodeName, "unknown")
		pvcKey := csiReadonlyResolvePVCKey(pvName, pod, pvcKeyByPV)

		roNodes[nodeKey] = true
		if roPVCsByNode[nodeKey] == nil {
			roPVCsByNode[nodeKey] = map[string]bool{}
		}
		roPVCsByNode[nodeKey][cmp.Or(pvcKey, pvName, string(podUID))] = true

		if pod == nil {
			continue
		}
		tupleKey := fmt.Sprintf("pod/%s/%s/%s/%s", pod.Namespace, pod.Name, pod.UID, pvName)
		if seenTuples[tupleKey] {
			continue
		}
		seenTuples[tupleKey] = true

		detail := fmt.Sprintf("pod %s/%s on node %s has read-only CSI volume pv=%s pvc=%s",
			pod.Namespace, pod.Name, nodeKey, cmp.Or(pvName, "unknown"), pvcKey)
		candidates = append(candidates, csiReadonlyCandidate{
			pod:    pod,
			node:   nodeKey,
			pv:     pvName,
			pvcKey: pvcKey,
			detail: detail,
		})
	}

	slices.SortFunc(candidates, func(a, b csiReadonlyCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		if d := cmp.Compare(a.pod.Name, b.pod.Name); d != 0 {
			return d
		}
		return cmp.Compare(a.pv, b.pv)
	})

	for _, cand := range candidates {
		tupleKey := fmt.Sprintf("pod/%s/%s/%s/%s", cand.pod.Namespace, cand.pod.Name, cand.pod.UID, cand.pv)
		sc.Emit(tupleKey, []string{cand.pod.Namespace, cand.pod.Name, cand.node, cand.pv}, cand.detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "ro-pod."+string(cand.pod.UID)+"."+cand.pv, k8sevents.WarningEvent{
				Namespace: cand.pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  cand.pod.Namespace,
					Name:       cand.pod.Name,
					UID:        cand.pod.UID,
				},
				Reason: csiReadonlyEventDetected,
				Note:   cand.detail,
			})
		}
	}

	policy := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	corr, corrErr := sc.Deps.FleetFaultCorrelator(ctx)
	if corrErr != nil {
		sc.Log.Info("WARN: csi-readonly-volume-guard fleet fault correlator failed — halting evictions (fail closed)",
			"error", corrErr)
		if !apierrors.IsForbidden(corrErr) {
			sc.Report.InfraErr(fmt.Errorf("fleet fault correlator: %w", corrErr))
		}
		return sc.Finish()
	}

	halted, haltReason, haltTargetKind, haltTargetName, haltSummary := checkCSIReadonlyBlastRadius(roNodes, roPVCsByNode)
	if !halted && corr.SharedStorageFault {
		halted = true
		haltReason = "correlated_shared_storage_fault"
		haltTargetKind = "Cluster"
		haltTargetName = "storage-csi"
		haltSummary = corr.StorageEvidence
	}
	if halted {
		sc.Log.Info("HALT: correlated read-only CSI volumes — aborting all evictions",
			"reason", haltReason, "roNodes", len(roNodes), "summary", haltSummary)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "ro-halt."+haltReason, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       metav1.NamespaceDefault,
				},
				Reason: csiReadonlyEventHalted,
				Note:   haltSummary,
			})
		}
		policy.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCSIReadonlyVolumeGuard,
			Severity:          "error",
			GuardrailReason:   haltReason,
			TargetKind:        haltTargetKind,
			TargetName:        haltTargetName,
			EvidenceSummary:   haltSummary,
			ManualRunbookHint: "Inspect CSI nodeplugin, storage backend, or block device health across affected nodes before evicting pods.",
		})
		return sc.Finish()
	}

	if !c.evictEnabled || len(candidates) == 0 {
		return sc.Finish()
	}

	var nodeByName map[string]*corev1.Node
	if len(corr.ZoneFaults) > 0 {
		nodes, nerr := sc.Deps.AllNodes(ctx)
		if nerr != nil {
			sc.Log.Info("WARN: csi-readonly-volume-guard node list failed during ZoneFault check — halting evictions (fail closed)",
				"error", nerr)
			if !apierrors.IsForbidden(nerr) {
				sc.Report.InfraErr(fmt.Errorf("list nodes: %w", nerr))
			}
			return sc.Finish()
		}
		nodeByName = make(map[string]*corev1.Node, len(nodes))
		for i := range nodes {
			nodeByName[nodes[i].Name] = &nodes[i]
		}
	}

	readyByOwner := probefw.ReadyByOwner(pods)
	evictedCount := 0
	for _, cand := range candidates {
		if evictedCount >= csiReadonlyMaxEvictPerSweep {
			break
		}
		if n := nodeByName[cand.node]; n != nil {
			if zone, zf := corr.NodeInFaultedZone(n); zf {
				sc.Log.Info("VETO: ZoneFault freezes csi-readonly eviction in faulted zone",
					"pod", cand.pod.Namespace+"/"+cand.pod.Name, "node", cand.node, "zone", zone)
				continue
			}
		}
		pod := cand.pod
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		if metav1.GetControllerOf(pod) == nil {
			sc.Log.Info("skip csi-readonly eviction: unowned pod",
				"pod", pod.Namespace+"/"+pod.Name, "node", cand.node, "pvc", cand.pvcKey)
			continue
		}
		if kube.HasDBQuorumLabel(pod.Labels) && probefw.ReadySiblings(readyByOwner, pod) < csiReadonlyMinDBReadySib {
			sc.Log.Info("skip csi-readonly eviction: DB quorum pod without healthy Ready quorum",
				"pod", pod.Namespace+"/"+pod.Name,
				"readySiblings", probefw.ReadySiblings(readyByOwner, pod))
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameCSIReadonlyVolumeGuard, "pvc/"+cand.pvcKey)
		if sc.Deps.Heals.CooledDown(healKey, csiReadonlyPVCCooldown, sc.Now) {
			sc.Log.V(1).Info("skip csi-readonly eviction: inside 1h per-PVC cooldown",
				"pod", pod.Namespace+"/"+pod.Name, "pvc", cand.pvcKey)
			continue
		}
		if c.pvcEvicted6h.CooledDown(cand.pvcKey, csiReadonlyPVCRepeatWindow, sc.Now) {
			msg := fmt.Sprintf("PVC %s reported read-only CSI mount again within 6h after prior eviction of pod %s/%s — suppressing loop eviction",
				cand.pvcKey, pod.Namespace, pod.Name)
			sc.Log.Info("ESCALATE: repeat read-only CSI mount within 6h cap — suppressing eviction",
				"pod", pod.Namespace+"/"+pod.Name, "pvc", cand.pvcKey, "pv", cand.pv)
			if sc.Events != nil && !sc.Events.Capped() {
				sc.Events.Emit(ctx, "ro-repeat."+cand.pvcKey, k8sevents.WarningEvent{
					Namespace: pod.Namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  pod.Namespace,
						Name:       pod.Name,
						UID:        pod.UID,
					},
					Reason: csiReadonlyEventRepeatEsc,
					Note:   msg,
				})
			}
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameCSIReadonlyVolumeGuard,
				Severity:          "error",
				GuardrailReason:   "csi_readonly_repeat_within_6h",
				TargetKind:        "Pod",
				TargetNamespace:   pod.Namespace,
				TargetName:        pod.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: "Investigate underlying PV/storage filesystem corruption (e.g. fsck, storage volume health) before restarting workloads on this PVC.",
			})
			continue
		}

		outcome := sc.Deps.EvictPodHeal(ctx, sc.Log, probefw.PodEvictOpts{
			Check:             CheckNameCSIReadonlyVolumeGuard,
			HealKey:           healKey,
			TargetKey:         cand.pvcKey,
			Pod:               pod,
			Cooldown:          csiReadonlyPVCCooldown,
			Now:               sc.Now,
			SkipDefaultMetric: true,
		})
		if outcome == probefw.EvictApplied {
			evictedCount++
			c.pvcEvicted6h.Stamp(cand.pvcKey, sc.Now)
			csiReadonlyEvictedTotal.WithLabelValues(pod.Namespace).Inc()
			sc.Log.Info("EVICT: isolated read-only CSI pod evicted safely via policy/v1",
				"pod", pod.Namespace+"/"+pod.Name, "node", cand.node, "pv", cand.pv, "pvc", cand.pvcKey)
		}
	}

	return sc.Finish()
}

func csiReadonlyResolvePVCKey(pvName string, pod *corev1.Pod, pvcKeyByPV map[string]string) string {
	if pvName != "" {
		if key := pvcKeyByPV[pvName]; key != "" {
			return key
		}
	}
	if pod != nil {
		claims := kube.PodClaimedPVCs(pod)
		if len(claims) == 1 {
			return pod.Namespace + "/" + claims[0]
		}
		if pvName != "" {
			return pod.Namespace + "/" + pvName
		}
		return pod.Namespace + "/" + pod.Name
	}
	return cmp.Or(pvName, "unknown")
}

func checkCSIReadonlyBlastRadius(
	roNodes map[string]bool,
	roPVCsByNode map[string]map[string]bool,
) (halted bool, reason, targetKind, targetName, summary string) {
	if len(roNodes) >= csiReadonlyMinNodesHalt {
		nodes := make([]string, 0, len(roNodes))
		for n := range roNodes {
			nodes = append(nodes, n)
		}
		slices.Sort(nodes)
		return true, "csi_readonly_multi_node", "Cluster", "storage-csi",
			fmt.Sprintf("CSI read-only mounts span %d nodes (%s >= %d threshold); evictions halted",
				len(roNodes), strings.Join(nodes, ","), csiReadonlyMinNodesHalt)
	}
	nodeNames := make([]string, 0, len(roPVCsByNode))
	for n := range roPVCsByNode {
		nodeNames = append(nodeNames, n)
	}
	slices.Sort(nodeNames)
	for _, n := range nodeNames {
		pvcs := roPVCsByNode[n]
		if len(pvcs) >= csiReadonlyMaxPVCsPerNodeHalt {
			return true, "csi_readonly_multi_pvc_node", "Node", n,
				fmt.Sprintf("Node %s reports %d distinct read-only CSI PVCs (>= %d threshold); evictions halted",
					n, len(pvcs), csiReadonlyMaxPVCsPerNodeHalt)
		}
	}
	return false, "", "", "", ""
}
