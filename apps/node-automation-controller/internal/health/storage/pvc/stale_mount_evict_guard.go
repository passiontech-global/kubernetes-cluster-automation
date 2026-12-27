// stale_mount_evict_guard.go — health check "stale-mount-evict-guard" (P0-2):
// detects network/FUSE mount ESTALE/ENOTCONN failures via Prometheus metric
// node_agent_network_mount_stale{pod_uid=...} and correlates with the
// NetworkMountStale NodeCondition (gracefully falling back to NodeCondition
// inspection when Prometheus is unconfigured).
//
// Detect-only by default (NODE_AUTOMATION_STALE_MOUNT_EVICT_ENABLED=false).
// When opted in ("true"), PDB-safely evicts ONLY confirmed affected
// controller-owned pods (via probefw.Deps.EvictPodV -> heal.EvictPodV with UID
// precondition), guarded by:
//   - Blast-radius halt: >=2 nodes OR >=50% of nodes sharing the same
//     export/fstype reporting stale mounts simultaneously HALTS all evictions
//     and escalates via heal.Escalate (severity="error").
//   - Skips unowned pods (OwnerReference nil).
//   - Skips DBQuorumLabels pods lacking >=2 healthy Ready siblings.
//   - 30m per-pod cooldown, max 2 evictions per sweep, maintenance mutex &
//     dry-run respected.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameStaleMountEvictGuard is the registry check name for stale-mount-evict-guard.
	CheckNameStaleMountEvictGuard = "stale-mount-evict-guard"

	// EnvStaleMountEvictEnabled opts into PDB-safe eviction of confirmed ESTALE/ENOTCONN pods.
	EnvStaleMountEvictEnabled = "NODE_AUTOMATION_STALE_MOUNT_EVICT_ENABLED"

	// Local constant until nodecond.NetworkMountStale merges from parallel Wave 4 worktree.
	condNetworkMountStale = corev1.NodeConditionType("NetworkMountStale")

	staleMountPromQuery        = `node_agent_network_mount_stale`
	staleMountEventReason      = "StaleMountDetected"
	staleMountHaltEventReason  = "StaleMountEvictionHalted"
	staleMountEventCooldown    = 30 * time.Minute
	staleMountMaxEventsSweep   = 20
	staleMountEvictCooldown    = 30 * time.Minute
	staleMountMaxEvictPerSweep = 2
	staleMountMinMultiNodeHalt = 2
	staleMountMinDBReadySib    = 2
)

var (
	staleMountDetectedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_stale_mount_detected",
		Help: "1 while a pod or node reports an ESTALE/ENOTCONN or hung network mount condition.",
	}, []string{"namespace", "pod", "node", "fstype"})

	staleMountEvictedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_stale_mount_evicted_total",
		Help: "Total confirmed stale-mount pods evicted by stale-mount-evict-guard.",
	}, []string{"namespace", "fstype"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(staleMountDetectedGauge)
	ctrlmetrics.Registry.MustRegister(staleMountEvictedTotal)
}

type staleMountEvictCheck struct {
	evictEnabled   bool
	trackedTargets map[string]bool
}

// NewStaleMountEvictGuardCheck constructs the stale-mount-evict-guard check,
// resolving NODE_AUTOMATION_STALE_MOUNT_EVICT_ENABLED once at construction.
func NewStaleMountEvictGuardCheck(d *probefw.Deps) probefw.Check {
	chk := &staleMountEvictCheck{
		evictEnabled: envx.Gate(EnvStaleMountEvictEnabled, false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameStaleMountEvictGuard,
		Gauge:         staleMountDetectedGauge,
		WhyPrefix:     "stale network mount detected: ",
		EventCooldown: staleMountEventCooldown,
		EventMaxSweep: staleMountMaxEventsSweep,
		Run:           chk.run,
	})
}

type staleMountCandidate struct {
	pod    *corev1.Pod
	node   string
	fstype string
	export string
	detail string
}

func (c *staleMountEvictCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameStaleMountEvictGuard)

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "stale_mounts", Query: staleMountPromQuery},
		},
	})

	nodes, nerr := sc.Deps.AllNodes(ctx)
	if nerr != nil {
		return sc.CarryInfraFinish("list nodes error", fmt.Errorf("list nodes: %w", nerr))
	}

	pods, perr := sc.Deps.AllPods(ctx)
	if perr != nil {
		return sc.CarryInfraFinish("list pods error", fmt.Errorf("list pods: %w", perr))
	}

	// If Prometheus is configured and errored/circuit-open, record Infra while still
	// inspecting NetworkMountStale NodeConditions cleanly.
	if !sw.OK() && !sw.Unconfigured {
		sc.CarryLedgerWhere("prometheus unavailable — carrying prior pod stale-mount verdicts", func(key string, _ []string) bool {
			return strings.HasPrefix(key, "pod/")
		})
		sc.Report.InfraErr(sw.Err)
	}

	var promSamples []promq.Sample
	if sw.OK() {
		promSamples = sw.At(0).Samples
	}

	canonicalizeNode := buildNodeCanonicalizer(nodes)

	podsByUID := make(map[types.UID]*corev1.Pod, len(pods))
	attrPodsByUID := make(map[types.UID]*corev1.Pod, len(pods))
	exportAllNodes := make(map[string]map[string]bool)
	for i := range pods {
		p := &pods[i]
		attrPodsByUID[p.UID] = p
		if p.DeletionTimestamp != nil {
			continue
		}
		podsByUID[p.UID] = p
		for _, expKey := range podNetworkExportKeys(p) {
			addSetEntry(exportAllNodes, expKey, canonicalizeNode(p.Spec.NodeName))
		}
	}

	staleNodes := make(map[string]bool)
	var nodeCondNodes []corev1.Node
	for i := range nodes {
		n := &nodes[i]
		cond := kube.NodeCondition(n, condNetworkMountStale)
		if cond != nil && cond.Status == corev1.ConditionTrue {
			staleNodes[n.Name] = true
			nodeCondNodes = append(nodeCondNodes, *n)
		}
	}

	exportStaleNodes := make(map[string]map[string]bool)
	seenPodUID := make(map[types.UID]bool)
	var candidates []staleMountCandidate
	var promNodesSeen = make(map[string]bool)

	for _, s := range promSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !(s.Value >= 1) {
			continue
		}
		podUID := types.UID(strings.TrimSpace(s.Label("pod_uid", "uid")))
		if podUID == "" {
			continue
		}
		pod := podsByUID[podUID]
		attrPod := attrPodsByUID[podUID]
		nodeName := canonicalizeNode(s.Label("node", "instance"))
		if attrPod != nil && attrPod.Spec.NodeName != "" {
			nodeName = canonicalizeNode(attrPod.Spec.NodeName)
		}
		fstype := cmp.Or(s.Label("fstype"), "network")
		exportKey := normalizeExportKey(s.Label("export", "share", "source"), attrPod)
		if nodeName != "" {
			staleNodes[nodeName] = true
			promNodesSeen[nodeName] = true
			if exportKey != "" {
				addSetEntry(exportStaleNodes, exportKey, nodeName)
				addSetEntry(exportAllNodes, exportKey, nodeName)
			}
		}
		if pod == nil || seenPodUID[pod.UID] {
			continue
		}
		seenPodUID[pod.UID] = true
		detail := fmt.Sprintf("pod %s/%s on node %s reports stale %s mount",
			pod.Namespace, pod.Name, cmp.Or(nodeName, "unknown"), fstype)
		if exportKey != "" {
			detail += fmt.Sprintf(" (%s)", exportKey)
		}
		candidates = append(candidates, staleMountCandidate{
			pod:    pod,
			node:   cmp.Or(nodeName, "unknown"),
			fstype: fstype,
			export: exportKey,
			detail: detail,
		})
	}

	// Emit Gauge + Warning Events for confirmed affected pods.
	slices.SortFunc(candidates, func(a, b staleMountCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})
	for _, cand := range candidates {
		tupleKey := fmt.Sprintf("pod/%s/%s/%s", cand.pod.Namespace, cand.pod.Name, cand.pod.UID)
		sc.Emit(tupleKey, []string{cand.pod.Namespace, cand.pod.Name, cand.node, cand.fstype}, cand.detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "stale-pod."+string(cand.pod.UID), k8sevents.WarningEvent{
				Namespace: cand.pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  cand.pod.Namespace,
					Name:       cand.pod.Name,
					UID:        cand.pod.UID,
				},
				Reason: staleMountEventReason,
				Note:   cand.detail,
			})
		}
	}

	// Emit node-level detections for NetworkMountStale NodeConditions (always when Prometheus
	// is absent, or when the node condition fired without pod-level Prom samples on that node).
	slices.SortFunc(nodeCondNodes, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for i := range nodeCondNodes {
		n := &nodeCondNodes[i]
		cond := kube.NodeCondition(n, condNetworkMountStale)
		if promNodesSeen[n.Name] {
			continue
		}
		detail := fmt.Sprintf("node %s reports %s=True (%s)", n.Name, condNetworkMountStale, strings.TrimSpace(cond.Message))
		tupleKey := "node/" + n.Name
		sc.Emit(tupleKey, []string{"", "", n.Name, "node_condition"}, detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "stale-node."+n.Name, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       n.Name,
					UID:        n.UID,
				},
				Reason: staleMountEventReason,
				Note:   detail,
			})
		}
	}

	// Clear TargetBreaker history for previously tracked controller targets
	// once Prometheus is healthy and no active stale-mount candidates remain
	// for those targets. Run before FleetFaultCorrelator so healthy sweeps
	// still clear tracked targets and exit cleanly without querying correlator.
	activeTargets := make(map[string]bool, len(candidates))
	for _, cand := range candidates {
		activeTargets[staleMountTargetKey(cand.pod, cand.node)] = true
	}
	if sw.OK() && len(c.trackedTargets) > 0 {
		for tk := range c.trackedTargets {
			if !activeTargets[tk] {
				sc.Deps.RecordTargetHealthy(ctx, CheckNameStaleMountEvictGuard, tk)
				delete(c.trackedTargets, tk)
			}
		}
	}

	if len(staleNodes) == 0 && len(candidates) == 0 {
		return sc.Finish()
	}

	corr, corrErr := sc.Deps.FleetFaultCorrelator(ctx)
	if corrErr != nil {
		sc.Log.Info("WARN: stale-mount-evict-guard fleet fault correlator failed — halting evictions (fail closed)",
			"error", corrErr)
		if !apierrors.IsForbidden(corrErr) {
			sc.Report.InfraErr(fmt.Errorf("fleet fault correlator: %w", corrErr))
		}
		return sc.Finish()
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	// Blast-radius halt guard: >=2 nodes OR >=50% nodes sharing the same export/fstype,
	// OR FleetFaultCorrelator SharedStorageFault.
	halted, haltReason, haltSummary := checkStaleMountBlastRadius(staleNodes, exportStaleNodes, exportAllNodes)
	if !halted && corr.SharedStorageFault {
		halted = true
		haltReason = "correlated_shared_storage_fault"
		haltSummary = corr.StorageEvidence
	}
	if halted {
		sc.Report.Find(haltSummary)
		sc.Log.Info("HALT: correlated network stale mounts — freezing all evictions",
			"reason", haltReason, "staleNodes", len(staleNodes), "summary", haltSummary)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "halt."+haltReason, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       metav1.NamespaceDefault,
				},
				Reason: staleMountHaltEventReason,
				Note:   haltSummary,
			})
		}
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameStaleMountEvictGuard,
			Severity:          "error",
			GuardrailReason:   haltReason,
			TargetKind:        "Cluster",
			TargetName:        "storage-fabric",
			EvidenceSummary:   haltSummary,
			ManualRunbookHint: "Inspect shared NFS/CephFS server or storage network before deleting affected pods",
		})
		return sc.Finish()
	}

	if !c.evictEnabled || len(candidates) == 0 {
		return sc.Finish()
	}

	readyByOwner := probefw.ReadyByOwner(pods)
	evictedCount := 0
	for _, cand := range candidates {
		if evictedCount >= staleMountMaxEvictPerSweep {
			sc.Log.V(1).Info("stale-mount-evict-guard reached max evictions per sweep",
				"max", staleMountMaxEvictPerSweep)
			break
		}
		pod := cand.pod
		if n := nodeByName[cand.node]; n != nil {
			if zone, zf := corr.NodeInFaultedZone(n); zf {
				sc.Log.Info("VETO: ZoneFault freezes stale-mount eviction in faulted zone",
					"pod", pod.Namespace+"/"+pod.Name, "node", cand.node, "zone", zone)
				continue
			}
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		if metav1.GetControllerOf(pod) == nil {
			sc.Log.Info("skip stale-mount eviction: unowned pod",
				"pod", pod.Namespace+"/"+pod.Name, "node", cand.node)
			continue
		}
		if kube.HasDBQuorumLabel(pod.Labels) && probefw.ReadySiblings(readyByOwner, pod) < staleMountMinDBReadySib {
			sc.Log.Info("skip stale-mount eviction: DB quorum pod without healthy Ready quorum",
				"pod", pod.Namespace+"/"+pod.Name,
				"readySiblings", probefw.ReadySiblings(readyByOwner, pod))
			continue
		}

		targetKey := staleMountTargetKey(pod, cand.node)
		healKey := probefw.SelfHealKey(CheckNameStaleMountEvictGuard, targetKey)
		outcome := sc.Deps.EvictPodHeal(ctx, sc.Log, probefw.PodEvictOpts{
			Check:             CheckNameStaleMountEvictGuard,
			HealKey:           healKey,
			TargetKey:         targetKey,
			Pod:               pod,
			Cooldown:          staleMountEvictCooldown,
			Now:               sc.Now,
			UseTargetBreaker:  true,
			SkipDefaultMetric: true,
		})
		if outcome == probefw.EvictApplied {
			evictedCount++
			if c.trackedTargets == nil {
				c.trackedTargets = map[string]bool{}
			}
			c.trackedTargets[targetKey] = true
			staleMountEvictedTotal.WithLabelValues(pod.Namespace, cand.fstype).Inc()
			sc.Log.Info("EVICT: stale-mount pod evicted cleanly via policy/v1",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "node", cand.node, "fstype", cand.fstype)
		}
	}

	return sc.Finish()
}

func staleMountTargetKey(pod *corev1.Pod, node string) string {
	key := kube.PodControllerKey(pod)
	if node != "" && node != "unknown" {
		return key + "@" + node
	}
	return key
}

func checkStaleMountBlastRadius(
	staleNodes map[string]bool,
	exportStaleNodes map[string]map[string]bool,
	exportAllNodes map[string]map[string]bool,
) (halted bool, reason, summary string) {
	if len(staleNodes) >= staleMountMinMultiNodeHalt {
		nodeList := make([]string, 0, len(staleNodes))
		for n := range staleNodes {
			nodeList = append(nodeList, n)
		}
		slices.Sort(nodeList)
		return true, "multi_node_stale_mount_correlation",
			fmt.Sprintf("%d nodes simultaneously report stale network mounts (%s); halting evictions to prevent correlated disruption", len(nodeList), strings.Join(nodeList, ", "))
	}

	exportKeys := make([]string, 0, len(exportStaleNodes))
	for k := range exportStaleNodes {
		exportKeys = append(exportKeys, k)
	}
	slices.Sort(exportKeys)
	for _, expKey := range exportKeys {
		staleCount := len(exportStaleNodes[expKey])
		totalCount := len(exportAllNodes[expKey])
		if totalCount >= staleMountMinMultiNodeHalt && staleCount*2 >= totalCount {
			return true, "shared_export_stale_mount_storm",
				fmt.Sprintf("%d/%d nodes (>=50%%) sharing export %q report stale mounts; halting evictions", staleCount, totalCount, expKey)
		}
	}
	return false, "", ""
}

func normalizeExportKey(rawExport string, pod *corev1.Pod) string {
	if s := strings.TrimSpace(rawExport); s != "" {
		return s
	}
	if pod == nil {
		return ""
	}
	keys := podNetworkExportKeys(pod)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

func podNetworkExportKeys(pod *corev1.Pod) []string {
	if pod == nil {
		return nil
	}
	var out []string
	for _, v := range pod.Spec.Volumes {
		switch {
		case v.NFS != nil:
			out = append(out, "nfs:"+v.NFS.Server+":"+v.NFS.Path)
		case v.CephFS != nil:
			out = append(out, "cephfs:"+v.CephFS.Path)
		case v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName != "":
			out = append(out, "pvc:"+pod.Namespace+"/"+v.PersistentVolumeClaim.ClaimName)
		}
	}
	return out
}

func addSetEntry(m map[string]map[string]bool, group, node string) {
	if group == "" || node == "" {
		return
	}
	s := m[group]
	if s == nil {
		s = make(map[string]bool)
		m[group] = s
	}
	s[node] = true
}

// buildNodeCanonicalizer maps Kubernetes Node names, Hostname labels/addresses,
// and InternalIP addresses (with or without :port and IPv6 brackets) onto their
// canonical Node.Name so Prometheus instance labels (e.g. "<ip>:9100") do not
// split one node into distinct staleNodes keys.
func buildNodeCanonicalizer(nodes []corev1.Node) func(string) string {
	aliases := make(map[string]string, len(nodes)*4)
	setAlias := func(alias, canonical string) {
		a := strings.TrimSpace(alias)
		if a == "" || canonical == "" {
			return
		}
		if _, exists := aliases[a]; !exists {
			aliases[a] = canonical
		}
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Name != "" {
			aliases[n.Name] = n.Name
		}
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Name == "" {
			continue
		}
		if hostLabel := n.Labels[corev1.LabelHostname]; hostLabel != "" {
			setAlias(hostLabel, n.Name)
		}
		for _, addr := range n.Status.Addresses {
			switch addr.Type {
			case corev1.NodeHostName:
				setAlias(addr.Address, n.Name)
			case corev1.NodeInternalIP:
				raw := strings.TrimSpace(addr.Address)
				setAlias(raw, n.Name)
				if ip, err := netip.ParseAddr(raw); err == nil {
					setAlias(ip.String(), n.Name)
				}
			}
		}
	}
	return func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" {
			return ""
		}
		if canon, ok := aliases[s]; ok {
			return canon
		}
		host := s
		if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			host = h
		} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			host = strings.TrimSpace(s[1 : len(s)-1])
		}
		if canon, ok := aliases[host]; ok {
			return canon
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if canon, ok := aliases[ip.String()]; ok {
				return canon
			}
		}
		return host
	}
}
