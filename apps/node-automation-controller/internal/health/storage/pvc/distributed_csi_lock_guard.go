// distributed_csi_lock_guard.go — health check "distributed-csi-lock-guard":
// detects:
//  1. Pods stuck ContainerCreating >=10m with FailedMount/FailedAttachVolume
//     Warning Events matching Ceph RBD exclusive lock signatures
//     (`rbd: image .* is locked`, `watcher`), cross-checking whether the
//     previously-attached node is confirmed dead/fenced (`missing_node` or
//     `out-of-service` taint).
//  2. Longhorn longhorn.io/v1beta2 Volume CRs (clean no-op when CRD is absent)
//     in robustness=faulted or state=attaching >=15m, cross-checking attached/
//     previous node death/fence posture.
//
// Emits node_automation_distributed_csi_lock_wedged{namespace,kind,name,reason}
// and cooldown-deduped Warning Events (DistributedCSILockWedged).
//
// Default-on heal (NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED, default true; opt-out with "false"): STRICTLY
// fail-closed unless the previous node is confirmed dead (`missing_node` or
// `out-of-service`). When confirmed dead, bounces the node's `csi-rbdplugin`
// pod via heal.DeletePod (UID-preconditioned, HealAllowed maintenance mutex +
// budget + 1h cooldown, cap 1/sweep).
//
// SYMBOL HYGIENE: every package-private symbol uses the distCSI* prefix.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameDistributedCSILockGuard is the registry check name for distributed-csi-lock-guard.
	CheckNameDistributedCSILockGuard = "distributed-csi-lock-guard"

	distCSIPodStuckMinAge       = 10 * time.Minute
	distCSILonghornAttachMinAge = 15 * time.Minute
	distCSIEventLookback        = 30 * time.Minute
	distCSIEventCooldown        = 30 * time.Minute
	distCSIHealCooldown         = time.Hour
	distCSIMaxHealsPerSweep     = 1
	distCSIEventReason          = "DistributedCSILockWedged"

	distCSIReasonCephRBDLocked   = "ceph_rbd_locked"
	distCSIReasonLonghornFaulted = "longhorn_faulted"
	distCSIReasonLonghornAttach  = "longhorn_attaching_stuck"
	distCSIOldNodeStateMissing   = "missing_node"
	distCSIOldNodeStateOutOfSvc  = "out_of_service"
	distCSIOldNodeStateAlive     = "alive"
	distCSIOldNodeStateUnknown   = "unknown"
)

var distCSIRBDLockRe = regexp.MustCompile(`(?i)(rbd:\s*image\s+.*is\s+locked|rbd:.*\bwatcher\b|\bblacklisted\b.*\bwatcher\b|\bwatcher\b.*\bblacklisted\b|\block(?:ed)?\b.*\bwatcher\b|\bwatcher\b.*\block(?:ed)?\b|\bwatcher=[0-9a-fA-F:.]+|exclusive\s+lock)`)

var distCSIWatcherIPRe = regexp.MustCompile(`(?i)\bwatcher[=\s]+\[?([0-9a-fA-F:.]+)\]?`)

var (
	distCSILockWedgedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_distributed_csi_lock_wedged",
		Help: "1 while a Pod hits a Ceph RBD exclusive lock or a Longhorn Volume is faulted or stuck attaching.",
	}, []string{"namespace", "kind", "name", "reason"})

	distCSICephClusterDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_ceph_cluster_degraded",
		Help: "1 while a Rook-Ceph CephCluster reports HEALTH_ERR, sustained HEALTH_WARN >=15m, inactive PGs, OSD utilization >85%, or hung CephFS MDS clients.",
	}, []string{"namespace", "cluster", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		distCSILockWedgedGauge,
		distCSICephClusterDegradedGauge)
}

type distCSILockGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	emittedCeph   state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewDistributedCSILockGuard constructs the distributed-csi-lock-guard check,
// resolving NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED once at construction.
func NewDistributedCSILockGuard(d *probefw.Deps) probefw.Check {
	return &distCSILockGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", true),
	}
}

type distCSIBounceCandidate struct {
	pod          *corev1.Pod
	targetNode   string
	oldNode      string
	oldNodeState string
}

func (c *distCSILockGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, distCSIEventCooldown)

	var rep probefw.SweepReport
	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, distCSILockWedgedGauge.DeleteLabelValues,
			"distributed csi lock wedged: ", ", ")
	}
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "node list error")
		rep.InfraErr(fmt.Errorf("list nodes: %w", err))
		return rep.Result(&c.emitted, distCSILockWedgedGauge.DeleteLabelValues,
			"distributed csi lock wedged: ", ", ")
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	events, evErr := c.AllEvents(ctx)
	if evErr != nil && !apierrors.IsForbidden(evErr) {
		rep.InfraErr(fmt.Errorf("list events: %w", evErr))
	}
	vas, vaErr := c.AllVolumeAttachments(ctx)
	if vaErr != nil && !apierrors.IsForbidden(vaErr) && !kube.IsCRDAbsent(vaErr) {
		rep.InfraErr(fmt.Errorf("list volumeattachments: %w", vaErr))
	}
	pvcs, pvcErr := c.AllPVCs(ctx)
	if pvcErr != nil && !apierrors.IsForbidden(pvcErr) {
		rep.InfraErr(fmt.Errorf("list pvcs: %w", pvcErr))
	}

	liveFirstSeen := map[string]bool{}

	var bounceCandidates []distCSIBounceCandidate
	if evErr != nil {
		reason := "events list error"
		if apierrors.IsForbidden(evErr) {
			reason = "events list forbidden (403)"
		}
		rep.CarryLedgerWhere(&c.emitted, reason, func(_ string, lv []string) bool {
			return len(lv) > 3 && lv[3] == distCSIReasonCephRBDLocked
		})
	} else {
		bounceCandidates = c.scanCephRBDLocks(ctx, log, now, pods, events, nodeByName, vas, pvcs, &rep, liveFirstSeen)
	}
	lhScanFailed := c.scanLonghornVolumes(ctx, log, now, nodeByName, &rep, liveFirstSeen)
	cephScanFailed := c.scanCephClusterHealth(ctx, log, now, pods, &rep, liveFirstSeen)

	c.firstSeen.Prune(func(k string) bool {
		if evErr != nil && strings.HasPrefix(k, "rbd/") {
			return true
		}
		if lhScanFailed && strings.HasPrefix(k, "lh-attach/") {
			return true
		}
		if cephScanFailed && strings.HasPrefix(k, "ceph-warn/") {
			return true
		}
		return liveFirstSeen[k]
	})

	if c.healEnabled && len(bounceCandidates) > 0 {
		c.healCSIRBDPlugins(ctx, log, now, pods, bounceCandidates)
	}

	return rep.Result(&c.emitted, distCSILockWedgedGauge.DeleteLabelValues,
		"distributed csi lock wedged: ", ", ")
}

func (c *distCSILockGuardCheck) scanCephRBDLocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	events []corev1.Event,
	nodeByName map[string]*corev1.Node,
	vas []storagev1.VolumeAttachment,
	pvcs []corev1.PersistentVolumeClaim,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) []distCSIBounceCandidate {
	rbdEventMsgByPod := map[string]string{}
	for i := range events {
		ev := &events[i]
		if ev.Type != corev1.EventTypeWarning || ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		if ev.Reason != "FailedMount" && ev.Reason != "FailedAttachVolume" {
			continue
		}
		evTime := distCSIEventTime(ev)
		if !evTime.IsZero() && k8sevents.AgeAtLeast(evTime, now, distCSIEventLookback) {
			continue
		}
		if !distCSIRBDLockRe.MatchString(ev.Message) {
			continue
		}
		podKey := ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
		if rbdEventMsgByPod[podKey] == "" {
			rbdEventMsgByPod[podKey] = ev.Message
		}
	}

	if len(rbdEventMsgByPod) == 0 {
		return nil
	}

	pvcToPV := make(map[string]string, len(pvcs))
	for i := range pvcs {
		if pvcs[i].Spec.VolumeName != "" {
			pvcToPV[pvcs[i].Namespace+"/"+pvcs[i].Name] = pvcs[i].Spec.VolumeName
		}
	}
	vaNodesByPV := map[string][]string{}
	for i := range vas {
		if vas[i].Spec.Source.PersistentVolumeName != nil {
			pvName := *vas[i].Spec.Source.PersistentVolumeName
			if vas[i].Spec.NodeName != "" {
				vaNodesByPV[pvName] = append(vaNodesByPV[pvName], vas[i].Spec.NodeName)
			}
		}
	}
	nodeByIP := map[string]string{}
	for name, n := range nodeByName {
		for _, addr := range n.Status.Addresses {
			if addr.Address != "" {
				nodeByIP[addr.Address] = name
			}
		}
	}

	var candidates []distCSIBounceCandidate
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
			continue
		}
		if !distCSIPodContainerCreating(pod) {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		msg := rbdEventMsgByPod[podKey]
		if msg == "" {
			continue
		}
		since := pod.CreationTimestamp.Time
		fsKey := "rbd/" + podKey
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, distCSIPodStuckMinAge, liveFirstSeen, log) {
			continue
		}

		oldNode, oldState := distCSIResolveOldNode(pod, msg, pvcToPV, vaNodesByPV, nodeByIP, nodeByName)
		rep.Emit(distCSILockWedgedGauge, "Pod/"+podKey+"/"+distCSIReasonCephRBDLocked,
			[]string{pod.Namespace, "Pod", pod.Name, distCSIReasonCephRBDLocked},
			fmt.Sprintf("Pod %s stuck ContainerCreating >=%s (Ceph RBD lock; oldNode=%s:%s)", podKey, distCSIPodStuckMinAge, oldNode, oldState))

		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "distcsi.pod."+podKey, distCSIEventCooldown, now, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason:            distCSIEventReason,
			Note:              fmt.Sprintf("Pod %s stuck ContainerCreating >=10m due to Ceph RBD exclusive lock (oldNode=%s state=%s)", podKey, oldNode, oldState),
			ReportingInstance: c.Name,
		})

		if oldState == distCSIOldNodeStateMissing || oldState == distCSIOldNodeStateOutOfSvc {
			candidates = append(candidates, distCSIBounceCandidate{
				pod:          pod,
				targetNode:   pod.Spec.NodeName,
				oldNode:      oldNode,
				oldNodeState: oldState,
			})
		}
	}
	return candidates
}

func distCSIPodContainerCreating(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "ContainerCreating" {
			return true
		}
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "ContainerCreating" {
			return true
		}
	}
	return false
}

func distCSIEventTime(ev *corev1.Event) time.Time {
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}

func distCSIResolveOldNode(
	pod *corev1.Pod,
	msg string,
	pvcToPV map[string]string,
	vaNodesByPV map[string][]string,
	nodeByIP map[string]string,
	nodeByName map[string]*corev1.Node,
) (string, string) {
	// 1. Cross-check VolumeAttachments for pod's claimed PVCs on another node.
	for _, claim := range kube.PodClaimedPVCs(pod) {
		pvName := pvcToPV[pod.Namespace+"/"+claim]
		if pvName == "" {
			continue
		}
		for _, nName := range vaNodesByPV[pvName] {
			if nName != "" && nName != pod.Spec.NodeName {
				return nName, distCSIClassifyNode(nodeByName[nName])
			}
		}
	}
	// 2. Cross-check watcher=<ip> / watcher <ip> via netip.ParseAddr, then
	// deterministic longest-token boundary scan against known node addresses.
	for _, m := range distCSIWatcherIPRe.FindAllStringSubmatch(msg, -1) {
		if len(m) < 2 {
			continue
		}
		if addr, err := netip.ParseAddr(m[1]); err == nil {
			if nName := nodeByIP[addr.String()]; nName != "" && nName != pod.Spec.NodeName {
				return nName, distCSIClassifyNode(nodeByName[nName])
			}
		}
	}
	ips := make([]string, 0, len(nodeByIP))
	for ip := range nodeByIP {
		if ip != "" {
			ips = append(ips, ip)
		}
	}
	slices.SortFunc(ips, func(a, b string) int {
		if d := cmp.Compare(len(b), len(a)); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})
	for _, ip := range ips {
		nName := nodeByIP[ip]
		if nName != pod.Spec.NodeName && distCSIContainsIPToken(msg, ip) {
			return nName, distCSIClassifyNode(nodeByName[nName])
		}
	}
	// 3. Check explicit node name hint deterministically (longest token first)
	// with hostname token boundaries.
	names := make([]string, 0, len(nodeByName))
	for name := range nodeByName {
		if name != "" {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := cmp.Compare(len(b), len(a)); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})
	for _, name := range names {
		if name != pod.Spec.NodeName && distCSIContainsHostToken(msg, name) {
			return name, distCSIClassifyNode(nodeByName[name])
		}
	}
	return "", distCSIOldNodeStateUnknown
}

func distCSIContainsIPToken(msg, ip string) bool {
	isV6 := strings.Contains(ip, ":")
	isPart := func(b byte) bool {
		if b >= '0' && b <= '9' {
			return true
		}
		if !isV6 {
			return b == '.'
		}
		return (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':'
	}
	return distCSIContainsBoundedToken(msg, ip, isPart)
}

func distCSIContainsHostToken(msg, host string) bool {
	isPart := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
	}
	return distCSIContainsBoundedToken(msg, host, isPart)
}

func distCSIContainsBoundedToken(s, tok string, isPart func(byte) bool) bool {
	if tok == "" {
		return false
	}
	for start := 0; start <= len(s)-len(tok); {
		idx := strings.Index(s[start:], tok)
		if idx < 0 {
			return false
		}
		pos := start + idx
		leftOK := pos == 0 || !isPart(s[pos-1])
		rightPos := pos + len(tok)
		rightOK := rightPos == len(s) || !isPart(s[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func distCSIClassifyNode(n *corev1.Node) string {
	if n == nil {
		return distCSIOldNodeStateMissing
	}
	if kube.NodeHasOutOfServiceTaint(n) {
		return distCSIOldNodeStateOutOfSvc
	}
	return distCSIOldNodeStateAlive
}

func (c *distCSILockGuardCheck) scanLonghornVolumes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) bool {
	if c.Dyn == nil {
		return false
	}
	vols, err := c.SafeAllUnstructured(ctx, k8smeta.GVRLonghornVolume)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "longhorn volume list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "Volume"
			})
			return true
		}
		rep.CarryLedgerWhere(&c.emitted, "longhorn volume list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "Volume"
		})
		rep.InfraErr(fmt.Errorf("list longhorn volumes: %w", err))
		return true
	}

	for i := range vols {
		v := &vols[i]
		if v.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := v.GetNamespace(), v.GetName()
		robustness, _ := k8smeta.NestedString(v.Object, "status", "robustness")
		stateVal, _ := k8smeta.NestedString(v.Object, "status", "state")
		nodeID, _ := k8smeta.NestedString(v.Object, "status", "currentNodeID")
		if nodeID == "" {
			nodeID, _ = k8smeta.NestedString(v.Object, "spec", "nodeID")
		}
		nodeState := distCSIOldNodeStateUnknown
		if nodeID != "" {
			nodeState = distCSIClassifyNode(nodeByName[nodeID])
		}

		switch {
		case strings.EqualFold(robustness, "faulted"):
			rep.Emit(distCSILockWedgedGauge, "Longhorn/"+ns+"/"+name+"/"+distCSIReasonLonghornFaulted,
				[]string{ns, "Volume", name, distCSIReasonLonghornFaulted},
				fmt.Sprintf("Longhorn Volume %s/%s robustness=faulted (node=%s:%s)", ns, name, nodeID, nodeState))
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "distcsi.lh.faulted."+ns+"."+name, distCSIEventCooldown, now, k8sevents.WarningEvent{
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.GVRLonghornVolume.GroupVersion().String(),
					Kind:       "Volume",
					Namespace:  ns,
					Name:       name,
					UID:        v.GetUID(),
				},
				Reason:            distCSIEventReason,
				Note:              fmt.Sprintf("Longhorn Volume %s/%s robustness=faulted (node=%s state=%s)", ns, name, nodeID, nodeState),
				ReportingInstance: c.Name,
			})

		case strings.EqualFold(stateVal, "attaching"):
			fsKey := "lh-attach/" + ns + "/" + name
			liveFirstSeen[fsKey] = true
			if !probefw.Persisted(&c.firstSeen, fsKey, now, distCSILonghornAttachMinAge, log) {
				continue
			}
			rep.Emit(distCSILockWedgedGauge, "Longhorn/"+ns+"/"+name+"/"+distCSIReasonLonghornAttach,
				[]string{ns, "Volume", name, distCSIReasonLonghornAttach},
				fmt.Sprintf("Longhorn Volume %s/%s state=attaching >=%s (node=%s:%s)", ns, name, distCSILonghornAttachMinAge, nodeID, nodeState))
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "distcsi.lh.attach."+ns+"."+name, distCSIEventCooldown, now, k8sevents.WarningEvent{
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.GVRLonghornVolume.GroupVersion().String(),
					Kind:       "Volume",
					Namespace:  ns,
					Name:       name,
					UID:        v.GetUID(),
				},
				Reason:            distCSIEventReason,
				Note:              fmt.Sprintf("Longhorn Volume %s/%s stuck attaching >=15m (node=%s state=%s)", ns, name, nodeID, nodeState),
				ReportingInstance: c.Name,
			})
		}
	}
	return false
}

func (c *distCSILockGuardCheck) healCSIRBDPlugins(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	candidates []distCSIBounceCandidate,
) {
	slices.SortFunc(candidates, func(a, b distCSIBounceCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameDistributedCSILockGuard)
	bounced := 0
	for _, cand := range candidates {
		if bounced >= distCSIMaxHealsPerSweep {
			break
		}
		if cand.targetNode == "" {
			continue
		}
		pluginPod := distCSIFindRBDPluginOnNode(pods, cand.targetNode)
		if pluginPod == nil {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameDistributedCSILockGuard, "csi-rbdplugin/"+cand.targetNode)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeNode, NodeName: cand.targetNode, Heals: &c.Heals, Key: healKey, Cooldown: distCSIHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		deleted, derr := heal.DeletePod(ctx, c.CS, &c.Heals, healKey, pluginPod, now)
		if derr != nil {
			if apierrors.IsForbidden(derr) {
				c.RefundGrant(ctx, now)
				log.V(1).Info("csi-rbdplugin pod delete forbidden (403) — deferred",
					"pluginPod", pluginPod.Namespace+"/"+pluginPod.Name, "node", cand.targetNode)
				continue
			}
			c.IncError(ctx)
			log.Error(derr, "csi-rbdplugin pod delete failed",
				"pluginPod", pluginPod.Namespace+"/"+pluginPod.Name, "node", cand.targetNode)
			continue
		}
		if !deleted {
			c.RefundGrant(ctx, now)
			continue
		}
		c.Census.MarkPodDeleted(pluginPod.UID)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameDistributedCSILockGuard).Inc()
		bounced++
		log.Info("DELETE: bounced csi-rbdplugin pod after confirmed dead old node",
			"pluginPod", pluginPod.Namespace+"/"+pluginPod.Name,
			"targetNode", cand.targetNode,
			"oldNode", cand.oldNode,
			"oldNodeState", cand.oldNodeState)
	}
}

func distCSITrustedNamespace(ns string) bool {
	switch ns {
	case "rook-ceph", "ceph-csi", "kube-system", "storage-system", "csi-system", "rook-ceph-external", "openshift-storage":
		return true
	default:
		return false
	}
}

func distCSIFindRBDPluginOnNode(pods []corev1.Pod, nodeName string) *corev1.Pod {
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning || p.Spec.NodeName != nodeName {
			continue
		}
		if !distCSITrustedNamespace(p.Namespace) {
			continue
		}
		ctrl := metav1.GetControllerOf(p)
		if ctrl == nil || ctrl.Kind != "DaemonSet" {
			continue
		}
		if strings.HasPrefix(p.Name, "csi-rbdplugin") && !strings.Contains(p.Name, "provisioner") {
			return p
		}
		if p.Labels["app"] == "csi-rbdplugin" || p.Labels["app.kubernetes.io/name"] == "csi-rbdplugin" {
			return p
		}
	}
	return nil
}
