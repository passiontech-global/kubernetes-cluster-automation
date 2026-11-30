// csi_stale_volume_inuse_guard.go — health check "csi-stale-volume-inuse-guard":
// detects Ready nodes whose status.volumesAttached or status.volumesInUse lists
// a volume with zero live non-terminal Pods on that node mounting it, persisted
// >= 15m across sweeps.
//
// Cross-checks PVC/PV volumeHandle & PV name, VolumeAttachments, and L1 node
// conditions (nodecond.CondCSIStaleGlobalMount, nodecond.PodTeardownWedged).
// Emits node_automation_csi_stale_volume_inuse{node,driver,volume} and deduped
// Warning Events (CSIStaleVolumeInUse).
//
// Opt-in heal (NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED=true): bounces
// the matching CSI node-plugin pod on the affected node via heal.DeletePod,
// gated by HealAllowed (maintenance mutex + budget + 1h cooldown),
// heal.TargetBreaker, and a cap of 1 bounce per sweep.
package pvc

import (
	"cmp"
	"context"
	"fmt"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameCSIStaleVolumeInUseGuard is the registry check name for csi-stale-volume-inuse-guard.
	CheckNameCSIStaleVolumeInUseGuard = "csi-stale-volume-inuse-guard"

	csiStaleVolumeMinAge            = 15 * time.Minute
	csiStaleVolumeEventCooldown     = 30 * time.Minute
	csiStaleVolumeHealCooldown      = 1 * time.Hour
	csiStaleVolumeMaxEventsPerSweep = 20
	csiStaleVolumeMaxHealsPerSweep  = 1
	csiStaleVolumeEventReason       = "CSIStaleVolumeInUse"

	csiUniquePrefix   = "kubernetes.io/csi/"
	localUniquePrefix = "kubernetes.io/local-volume/"
)

var csiStaleVolumeInUseGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_csi_stale_volume_inuse",
	Help: "1 while a Ready node lists a volume in VolumesAttached or VolumesInUse with zero live Pods mounting it >=15m.",
}, []string{"node", "driver", "volume"})

func init() {
	ctrlmetrics.Registry.MustRegister(csiStaleVolumeInUseGauge)
}

type csiStaleVolumeInUseGuardCheck struct {
	*probefw.Deps

	bounceEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	healedTargets map[string]bool
}

// NewCSIStaleVolumeInUseGuard constructs the csi-stale-volume-inuse-guard check,
// resolving NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED once at construction.
func NewCSIStaleVolumeInUseGuard(d *probefw.Deps) probefw.Check {
	return &csiStaleVolumeInUseGuardCheck{
		Deps:          d,
		bounceEnabled: envx.Gate("NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED", false),
	}
}

type csiStaleVolumeFinding struct {
	node            *corev1.Node
	uniqueName      string
	driver          string
	volume          string
	inAttached      bool
	inUse           bool
	vaState         string
	l1CSIStaleMount bool
	l1TeardownWedge bool
}

func (c *csiStaleVolumeInUseGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, csiStaleVolumeEventCooldown)

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	pvs, err := c.AllPersistentVolumes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pvs: %w", err)}
	}
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pvcs: %w", err)}
	}

	var rep probefw.SweepReport
	vas, vaErr := c.AllVolumeAttachments(ctx)
	if vaErr != nil {
		if !apierrors.IsForbidden(vaErr) && !kube.IsCRDAbsent(vaErr) {
			rep.InfraErr(fmt.Errorf("list volumeattachments: %w", vaErr))
		}
		vas = nil
	}

	pvByName, pvByCSIKey := indexPVsForVolumeInUse(pvs)
	pvcToPV := indexPVCsToPV(pvcs)
	liveVolsByNode, liveInlineDrivers := indexLivePodVolumesByNode(ctx, pods, pvcToPV, pvByName)
	vaByNodePV := indexVolumeAttachments(vas)

	liveFirstSeen := map[string]bool{}
	var findings []csiStaleVolumeFinding

	for i := range nodes {
		node := &nodes[i]
		if !kube.NodeReady(node) {
			continue
		}
		if len(node.Status.VolumesAttached) == 0 && len(node.Status.VolumesInUse) == 0 {
			continue
		}

		type volPresence struct {
			attached bool
			inUse    bool
		}
		nodeVols := map[string]*volPresence{}
		for _, av := range node.Status.VolumesAttached {
			name := string(av.Name)
			if name == "" {
				continue
			}
			vp := nodeVols[name]
			if vp == nil {
				vp = &volPresence{}
				nodeVols[name] = vp
			}
			vp.attached = true
		}
		for _, u := range node.Status.VolumesInUse {
			name := string(u)
			if name == "" {
				continue
			}
			vp := nodeVols[name]
			if vp == nil {
				vp = &volPresence{}
				nodeVols[name] = vp
			}
			vp.inUse = true
		}

		l1CSI := csiNodeHasTrueCond(node, nodecond.CondCSIStaleGlobalMount)
		l1Wedge := csiNodeHasTrueCond(node, nodecond.PodTeardownWedged)

		for uniqueVol, vp := range nodeVols {
			driver, volID, isCSI := parseUniqueVolumeName(uniqueVol)
			if liveVolsByNode[node.Name][uniqueVol] || liveVolsByNode[node.Name][volID] {
				continue
			}

			var matchedPV *corev1.PersistentVolume
			if isCSI {
				matchedPV = pvByCSIKey[driver+"^"+volID]
				if matchedPV != nil && liveVolsByNode[node.Name][matchedPV.Name] {
					continue
				}
				// Inline CSI ephemeral volumes (e.g. secrets-store CSI) carry
				// generated csi-<hash> handles with no PV object behind them.
				if matchedPV == nil && strings.HasPrefix(volID, "csi-") && liveInlineDrivers[node.Name][driver] {
					continue
				}
			} else if driver == "local-volume" {
				matchedPV = pvByName[volID]
			}

			fsKey := node.Name + "/" + uniqueVol
			liveFirstSeen[fsKey] = true
			if !probefw.Persisted(&c.firstSeen, fsKey, now, csiStaleVolumeMinAge, log) {
				continue
			}

			volLabel := volID
			vaKey := ""
			if matchedPV != nil {
				volLabel = matchedPV.Name
				vaKey = node.Name + "/" + matchedPV.Name
			}
			vaState := "none"
			if vaKey != "" {
				if va, ok := vaByNodePV[vaKey]; ok {
					switch {
					case va.DeletionTimestamp != nil:
						vaState = "terminating"
					case va.Status.Attached:
						vaState = "attached"
					default:
						vaState = "detaching"
					}
				}
			}

			findings = append(findings, csiStaleVolumeFinding{
				node:            node,
				uniqueName:      uniqueVol,
				driver:          driver,
				volume:          volLabel,
				inAttached:      vp.attached,
				inUse:           vp.inUse,
				vaState:         vaState,
				l1CSIStaleMount: l1CSI,
				l1TeardownWedge: l1Wedge,
			})
		}
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	slices.SortFunc(findings, func(a, b csiStaleVolumeFinding) int {
		if x := cmp.Compare(a.node.Name, b.node.Name); x != 0 {
			return x
		}
		if x := cmp.Compare(a.driver, b.driver); x != 0 {
			return x
		}
		return cmp.Compare(a.volume, b.volume)
	})

	activeTargets := map[string]bool{}
	for _, f := range findings {
		tupleKey := f.node.Name + "/" + f.driver + "/" + f.volume
		rep.Emit(csiStaleVolumeInUseGauge, tupleKey,
			[]string{f.node.Name, f.driver, f.volume},
			formatCSIStaleFinding(f))
		if f.driver != "" && f.driver != "local-volume" && f.driver != "unknown" {
			activeTargets[f.node.Name+"/"+f.driver] = true
		}
	}
	for prev := range c.healedTargets {
		if !activeTargets[prev] {
			heal.RecordTargetHealthy(CheckNameCSIStaleVolumeInUseGuard, prev)
			delete(c.healedTargets, prev)
		}
	}

	c.emitCSIStaleEvents(ctx, log, now, findings)

	if c.bounceEnabled && len(findings) > 0 {
		c.maybeBounceCSINodePlugins(ctx, log, now, pods, findings)
	}

	return rep.Result(&c.emitted, csiStaleVolumeInUseGauge.DeleteLabelValues,
		"csi stale volume in-use >=15m: ", ", ")
}

func indexPVsForVolumeInUse(pvs []corev1.PersistentVolume) (map[string]*corev1.PersistentVolume, map[string]*corev1.PersistentVolume) {
	byName := make(map[string]*corev1.PersistentVolume, len(pvs))
	byCSI := make(map[string]*corev1.PersistentVolume)
	for i := range pvs {
		pv := &pvs[i]
		byName[pv.Name] = pv
		if csi := pv.Spec.PersistentVolumeSource.CSI; csi != nil && csi.Driver != "" && csi.VolumeHandle != "" {
			byCSI[csi.Driver+"^"+csi.VolumeHandle] = pv
		}
	}
	return byName, byCSI
}

func indexPVCsToPV(pvcs []corev1.PersistentVolumeClaim) map[string]string {
	out := make(map[string]string, len(pvcs))
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.Spec.VolumeName != "" {
			out[pvc.Namespace+"/"+pvc.Name] = pvc.Spec.VolumeName
		}
	}
	return out
}

func indexLivePodVolumesByNode(
	ctx context.Context,
	pods []corev1.Pod,
	pvcToPV map[string]string,
	pvByName map[string]*corev1.PersistentVolume,
) (map[string]map[string]bool, map[string]map[string]bool) {
	volsByNode := map[string]map[string]bool{}
	inlineByNode := map[string]map[string]bool{}

	addVol := func(node, id string) {
		if id == "" {
			return
		}
		m := volsByNode[node]
		if m == nil {
			m = map[string]bool{}
			volsByNode[node] = m
		}
		m[id] = true
	}

	for i := range pods {
		pod := &pods[i]
		if pod.Spec.NodeName == "" || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		node := pod.Spec.NodeName
		for _, claim := range kube.PodClaimedPVCs(pod) {
			pvName := pvcToPV[pod.Namespace+"/"+claim]
			if pvName == "" {
				continue
			}
			addVol(node, pvName)
			if pv := pvByName[pvName]; pv != nil {
				if csi := pv.Spec.PersistentVolumeSource.CSI; csi != nil {
					addVol(node, csi.VolumeHandle)
					addVol(node, csiUniquePrefix+csi.Driver+"^"+csi.VolumeHandle)
				}
				if pv.Spec.PersistentVolumeSource.Local != nil {
					addVol(node, localUniquePrefix+pv.Name)
				}
			}
		}
		for _, v := range pod.Spec.Volumes {
			if v.CSI != nil && v.CSI.Driver != "" {
				im := inlineByNode[node]
				if im == nil {
					im = map[string]bool{}
					inlineByNode[node] = im
				}
				im[v.CSI.Driver] = true
			}
		}
	}
	return volsByNode, inlineByNode
}

func indexVolumeAttachments(vas []storagev1.VolumeAttachment) map[string]*storagev1.VolumeAttachment {
	out := make(map[string]*storagev1.VolumeAttachment, len(vas))
	for i := range vas {
		va := &vas[i]
		if va.Spec.NodeName == "" || va.Spec.Source.PersistentVolumeName == nil || *va.Spec.Source.PersistentVolumeName == "" {
			continue
		}
		key := va.Spec.NodeName + "/" + *va.Spec.Source.PersistentVolumeName
		if prev, ok := out[key]; !ok || (prev.DeletionTimestamp != nil && va.DeletionTimestamp == nil) {
			out[key] = va
		}
	}
	return out
}

func parseUniqueVolumeName(uniqueVol string) (driver, volID string, isCSI bool) {
	if rest, ok := strings.CutPrefix(uniqueVol, csiUniquePrefix); ok {
		if drv, handle, ok := strings.Cut(rest, "^"); ok && drv != "" {
			return drv, handle, true
		}
		return "unknown", rest, true
	}
	if rest, ok := strings.CutPrefix(uniqueVol, localUniquePrefix); ok {
		return "local-volume", rest, false
	}
	return "unknown", uniqueVol, false
}

func csiNodeHasTrueCond(node *corev1.Node, condType string) bool {
	c := kube.NodeCondition(node, corev1.NodeConditionType(condType))
	return c != nil && c.Status == corev1.ConditionTrue
}

func formatCSIStaleFinding(f csiStaleVolumeFinding) string {
	var lists []string
	if f.inAttached {
		lists = append(lists, "attached")
	}
	if f.inUse {
		lists = append(lists, "in_use")
	}
	var l1 []string
	if f.l1CSIStaleMount {
		l1 = append(l1, nodecond.CondCSIStaleGlobalMount)
	}
	if f.l1TeardownWedge {
		l1 = append(l1, nodecond.PodTeardownWedged)
	}
	l1Str := "none"
	if len(l1) > 0 {
		l1Str = strings.Join(l1, "+")
	}
	return fmt.Sprintf("%s/%s/%s(lists=%s,va=%s,l1=%s)",
		f.node.Name, f.driver, f.volume, strings.Join(lists, "+"), f.vaState, l1Str)
}

func (c *csiStaleVolumeInUseGuardCheck) emitCSIStaleEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []csiStaleVolumeFinding,
) {
	emitted := 0
	for _, f := range findings {
		if emitted >= csiStaleVolumeMaxEventsPerSweep {
			log.Info("SKIP rest: csi-stale-volume-inuse-guard event cap reached",
				"cap", csiStaleVolumeMaxEventsPerSweep)
			break
		}
		cooldownKey := "csistale." + f.node.Name + "." + f.driver + "." + f.volume
		note := fmt.Sprintf(
			"Ready node %s still lists volume %s (driver=%s) with zero live Pods mounting it >=%s (va=%s, l1_stale_mount=%v, l1_teardown_wedged=%v)",
			f.node.Name, f.volume, f.driver, csiStaleVolumeMinAge, f.vaState, f.l1CSIStaleMount, f.l1TeardownWedge)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, csiStaleVolumeEventCooldown, now, kube.WarningEvent{
			Namespace: "default",
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       f.node.Name,
				UID:        f.node.UID,
			},
			Reason:            csiStaleVolumeEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameCSIStaleVolumeInUseGuard),
		}) {
			emitted++
		}
	}
}

func (c *csiStaleVolumeInUseGuardCheck) maybeBounceCSINodePlugins(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	findings []csiStaleVolumeFinding,
) {
	healed := 0
	attemptedTargets := map[string]bool{}
	for _, f := range findings {
		if healed >= csiStaleVolumeMaxHealsPerSweep {
			log.Info("SKIP rest: csi-stale-volume-inuse-guard heal cap reached",
				"cap", csiStaleVolumeMaxHealsPerSweep)
			break
		}
		if f.driver == "" || f.driver == "local-volume" || f.driver == "unknown" {
			continue
		}
		// Bouncing the node-plugin only clears kubelet VolumesInUse; skip
		// controller-attach-only (inAttached without inUse) or attached VA states.
		if !f.inUse || f.vaState == "attached" {
			continue
		}
		targetKey := f.node.Name + "/" + f.driver
		if attemptedTargets[targetKey] {
			continue
		}
		attemptedTargets[targetKey] = true

		csiPod := findCSINodePluginPod(ctx, pods, f.node.Name, f.driver)
		if csiPod == nil {
			log.V(1).Info("no matching CSI node-plugin pod found on node for stale volume bounce",
				"node", f.node.Name, "driver", f.driver)
			continue
		}

		ck := probefw.SelfHealKey(CheckNameCSIStaleVolumeInUseGuard, targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, ck, csiStaleVolumeHealCooldown, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
			return
		case !proceed:
			continue
		}

		if allowed, reason := heal.TryAcquireTarget(CheckNameCSIStaleVolumeInUseGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: CSI stale-volume target circuit open — pod bounce skipped",
				"target", targetKey, "reason", reason)
			continue
		}

		deleted, err := heal.DeletePod(ctx, c.CS, &c.Heals, ck, csiPod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				heal.RefundTarget(CheckNameCSIStaleVolumeInUseGuard, targetKey, now)
				heal.RefundGrant(now)
				log.V(1).Info("WARN: CSI node-plugin pod delete forbidden",
					"pod", csiPod.Namespace+"/"+csiPod.Name, "error", err)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(err, "CSI node-plugin pod delete failed",
				"pod", csiPod.Namespace+"/"+csiPod.Name, "node", f.node.Name, "driver", f.driver)
			continue
		}
		if !deleted {
			heal.RefundTarget(CheckNameCSIStaleVolumeInUseGuard, targetKey, now)
			heal.RefundGrant(now)
			continue
		}

		if c.healedTargets == nil {
			c.healedTargets = map[string]bool{}
		}
		c.healedTargets[targetKey] = true
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameCSIStaleVolumeInUseGuard).Inc()
		healed++
		log.Info("ACTION: bounced CSI node-plugin pod for stale volume in-use",
			"pod", csiPod.Namespace+"/"+csiPod.Name,
			"node", f.node.Name, "driver", f.driver, "volume", f.volume,
			"l1CSIStaleMount", f.l1CSIStaleMount, "l1TeardownWedged", f.l1TeardownWedge)
	}
}

func findCSINodePluginPod(ctx context.Context, pods []corev1.Pod, nodeName, driver string) *corev1.Pod {
	driverLower := strings.ToLower(driver)
	driverToken := primaryCSIDriverToken(driverLower)

	var candidates []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != nodeName || p.Status.Phase != corev1.PodRunning ||
			p.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, p.UID) {
			continue
		}
		if podMatchesCSIDriver(p, driverLower, driverToken) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		aDS := isDaemonSetPod(a)
		bDS := isDaemonSetPod(b)
		if aDS != bDS {
			if aDS {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return candidates[0]
}

func isDaemonSetPod(p *corev1.Pod) bool {
	ctrl := metav1.GetControllerOf(p)
	return ctrl != nil && ctrl.Kind == "DaemonSet"
}

func primaryCSIDriverToken(driverLower string) string {
	for part := range strings.SplitSeq(driverLower, ".") {
		switch part {
		case "", "csi", "driver", "io", "com", "org", "net", "dev", "cloud", "k8s":
			continue
		default:
			return part
		}
	}
	return ""
}

func podMatchesCSIDriver(p *corev1.Pod, driverLower, driverToken string) bool {
	if !isDaemonSetPod(p) {
		return false
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil && strings.Contains(strings.ToLower(v.HostPath.Path), driverLower) {
			return true
		}
	}
	for i := range p.Spec.Containers {
		ct := &p.Spec.Containers[i]
		for _, a := range ct.Args {
			if strings.Contains(strings.ToLower(a), driverLower) {
				return true
			}
		}
		for _, e := range ct.Env {
			if strings.Contains(strings.ToLower(e.Value), driverLower) {
				return true
			}
		}
	}
	nameLower := strings.ToLower(p.Name)
	if strings.Contains(nameLower, driverLower) {
		return true
	}
	if driverToken != "" && strings.Contains(nameLower, "csi") && strings.Contains(nameLower, driverToken) {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
		val := strings.ToLower(p.Labels[k])
		if strings.Contains(val, driverLower) || (driverToken != "" && strings.Contains(val, "csi") && strings.Contains(val, driverToken)) {
			return true
		}
	}
	return false
}
