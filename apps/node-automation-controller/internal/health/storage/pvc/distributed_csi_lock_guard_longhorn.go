// distributed_csi_lock_guard_longhorn.go — Wave 19 #8 strictly observe-only
// Longhorn storage saturation guard inside distributed-csi-lock-guard:
//  1. Scans longhorn-system instance-manager-* pods via memoized AllPods for
//     OOMKilled restarts (>=1 within 30m) and optional PromQL container working
//     set >=80% of memory limit.
//  2. Scans longhorn.io/v1beta2 Volume & Engine CRs (presence-gated O(1) no-op
//     when absent) for concurrent replica rebuilding saturation (>=3 volumes
//     rebuilding simultaneously) and Engine spec.image vs status.currentImage
//     (or longhorn-manager engine-image) version skew.
//
// Emits node_automation_longhorn_saturation{namespace,target,reason},
// cooldown-deduped Warning Events (LonghornStorageSaturated), and heal.Escalate.
// NEVER deletes, evicts, or restarts Longhorn instance-manager pods (bouncing
// instance-manager detaches every live volume on the node).
//
// SYMBOL HYGIENE: every package-private symbol uses the distCSI* prefix.
package pvc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	distCSILonghornNamespace         = "longhorn-system"
	distCSILonghornOOMWindow         = 30 * time.Minute
	distCSILonghornMemRatioMax       = 0.80
	distCSILonghornRebuildSatMin     = 3
	distCSILonghornEventReason       = "LonghornStorageSaturated"
	distCSILonghornReasonIMOOM       = "instance_manager_oom"
	distCSILonghornReasonIMMemHigh   = "instance_manager_memory_high"
	distCSILonghornReasonRebuildSat  = "replica_rebuild_saturation"
	distCSILonghornReasonEngineSkew  = "engine_image_skew"
	distCSILonghornInstanceMemPromQL = `max by (namespace, pod) (max by (namespace, pod, container) (container_memory_working_set_bytes{namespace="longhorn-system",pod=~"instance-manager-.*",container!="POD",container!=""}) / (max by (namespace, pod, container) (kube_pod_container_resource_limits{namespace="longhorn-system",pod=~"instance-manager-.*",resource="memory"}) > 0)) >= 0.80`

	distCSILonghornSnapWarnDepth    = 100
	distCSILonghornSnapCritDepth    = 200
	distCSILonghornSpaceAmpMaxRatio = 2.5
	distCSILonghornSnapEventReason  = "LonghornSnapshotChainBloated"
	distCSILonghornReasonSnapDepth  = "snapshot_chain_depth"
	distCSILonghornReasonSpaceAmp   = "space_amplification"
)

var distCSIGVRLonghornEngine = schema.GroupVersionResource{
	Group:    "longhorn.io",
	Version:  "v1beta2",
	Resource: "engines",
}

var distCSIGVRLonghornSnapshot = schema.GroupVersionResource{
	Group:    "longhorn.io",
	Version:  "v1beta2",
	Resource: "snapshots",
}

type distCSILonghornFinding struct {
	ns     string
	target string
	reason string
	detail string
	ref    corev1.ObjectReference
}

func (c *distCSILockGuardCheck) scanLonghornSaturation(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
) {
	log := sc.Log
	now := sc.Now
	rep := &sc.Report
	var lhRep probefw.SweepReport
	findings := make(map[string]distCSILonghornFinding)

	var imPods []*corev1.Pod
	var managerEngineImage string
	hasLonghornPods := false
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if distCSIIsLonghornInstanceManager(p) {
			hasLonghornPods = true
			imPods = append(imPods, p)
		} else if distCSIIsLonghornManager(p) {
			hasLonghornPods = true
			if managerEngineImage == "" {
				managerEngineImage = distCSILonghornManagerEngineImage(p)
			}
		}
	}

	var enginesScanFailed, volumesScanFailed bool
	var longhornVols []unstructured.Unstructured
	hasLonghornCR := false
	if c.Dyn != nil {
		engines, err := c.SafeAllUnstructured(ctx, distCSIGVRLonghornEngine)
		switch {
		case err == nil:
			if len(engines) > 0 {
				hasLonghornCR = true
			}
			rebuildingCount := 0
			var rebuildingNS string
			for i := range engines {
				eng := &engines[i]
				if eng.GetDeletionTimestamp() != nil {
					continue
				}
				ns, name := eng.GetNamespace(), eng.GetName()
				if distCSILonghornEngineRebuilding(eng.Object) {
					rebuildingCount++
					if rebuildingNS == "" {
						rebuildingNS = ns
					}
				}
				specImg, _ := k8smeta.NestedString(eng.Object, "spec", "image")
				curImg, _ := k8smeta.NestedString(eng.Object, "status", "currentImage")
				if specImg == "" {
					specImg, _ = k8smeta.NestedString(eng.Object, "spec", "engineImage")
				}
				refImg := specImg
				if refImg == "" {
					refImg = managerEngineImage
				}
				if curImg != "" && refImg != "" && curImg != refImg {
					k := ns + "/" + name + "/" + distCSILonghornReasonEngineSkew
					findings[k] = distCSILonghornFinding{
						ns:     ns,
						target: name,
						reason: distCSILonghornReasonEngineSkew,
						detail: fmt.Sprintf("Longhorn Engine %s/%s image skew: currentImage=%s desired=%s", ns, name, curImg, refImg),
						ref: corev1.ObjectReference{
							APIVersion: distCSIGVRLonghornEngine.GroupVersion().String(),
							Kind:       "Engine",
							Namespace:  ns,
							Name:       name,
							UID:        eng.GetUID(),
						},
					}
				}
			}
			if rebuildingCount >= distCSILonghornRebuildSatMin {
				ns := cmp.Or(rebuildingNS, distCSILonghornNamespace)
				k := ns + "/cluster/" + distCSILonghornReasonRebuildSat
				findings[k] = distCSILonghornFinding{
					ns:     ns,
					target: "cluster",
					reason: distCSILonghornReasonRebuildSat,
					detail: fmt.Sprintf("Longhorn concurrent replica rebuild saturation: %d engines actively rebuilding (>=%d)", rebuildingCount, distCSILonghornRebuildSatMin),
					ref: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Namespace",
						Name:       ns,
					},
				}
			}
		case kube.IsCRDAbsent(err):
			// Clean no-op when Engine CRD is absent.
		case apierrors.IsForbidden(err):
			enginesScanFailed = true
			log.V(1).Info("Longhorn Engine list skipped (403) — preserving active gauges", "error", err)
		default:
			enginesScanFailed = true
			rep.InfraErr(fmt.Errorf("list longhorn engines: %w", err))
		}

		// Also check Volume CRs for concurrent degraded/rebuilding saturation if engines did not already trip it.
		vols, verr := c.SafeAllUnstructured(ctx, k8smeta.GVRLonghornVolume)
		switch {
		case verr == nil:
			longhornVols = vols
			if len(vols) > 0 {
				hasLonghornCR = true
			}
			rebuildingVols := 0
			var volNS string
			for i := range vols {
				v := &vols[i]
				if v.GetDeletionTimestamp() != nil {
					continue
				}
				ns := v.GetNamespace()
				robustness, _ := k8smeta.NestedString(v.Object, "status", "robustness")
				stateVal, _ := k8smeta.NestedString(v.Object, "status", "state")
				if strings.EqualFold(robustness, "degraded") && strings.EqualFold(stateVal, "attached") {
					rebuildingVols++
					if volNS == "" {
						volNS = ns
					}
				}
				if specImg, _ := k8smeta.NestedString(v.Object, "spec", "image"); specImg != "" {
					if curImg, _ := k8smeta.NestedString(v.Object, "status", "currentImage"); curImg != "" && curImg != specImg {
						k := ns + "/" + v.GetName() + "/" + distCSILonghornReasonEngineSkew
						if _, exists := findings[k]; !exists {
							findings[k] = distCSILonghornFinding{
								ns:     ns,
								target: v.GetName(),
								reason: distCSILonghornReasonEngineSkew,
								detail: fmt.Sprintf("Longhorn Volume %s/%s engine image skew: currentImage=%s spec.image=%s", ns, v.GetName(), curImg, specImg),
								ref: corev1.ObjectReference{
									APIVersion: k8smeta.GVRLonghornVolume.GroupVersion().String(),
									Kind:       "Volume",
									Namespace:  ns,
									Name:       v.GetName(),
									UID:        v.GetUID(),
								},
							}
						}
					}
				}
			}
			if rebuildingVols >= distCSILonghornRebuildSatMin {
				ns := cmp.Or(volNS, distCSILonghornNamespace)
				k := ns + "/cluster/" + distCSILonghornReasonRebuildSat
				if _, exists := findings[k]; !exists {
					findings[k] = distCSILonghornFinding{
						ns:     ns,
						target: "cluster",
						reason: distCSILonghornReasonRebuildSat,
						detail: fmt.Sprintf("Longhorn concurrent replica rebuild saturation: %d attached degraded volumes (>=%d)", rebuildingVols, distCSILonghornRebuildSatMin),
						ref: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Namespace",
							Name:       ns,
						},
					}
				}
			}
		case kube.IsCRDAbsent(verr):
		case apierrors.IsForbidden(verr):
			volumesScanFailed = true
			log.V(1).Info("Longhorn Volume list skipped (403) — preserving active gauges", "error", verr)
		default:
			volumesScanFailed = true
			rep.InfraErr(fmt.Errorf("list longhorn volumes for saturation: %w", verr))
		}
	}

	if !hasLonghornPods && !hasLonghornCR && !enginesScanFailed && !volumesScanFailed {
		lhRep.Close(&c.emittedLonghorn, distCSILonghornSaturationGauge.DeleteLabelValues)
		var snapRep probefw.SweepReport
		snapRep.Close(&c.emittedLonghornSnap, distCSILonghornSnapshotChainBloatGauge.DeleteLabelValues)
		return
	}

	// 1. instance-manager OOMKilled restarts within 30m.
	for _, p := range imPods {
		if distCSIPodRecentOOMKilled(p, now, distCSILonghornOOMWindow) {
			k := p.Namespace + "/" + p.Name + "/" + distCSILonghornReasonIMOOM
			findings[k] = distCSILonghornFinding{
				ns:     p.Namespace,
				target: p.Name,
				reason: distCSILonghornReasonIMOOM,
				detail: fmt.Sprintf("Longhorn instance-manager pod %s/%s (node=%s) suffered OOMKilled within %s — do NOT bounce (detaches all node volumes); raise instance-manager memory limit",
					p.Namespace, p.Name, p.Spec.NodeName, distCSILonghornOOMWindow),
				ref: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  p.Namespace,
					Name:       p.Name,
					UID:        p.UID,
				},
			}
		}
	}

	// 2. Optional PromQL instance-manager working-set >=80% of memory limit.
	promMemDegraded := false
	if len(imPods) > 0 {
		sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{Name: distCSILonghornReasonIMMemHigh, Query: distCSILonghornInstanceMemPromQL, Optional: true},
			},
		})
		if sw.Skipped() {
			if sw.Degraded() {
				promMemDegraded = true
				err := sw.Err
				if err == nil {
					err = errors.New("prometheus circuit open")
				}
				rep.InfraErr(err)
			}
		} else {
			res := sw.At(0)
			if res.Err != nil {
				promMemDegraded = true
				rep.InfraErr(fmt.Errorf("longhorn instance-manager memory PromQL: %w", res.Err))
			} else {
				for _, s := range res.Samples {
					if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < distCSILonghornMemRatioMax {
						continue
					}
					ns := cmp.Or(s.Namespace(), distCSILonghornNamespace)
					podName := cmp.Or(s.Label("pod"), "instance-manager")
					k := ns + "/" + podName + "/" + distCSILonghornReasonIMMemHigh
					findings[k] = distCSILonghornFinding{
						ns:     ns,
						target: podName,
						reason: distCSILonghornReasonIMMemHigh,
						detail: fmt.Sprintf("Longhorn instance-manager pod %s/%s memory working-set %.1f%% (>=80%% of limit)", ns, podName, s.Value*100),
						ref: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Pod",
							Namespace:  ns,
							Name:       podName,
						},
					}
				}
			}
		}
	}

	keys := make([]string, 0, len(findings))
	for k := range findings {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		f := findings[k]
		lhRep.Flag(distCSILonghornSaturationGauge, k, []string{f.ns, f.target, f.reason})
		rep.Find(f.detail)

		cdKey := "distcsi.lh.sat." + k
		probefw.EmitWarningDeduped(ctx, c.CS, log, sc.Check.EventCooldown(), cdKey, distCSIEventCooldown, now, k8sevents.WarningEvent{
			Namespace:         cmp.Or(f.ns, distCSILonghornNamespace),
			Regarding:         f.ref,
			Reason:            distCSILonghornEventReason,
			Note:              f.detail,
			ReportingInstance: cmp.Or(c.Name, CheckNameDistributedCSILockGuard),
		})
		if f.reason == distCSILonghornReasonIMOOM || f.reason == distCSILonghornReasonRebuildSat {
			heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameDistributedCSILockGuard,
				Severity:          "warning",
				GuardrailReason:   "longhorn_" + f.reason,
				TargetKind:        cmp.Or(f.ref.Kind, "Pod"),
				TargetNamespace:   f.ns,
				TargetName:        f.target,
				EvidenceSummary:   f.detail,
				ManualRunbookHint: "Observe-only (never bounce instance-manager). Increase Longhorn instance-manager memory limits or throttle concurrent replica rebuilds in Longhorn settings.",
			})
		}
	}

	if enginesScanFailed || volumesScanFailed || promMemDegraded {
		lhRep.CarryLedgerTo(&c.emittedLonghorn, "longhorn saturation telemetry unavailable", rep, func(key string, lv []string) bool {
			if _, fresh := findings[key]; fresh || len(lv) < 3 {
				return false
			}
			switch lv[2] {
			case distCSILonghornReasonIMMemHigh:
				return promMemDegraded
			case distCSILonghornReasonRebuildSat, distCSILonghornReasonEngineSkew:
				return enginesScanFailed || volumesScanFailed
			default:
				return false
			}
		})
	}
	lhRep.Close(&c.emittedLonghorn, distCSILonghornSaturationGauge.DeleteLabelValues)

	c.auditLonghornSnapshotChainBloat(ctx, sc, longhornVols, volumesScanFailed)
}

type distCSILonghornSnapFinding struct {
	ns       string
	volume   string
	reason   string
	severity string
	detail   string
	ref      corev1.ObjectReference
}

// auditLonghornSnapshotChainBloat implements Wave 3 P3 #18 (strictly observe-only):
// presence-gated on Longhorn Volume + Snapshot CRs, flagging deep snapshot chains
// (>100 warn, >200 critical) and space amplification (actualSize/size > 2.5x).
func (c *distCSILockGuardCheck) auditLonghornSnapshotChainBloat(
	ctx context.Context,
	sc *probefw.SweepContext,
	vols []unstructured.Unstructured,
	volumesScanFailed bool,
) {
	var snapRep probefw.SweepReport
	defer snapRep.Close(&c.emittedLonghornSnap, distCSILonghornSnapshotChainBloatGauge.DeleteLabelValues)

	log := sc.Log
	now := sc.Now
	rep := &sc.Report

	if volumesScanFailed {
		snapRep.CarryLedgerTo(&c.emittedLonghornSnap, "longhorn volumes list error", rep, nil)
		return
	}
	if c.Dyn == nil || len(vols) == 0 {
		return
	}

	volByKey := make(map[string]*unstructured.Unstructured, len(vols))
	findings := make(map[string]distCSILonghornSnapFinding)

	for i := range vols {
		v := &vols[i]
		if v.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := v.GetNamespace(), v.GetName()
		volByKey[ns+"/"+name] = v

		specSize, okSpec := parseLonghornByteField(v.Object, "spec", "size")
		actualSize, okActual := parseLonghornByteField(v.Object, "status", "actualSize")
		if okSpec && okActual && specSize > 0 {
			ratio := float64(actualSize) / float64(specSize)
			if ratio > distCSILonghornSpaceAmpMaxRatio {
				sev := "warning"
				k := ns + "/" + name + "/" + distCSILonghornReasonSpaceAmp + "/" + sev
				findings[k] = distCSILonghornSnapFinding{
					ns:       ns,
					volume:   name,
					reason:   distCSILonghornReasonSpaceAmp,
					severity: sev,
					detail: fmt.Sprintf("Longhorn Volume %s/%s space amplification %.2fx (>%.1fx: actualSize=%dB size=%dB)",
						ns, name, ratio, distCSILonghornSpaceAmpMaxRatio, actualSize, specSize),
					ref: corev1.ObjectReference{
						APIVersion: k8smeta.GVRLonghornVolume.GroupVersion().String(),
						Kind:       "Volume",
						Namespace:  ns,
						Name:       name,
						UID:        v.GetUID(),
					},
				}
			}
		}
	}

	snapsScanFailed := false
	snaps, serr := c.SafeAllUnstructured(ctx, distCSIGVRLonghornSnapshot)
	switch {
	case serr == nil:
		countsByVol := make(map[string]int)
		for i := range snaps {
			sn := &snaps[i]
			if sn.GetDeletionTimestamp() != nil {
				continue
			}
			ns := sn.GetNamespace()
			volName, _ := k8smeta.NestedString(sn.Object, "spec", "volume")
			if volName == "" {
				volName = sn.GetLabels()["longhornvolume"]
			}
			if volName == "" {
				continue
			}
			countsByVol[ns+"/"+volName]++
		}
		for vk, cnt := range countsByVol {
			var sev string
			switch {
			case cnt > distCSILonghornSnapCritDepth:
				sev = "critical"
			case cnt > distCSILonghornSnapWarnDepth:
				sev = "warning"
			default:
				continue
			}
			ns, volName, _ := strings.Cut(vk, "/")
			ref := corev1.ObjectReference{
				APIVersion: k8smeta.GVRLonghornVolume.GroupVersion().String(),
				Kind:       "Volume",
				Namespace:  ns,
				Name:       volName,
			}
			if v := volByKey[vk]; v != nil {
				ref.UID = v.GetUID()
			}
			k := ns + "/" + volName + "/" + distCSILonghornReasonSnapDepth + "/" + sev
			findings[k] = distCSILonghornSnapFinding{
				ns:       ns,
				volume:   volName,
				reason:   distCSILonghornReasonSnapDepth,
				severity: sev,
				detail: fmt.Sprintf("Longhorn Volume %s/%s has %d snapshots (%s threshold >%d/%d) — snapshot chain bloat degrades IO and risks disk exhaustion",
					ns, volName, cnt, sev, distCSILonghornSnapWarnDepth, distCSILonghornSnapCritDepth),
				ref: ref,
			}
		}
	case kube.IsCRDAbsent(serr):
		// Snapshot CRD absent — keep space amplification findings only.
	case apierrors.IsForbidden(serr):
		snapsScanFailed = true
		log.V(1).Info("longhorn snapshots list skipped (403) — carrying snapshot_chain_depth gauges", "error", serr)
	default:
		snapsScanFailed = true
		rep.InfraErr(fmt.Errorf("list longhorn snapshots: %w", serr))
	}

	keys := make([]string, 0, len(findings))
	for k := range findings {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	pol := heal.ResolvePolicy(ctx, c.Policy)
	for _, k := range keys {
		f := findings[k]
		snapRep.Flag(distCSILonghornSnapshotChainBloatGauge, k, []string{f.ns, f.volume, f.reason, f.severity})
		rep.Find(f.detail)

		cdKey := "distcsi.lh.snapbloat." + k
		probefw.EmitWarningDeduped(ctx, c.CS, log, sc.Check.EventCooldown(), cdKey, distCSIEventCooldown, now, k8sevents.WarningEvent{
			Namespace:         cmp.Or(f.ns, distCSILonghornNamespace),
			Regarding:         f.ref,
			Reason:            distCSILonghornSnapEventReason,
			Note:              f.detail,
			ReportingInstance: cmp.Or(c.Name, CheckNameDistributedCSILockGuard),
		})
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameDistributedCSILockGuard,
			Severity:          f.severity,
			GuardrailReason:   "longhorn_" + f.reason,
			TargetKind:        "Volume",
			TargetNamespace:   f.ns,
			TargetName:        f.volume,
			EvidenceSummary:   f.detail,
			ManualRunbookHint: "Observe-only Longhorn snapshot-chain bloat audit; inspect recurring snapshot retention policies and trigger snapshot purge/cleanup via Longhorn UI/API.",
		})
	}

	if snapsScanFailed {
		snapRep.CarryLedgerTo(&c.emittedLonghornSnap, "longhorn snapshots list unavailable", rep, func(key string, lv []string) bool {
			if _, fresh := findings[key]; fresh || len(lv) < 3 {
				return false
			}
			return lv[2] == distCSILonghornReasonSnapDepth
		})
	}
}

func parseLonghornByteField(obj map[string]any, path ...string) (int64, bool) {
	if n, ok := k8smeta.NestedNumber(obj, path...); ok {
		return n, true
	}
	if s, ok := k8smeta.NestedString(obj, path...); ok {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, false
		}
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			return v, true
		}
		if q, err := resource.ParseQuantity(s); err == nil {
			return q.Value(), true
		}
	}
	return 0, false
}

func distCSIIsLonghornInstanceManager(p *corev1.Pod) bool {
	if p.Namespace != distCSILonghornNamespace && p.Labels["longhorn.io/component"] != "instance-manager" {
		return false
	}
	return strings.HasPrefix(p.Name, "instance-manager-") ||
		p.Labels["longhorn.io/component"] == "instance-manager" ||
		p.Labels["app"] == "longhorn-instance-manager"
}

func distCSIIsLonghornManager(p *corev1.Pod) bool {
	return (p.Namespace == distCSILonghornNamespace || p.Labels["app"] == "longhorn-manager") &&
		(strings.HasPrefix(p.Name, "longhorn-manager-") || p.Labels["app"] == "longhorn-manager")
}

func distCSILonghornManagerEngineImage(p *corev1.Pod) string {
	for _, ctr := range p.Spec.Containers {
		for _, env := range ctr.Env {
			if env.Name == "LONGHORN_ENGINE_IMAGE" && env.Value != "" {
				return env.Value
			}
		}
	}
	return ""
}

func distCSILonghornEngineRebuilding(obj map[string]any) bool {
	if m, ok := k8smeta.NestedMap(obj, "status", "rebuildStatus"); ok && len(m) > 0 {
		for _, raw := range m {
			entry, ok := raw.(map[string]any)
			if !ok {
				return true
			}
			if isReb, _ := k8smeta.NestedBool(entry, "isRebuilding"); isReb {
				return true
			}
			if st, _ := k8smeta.NestedString(entry, "state"); strings.EqualFold(st, "in_progress") || strings.EqualFold(st, "rebuilding") {
				return true
			}
		}
	}
	return false
}

func distCSIPodRecentOOMKilled(p *corev1.Pod, now time.Time, window time.Duration) bool {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			t := cs.State.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
		if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
			t := cs.LastTerminationState.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
	}
	return false
}
