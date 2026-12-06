// autoscaler_quota_posture_guard_vpa.go — P2-3 VPA unschedulable
// recommendation / EvictedByVPA thrash audit for autoscaler-quota-posture-guard.
// Strictly detect-only.
package resources

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	autoscalerVPAUnschedEventReason = "VPAUnschedulableRecommendation"

	autoscalerVPAEvictionWindow     = time.Hour
	autoscalerVPAEvictionFutureSkew = time.Minute
	autoscalerVPAEvictionThreshold  = 5

	vpaReasonCPUExceedsAlloc = "cpu_exceeds_node_allocatable"
	vpaReasonMemExceedsAlloc = "memory_exceeds_node_allocatable"
	vpaReasonEvictionThrash  = "eviction_thrash"
)

type vpaTargetRefEntry struct {
	vpaName string
	ns      string
	kind    string
	target  string
	uid     types.UID
}

func (c *autoscalerPostureCheck) autoscalerPostureAuditVPAUnschedulable(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vpaUnschedRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if c.Dyn == nil {
		return
	}
	vpas, vpaAvail, vpaBlocked := c.ListOptionalCRD(ctx, log, autoscalerPostureVPAGVR, probefw.OptionalCRDOpts{
		Kind:       "VerticalPodAutoscaler",
		Rep:        vpaUnschedRep,
		SummaryRep: summaryRep,
		Ledger:     &c.vpaUnschedEmitted,
	})
	if vpaBlocked || !vpaAvail {
		return
	}

	nodes, nodeErr := c.AllNodes(ctx)
	nodesOK := false
	var maxCPU, maxMem resource.Quantity
	hasReadyWorker := false
	if nodeErr != nil {
		if apierrors.IsForbidden(nodeErr) {
			log.V(1).Info("Node list skipped (403) — VPA allocatable check deferred", "error", nodeErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
		}
		vpaUnschedRep.CarryLedgerTo(&c.vpaUnschedEmitted, "node list skipped", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 3 && (lv[2] == vpaReasonCPUExceedsAlloc || lv[2] == vpaReasonMemExceedsAlloc)
		})
	} else {
		nodesOK = true
		for i := range nodes {
			n := &nodes[i]
			if n.DeletionTimestamp != nil || !kube.IsWorkerNode(n) || !kube.NodeReady(n) {
				continue
			}
			hasReadyWorker = true
			if cpu, ok := n.Status.Allocatable[corev1.ResourceCPU]; ok && cpu.Cmp(maxCPU) > 0 {
				maxCPU = cpu.DeepCopy()
			}
			if mem, ok := n.Status.Allocatable[corev1.ResourceMemory]; ok && mem.Cmp(maxMem) > 0 {
				maxMem = mem.DeepCopy()
			}
		}
	}

	var vpaRefs []vpaTargetRefEntry
	vpaUIDByKey := map[string]types.UID{}
	for i := range vpas {
		vpa := &vpas[i]
		if vpa.GetDeletionTimestamp() != nil {
			continue
		}
		ns := vpa.GetNamespace()
		name := vpa.GetName()
		vpaUIDByKey[ns+"/"+name] = vpa.GetUID()
		tk, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "kind")
		tn, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "name")
		if tn != "" {
			vpaRefs = append(vpaRefs, vpaTargetRefEntry{
				vpaName: name,
				ns:      ns,
				kind:    tk,
				target:  tn,
				uid:     vpa.GetUID(),
			})
		}

		if !nodesOK || !hasReadyWorker {
			continue
		}
		sumCPU, sumMem := vpaTargetRecommendationSums(vpa)
		if !maxCPU.IsZero() && sumCPU.Cmp(maxCPU) > 0 {
			c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, ns, name, vpa.GetUID(),
				vpaReasonCPUExceedsAlloc,
				fmt.Sprintf("VPA %s/%s target CPU %s exceeds max Ready worker allocatable %s",
					ns, name, sumCPU.String(), maxCPU.String()))
		}
		if !maxMem.IsZero() && sumMem.Cmp(maxMem) > 0 {
			c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, ns, name, vpa.GetUID(),
				vpaReasonMemExceedsAlloc,
				fmt.Sprintf("VPA %s/%s target memory %s exceeds max Ready worker allocatable %s",
					ns, name, sumMem.String(), maxMem.String()))
		}
	}

	events, evErr := c.EventsWithReason(ctx, "EvictedByVPA")
	if evErr != nil {
		if apierrors.IsForbidden(evErr) {
			log.V(1).Info("Event list skipped (403) — EvictedByVPA check deferred", "error", evErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
		vpaUnschedRep.CarryLedgerTo(&c.vpaUnschedEmitted, "event list skipped", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == vpaReasonEvictionThrash
		})
		return
	}

	evictCounts := map[string]int{}
	evictDisplay := map[string]struct{ ns, vpaName, workload string }{}
	for i := range events {
		ev := &events[i]
		ts := vpaEventTimestamp(ev)
		if ts.IsZero() || now.Sub(ts) > autoscalerVPAEvictionWindow || ts.Sub(now) > autoscalerVPAEvictionFutureSkew {
			continue
		}
		ns := ev.Namespace
		if ns == "" {
			ns = ev.InvolvedObject.Namespace
		}
		if ns == "" {
			continue
		}
		vpaName, workloadLabel := c.resolveVPAThrashAttribution(ctx, ns, ev.InvolvedObject, vpaRefs)
		key := ns + "/" + vpaName
		cnt := vpaEventCountInWindow(ev, now)
		evictCounts[key] += cnt
		if _, ok := evictDisplay[key]; !ok {
			evictDisplay[key] = struct{ ns, vpaName, workload string }{
				ns:       ns,
				vpaName:  vpaName,
				workload: workloadLabel,
			}
		}
	}

	var thrashKeys []string
	for k, cnt := range evictCounts {
		if cnt >= autoscalerVPAEvictionThreshold {
			thrashKeys = append(thrashKeys, k)
		}
	}
	slices.Sort(thrashKeys)
	for _, k := range thrashKeys {
		info := evictDisplay[k]
		cnt := evictCounts[k]
		uid := vpaUIDByKey[info.ns+"/"+info.vpaName]
		c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, info.ns, info.vpaName, uid,
			vpaReasonEvictionThrash,
			fmt.Sprintf("VPA %s/%s eviction thrash: %d EvictedByVPA events in trailing 1h for %s",
				info.ns, info.vpaName, cnt, info.workload))
	}
}

func (c *autoscalerPostureCheck) flagVPAUnsched(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vpaUnschedRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	ns, vpaName string,
	uid types.UID,
	reason, detail string,
) {
	tupleKey := ns + "/" + vpaName + "/" + reason
	vpaUnschedRep.Flag(autoscalerPostureVPAUnschedGauge, tupleKey, []string{ns, vpaName, reason})
	summaryRep.Find(detail)
	c.autoscalerPostureEmitEvent(ctx, log, now, ns,
		corev1.ObjectReference{
			APIVersion: "autoscaling.k8s.io/v1",
			Kind:       "VerticalPodAutoscaler",
			Namespace:  ns,
			Name:       vpaName,
			UID:        uid,
		},
		autoscalerVPAUnschedEventReason,
		"vpa.unsched."+ns+"."+vpaName+"."+reason,
		detail)
}

func vpaTargetRecommendationSums(vpa *unstructured.Unstructured) (cpuSum, memSum resource.Quantity) {
	recs, found := k8smeta.NestedSlice(vpa.Object, "status", "recommendation", "containerRecommendations")
	if !found {
		return cpuSum, memSum
	}
	for _, raw := range recs {
		rm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		target, ok := rm["target"].(map[string]any)
		if !ok {
			continue
		}
		if cpuStr, ok := target["cpu"].(string); ok && cpuStr != "" {
			if q, err := resource.ParseQuantity(cpuStr); err == nil {
				cpuSum.Add(q)
			}
		}
		if memStr, ok := target["memory"].(string); ok && memStr != "" {
			if q, err := resource.ParseQuantity(memStr); err == nil {
				memSum.Add(q)
			}
		}
	}
	return cpuSum, memSum
}

func vpaEventTimestamp(ev *corev1.Event) time.Time {
	return k8sevents.EventTime(ev)
}

func vpaEventCountInWindow(ev *corev1.Event, now time.Time) int {
	var seriesCount int32
	if ev.Series != nil {
		seriesCount = ev.Series.Count
	}
	cnt := max(int(ev.Count), int(seriesCount), 1)
	if cnt <= 1 {
		return cnt
	}
	// Cumulative ev.Count / Series.Count over days must not be counted as >=5
	// evictions within the trailing 1h window when FirstTimestamp (or EventTime
	// for an events.k8s.io Series, or CreationTimestamp fallback) predates the
	// window; count only the latest in-window occurrence.
	firstSeen := ev.FirstTimestamp.Time
	if firstSeen.IsZero() && ev.Series != nil {
		firstSeen = ev.EventTime.Time
	}
	if firstSeen.IsZero() {
		firstSeen = ev.CreationTimestamp.Time
	}
	if !firstSeen.IsZero() && now.Sub(firstSeen) > autoscalerVPAEvictionWindow {
		return 1
	}
	return cnt
}

func (c *autoscalerPostureCheck) resolveVPAThrashAttribution(
	ctx context.Context,
	ns string,
	ref corev1.ObjectReference,
	vpaRefs []vpaTargetRefEntry,
) (vpaName, workloadLabel string) {
	if ref.Kind == "VerticalPodAutoscaler" && ref.Name != "" {
		return ref.Name, ref.Name
	}

	targetKind := ref.Kind
	targetName := ref.Name
	if ref.Kind == "Pod" && ref.Name != "" {
		if pod, err := c.Pod(ctx, ns, ref.Name); err == nil && pod != nil {
			if ctrl := metav1.GetControllerOf(pod); ctrl != nil {
				targetKind = ctrl.Kind
				targetName = ctrl.Name
				if ctrl.Kind == "ReplicaSet" {
					if rs, rerr := c.ReplicaSet(ctx, ns, ctrl.Name); rerr == nil && rs != nil {
						if rsCtrl := metav1.GetControllerOf(rs); rsCtrl != nil {
							targetKind = rsCtrl.Kind
							targetName = rsCtrl.Name
						}
					}
				}
			}
		}
	} else if ref.Kind == "ReplicaSet" && ref.Name != "" {
		if rs, rerr := c.ReplicaSet(ctx, ns, ref.Name); rerr == nil && rs != nil {
			if rsCtrl := metav1.GetControllerOf(rs); rsCtrl != nil {
				targetKind = rsCtrl.Kind
				targetName = rsCtrl.Name
			}
		}
	}

	// Exact match against VPA targetRef.
	for _, vr := range vpaRefs {
		if vr.ns == ns && vr.target == targetName && (vr.kind == "" || targetKind == "" || vr.kind == targetKind) {
			return vr.vpaName, targetKind + "/" + targetName
		}
	}

	// Evicted Pod may already be deleted from the pod census: pick longest matching VPA targetRef prefix.
	bestLen := -1
	bestVPA := ""
	bestWL := ""
	for _, vr := range vpaRefs {
		if vr.ns != ns {
			continue
		}
		if ref.Name == vr.target || strings.HasPrefix(ref.Name, vr.target+"-") {
			if len(vr.target) > bestLen {
				bestLen = len(vr.target)
				bestVPA = vr.vpaName
				bestWL = vr.kind + "/" + vr.target
			}
		}
	}
	if bestVPA != "" {
		return bestVPA, bestWL
	}
	if targetKind != "" && targetName != "" {
		return targetName, targetKind + "/" + targetName
	}
	return "unknown", "unknown"
}
