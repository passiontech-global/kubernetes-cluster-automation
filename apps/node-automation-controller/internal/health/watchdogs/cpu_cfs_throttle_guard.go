// cpu_cfs_throttle_guard.go — health check "cpu-cfs-throttle-guard":
// queries Prometheus for containers with >50% CPU CFS throttling
// (rate(container_cpu_cfs_throttled_periods_total[5m]) /
// rate(container_cpu_cfs_periods_total[5m]) > 0.5) sustained >= 15m on critical
// namespaces (kube-system, linkerd, cilium, gateway, cert-manager, flux-system)
// or explicitly opted-in pods/workloads.
//
// Emits node_automation_cpu_cfs_throttled{namespace,workload,container} and
// cooldown-deduped Warning Events (CPUCFSThrottleSustained).
//
// Opt-in heal (NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED=true or pod/workload
// annotation passiontech.dev/cpu-cfs-resize="true", unless "false"): performs
// K8s 1.33+ In-Place Pod /resize CPU limit bump (+25%, min +25m, capped at
// 2x original baseline and node Allocatable CPU headroom) via heal.PatchObject,
// mirroring oom_inplace_resize_guard.go.
//
// SYMBOL HYGIENE: every package-private symbol uses the cpuCFS* prefix.
package watchdogs

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCPUCFSThrottleGuard is the registry check name for cpu-cfs-throttle-guard.
	CheckNameCPUCFSThrottleGuard = "cpu-cfs-throttle-guard"

	cpuCFSThrottlePromQL = `rate(container_cpu_cfs_throttled_periods_total[5m]) / rate(container_cpu_cfs_periods_total[5m]) > 0.5`

	cpuCFSMinRatio       = 0.5
	cpuCFSSustainMinAge  = 15 * time.Minute
	cpuCFSResizeCooldown = time.Hour
	cpuCFSEventCooldown  = 30 * time.Minute
	cpuCFSMinBumpMilli   = int64(25)
	cpuCFSRoundStepMilli = int64(10)
	cpuCFSMaxMultiplier  = int64(2)
	cpuCFSEventReason    = "CPUCFSThrottleSustained"
)

var cpuCFSCriticalNamespaces = map[string]bool{
	"kube-system":  true,
	"linkerd":      true,
	"cilium":       true,
	"gateway":      true,
	"cert-manager": true,
	"flux-system":  true,
}

var cpuCFSThrottledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cpu_cfs_throttled",
	Help: "1 while a critical-namespace or opted-in workload container sustains >50% CPU CFS throttling >=15m.",
}, []string{"namespace", "workload", "container"})

func init() {
	ctrlmetrics.Registry.MustRegister(cpuCFSThrottledGauge)
}

type cpuCFSGuardCheck struct {
	*probefw.Deps

	resizeEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	origLimits    map[string]resource.Quantity
}

// NewCPUCFSThrottleGuard constructs the cpu-cfs-throttle-guard check,
// resolving NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED once at construction.
func NewCPUCFSThrottleGuard(d *probefw.Deps) probefw.Check {
	return &cpuCFSGuardCheck{
		Deps:          d,
		resizeEnabled: envx.Gate("NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED", false),
		origLimits:    map[string]resource.Quantity{},
	}
}

type cpuCFSSample struct {
	ns        string
	podName   string
	container string
	ratio     float64
}

type cpuCFSCandidate struct {
	pod       *corev1.Pod
	workload  string
	container string
	ratio     float64
}

func (c *cpuCFSGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, cpuCFSEventCooldown)

	var rep probefw.SweepReport
	if _, err := c.PromEndpointCtx(ctx); err != nil {
		log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus endpoint unavailable", "error", err)
		rep.CarryLedger(&c.emitted, "prometheus unavailable")
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}

	samples, err := c.PromQuery(ctx, cpuCFSThrottlePromQL)
	if err != nil {
		log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus query failed", "error", err)
		rep.CarryLedger(&c.emitted, "prometheus query failed")
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}

	var hits []cpuCFSSample
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= cpuCFSMinRatio {
			continue
		}
		ns := s.Metric["namespace"]
		podName := s.Metric["pod"]
		if podName == "" {
			podName = s.Metric["pod_name"]
		}
		container := s.Metric["container"]
		if container == "" {
			container = s.Metric["container_name"]
		}
		if ns == "" || podName == "" || container == "" || container == "POD" {
			continue
		}
		hits = append(hits, cpuCFSSample{
			ns:        ns,
			podName:   podName,
			container: container,
			ratio:     s.Value,
		})
	}

	if len(hits) == 0 {
		c.firstSeen.Prune(func(string) bool { return false })
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}
	podByKey := make(map[string]*corev1.Pod, len(pods))
	liveOrigKeys := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		podByKey[p.Namespace+"/"+p.Name] = p
		for _, ct := range p.Spec.Containers {
			liveOrigKeys[cpuCFSOrigLimitKey(p, ct.Name)] = true
		}
	}
	for k := range c.origLimits {
		if !liveOrigKeys[k] {
			delete(c.origLimits, k)
		}
	}

	rsOwner := c.cpuCFSReplicaSetOwners(ctx)
	workloadAnnos := c.cpuCFSWorkloadAnnotations(ctx)

	liveFirstSeen := map[string]bool{}
	var resizeCandidates []cpuCFSCandidate

	for _, h := range hits {
		pod := podByKey[h.ns+"/"+h.podName]
		workload := h.podName
		var wObj metav1.Object
		if pod != nil {
			workload, wObj = cpuCFSResolveWorkload(pod, rsOwner, workloadAnnos)
		}
		inScope := cpuCFSCriticalNamespaces[h.ns] ||
			(pod != nil && cpuCFSHasOptInAnno(ctx, pod, wObj))
		if !inScope {
			continue
		}

		fsKey := h.ns + "/" + h.podName + "/" + h.container
		liveFirstSeen[fsKey] = true
		if !probefw.Persisted(&c.firstSeen, fsKey, now, cpuCFSSustainMinAge, log) {
			continue
		}

		tupleKey := h.ns + "/" + workload + "/" + h.container
		rep.Emit(cpuCFSThrottledGauge, tupleKey,
			[]string{h.ns, workload, h.container},
			fmt.Sprintf("%s/%s[%s] (%.0f%% throttled >=15m)", h.ns, workload, h.container, h.ratio*100))

		c.emitWarning(ctx, log, now, h, workload, pod)

		if pod != nil && pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning {
			if c.cpuCFSPodEligible(ctx, pod, wObj) {
				resizeCandidates = append(resizeCandidates, cpuCFSCandidate{
					pod:       pod,
					workload:  workload,
					container: h.container,
					ratio:     h.ratio,
				})
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	if len(resizeCandidates) > 0 {
		c.applyResizeRelief(ctx, log, pods, resizeCandidates, now)
	}

	return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
		"cpu cfs throttling sustained: ", ", ")
}

func (c *cpuCFSGuardCheck) cpuCFSReplicaSetOwners(ctx context.Context) map[string]string {
	out := map[string]string{}
	rss, err := c.AllReplicaSets(ctx)
	if err != nil {
		return out
	}
	for i := range rss {
		for _, ref := range rss[i].OwnerReferences {
			if ref.Kind == "Deployment" {
				out[rss[i].Namespace+"/"+rss[i].Name] = ref.Name
				break
			}
		}
	}
	return out
}

func (c *cpuCFSGuardCheck) cpuCFSWorkloadAnnotations(ctx context.Context) map[string]metav1.Object {
	out := map[string]metav1.Object{}
	if deps, err := c.AllDeployments(ctx); err == nil {
		for i := range deps {
			out["Deployment/"+deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
		}
	}
	if stss, err := c.AllStatefulSets(ctx); err == nil {
		for i := range stss {
			out["StatefulSet/"+stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
		}
	}
	if dss, err := c.AllDaemonSets(ctx); err == nil {
		for i := range dss {
			out["DaemonSet/"+dss[i].Namespace+"/"+dss[i].Name] = &dss[i]
		}
	}
	return out
}

func cpuCFSResolveWorkload(pod *corev1.Pod, rsOwner map[string]string, wObjs map[string]metav1.Object) (string, metav1.Object) {
	for _, ref := range pod.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet":
			if depName := rsOwner[pod.Namespace+"/"+ref.Name]; depName != "" {
				return depName, wObjs["Deployment/"+pod.Namespace+"/"+depName]
			}
			return ref.Name, nil
		case "StatefulSet":
			return ref.Name, wObjs["StatefulSet/"+pod.Namespace+"/"+ref.Name]
		case "DaemonSet":
			return ref.Name, wObjs["DaemonSet/"+pod.Namespace+"/"+ref.Name]
		default:
			return ref.Name, nil
		}
	}
	return pod.Name, nil
}

func cpuCFSHasOptInAnno(ctx context.Context, pod *corev1.Pod, wObj metav1.Object) bool {
	if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOptIn)), "true") {
		return true
	}
	if wObj != nil && strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, wObj, kube.AnnoCPUCFSResizeOptIn)), "true") {
		return true
	}
	return false
}

func (c *cpuCFSGuardCheck) cpuCFSPodEligible(ctx context.Context, pod *corev1.Pod, wObj metav1.Object) bool {
	podVal := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOptIn))
	if strings.EqualFold(podVal, "false") {
		return false
	}
	wVal := ""
	if wObj != nil {
		wVal = strings.TrimSpace(kube.EffectiveAnno(ctx, wObj, kube.AnnoCPUCFSResizeOptIn))
	}
	if strings.EqualFold(wVal, "false") {
		return false
	}
	if strings.EqualFold(podVal, "true") || strings.EqualFold(wVal, "true") {
		return true
	}
	return c.resizeEnabled && cpuCFSCriticalNamespaces[pod.Namespace]
}

func (c *cpuCFSGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	h cpuCFSSample,
	workload string,
	pod *corev1.Pod,
) {
	cdKey := "cpucfs." + h.ns + "." + workload + "." + h.container
	reg := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Namespace:  h.ns,
		Name:       h.podName,
	}
	if pod != nil {
		reg.UID = pod.UID
	}
	note := fmt.Sprintf("Container %s in %s/%s (%s) sustained %.0f%% CPU CFS throttling >=15m",
		h.container, h.ns, h.podName, workload, h.ratio*100)
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, cpuCFSEventCooldown, now, kube.WarningEvent{
		Namespace:         h.ns,
		Regarding:         reg,
		Reason:            cpuCFSEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}

func (c *cpuCFSGuardCheck) applyResizeRelief(
	ctx context.Context,
	log logr.Logger,
	allPods []corev1.Pod,
	candidates []cpuCFSCandidate,
	now time.Time,
) {
	var eligible []cpuCFSCandidate
	for _, cand := range candidates {
		if cand.pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if cpuCFSPodHasActiveResize(cand.pod) {
			continue
		}
		eligible = append(eligible, cand)
	}
	if len(eligible) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — cpu cfs inplace resize skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}
	nodeUsedCPU := cpuCFSNodeAllocatedMilli(allPods)

	slices.SortFunc(eligible, func(a, b cpuCFSCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		if d := cmp.Compare(a.pod.Name, b.pod.Name); d != 0 {
			return d
		}
		return cmp.Compare(a.container, b.container)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameCPUCFSThrottleGuard)
	for _, cand := range eligible {
		pod := cand.pod
		podKey := pod.Namespace + "/" + pod.Name

		specContainer := cpuCFSFindSpecContainer(pod, cand.container)
		if specContainer == nil {
			continue
		}
		curLimit := specContainer.Resources.Limits[corev1.ResourceCPU]
		if curLimit.MilliValue() <= 0 {
			continue
		}
		curReq := specContainer.Resources.Requests[corev1.ResourceCPU]

		origLimit, hasOrigAnno := c.resolveOrigLimit(ctx, pod, cand.container, curLimit)
		newLimit := cpuCFSComputeNewLimit(curLimit, origLimit)
		if newLimit.Cmp(curLimit) <= 0 {
			log.V(1).Info("skip cpu-cfs-resize: 2x baseline limit cap reached",
				"pod", podKey, "container", cand.container, "limit", curLimit.String())
			continue
		}

		neededDeltaMilli := newLimit.MilliValue() - curLimit.MilliValue()
		if !cpuCFSHasNodeHeadroom(nodeByName[pod.Spec.NodeName], nodeUsedCPU[pod.Spec.NodeName], neededDeltaMilli) {
			log.Info("SKIP: cpu-cfs-resize — insufficient node CPU headroom",
				"pod", podKey, "node", pod.Spec.NodeName, "neededMilli", neededDeltaMilli)
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameCPUCFSThrottleGuard, podKey+"/"+cand.container)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, cpuCFSResizeCooldown, now)
		if unverifiable {
			metrics.IncError(c.Name)
			return
		}
		if !proceed {
			continue
		}

		targetKey := kube.PodControllerKey(pod)
		if allowed, reason := heal.TryAcquireTarget(CheckNameCPUCFSThrottleGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: cpu-cfs-resize target circuit open",
				"pod", podKey, "target", targetKey, "reason", reason)
			continue
		}

		includeReq := (curReq.MilliValue() > 0 && curReq.Cmp(curLimit) == 0) || curReq.Cmp(newLimit) > 0
		patchBytes, err := cpuCFSBuildPatch(cand.container, newLimit, includeReq)
		if err != nil {
			heal.RefundTarget(CheckNameCPUCFSThrottleGuard, targetKey, now)
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}

		executed, patchErr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           pod,
			Action:        "cpu-cfs-inplace-resize",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.CoreV1().Pods(pod.Namespace).Patch(
				pctx, pod.Name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{}, "resize",
			)
			return err
		})
		if patchErr != nil {
			if cpuCFSIsUnsupportedOrGone(patchErr) {
				// 403/404 already refunded by heal.PatchObject when BudgetGranted=true;
				// 422/MethodNotSupported still need target+budget refund.
				heal.RefundTarget(CheckNameCPUCFSThrottleGuard, targetKey, now)
				if !apierrors.IsForbidden(patchErr) && !apierrors.IsNotFound(patchErr) && !apierrors.IsConflict(patchErr) {
					heal.RefundGrant(now)
				}
				log.Info("SKIP: cpu-cfs-resize unavailable/rejected on pod",
					"pod", podKey, "container", cand.container, "error", patchErr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(patchErr, "cpu-cfs-resize patch failed",
				"pod", podKey, "container", cand.container)
			continue
		}
		if !executed {
			heal.RefundTarget(CheckNameCPUCFSThrottleGuard, targetKey, now)
			continue
		}

		c.Heals.Stamp(healKey, now)
		nodeUsedCPU[pod.Spec.NodeName] += neededDeltaMilli
		c.recordOrigLimit(ctx, pod, cand.container, origLimit, hasOrigAnno, now)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameCPUCFSThrottleGuard).Inc()
		log.Info("ACTION: applied in-place CPU limit resize",
			"pod", podKey, "container", cand.container,
			"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
	}
}

func cpuCFSOrigLimitKey(pod *corev1.Pod, container string) string {
	return pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + container
}

func cpuCFSFindSpecContainer(pod *corev1.Pod, name string) *corev1.Container {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i]
		}
	}
	return nil
}

func cpuCFSPodHasActiveResize(pod *corev1.Pod) bool {
	if pod.Status.Resize != "" {
		return true
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Status != corev1.ConditionTrue {
			continue
		}
		if cond.Type == corev1.PodResizePending || cond.Type == corev1.PodResizeInProgress {
			return true
		}
	}
	return false
}

func cpuCFSContainerMilli(c corev1.Container) int64 {
	if reqQty := c.Resources.Requests[corev1.ResourceCPU]; reqQty.MilliValue() > 0 {
		return reqQty.MilliValue()
	}
	if limQty := c.Resources.Limits[corev1.ResourceCPU]; limQty.MilliValue() > 0 {
		return limQty.MilliValue()
	}
	return 0
}

func cpuCFSNodeAllocatedMilli(pods []corev1.Pod) map[string]int64 {
	used := map[string]int64{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed ||
			p.Spec.NodeName == "" {
			continue
		}
		var appSum, sidecarSum, regularInitMax int64
		for _, ic := range p.Spec.InitContainers {
			m := cpuCFSContainerMilli(ic)
			if kube.IsNativeSidecarContainer(ic) {
				sidecarSum += m
			} else if m > regularInitMax {
				regularInitMax = m
			}
		}
		for _, c := range p.Spec.Containers {
			appSum += cpuCFSContainerMilli(c)
		}
		podMilli := max(appSum+sidecarSum, regularInitMax)
		if oh := p.Spec.Overhead[corev1.ResourceCPU]; oh.MilliValue() > 0 {
			podMilli += oh.MilliValue()
		}
		used[p.Spec.NodeName] += podMilli
	}
	return used
}

func cpuCFSHasNodeHeadroom(node *corev1.Node, usedMilli, neededMilli int64) bool {
	if node == nil {
		return false
	}
	allocQty := node.Status.Allocatable[corev1.ResourceCPU]
	allocMilli := allocQty.MilliValue()
	if allocMilli <= 0 {
		return false
	}
	return allocMilli-usedMilli >= neededMilli
}

func (c *cpuCFSGuardCheck) resolveOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	container string,
	curLimit resource.Quantity,
) (resource.Quantity, bool) {
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOrigLimit)); raw != "" {
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			if cRaw, ok := m[container]; ok {
				if q, err := resource.ParseQuantity(cRaw); err == nil && q.MilliValue() > 0 {
					return q, true
				}
			}
		}
	}
	memKey := cpuCFSOrigLimitKey(pod, container)
	if q, ok := c.origLimits[memKey]; ok && q.MilliValue() > 0 {
		return q, false
	}
	return curLimit, false
}

func (c *cpuCFSGuardCheck) recordOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	container string,
	origLimit resource.Quantity,
	hasOrigAnno bool,
	now time.Time,
) {
	memKey := cpuCFSOrigLimitKey(pod, container)
	if _, ok := c.origLimits[memKey]; !ok {
		c.origLimits[memKey] = origLimit
	}
	if hasOrigAnno {
		return
	}
	m := map[string]string{container: origLimit.String()}
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOrigLimit)); raw != "" {
		var existing map[string]string
		if err := json.Unmarshal([]byte(raw), &existing); err == nil {
			existing[container] = origLimit.String()
			m = existing
		}
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return
	}
	annoPatch, err := kube.MergePatchAnnos(map[string]any{
		kube.AnnoCPUCFSResizeOrigLimit: string(encoded),
	})
	if err != nil {
		return
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    pod,
		Action: "cpu-cfs-record-orig-limit",
		Now:    now,
	}, func(pctx context.Context) error {
		_, err := c.CS.CoreV1().Pods(pod.Namespace).Patch(
			pctx, pod.Name, types.MergePatchType, annoPatch, metav1.PatchOptions{},
		)
		return err
	})
	if err == nil && executed {
		kube.RecordAnnoPatch(ctx, pod, annoPatch)
	}
}

func cpuCFSComputeNewLimit(curLimit, origLimit resource.Quantity) resource.Quantity {
	curMilli := curLimit.MilliValue()
	delta := max(curMilli/4, cpuCFSMinBumpMilli)
	targetMilli := curMilli + delta
	roundedMilli := ((targetMilli + cpuCFSRoundStepMilli - 1) / cpuCFSRoundStepMilli) * cpuCFSRoundStepMilli
	maxMilli := origLimit.MilliValue() * cpuCFSMaxMultiplier
	if roundedMilli > maxMilli {
		roundedMilli = maxMilli
	}
	return *resource.NewMilliQuantity(roundedMilli, resource.DecimalSI)
}

func cpuCFSBuildPatch(container string, newLimit resource.Quantity, includeReq bool) ([]byte, error) {
	resources := map[string]any{
		"limits": map[string]any{
			string(corev1.ResourceCPU): newLimit.String(),
		},
	}
	if includeReq {
		resources["requests"] = map[string]any{
			string(corev1.ResourceCPU): newLimit.String(),
		}
	}
	payload := map[string]any{
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name":      container,
					"resources": resources,
				},
			},
		},
	}
	return json.Marshal(payload)
}

func cpuCFSIsUnsupportedOrGone(err error) bool {
	if apierrors.IsForbidden(err) ||
		apierrors.IsNotFound(err) ||
		apierrors.IsInvalid(err) ||
		apierrors.IsMethodNotSupported(err) {
		return true
	}
	var se apierrors.APIStatus
	if errors.As(err, &se) {
		code := int(se.Status().Code)
		if code == http.StatusForbidden ||
			code == http.StatusNotFound ||
			code == http.StatusUnprocessableEntity {
			return true
		}
	}
	return false
}
