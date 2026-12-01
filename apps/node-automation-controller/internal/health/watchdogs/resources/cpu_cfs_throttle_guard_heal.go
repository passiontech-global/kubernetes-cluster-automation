// cpu_cfs_throttle_guard_heal.go — in-place CPU resize relief, headroom check, and patch helpers for cpu-cfs-throttle-guard.
// Split from cpu_cfs_throttle_guard.go.
package resources

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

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
