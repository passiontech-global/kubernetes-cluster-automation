// oom_inplace_resize_guard_heal.go — in-place memory resize relief, headroom check, and patch helpers for oom-inplace-resize-guard.
// Split from oom_inplace_resize_guard.go.
package watchdogs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"math"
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

func (c *oomResizeGuardCheck) applyResizeRelief(
	ctx context.Context,
	log logr.Logger,
	allPods []corev1.Pod,
	candidates []oomResizeCandidate,
	now time.Time,
) {
	var eligible []oomResizeCandidate
	for _, cand := range candidates {
		if cand.pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if oomResizePodHasActiveResize(cand.pod) {
			log.V(1).Info("skip oom-inplace-resize: pod already has pending or in-progress resize",
				"pod", cand.pod.Namespace+"/"+cand.pod.Name)
			continue
		}
		if oomResizePodEligible(ctx, cand.pod, cand.container, c.healEnabled) {
			eligible = append(eligible, cand)
		}
	}
	if len(eligible) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — oom inplace resize skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}
	nodeUsedMem := oomResizeNodeAllocatedMem(allPods)

	slices.SortFunc(eligible, func(a, b oomResizeCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		if d := cmp.Compare(a.pod.Name, b.pod.Name); d != 0 {
			return d
		}
		return cmp.Compare(a.container, b.container)
	})

	for _, cand := range eligible {
		pod := cand.pod
		podKey := pod.Namespace + "/" + pod.Name

		specContainer := oomResizeFindSpecContainer(pod, cand.container)
		if specContainer == nil {
			continue
		}
		curLimit := specContainer.Resources.Limits[corev1.ResourceMemory]
		if curLimit.Value() <= 0 {
			continue
		}
		curReq := specContainer.Resources.Requests[corev1.ResourceMemory]

		origLimit, hasOrigAnno := c.resolveOrigLimit(ctx, pod, cand.container, curLimit)
		newLimit := oomResizeComputeNewLimit(curLimit, origLimit)
		if newLimit.Cmp(curLimit) <= 0 {
			log.V(1).Info("skip oom-inplace-resize: 2x limit cap reached",
				"pod", podKey, "container", cand.container, "limit", curLimit.String())
			continue
		}

		// Node Allocatable memory headroom check before acquiring heal budget.
		neededDelta := newLimit.Value() - curLimit.Value()
		if !oomResizeHasNodeHeadroom(nodeByName[pod.Spec.NodeName], nodeUsedMem[pod.Spec.NodeName], neededDelta) {
			log.Info("SKIP: oom-inplace-resize — insufficient node memory headroom",
				"pod", podKey, "node", pod.Spec.NodeName, "neededBytes", neededDelta)
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameOOMInplaceResizeGuard, podKey+"/"+cand.container)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, oomResizeCooldown, now)
		if unverifiable {
			metrics.IncError(c.Name)
			return
		}
		if !proceed {
			continue
		}

		targetKey := kube.PodControllerKey(pod)
		if allowed, reason := heal.TryAcquireTarget(CheckNameOOMInplaceResizeGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: oom-inplace-resize target circuit open",
				"pod", podKey, "target", targetKey, "reason", reason)
			continue
		}

		includeReq := (curReq.Value() > 0 && curReq.Cmp(curLimit) == 0) || curReq.Cmp(newLimit) > 0
		patchBytes, err := oomResizeBuildPatch(cand.container, newLimit, includeReq)
		if err != nil {
			heal.RefundTarget(CheckNameOOMInplaceResizeGuard, targetKey, now)
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}

		executed, patchErr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           pod,
			Action:        "oom-inplace-resize",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, perr := c.CS.CoreV1().Pods(pod.Namespace).Patch(
				pctx, pod.Name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{}, "resize",
			)
			return perr
		})
		if patchErr != nil {
			if oomResizeIsUnsupportedOrGone(patchErr) {
				heal.RefundTarget(CheckNameOOMInplaceResizeGuard, targetKey, now)
				if !apierrors.IsNotFound(patchErr) && !apierrors.IsForbidden(patchErr) && !apierrors.IsConflict(patchErr) {
					heal.RefundGrant(now)
				}
				log.Info("SKIP: oom-inplace-resize unavailable/rejected on pod",
					"pod", podKey, "container", cand.container, "error", patchErr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(patchErr, "oom-inplace-resize patch failed",
				"pod", podKey, "container", cand.container)
			continue
		}
		if !executed {
			heal.RefundTarget(CheckNameOOMInplaceResizeGuard, targetKey, now)
			continue
		}

		c.Heals.Stamp(healKey, now)
		nodeUsedMem[pod.Spec.NodeName] += neededDelta
		c.recordOrigLimit(ctx, pod, cand.container, origLimit, hasOrigAnno)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameOOMInplaceResizeGuard).Inc()
		log.Info("ACTION: applied in-place OOM memory resize",
			"pod", podKey, "container", cand.container,
			"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
	}
}

func oomResizePodEligible(ctx context.Context, pod *corev1.Pod, container string, healEnabled bool) bool {
	val := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, oomResizeAnnoOptIn))
	if strings.EqualFold(val, "false") {
		return false
	}
	if strings.EqualFold(val, "true") {
		return true
	}
	if !healEnabled {
		return false
	}
	return oomResizeMatchesAllowlist(pod, container)
}

func oomResizeMatchesAllowlist(pod *corev1.Pod, container string) bool {
	ctrl := metav1.GetControllerOf(pod)
	ctrlName := ""
	if ctrl != nil {
		ctrlName = ctrl.Name
	}
	for _, entry := range oomResizeInfraAllowlist {
		if container == entry || strings.HasPrefix(container, entry+"-") {
			return true
		}
		if pod.Namespace == entry {
			return true
		}
		if pod.Name == entry || strings.HasPrefix(pod.Name, entry+"-") {
			return true
		}
		if ctrlName != "" && (ctrlName == entry || strings.HasPrefix(ctrlName, entry+"-")) {
			return true
		}
	}
	return false
}

func oomResizeFindSpecContainer(pod *corev1.Pod, name string) *corev1.Container {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i]
		}
	}
	return nil
}

func oomResizePodHasActiveResize(pod *corev1.Pod) bool {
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

func oomResizeContainerMem(c corev1.Container) int64 {
	if reqQty := c.Resources.Requests[corev1.ResourceMemory]; reqQty.Value() > 0 {
		return reqQty.Value()
	}
	if limQty := c.Resources.Limits[corev1.ResourceMemory]; limQty.Value() > 0 {
		return limQty.Value()
	}
	return 0
}

func oomResizeNodeAllocatedMem(pods []corev1.Pod) map[string]int64 {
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
			mem := oomResizeContainerMem(ic)
			if kube.IsNativeSidecarContainer(ic) {
				sidecarSum += mem
			} else if mem > regularInitMax {
				regularInitMax = mem
			}
		}
		for _, c := range p.Spec.Containers {
			appSum += oomResizeContainerMem(c)
		}
		podMem := max(appSum+sidecarSum, regularInitMax)
		if oh := p.Spec.Overhead[corev1.ResourceMemory]; oh.Value() > 0 {
			podMem += oh.Value()
		}
		used[p.Spec.NodeName] += podMem
	}
	return used
}

func oomResizeHasNodeHeadroom(node *corev1.Node, usedBytes, neededBytes int64) bool {
	if node == nil {
		return false
	}
	allocQty := node.Status.Allocatable[corev1.ResourceMemory]
	alloc := allocQty.Value()
	if alloc <= 0 {
		return false
	}
	return alloc-usedBytes >= neededBytes
}

func (c *oomResizeGuardCheck) resolveOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	container string,
	curLimit resource.Quantity,
) (resource.Quantity, bool) {
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, oomResizeAnnoOrigLimit)); raw != "" {
		if q, err := resource.ParseQuantity(raw); err == nil && q.Value() > 0 {
			return q, true
		}
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			if cRaw, ok := m[container]; ok {
				if q, err := resource.ParseQuantity(cRaw); err == nil && q.Value() > 0 {
					return q, true
				}
			}
		}
	}
	memKey := oomResizeBaselineKey(pod, container)
	if q, ok := c.origLimits[memKey]; ok && q.Value() > 0 {
		return q, false
	}
	return curLimit, false
}

func (c *oomResizeGuardCheck) recordOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	container string,
	origLimit resource.Quantity,
	hasOrigAnno bool,
) {
	memKey := oomResizeBaselineKey(pod, container)
	if _, ok := c.origLimits[memKey]; !ok {
		c.origLimits[memKey] = origLimit
	}
	if hasOrigAnno {
		return
	}
	m := map[string]string{container: origLimit.String()}
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, oomResizeAnnoOrigLimit)); raw != "" {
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
		oomResizeAnnoOrigLimit: string(encoded),
	})
	if err != nil {
		return
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    pod,
		Action: "record-oom-orig-limit",
		Now:    c.Now(),
	}, func(pctx context.Context) error {
		_, err := c.CS.CoreV1().Pods(pod.Namespace).Patch(
			pctx, pod.Name, types.MergePatchType, annoPatch, metav1.PatchOptions{},
		)
		return err
	})
	if perr == nil && executed {
		kube.RecordAnnoPatch(ctx, pod, annoPatch)
	}
}

func oomResizeComputeNewLimit(curLimit, origLimit resource.Quantity) resource.Quantity {
	curBytes := curLimit.Value()
	delta := curBytes / 4
	if delta < oomResizeMinBumpBytes {
		delta = oomResizeMinBumpBytes
	}
	var targetBytes int64
	if curBytes > math.MaxInt64-delta {
		targetBytes = math.MaxInt64
	} else {
		targetBytes = curBytes + delta
	}
	var roundedBytes int64
	if targetBytes > math.MaxInt64-(oomResizeOneMiB-1) {
		roundedBytes = (math.MaxInt64 / oomResizeOneMiB) * oomResizeOneMiB
	} else {
		roundedBytes = ((targetBytes + oomResizeOneMiB - 1) / oomResizeOneMiB) * oomResizeOneMiB
	}
	origBytes := origLimit.Value()
	var maxBytes int64
	if origBytes > math.MaxInt64/oomResizeMaxMultiplier {
		maxBytes = math.MaxInt64
	} else {
		maxBytes = origBytes * oomResizeMaxMultiplier
	}
	if roundedBytes > maxBytes {
		roundedBytes = maxBytes
	}
	return *resource.NewQuantity(roundedBytes, resource.BinarySI)
}

func oomResizeBuildPatch(container string, newLimit resource.Quantity, includeReq bool) ([]byte, error) {
	resources := map[string]any{
		"limits": map[string]any{
			string(corev1.ResourceMemory): newLimit.String(),
		},
	}
	if includeReq {
		resources["requests"] = map[string]any{
			string(corev1.ResourceMemory): newLimit.String(),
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

func oomResizeIsUnsupportedOrGone(err error) bool {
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
