// native_sidecar_health_guard_heal.go — opt-in /resize memory bump and
// controller-owned DeletePodHeal fallback for native-sidecar-health-guard.
// Split from native_sidecar_health_guard.go.
package rollout

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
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

func (c *nativeSidecarHealthGuardCheck) healFindings(
	ctx context.Context,
	log logr.Logger,
	allPods []corev1.Pod,
	findings []nativeSidecarFinding,
	now time.Time,
) {
	var (
		nodesLoaded bool
		nodeByName  map[string]*corev1.Node
		nodeUsedMem map[string]int64
	)
	healedPod := map[types.UID]bool{}

	for _, f := range findings {
		pod := f.pod
		if healedPod[pod.UID] || pod.DeletionTimestamp != nil {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if probefw.IsDBQuorumWorkload(pod.Labels) {
			log.V(1).Info("skip native-sidecar heal: DB quorum workload",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}

		switch f.reason {
		case nativeSidecarReasonSilentOOMLoop:
			if !nodesLoaded {
				nodesLoaded = true
				nodes, err := c.AllNodes(ctx)
				if err != nil {
					log.Info("WARN: list nodes failed — native sidecar resize skipped", "error", err)
				} else {
					nodeByName = make(map[string]*corev1.Node, len(nodes))
					for i := range nodes {
						nodeByName[nodes[i].Name] = &nodes[i]
					}
					nodeUsedMem = nativeSidecarNodeAllocatedMem(allPods)
				}
			}
			outcome := c.tryResizeSidecar(ctx, log, pod, f.sidecar, nodeByName, nodeUsedMem, now)
			switch outcome {
			case nativeSidecarResizeApplied, nativeSidecarResizeDryRun:
				healedPod[pod.UID] = true
			case nativeSidecarResizeFallback:
				if c.tryBounceControllerPod(ctx, log, pod, now) {
					healedPod[pod.UID] = true
				}
			}
		case nativeSidecarReasonStartupWedge:
			if c.tryBounceControllerPod(ctx, log, pod, now) {
				healedPod[pod.UID] = true
			}
		}
	}
}

type nativeSidecarResizeOutcome int

const (
	nativeSidecarResizeSkipped nativeSidecarResizeOutcome = iota
	nativeSidecarResizeApplied
	nativeSidecarResizeDryRun
	nativeSidecarResizeFallback
)

func (c *nativeSidecarHealthGuardCheck) tryResizeSidecar(
	ctx context.Context,
	log logr.Logger,
	pod *corev1.Pod,
	sidecar string,
	nodeByName map[string]*corev1.Node,
	nodeUsedMem map[string]int64,
	now time.Time,
) nativeSidecarResizeOutcome {
	if nativeSidecarPodHasActiveResize(pod) {
		return nativeSidecarResizeFallback
	}
	ic := nativeSidecarFindSpecInitContainer(pod, sidecar)
	if ic == nil {
		return nativeSidecarResizeFallback
	}
	curLimit := ic.Resources.Limits[corev1.ResourceMemory]
	if curLimit.Value() <= 0 {
		return nativeSidecarResizeFallback
	}
	curReq := ic.Resources.Requests[corev1.ResourceMemory]

	origLimit, hasOrigAnno := c.resolveOrigLimit(ctx, pod, sidecar, curLimit)
	newLimit := nativeSidecarComputeNewLimit(curLimit, origLimit)
	if newLimit.Cmp(curLimit) <= 0 {
		log.V(1).Info("native-sidecar 2x memory limit cap reached — falling back to pod bounce",
			"pod", pod.Namespace+"/"+pod.Name, "sidecar", sidecar, "limit", curLimit.String())
		return nativeSidecarResizeFallback
	}

	neededDelta := newLimit.Value() - curLimit.Value()
	if nodeByName == nil || !nativeSidecarHasNodeHeadroom(nodeByName[pod.Spec.NodeName], nodeUsedMem[pod.Spec.NodeName], neededDelta) {
		log.Info("SKIP: native-sidecar resize — insufficient node memory headroom, falling back",
			"pod", pod.Namespace+"/"+pod.Name, "node", pod.Spec.NodeName, "neededBytes", neededDelta)
		return nativeSidecarResizeFallback
	}

	podKey := pod.Namespace + "/" + pod.Name
	healKey := probefw.SelfHealKey(CheckNameNativeSidecarHealthGuard, podKey+"/"+sidecar)
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, nativeSidecarCooldown, now)
	if unverifiable {
		metrics.IncError(c.Name)
		return nativeSidecarResizeSkipped
	}
	if !proceed {
		return nativeSidecarResizeSkipped
	}

	targetKey := kube.PodControllerKey(pod)
	if allowed, reason := heal.TryAcquireTarget(CheckNameNativeSidecarHealthGuard, targetKey, now); !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: native-sidecar resize target circuit open",
			"pod", podKey, "target", targetKey, "reason", reason)
		return nativeSidecarResizeSkipped
	}

	includeReq := (curReq.Value() > 0 && curReq.Cmp(curLimit) == 0) || curReq.Cmp(newLimit) > 0
	patchBytes, err := nativeSidecarBuildResizePatch(sidecar, newLimit, includeReq)
	if err != nil {
		heal.RefundTarget(CheckNameNativeSidecarHealthGuard, targetKey, now)
		heal.RefundGrant(now)
		metrics.IncError(c.Name)
		return nativeSidecarResizeSkipped
	}

	executed, patchErr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           pod,
		Action:        "native-sidecar-inplace-resize",
		Now:           now,
		BudgetGranted: true,
		TargetModule:  CheckNameNativeSidecarHealthGuard,
		TargetKey:     targetKey,
	}, func(pctx context.Context) error {
		_, perr := c.CS.CoreV1().Pods(pod.Namespace).Patch(
			pctx, pod.Name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{}, "resize",
		)
		return perr
	})
	if patchErr != nil {
		if nativeSidecarIsUnsupportedOrGone(patchErr) {
			if !apierrors.IsNotFound(patchErr) && !apierrors.IsForbidden(patchErr) &&
				!apierrors.IsConflict(patchErr) && !apierrors.IsAlreadyExists(patchErr) {
				heal.RefundTarget(CheckNameNativeSidecarHealthGuard, targetKey, now)
				heal.RefundGrant(now)
			}
			log.Info("SKIP: native-sidecar /resize unsupported or rejected — falling back to bounce",
				"pod", podKey, "sidecar", sidecar, "error", patchErr)
			return nativeSidecarResizeFallback
		}
		metrics.IncError(c.Name)
		log.Error(patchErr, "native-sidecar /resize patch failed",
			"pod", podKey, "sidecar", sidecar)
		return nativeSidecarResizeSkipped
	}
	if !executed {
		return nativeSidecarResizeDryRun
	}

	c.Heals.Stamp(healKey, now)
	nodeUsedMem[pod.Spec.NodeName] += neededDelta
	c.recordOrigLimit(ctx, pod, sidecar, origLimit, hasOrigAnno)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameNativeSidecarHealthGuard).Inc()
	log.Info("ACTION: applied in-place native sidecar memory resize",
		"pod", podKey, "sidecar", sidecar,
		"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
	return nativeSidecarResizeApplied
}

func (c *nativeSidecarHealthGuardCheck) tryBounceControllerPod(
	ctx context.Context,
	log logr.Logger,
	pod *corev1.Pod,
	now time.Time,
) bool {
	if metav1.GetControllerOf(pod) == nil {
		log.V(1).Info("skip native-sidecar bounce: standalone pod",
			"pod", pod.Namespace+"/"+pod.Name)
		return false
	}
	return c.DeletePodHeal(ctx, log, CheckNameNativeSidecarHealthGuard, kube.PodControllerKey(pod), pod, nativeSidecarCooldown, now)
}

func nativeSidecarFindSpecInitContainer(pod *corev1.Pod, name string) *corev1.Container {
	for i := range pod.Spec.InitContainers {
		ic := &pod.Spec.InitContainers[i]
		if ic.Name == name && kube.IsNativeSidecarContainer(*ic) {
			return ic
		}
	}
	return nil
}

func nativeSidecarPodHasActiveResize(pod *corev1.Pod) bool {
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

func nativeSidecarContainerMem(c corev1.Container) int64 {
	if reqQty := c.Resources.Requests[corev1.ResourceMemory]; reqQty.Value() > 0 {
		return reqQty.Value()
	}
	if limQty := c.Resources.Limits[corev1.ResourceMemory]; limQty.Value() > 0 {
		return limQty.Value()
	}
	return 0
}

func nativeSidecarNodeAllocatedMem(pods []corev1.Pod) map[string]int64 {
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
			mem := nativeSidecarContainerMem(ic)
			if kube.IsNativeSidecarContainer(ic) {
				sidecarSum += mem
			} else if mem > regularInitMax {
				regularInitMax = mem
			}
		}
		for _, ct := range p.Spec.Containers {
			appSum += nativeSidecarContainerMem(ct)
		}
		podMem := max(appSum+sidecarSum, regularInitMax)
		if oh := p.Spec.Overhead[corev1.ResourceMemory]; oh.Value() > 0 {
			podMem += oh.Value()
		}
		used[p.Spec.NodeName] += podMem
	}
	return used
}

func nativeSidecarHasNodeHeadroom(node *corev1.Node, usedBytes, neededBytes int64) bool {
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

func (c *nativeSidecarHealthGuardCheck) resolveOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	sidecar string,
	curLimit resource.Quantity,
) (resource.Quantity, bool) {
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, nativeSidecarAnnoOrigLimit)); raw != "" {
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			if cRaw, ok := m[sidecar]; ok {
				if q, err := resource.ParseQuantity(cRaw); err == nil && q.Value() > 0 {
					return q, true
				}
			}
		}
	}
	bKey := nativeSidecarBaselineKey(pod, sidecar)
	if q, ok := c.origLimits[bKey]; ok && q.Value() > 0 {
		return q, false
	}
	return curLimit, false
}

func (c *nativeSidecarHealthGuardCheck) recordOrigLimit(
	ctx context.Context,
	pod *corev1.Pod,
	sidecar string,
	origLimit resource.Quantity,
	hasOrigAnno bool,
) {
	bKey := nativeSidecarBaselineKey(pod, sidecar)
	if _, ok := c.origLimits[bKey]; !ok {
		c.origLimits[bKey] = origLimit
	}
	if hasOrigAnno {
		return
	}
	m := map[string]string{sidecar: origLimit.String()}
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, nativeSidecarAnnoOrigLimit)); raw != "" {
		var existing map[string]string
		if err := json.Unmarshal([]byte(raw), &existing); err == nil {
			existing[sidecar] = origLimit.String()
			m = existing
		}
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return
	}
	annoPatch, err := kube.MergePatchAnnos(map[string]any{
		nativeSidecarAnnoOrigLimit: string(encoded),
	})
	if err != nil {
		return
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    pod,
		Action: "record-native-sidecar-orig-limit",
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

func nativeSidecarComputeNewLimit(curLimit, origLimit resource.Quantity) resource.Quantity {
	curBytes := curLimit.Value()
	delta := curBytes / 4
	if delta < nativeSidecarOneMiB {
		delta = nativeSidecarOneMiB
	}
	var targetBytes int64
	if curBytes > math.MaxInt64-delta {
		targetBytes = math.MaxInt64
	} else {
		targetBytes = curBytes + delta
	}
	var roundedBytes int64
	if targetBytes > math.MaxInt64-(nativeSidecarOneMiB-1) {
		roundedBytes = (math.MaxInt64 / nativeSidecarOneMiB) * nativeSidecarOneMiB
	} else {
		roundedBytes = ((targetBytes + nativeSidecarOneMiB - 1) / nativeSidecarOneMiB) * nativeSidecarOneMiB
	}
	origBytes := origLimit.Value()
	var maxBytes int64
	if origBytes > math.MaxInt64/nativeSidecarMaxMultiplier {
		maxBytes = math.MaxInt64
	} else {
		maxBytes = origBytes * nativeSidecarMaxMultiplier
	}
	if roundedBytes > maxBytes {
		roundedBytes = maxBytes
	}
	return *resource.NewQuantity(roundedBytes, resource.BinarySI)
}

func nativeSidecarBuildResizePatch(sidecar string, newLimit resource.Quantity, includeReq bool) ([]byte, error) {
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
			"initContainers": []map[string]any{
				{
					"name":      sidecar,
					"resources": resources,
				},
			},
		},
	}
	return json.Marshal(payload)
}

func nativeSidecarIsUnsupportedOrGone(err error) bool {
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
