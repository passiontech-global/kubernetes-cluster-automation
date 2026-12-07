// oom_inplace_resize_guard_heal.go — in-place memory resize relief and eligibility helpers for oom-inplace-resize-guard.
// Split from oom_inplace_resize_guard.go.
package resources

import (
	"cmp"
	"context"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *oomResizeGuardCheck) applyResizeRelief(
	ctx context.Context,
	sc *probefw.SweepContext,
	allPods []corev1.Pod,
	candidates []oomResizeCandidate,
) {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	var eligible []oomResizeCandidate
	for _, cand := range candidates {
		if probefw.IsK0smotronHostedCPNamespace(cand.pod.Namespace) {
			continue
		}
		if cand.pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if probefw.PodHasActiveResize(cand.pod) {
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

	nodes, err := deps.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — oom inplace resize skipped", "error", err)
		return
	}
	nodeByName, nodeUsedMem := probefw.NewNodeResizeContext(nodes, allPods, corev1.ResourceMemory)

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
		outcome, curLimit, newLimit, origLimit, rerr := deps.ResizeContainerInPlace(ctx, log, probefw.ResizeContainerOpts{
			CheckName:     CheckNameOOMInplaceResizeGuard,
			Pod:           pod,
			Container:     cand.container,
			Resource:      corev1.ResourceMemory,
			Now:           now,
			MinBump:       oomResizeMinBumpBytes,
			RoundStep:     oomResizeOneMiB,
			MaxMultiplier: oomResizeMaxMultiplier,
			NodeByName:    nodeByName,
			NodeUsed:      nodeUsedMem,
			Heals:         &deps.Heals,
			HealKey:       probefw.SelfHealKey(CheckNameOOMInplaceResizeGuard, podKey+"/"+cand.container),
			Cooldown:      oomResizeCooldown,
			OrigLimits:    c.origLimits,
			BaselineKey:   oomResizeBaselineKey(pod, cand.container),
			OrigAnno:      oomResizeAnnoOrigLimit,
			RecordAct:     "record-oom-orig-limit",
			ResizeAct:     "oom-inplace-resize",
		})
		switch outcome {
		case probefw.ResizeApplied:
			log.Info("ACTION: applied in-place OOM memory resize",
				"pod", podKey, "container", cand.container,
				"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
		case probefw.ResizeCapReached:
			log.V(1).Info("skip oom-inplace-resize: 2x limit cap reached",
				"pod", podKey, "container", cand.container, "limit", curLimit.String())
		case probefw.ResizeNoHeadroom:
			log.Info("SKIP: oom-inplace-resize — insufficient node memory headroom",
				"pod", podKey, "node", pod.Spec.NodeName, "neededBytes", newLimit.Value()-curLimit.Value())
		case probefw.ResizeUnverifiable:
			return
		case probefw.ResizeUnsupportedOrGone:
			log.Info("SKIP: oom-inplace-resize unavailable/rejected on pod",
				"pod", podKey, "container", cand.container, "error", rerr)
		case probefw.ResizeFailed:
			log.Error(rerr, "oom-inplace-resize patch failed",
				"pod", podKey, "container", cand.container)
		}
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
