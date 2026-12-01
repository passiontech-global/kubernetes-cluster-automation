// cpu_cfs_throttle_guard_heal.go — in-place CPU resize relief for cpu-cfs-throttle-guard.
// Split from cpu_cfs_throttle_guard.go.
package resources

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"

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
		if probefw.PodHasActiveResize(cand.pod) {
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
	nodeUsedCPU := probefw.NodeAllocatedResource(allPods, corev1.ResourceCPU)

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
		outcome, curLimit, newLimit, origLimit, rerr := c.ResizeContainerInPlace(ctx, log, probefw.ResizeContainerOpts{
			CheckName:     CheckNameCPUCFSThrottleGuard,
			Pod:           pod,
			Container:     cand.container,
			Resource:      corev1.ResourceCPU,
			Now:           now,
			MinBump:       cpuCFSMinBumpMilli,
			RoundStep:     cpuCFSRoundStepMilli,
			MaxMultiplier: cpuCFSMaxMultiplier,
			NodeByName:    nodeByName,
			NodeUsed:      nodeUsedCPU,
			Heals:         &c.Heals,
			HealKey:       probefw.SelfHealKey(CheckNameCPUCFSThrottleGuard, podKey+"/"+cand.container),
			Cooldown:      cpuCFSResizeCooldown,
			OrigLimits:    c.origLimits,
			BaselineKey:   cpuCFSOrigLimitKey(pod, cand.container),
			OrigAnno:      kube.AnnoCPUCFSResizeOrigLimit,
			RecordAct:     "cpu-cfs-record-orig-limit",
			ResizeAct:     "cpu-cfs-inplace-resize",
		})
		switch outcome {
		case probefw.ResizeApplied:
			log.Info("ACTION: applied in-place CPU limit resize",
				"pod", podKey, "container", cand.container,
				"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
		case probefw.ResizeCapReached:
			log.V(1).Info("skip cpu-cfs-resize: 2x baseline limit cap reached",
				"pod", podKey, "container", cand.container, "limit", curLimit.String())
		case probefw.ResizeNoHeadroom:
			log.Info("SKIP: cpu-cfs-resize — insufficient node CPU headroom",
				"pod", podKey, "node", pod.Spec.NodeName, "neededMilli", newLimit.MilliValue()-curLimit.MilliValue())
		case probefw.ResizeUnverifiable:
			return
		case probefw.ResizeUnsupportedOrGone:
			log.Info("SKIP: cpu-cfs-resize unavailable/rejected on pod",
				"pod", podKey, "container", cand.container, "error", rerr)
		case probefw.ResizeFailed:
			log.Error(rerr, "cpu-cfs-resize patch failed",
				"pod", podKey, "container", cand.container)
		}
	}
	_ = metrics.IncError
}

func cpuCFSOrigLimitKey(pod *corev1.Pod, container string) string {
	return pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + container
}
