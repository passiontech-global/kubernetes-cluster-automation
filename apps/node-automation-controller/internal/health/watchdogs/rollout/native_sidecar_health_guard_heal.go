// native_sidecar_health_guard_heal.go — opt-in /resize memory bump and
// controller-owned EvictPodHeal fallback for native-sidecar-health-guard.
// Split from native_sidecar_health_guard.go.
package rollout

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *nativeSidecarHealthGuardCheck) healFindings(
	ctx context.Context,
	deps *probefw.Deps,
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
	readyByOwner := probefw.ReadyByOwner(allPods)

	for _, f := range findings {
		pod := f.pod
		if healedPod[pod.UID] || pod.DeletionTimestamp != nil {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			log.V(1).Info("skip native-sidecar heal: protected system namespace",
				"pod", pod.Namespace+"/"+pod.Name)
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
				nodes, err := deps.AllNodes(ctx)
				if err != nil {
					log.Info("WARN: list nodes failed — native sidecar resize skipped", "error", err)
				} else {
					nodeByName = make(map[string]*corev1.Node, len(nodes))
					for i := range nodes {
						nodeByName[nodes[i].Name] = &nodes[i]
					}
					nodeUsedMem = probefw.NodeAllocatedResource(allPods, corev1.ResourceMemory)
				}
			}
			outcome := c.tryResizeSidecar(ctx, deps, log, pod, f.sidecar, nodeByName, nodeUsedMem, now)
			switch outcome {
			case nativeSidecarResizeApplied, nativeSidecarResizeDryRun:
				healedPod[pod.UID] = true
			case nativeSidecarResizeFallback:
				if tryBounceControllerPod(ctx, deps, log, pod, readyByOwner, now) {
					healedPod[pod.UID] = true
				}
			}
		case nativeSidecarReasonStartupWedge:
			if tryBounceControllerPod(ctx, deps, log, pod, readyByOwner, now) {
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
	deps *probefw.Deps,
	log logr.Logger,
	pod *corev1.Pod,
	sidecar string,
	nodeByName map[string]*corev1.Node,
	nodeUsedMem map[string]int64,
	now time.Time,
) nativeSidecarResizeOutcome {
	podKey := pod.Namespace + "/" + pod.Name
	outcome, curLimit, newLimit, origLimit, rerr := deps.ResizeContainerInPlace(ctx, log, probefw.ResizeContainerOpts{
		CheckName:     CheckNameNativeSidecarHealthGuard,
		Pod:           pod,
		Container:     sidecar,
		InitContainer: true,
		Resource:      corev1.ResourceMemory,
		Now:           now,
		MinBump:       nativeSidecarOneMiB,
		RoundStep:     nativeSidecarOneMiB,
		MaxMultiplier: nativeSidecarMaxMultiplier,
		NodeByName:    nodeByName,
		NodeUsed:      nodeUsedMem,
		Heals:         &deps.Heals,
		HealKey:       probefw.SelfHealKey(CheckNameNativeSidecarHealthGuard, podKey+"/"+sidecar),
		Cooldown:      nativeSidecarCooldown,
		OrigLimits:    c.origLimits,
		BaselineKey:   nativeSidecarBaselineKey(pod, sidecar),
		OrigAnno:      nativeSidecarAnnoOrigLimit,
		RecordAct:     "record-native-sidecar-orig-limit",
		ResizeAct:     "native-sidecar-inplace-resize",
	})
	switch outcome {
	case probefw.ResizeApplied:
		log.Info("ACTION: applied in-place native sidecar memory resize",
			"pod", podKey, "sidecar", sidecar,
			"from", curLimit.String(), "to", newLimit.String(), "orig", origLimit.String())
		return nativeSidecarResizeApplied
	case probefw.ResizeDryRun:
		return nativeSidecarResizeDryRun
	case probefw.ResizeCapReached:
		resizeKey := probefw.SelfHealKey(CheckNameNativeSidecarHealthGuard, podKey+"/"+sidecar)
		if deps.Heals.CooledDown(resizeKey, nativeSidecarCooldown, now) {
			log.V(1).Info("native-sidecar 2x memory limit cap reached — still in resize cooldown, skipping bounce",
				"pod", podKey, "sidecar", sidecar, "limit", curLimit.String())
			return nativeSidecarResizeSkipped
		}
		log.V(1).Info("native-sidecar 2x memory limit cap reached — falling back to pod bounce",
			"pod", podKey, "sidecar", sidecar, "limit", curLimit.String())
		return nativeSidecarResizeFallback
	case probefw.ResizeNoHeadroom:
		log.Info("SKIP: native-sidecar resize — insufficient node memory headroom, falling back",
			"pod", podKey, "node", pod.Spec.NodeName, "neededBytes", newLimit.Value()-curLimit.Value())
		return nativeSidecarResizeFallback
	case probefw.ResizeActivePending:
		log.V(1).Info("native-sidecar in-place resize active/pending — skipping bounce",
			"pod", podKey, "sidecar", sidecar)
		return nativeSidecarResizeSkipped
	case probefw.ResizeContainerMissing:
		return nativeSidecarResizeFallback
	case probefw.ResizeUnsupportedOrGone:
		log.Info("SKIP: native-sidecar /resize unsupported or rejected — falling back to bounce",
			"pod", podKey, "sidecar", sidecar, "error", rerr)
		return nativeSidecarResizeFallback
	case probefw.ResizeFailed:
		log.Error(rerr, "native-sidecar /resize patch failed",
			"pod", podKey, "sidecar", sidecar)
		return nativeSidecarResizeSkipped
	default:
		return nativeSidecarResizeSkipped
	}
}

func tryBounceControllerPod(
	ctx context.Context,
	deps *probefw.Deps,
	log logr.Logger,
	pod *corev1.Pod,
	readyByOwner map[types.UID]int,
	now time.Time,
) bool {
	if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
		probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
		return false
	}
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil {
		return false
	}
	siblings := probefw.ReadySiblings(readyByOwner, pod)
	if siblings < 1 {
		log.V(1).Info("skip native-sidecar bounce: requires >=1 Ready sibling to preserve availability",
			"pod", pod.Namespace+"/"+pod.Name, "readySiblings", siblings)
		return false
	}
	outcome := deps.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
		Check:     CheckNameNativeSidecarHealthGuard,
		TargetKey: kube.PodControllerKey(pod),
		Pod:       pod,
		Cooldown:  nativeSidecarCooldown,
		Now:       now,
		Scope:     probefw.ScopeForPodOwner(pod),
	})
	if outcome == probefw.EvictApplied {
		if probefw.PodRunningReady(pod) && readyByOwner[ctrl.UID] > 0 {
			readyByOwner[ctrl.UID]--
		}
		return true
	}
	return false
}
