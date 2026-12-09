// kube_proxy_sync_heal.go — sync degradation Warning Events and wedged kube-proxy
// pod bounce remediation extracted from kube_proxy_sync_guard.go.
package routing

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func kubeProxyTargetKey(pod *corev1.Pod, nodeName string) string {
	return kube.PodControllerKey(pod) + "/" + nodeName
}

func (c *kubeProxySyncGuardCheck) emitSyncWarningEvent(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	nodeName string,
	reason string,
	val float64,
	pod *corev1.Pod,
) bool {
	cdKey := "kubeproxy.sync." + nodeName + "." + reason
	regarding := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       nodeName,
	}
	eventNS := metav1.NamespaceDefault
	if pod != nil {
		eventNS = pod.Namespace
		regarding = corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
	}
	note := fmt.Sprintf("kube-proxy sync degraded on node %s (%s, value=%.2f)", nodeName, reason, val)
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: eventNS,
		Regarding: regarding,
		Reason:    kubeProxyEventSyncDegraded,
		Note:      note,
	})
}

func (c *kubeProxySyncGuardCheck) maybeBounceWedgedPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	bounceNodes map[string]bool,
	podByNode map[string]*corev1.Pod,
	nodes []corev1.Node,
) {
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	candidates := make([]string, 0, len(bounceNodes))
	for nodeName := range bounceNodes {
		if c.syncStreaks.Count(nodeName) >= kubeProxySustainedSweeps {
			candidates = append(candidates, nodeName)
		}
	}
	slices.Sort(candidates)

	for _, nodeName := range candidates {
		node := nodeByName[nodeName]
		if node == nil || !kube.NodeReady(node) {
			log.V(1).Info("skip kube-proxy bounce: node not Ready", "node", nodeName)
			continue
		}
		pod := podByNode[nodeName]
		if pod == nil || pod.DeletionTimestamp != nil || pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind != "DaemonSet" {
			log.V(1).Info("skip kube-proxy bounce: pod is not DaemonSet-owned",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName)
			continue
		}

		targetKey := kubeProxyTargetKey(pod, nodeName)
		selfHealKey := probefw.SelfHealKey(CheckNameKubeProxySyncGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, kubeProxyHealCooldown, now) {
			continue
		}

		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameKubeProxySyncGuard, targetKey, now); !allowed {
			log.Info("DEFER: kube-proxy bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName, "target", targetKey, "reason", reason)
			continue
		}

		deleted := c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameKubeProxySyncGuard, TargetKey: targetKey, Pod: pod, Cooldown: kubeProxyHealCooldown, Now: now, Scope: heal.ScopeNode})
		if !deleted {
			c.RefundTarget(ctx, CheckNameKubeProxySyncGuard, targetKey, now)
			// If dry-run suppressed the mutation, stop this sweep rather than
			// attempting a second pod.
			if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(heal.WithModuleIfUnset(ctx, CheckNameKubeProxySyncGuard)) {
				return
			}
			continue
		}
		// Bounce at most 1 wedged kube-proxy pod per sweep.
		return
	}
}
