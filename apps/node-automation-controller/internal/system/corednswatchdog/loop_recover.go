// loop_recover.go — CrashLoopBackOff plugin/loop CoreDNS pod recovery
// (UID-preconditioned delete so kubelet recreates the pod and its pause
// sandbox with a clean /etc/resolv.conf, honoring the L1<->L3 remediation yield).
// Split from stale_recover.go.
package corednswatchdog

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// loopPodRemediationHold reports whether the pod or its node is inside a
// node-host-agent L1 self-heal window (Signal-1 pod annotation + node
// annotation/condition). recoverLoopCrashPods uses a raw UID-delete (the
// pause sandbox must go, which an Eviction cannot guarantee), so it must
// perform the L1↔L3 yield itself — the hold check inside heal.EvictPod is not
// on this path.
func (w *coreDNSWatchdog) loopPodRemediationHold(ctx context.Context, pod *corev1.Pod, nodeName string, now time.Time) (bool, error) {
	if pod != nil {
		if t, ok := kube.AnnoTime(pod, nodecond.AnnoLastPodHealedAt); ok &&
			now.Sub(t) >= -time.Minute && now.Sub(t) < nodecond.LocalRemediationLease {
			return true, nil
		}
	}
	if nodeName == "" {
		return false, nil // unscheduled — no agent to race
	}
	node, err := w.cs.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err // "cannot verify" fails closed
	}
	if held, _ := heal.NodeInLocalRemediation(ctx, node, now); held {
		return true, nil
	}
	return false, nil
}

// recoverLoopCrashPods deletes CrashLoopBackOff CoreDNS pods stuck in
// plugin/loop so kubelet recreates both the Pod and its pause sandbox with a
// clean /etc/resolv.conf. Unlike recover(), it does NOT block when
// ReadyReplicas < Replicas (CrashLoopBackOff always drops ReadyReplicas below
// desired Replicas); instead it requires Generation == ObservedGeneration,
// UpdatedReplicas == Replicas, and >=1 Ready replica (unless ALL pods are stuck
// in plugin/loop), plus the shared NotReady, watch-cache wedge, and heal.Gate
// checks. The per-target cooldown and the non-convergent target breaker are
// keyed by NODE ("loop-node/<nodeName>"): a delete gives the pod a fresh UID,
// so a UID key never matched the replacement and the watchdog re-killed the
// same node every minute.
func (w *coreDNSWatchdog) recoverLoopCrashPods(ctx context.Context, loopPods []string,
	podUID map[string]types.UID, loopNode map[string]string, totalPods int) error {
	return w.recoverLoopCrashPodsWithPods(ctx, loopPods, podUID, loopNode, nil, totalPods)
}

func (w *coreDNSWatchdog) recoverLoopCrashPodsWithPods(ctx context.Context, loopPods []string,
	podUID map[string]types.UID, loopNode map[string]string,
	podMap map[string]*corev1.Pod, totalPods int) error {
	log := logf.FromContext(ctx)
	objReader, _ := w.nodeReader.(kube.CachedObjectReader)
	deploy, err := kube.GetDeploymentCached(ctx, objReader, w.cs, corednsNS, "coredns")
	if err != nil {
		return fmt.Errorf("get deployment %s/coredns: %w", corednsNS, err)
	}
	pol := heal.ResolvePolicy(ctx, nil)
	if heal.ObjectSelfHealMode(ctx, deploy) != "" {
		pol.CheckDryRunAt(ctx, w.cs, deploy, "delete-loop-coredns-pod", w.now.Now())
		return nil
	}
	desired := int32(1)
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	if deploy.Generation != deploy.Status.ObservedGeneration ||
		deploy.Status.UpdatedReplicas != desired {
		log.Info("SKIP loop recovery: coredns rollout in progress",
			"pods", loopPods,
			"generation", deploy.Generation, "observed", deploy.Status.ObservedGeneration,
			"updated", deploy.Status.UpdatedReplicas, "desired", desired)
		return nil
	}
	if deploy.Status.ReadyReplicas < 1 && len(loopPods) < totalPods {
		log.Info("SKIP loop recovery: no Ready CoreDNS replica serving DNS and not all pods are in plugin/loop",
			"pods", loopPods, "ready", deploy.Status.ReadyReplicas, "total", totalPods)
		return nil
	}
	notReady, err := kube.CountNotReadyNodesCached(ctx, w.nodeReader, w.cs)
	if err != nil {
		return fmt.Errorf("count not-ready nodes (storm gate): %w", err)
	}
	if notReady > 0 {
		log.Info("SKIP loop recovery: nodes NotReady — cluster storm",
			"pods", loopPods, "notReady", notReady)
		return nil
	}
	if reason, err := w.apiserverDegradedReason(ctx); err != nil {
		return fmt.Errorf("check apiserver degraded state: %w", err)
	} else if reason != "" {
		log.Info("SKIP loop recovery: control plane degraded — preserving CoreDNS pods",
			"pods", loopPods, "reason", reason)
		return nil
	}

	gateNow := w.now.Now()
	proceed, unverifiable := heal.Gate(ctx, log, w.verdict, w.cs, w.dyn, "coredns", gateNow)
	if unverifiable {
		metrics.IncError(w.queue)
		return nil
	}
	if !proceed {
		return nil
	}

	// Fleet-wide cap: max(1, half the CoreDNS fleet). Without it a
	// plugin/loop episode could delete every replica in one pass and
	// blackhole DNS while the replacement pods are still starting.
	evictCap := max(1, totalPods/2)
	deleted := 0
	var delErr error
loopPods:
	for _, name := range loopPods {
		if deleted >= evictCap {
			log.Info("DEFER: per-pass plugin/loop delete cap reached — rest next sweep",
				"cap", evictCap, "deleted", deleted, "remaining", len(loopPods)-deleted)
			break
		}
		pod := podMap[name]
		if pod == nil {
			pod = &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: corednsNS, UID: podUID[name]},
				Spec:       corev1.PodSpec{NodeName: loopNode[name]},
			}
		}
		// Node-keyed, NOT UID-keyed: a delete recreates the pod with
		// a new UID, so a UID stamp could never pace the next crash.
		nodeName := loopNode[name]
		coolKey := "loop-node/" + nodeName
		if w.podHeals.CooledDown(coolKey, corednsCooldownS*time.Second, gateNow) {
			continue
		}
		held, holdErr := w.loopPodRemediationHold(ctx, pod, nodeName, gateNow)
		if holdErr != nil {
			delErr = fmt.Errorf("check L1 local remediation on node %s: %w", nodeName, holdErr)
			break
		}
		if held {
			log.Info("YIELD: node-host-agent local remediation in flight — loop pod delete deferred",
				"pod", corednsNS+"/"+name, "node", nodeName)
			continue
		}
		if allowed, reason := pol.TryAcquireTarget(w.queue, coolKey, gateNow); !allowed {
			log.Info("DEFER: loop heal target circuit open — pod delete skipped",
				"pod", corednsNS+"/"+name, "node", nodeName, "reason", reason)
			continue
		}
		if w.loopHealedKeys == nil {
			w.loopHealedKeys = map[string]bool{}
		}
		w.loopHealedKeys[coolKey] = true
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:           w.cs,
			Obj:          pod,
			Action:       "delete-loop-coredns-pod",
			Now:          gateNow,
			TargetModule: w.queue,
			TargetKey:    coolKey,
		}, func(ctx context.Context) error {
			return w.cs.CoreV1().Pods(corednsNS).Delete(ctx, name,
				kube.UIDDeleteOptions(podUID[name], metav1.DeletePropagationBackground))
		})
		switch {
		case !executed && err == nil:
			// Dry-run or suppressed — nothing deleted; TargetBreaker
			// was refunded inside heal.DeleteObject.
			continue
		case apierrors.IsNotFound(err), apierrors.IsConflict(err):
			// Already gone, or a concurrent controller changed the
			// object between our census and the preconditioned
			// delete. Both are benign races, not heal failures —
			// heal.DeleteObject already refunded TargetBreaker.
			continue
		case err != nil:
			delErr = fmt.Errorf("delete loop-crashing coredns pod %s/%s: %w", corednsNS, name, err)
			break loopPods
		}
		deleted++
		w.podHeals.Stamp(coolKey, gateNow)
		log.Info("ACTION: deleted CrashLoopBackOff plugin/loop coredns pod", "pod", corednsNS+"/"+name)
	}
	if deleted == 0 {
		pol.RefundGrantForAction(ctx, "delete-coredns-loop-pod", gateNow)
		return delErr
	}
	return delErr
}
