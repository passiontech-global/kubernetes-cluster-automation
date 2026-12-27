// evicted-pod-janitor — port of hooks/85-evicted-pod-janitor.sh.
//
// Deletes Pods stuck in phase=Failed with an eviction-flavored
// status.reason for more than 1h. Kubelet evictions (DiskPressure /
// MemoryPressure), node-loss and admission rejections all leave the
// Pod object behind permanently — Kubernetes never garbage-collects
// them (kubernetes/kubernetes#55051), so they pile up in
// `kubectl get pods` output and inflate etcd storage forever.
//
// Safety: only phase=Failed AND a reason in the known-terminal set —
// running/pending/succeeded pods are never touched. Pods already
// being deleted (DeletionTimestamp set) are skipped, and pods younger
// than 1h are kept so a fresh eviction is still inspectable. Capped
// at 10 deletions per run to bound churn.
package evictedpodjanitor

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	evictedPodMaxAge = time.Hour
	evictedPodCap    = 10 // bound delete churn per run

	// unknownPodMinAge is how long a controller-owned pod must remain
	// stranded in ContainerStatusUnknown / PodUnknown on a Ready node
	// before reaping — long enough for a kubelet reconnect to resolve
	// transient Unknown states on its own.
	unknownPodMinAge = 15 * time.Minute
	unknownPodCap    = 10

	// topologyAffinityErrorReason is the Failed tombstone reason emitted
	// when kubelet TopologyManager rejects a pod during admission; gated
	// behind an opt-in env flag so clusters relying on Failed pod forensics
	// keep them until operators opt in.
	topologyAffinityErrorReason  = "TopologyAffinityError"
	topologyAffinityTombstoneCap = evictedPodCap
)

// evictedPodReasons is the set of terminal status.reason values that
// leave a Failed pod behind with no controller to clean it up
// (k8s#55051 — "Preempted" is the same shape: scheduler preemption
// leaves a Failed pod nobody owns). Anything else —
// ContainerStatusUnknown, ImagePull backoff that ended in Failed,
// etc. — is kept for debugging.
var evictedPodReasons = map[string]struct{}{
	"Evicted":                  {},
	"NodeAffinity":             {},
	"NodeLost":                 {},
	"Preempted":                {},
	"Shutdown":                 {},
	"UnexpectedAdmissionError": {},
	"OutOfcpu":                 {},
	"OutOfmemory":              {},
	"OutOfephemeral-storage":   {},
}

type evictedPodJanitor struct {
	cs         kubernetes.Interface
	dyn        dynamic.Interface
	nodeReader kube.CachedNodeReader
	census     *kube.SharedCensus
	verdict    *maintenance.Verdict
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	// now is the clock seam — tests pin it so the 1h keep window is
	// deterministic. nil → time.Now.
	now shared.Clock
	// unknownSeen tracks first observation of controller-owned pods
	// stranded in ContainerStatusUnknown/PodUnknown on Ready nodes.
	unknownSeen state.FirstSeenLedger
	// topologyAffinityGC opts into reaping Failed/TopologyAffinityError
	// admission tombstones past evictedPodMaxAge.
	topologyAffinityGC bool
}

type evictedPodJanitorConfig struct {
	TopologyAffinityTombstoneGC bool
}

type failedPodTarget struct {
	ns, name, node, reason string
	uid                    types.UID
	ageHours               int
	pod                    *corev1.Pod
}

// Setup registers the 10-minute sweep.
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d,
		func() evictedPodJanitorConfig {
			return evictedPodJanitorConfig{
				TopologyAffinityTombstoneGC: envx.Gate("NODE_AUTOMATION_TOPOLOGY_AFFINITY_TOMBSTONE_GC_ENABLED", false),
			}
		},
		func(cfg evictedPodJanitorConfig) error {
			j := &evictedPodJanitor{
				cs:                 d.CS,
				dyn:                d.Dyn,
				nodeReader:         d.CachedClient(),
				census:             d.Census,
				verdict:            d.Maintenance,
				queue:              d.Name,
				now:                shared.SystemClock,
				topologyAffinityGC: cfg.TopologyAffinityTombstoneGC,
			}
			return shared.AddPeriodic(d.Mgr, j.queue, 10*time.Minute, j.run)
		},
	)
}

func (j *evictedPodJanitor) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	now := j.now.Now()

	// Read Ready nodes before listing Pods so clusters with Ready nodes
	// pay ONE combined Pod LIST ("status.phase!=Running,status.phase!=Succeeded,status.phase!=Pending")
	// covering both Failed evicted pods and stranded Unknown pods (R14).
	// When no Ready nodes exist (or node list fails), keep the narrower
	// "status.phase=Failed" filter so Failed evicted pods still drain.
	nodes, nodeErr := kube.ListNodesCached(ctx, j.nodeReader, j.cs)
	var readyNodes map[string]bool
	if nodeErr == nil {
		readyNodes = make(map[string]bool, len(nodes))
		for i := range nodes {
			if kube.NodeReady(&nodes[i]) {
				readyNodes[nodes[i].Name] = true
			}
		}
	}

	type unknownTarget struct {
		ns, name, node, phase, reason string
		uid                           types.UID
		ageMinutes                    int
		pod                           *corev1.Pod
	}
	var evictedTargets []failedPodTarget
	var topologyTargets []failedPodTarget
	var unknownTargets []*unknownTarget
	keepUnknown := map[string]bool{}

	collectPods := func(page []corev1.Pod) error {
		for i := range page {
			pod := &page[i]
			if pod.Status.Phase == corev1.PodFailed && pod.DeletionTimestamp == nil {
				_, isEvicted := evictedPodReasons[pod.Status.Reason]
				isTopo := j.topologyAffinityGC && pod.Status.Reason == topologyAffinityErrorReason
				if isEvicted || isTopo {
					// The eviction happened when the containers died, not when
					// the pod object was created — a pod can live for weeks
					// before eviction, and CreationTimestamp-based aging would
					// reap a minutes-old eviction the operator has not seen.
					age := now.Sub(evictionTime(pod))
					if age > evictedPodMaxAge {
						cp := *pod
						tgt := failedPodTarget{
							ns:       pod.Namespace,
							name:     pod.Name,
							node:     pod.Spec.NodeName,
							reason:   pod.Status.Reason,
							uid:      pod.UID,
							ageHours: int(age.Hours()),
							pod:      &cp,
						}
						if isEvicted {
							evictedTargets = append(evictedTargets, tgt)
						} else {
							topologyTargets = append(topologyTargets, tgt)
						}
					}
				}
			}
			if len(readyNodes) > 0 && isStrandedUnknownPod(pod) && readyNodes[pod.Spec.NodeName] {
				sig := pod.Namespace + "/" + pod.Name + "/" + string(pod.UID)
				keepUnknown[sig] = true
				first, _ := j.unknownSeen.Observe(sig, now)
				age := now.Sub(first)
				if age >= unknownPodMinAge {
					cp := *pod
					unknownTargets = append(unknownTargets, &unknownTarget{
						ns:         pod.Namespace,
						name:       pod.Name,
						node:       pod.Spec.NodeName,
						phase:      string(pod.Status.Phase),
						reason:     pod.Status.Reason,
						uid:        pod.UID,
						ageMinutes: int(age.Minutes()),
						pod:        &cp,
					})
				}
			}
		}
		return nil
	}

	fieldSel := "status.phase=" + string(corev1.PodFailed)
	if len(readyNodes) > 0 {
		fieldSel = "status.phase!=Running,status.phase!=Succeeded,status.phase!=Pending"
	}
	err := kube.ListPodsOrCensus(ctx, j.census, j.cs, metav1.ListOptions{
		FieldSelector:   fieldSel,
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	}, collectPods)
	if err != nil {
		return fmt.Errorf("list failed pods: %w", err) // periodic wrapper IncErrors j.queue
	}

	deleted, failed, capped := j.sweepFailedPods(ctx, log, now, evictedTargets, evictedPodCap,
		"delete-evicted-pod", "DELETE: evicted pod past retention")
	if capped {
		log.Info("SKIP rest: cap reached", "cap", evictedPodCap)
	}
	log.Info("sweep done", "deleted", deleted, "failed", failed)

	if j.topologyAffinityGC && len(topologyTargets) > 0 {
		tDeleted, tFailed, tCapped := j.sweepFailedPods(ctx, log, now, topologyTargets, topologyAffinityTombstoneCap,
			"delete-topology-affinity-tombstone", "DELETE: TopologyAffinityError tombstone pod past retention")
		if tCapped {
			log.Info("SKIP rest topology-affinity tombstones: cap reached", "cap", topologyAffinityTombstoneCap)
		}
		log.Info("topology-affinity tombstone sweep done", "deleted", tDeleted, "failed", tFailed)
	}

	if nodeErr != nil {
		return fmt.Errorf("list nodes: %w", nodeErr)
	}
	if len(readyNodes) == 0 {
		j.unknownSeen.Prune(func(string) bool { return false })
		return nil
	}
	j.unknownSeen.Prune(func(k string) bool { return keepUnknown[k] })
	if len(unknownTargets) == 0 {
		return nil
	}
	if j.verdict != nil || j.dyn != nil {
		held, why, merr := j.verdict.Active(ctx, j.cs, j.dyn, now)
		if merr != nil {
			return fmt.Errorf("maintenance verdict: %w", merr)
		}
		if held {
			log.Info("DEFER: cluster maintenance in progress — unknown-pod sweep skipped", "why", why)
			return nil
		}
	}

	// Confirm live Pod + Ready Node state before deleting non-terminal
	// Unknown pods listed from watch cache / SharedCensus (M25), and enforce
	// heal.Allowed (maintenance mutex + fleet budget) before delete (M26).
	onUnknownConfirmErr := reap.ConfirmErrorHandler("pod", func() { metrics.IncError(j.queue) })
	uDeleted, uFailed, uCapped := reap.Sweep(ctx, log, unknownTargets, reap.Options[*unknownTarget]{
		Cap: unknownPodCap,
		Less: func(a, b *unknownTarget) bool {
			if a.ageMinutes != b.ageMinutes {
				return a.ageMinutes > b.ageMinutes
			}
			if a.ns != b.ns {
				return a.ns < b.ns
			}
			return a.name < b.name
		},
		Confirm: func(ctx context.Context, t *unknownTarget) (bool, error) {
			livePod, getErr := j.cs.CoreV1().Pods(t.ns).Get(ctx, t.name, metav1.GetOptions{})
			if apierrors.IsNotFound(getErr) {
				return false, nil
			}
			if getErr != nil {
				onUnknownConfirmErr(log, t.ns+"/"+t.name, getErr)
				return false, nil
			}
			if livePod.UID != t.uid || !isStrandedUnknownPod(livePod) {
				return false, nil
			}
			liveNode, nerr := j.cs.CoreV1().Nodes().Get(ctx, livePod.Spec.NodeName, metav1.GetOptions{})
			if apierrors.IsNotFound(nerr) {
				return false, nil
			}
			if nerr != nil {
				onUnknownConfirmErr(log, "node/"+livePod.Spec.NodeName, nerr)
				return false, nil
			}
			if !kube.NodeReady(liveNode) {
				return false, nil
			}
			t.pod = livePod
			return true, nil
		},
		LogTarget: func(log logr.Logger, t *unknownTarget) {
			log.Info("DELETE: stranded ContainerStatusUnknown pod on Ready node",
				"pod", t.ns+"/"+t.name, "node", t.node,
				"phase", t.phase, "reason", t.reason, "ageMinutes", t.ageMinutes)
		},
		Delete: func(ctx context.Context, t *unknownTarget) error {
			budgetGranted := false
			if j.verdict != nil || j.dyn != nil {
				proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
					Verdict: j.verdict,
					CS:      j.cs,
					Dyn:     j.dyn,
					Key:     "unknown/" + t.ns + "/" + t.name,
					Now:     now,
				})
				if unverifiable {
					metrics.IncError(j.queue)
					return reap.ErrSuppressed
				}
				if !proceed {
					return reap.ErrSuppressed
				}
				budgetGranted = true
			}
			err := reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
				CS:            j.cs,
				Obj:           t.pod,
				Action:        "delete-unknown-pod",
				Now:           now,
				BudgetGranted: budgetGranted,
			}, func(ctx context.Context) error {
				return j.cs.CoreV1().Pods(t.ns).Delete(ctx, t.name,
					kube.UIDDeleteOptions(t.uid, metav1.DeletePropagationBackground))
			})
			if err != nil {
				return err
			}
			j.census.MarkPodDeleted(t.uid)
			return nil
		},
		OnError: reap.DeleteErrorHandler("pod", func(t *unknownTarget) string { return t.ns + "/" + t.name },
			func() { metrics.IncError(j.queue) }),
	})
	if uCapped {
		log.Info("SKIP rest unknown-pods: cap reached", "cap", unknownPodCap)
	}
	log.Info("unknown-pod sweep done", "deleted", uDeleted, "failed", uFailed)
	return nil
}

func (j *evictedPodJanitor) sweepFailedPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	targets []failedPodTarget,
	capLimit int,
	action, logMsg string,
) (int, int, bool) {
	return reap.Sweep(ctx, log, targets, reap.Options[failedPodTarget]{
		// The cap bounds delete attempts (failed deletes churn the
		// apiserver the same way) — leftover targets drain next run.
		Cap: capLimit,
		Less: func(a, b failedPodTarget) bool {
			if a.ageHours != b.ageHours {
				return a.ageHours > b.ageHours
			}
			if a.ns != b.ns {
				return a.ns < b.ns
			}
			return a.name < b.name
		},
		LogTarget: func(log logr.Logger, t failedPodTarget) {
			log.Info(logMsg,
				"pod", t.ns+"/"+t.name, "node", t.node,
				"reason", t.reason, "ageHours", t.ageHours)
		},
		Delete: func(ctx context.Context, t failedPodTarget) error {
			// UID precondition: the listed object is what we vetted —
			// a same-named pod recreated in between is not ours to reap.
			err := reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
				CS:     j.cs,
				Obj:    t.pod,
				Action: action,
				Now:    now,
			}, func(ctx context.Context) error {
				return j.cs.CoreV1().Pods(t.ns).Delete(ctx, t.name,
					kube.UIDDeleteOptions(t.uid, metav1.DeletePropagationBackground))
			})
			if err != nil {
				return err
			}
			j.census.MarkPodDeleted(t.uid)
			return nil
		},
		OnError: reap.DeleteErrorHandler("pod", func(t failedPodTarget) string { return t.ns + "/" + t.name },
			func() { metrics.IncError(j.queue) }),
	})
}

// isStrandedUnknownPod reports whether pod is a controller-owned
// (non-static, non-standalone) pod stuck in PodUnknown or
// ContainerStatusUnknown with no container running.
func isStrandedUnknownPod(pod *corev1.Pod) bool {
	if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
		return false
	}
	if pod.Status.Phase != corev1.PodFailed && pod.Status.Phase != corev1.PodUnknown {
		return false
	}
	if pod.Annotations["kubernetes.io/config.mirror"] != "" {
		return false
	}
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil || ctrl.Kind == "Node" {
		return false
	}
	hasUnknownContainer := false
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses,
	} {
		for i := range statuses {
			if statuses[i].State.Running != nil {
				return false
			}
			if t := statuses[i].State.Terminated; t != nil && t.Reason == "ContainerStatusUnknown" {
				hasUnknownContainer = true
			}
		}
	}
	return pod.Status.Phase == corev1.PodUnknown ||
		pod.Status.Reason == "ContainerStatusUnknown" ||
		hasUnknownContainer
}

// evictionTime is the moment the pod's containers actually died —
// the latest containerStatuses[].state.terminated.finishedAt — or
// the CreationTimestamp when no terminated state is recorded. The
// finishedAt fallback ordering matters: a long-lived pod evicted an
// hour ago must read as fresh even though its object is old.
// InitContainerStatuses are scanned too: a pod evicted DURING init
// never populates containerStatuses, so without it the eviction
// clock wrongly anchors at CreationTimestamp and a minutes-old
// eviction could be reaped inside the 1h keep window.
func evictionTime(pod *corev1.Pod) time.Time {
	latest := pod.CreationTimestamp.Time
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses,
	} {
		for i := range statuses {
			if t := statuses[i].State.Terminated; t != nil &&
				t.FinishedAt.After(latest) {
				latest = t.FinishedAt.Time
			}
		}
	}
	if latest.Equal(pod.CreationTimestamp.Time) {
		for _, c := range pod.Status.Conditions {
			if (c.Type == corev1.PodReady || c.Type == corev1.ContainersReady) &&
				c.Status == corev1.ConditionFalse &&
				c.LastTransitionTime.After(latest) {
				latest = c.LastTransitionTime.Time
			}
		}
	}
	return latest
}
