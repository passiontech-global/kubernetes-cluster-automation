// pod_ops.go — the Kubernetes object operations of the janitor's
// wipe cycle: pod get/delete and the replacement-pod waits (split
// out of concourse_janitor.go — see its header for the module
// contract).
package concoursejanitor

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Kubernetes API helpers — every call carries ctx (+ reqTimeout where
// bash used --request-timeout).
// ---------------------------------------------------------------------------

func (j *concourseWorkdirJanitor) getPod(ctx context.Context, name string) (*corev1.Pod, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	return j.cs.CoreV1().Pods(cjNamespace).Get(cctx, name, metav1.GetOptions{})
}

// listWorkerPods fetches the concourse namespace Pods once for the sweep so
// readyWorkerSiblings can evaluate each worker without issuing an apiserver
// LIST on every iteration of the wipe loop.
func (j *concourseWorkdirJanitor) listWorkerPods(ctx context.Context) ([]corev1.Pod, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	pods, err := kube.ListAll(cctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.Pods(j.cs, cjNamespace))
	if err != nil {
		return nil, fmt.Errorf("list worker pods: %w", err)
	}
	return pods, nil
}

// readyWorkerSiblings counts the OTHER concourse-worker pods
// (same StatefulSet name prefix, not terminating) currently Ready from
// the sweep-scoped pod slice — the "keep at least one worker serving"
// census the wipe loop consults before deleting pod `exclude`. When
// atcStates is non-nil, only siblings with a matching ATC worker (exact
// or UID-suffixed) in state "running" count; unregistered/empty-state
// booting workers do NOT count as serving capacity.
func readyWorkerSiblings(pods []corev1.Pod, exclude string, atcStates map[string]string) int {
	prefix := cjStatefulSet + "-"
	ready := 0
	for i := range pods {
		p := &pods[i]
		if p.Name == exclude || p.DeletionTimestamp != nil ||
			!strings.HasPrefix(p.Name, prefix) {
			continue
		}
		if atcStates != nil && !hasRunningATCWorker(atcStates, p.Name) {
			continue
		}
		if kube.PodReadyCond(p) {
			ready++
		}
	}
	return ready
}

func (j *concourseWorkdirJanitor) workerReplicas(ctx context.Context) (int32, error) {
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	sts, err := j.cs.AppsV1().StatefulSets(cjNamespace).Get(cctx, cjStatefulSet, metav1.GetOptions{})
	if err != nil {
		return 0, fmt.Errorf("get sts %s: %w", cjStatefulSet, err)
	}
	if sts.Spec.Replicas == nil {
		return 0, fmt.Errorf("sts %s: spec.replicas unset", cjStatefulSet)
	}
	return *sts.Spec.Replicas, nil
}

// deletePod issues the delete and waits (bounded by deleteTimeout)
// until the OLD object is actually gone — `kubectl delete --wait`.
// "Gone" is uid-scoped: a same-named replacement created before our
// first poll still confirms the old object's deletion.
func (j *concourseWorkdirJanitor) deletePod(ctx context.Context, pod *corev1.Pod) (bool, error) {
	now := j.nowTime()
	return j.deletePodBudget(ctx, pod, false, now, now)
}

func (j *concourseWorkdirJanitor) deletePodBudget(ctx context.Context, pod *corev1.Pod,
	budgetGranted bool, grantNow, now time.Time) (bool, error) {
	dctx, cancel := context.WithTimeout(ctx, j.cfg.deleteTimeout)
	defer cancel()
	name := pod.Name
	oldUID := pod.UID
	// UID precondition: pod was re-fetched right before this call
	// — if the object already churned to a new UID, the delete must
	// conflict rather than remove a pod we never vetted.
	// Pass BudgetGranted: false here and refund grantNow explicitly below so
	// post-drain mutations use refreshed `now` while refunds match `grantNow`.
	executed, err := heal.DeleteObject(dctx, heal.MutationOpts{
		CS:     j.cs,
		Obj:    pod,
		Action: "delete-concourse-worker-pod",
		Now:    now,
	}, func(c context.Context) error {
		return j.cs.CoreV1().Pods(cjNamespace).Delete(c, name,
			kube.UIDDeleteOptions(oldUID, ""))
	})
	if err != nil {
		if budgetGranted && (apierrors.IsNotFound(err) || apierrors.IsConflict(err) ||
			apierrors.IsTooManyRequests(err) || apierrors.IsForbidden(err)) {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "delete-concourse-pod", grantNow)
		}
		if !apierrors.IsNotFound(err) {
			return false, fmt.Errorf("delete pod %s: %w", name, err)
		}
		// 404 NotFound means the pod vanished externally — fall through
		// to wait/prune and signal replacement rather than conflating
		// with dry-run suppression (H21).
	} else if !executed {
		if budgetGranted {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "delete-concourse-pod", grantNow)
		}
		return false, nil
	}
	err = wait.PollUntilContextCancel(dctx, j.cfg.fastPoll, true,
		func(ctx context.Context) (bool, error) {
			p, err := j.cs.CoreV1().Pods(cjNamespace).Get(ctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				return true, nil
			}
			if err != nil {
				logf.FromContext(ctx).V(1).Info("pod get failed — keep waiting", "pod", name, "error", err)
				return false, nil // transient — keep waiting
			}
			return p.UID != oldUID, nil // old object deleted (or still terminating)
		})
	if err != nil {
		return false, fmt.Errorf("pod %s still present after %s: %w", name, j.cfg.deleteTimeout, err)
	}
	return true, nil
}

// waitNewPod blocks until a pod with a DIFFERENT uid exists — the old
// object can linger in terminating, so waiting on the name alone
// would pin onto the old pod. No replacement inside uidPollTimeout is
// a run error (bash `exit 1`: "new pod not created").
func (j *concourseWorkdirJanitor) waitNewPod(ctx context.Context, name string, oldUID types.UID) error {
	dctx, cancel := context.WithTimeout(ctx, j.cfg.uidPollTimeout)
	defer cancel()
	err := wait.PollUntilContextCancel(dctx, j.cfg.fastPoll, true,
		func(ctx context.Context) (bool, error) {
			p, err := j.cs.CoreV1().Pods(cjNamespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				logf.FromContext(ctx).V(1).Info("pod get failed — keep polling", "pod", name, "error", err)
				return false, nil // not created yet / transient — keep polling
			}
			return p.UID != oldUID, nil
		})
	if err != nil {
		return fmt.Errorf("pod %s: new pod not created within %s: %w", name, j.cfg.uidPollTimeout, err)
	}
	return nil
}

// waitReady blocks until the pod's Ready condition is True — init-rm
// of a huge work-dir is why the window is so generous.
func (j *concourseWorkdirJanitor) waitReady(ctx context.Context, name string) error {
	dctx, cancel := context.WithTimeout(ctx, j.cfg.readyTimeout)
	defer cancel()
	err := wait.PollUntilContextCancel(dctx, j.cfg.slowPoll, true,
		func(ctx context.Context) (bool, error) {
			p, err := j.cs.CoreV1().Pods(cjNamespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				logf.FromContext(ctx).V(1).Info("pod get failed — keep polling", "pod", name, "error", err)
				return false, nil // transient — keep polling
			}
			return kube.PodReadyCond(p), nil
		})
	if err != nil {
		return fmt.Errorf("pod %s not Ready after %s: %w", name, j.cfg.readyTimeout, err)
	}
	return nil
}
