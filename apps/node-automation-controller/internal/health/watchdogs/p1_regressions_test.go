// p1_regressions_test.go — regression coverage for TargetBreaker & Budget credit refunds
// across pod_resize_wedge_guard, scheduling_gate_wedge_guard, and deployment_rollout_wedge.
package watchdogs

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestCreditRefundsOn403AcrossWatchdogs(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})

	t.Run("pod_resize_wedge_guard refunds Budget and TargetBreaker on 403 eviction", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_POD_RESIZE_EVICT_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureTargetBreaker(1, time.Hour)

		owner := &metav1.OwnerReference{Kind: "ReplicaSet", Name: "web-abc", Controller: ptr.To(true)}
		live := makeResizePod("apps", "web-abc-1", "u1", corev1.PodRunning, true, owner)
		stuck := makeResizePod("apps", "web-abc-2", "u2", corev1.PodRunning, false, owner,
			corev1.PodCondition{
				Type: corev1.PodResizePending, Status: corev1.ConditionTrue,
				Reason: corev1.PodReasonDeferred, LastTransitionTime: metav1.NewTime(now.Add(-20 * time.Minute)),
			})
		cs := fake.NewSimpleClientset(live, stuck)
		fail403 := true
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" && fail403 {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "web-abc-2", nil)
			}
			return false, nil, nil
		})
		p := testProber(cs)
		probetest.FreezeNow(p.Deps, now)
		chk := probetest.MustCheck[*podResizeWedgeGuardCheck](t, p)

		chk.Run(probetest.SweepCtx(t.Context(), chk.Deps))
		fail403 = false
		var evicted bool
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted = true
				return true, nil, nil
			}
			return false, nil, nil
		})
		// Must succeed immediately at `now` because both budget and target breaker were refunded!
		chk.Run(probetest.SweepCtx(t.Context(), chk.Deps))
		if !evicted {
			t.Fatal("expected eviction to proceed after 403 refund of Budget and TargetBreaker")
		}
	})

	t.Run("scheduling_gate_wedge_guard refunds Budget on 403 patch", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_SCHEDULING_GATE_HEAL_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "gated-0", UID: types.UID("u-gate"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				Annotations:       map[string]string{schedulingGateHealAnno: "true"},
			},
			Spec:   corev1.PodSpec{SchedulingGates: []corev1.PodSchedulingGate{{Name: "example.com/hold"}}},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}
		cs := fake.NewSimpleClientset(pod)
		cs.PrependReactor("patch", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "gated-0", nil)
		})
		p := testProber(cs)
		probetest.FreezeNow(p.Deps, now)
		chk := probetest.MustCheck[*schedulingGateWedgeGuardCheck](t, p)

		chk.Run(probetest.SweepCtx(t.Context(), chk.Deps))
		if ok, _ := heal.Gate(t.Context(), logr.Discard(), nil, cs, p.Dyn, "sibling", now); !ok {
			t.Fatal("scheduling_gate_wedge_guard leaked fleet budget grant on 403 patch")
		}
	})

	t.Run("deployment_rollout_wedge refunds Budget on 403 patch", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "web",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(2)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}}},
			},
			Status: appsv1.DeploymentStatus{Replicas: 2, UpdatedReplicas: 1, ReadyReplicas: 1},
		}
		cs := fake.NewSimpleClientset(dep)
		cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "web", nil)
		})
		p := testProber(cs)
		probetest.FreezeNow(p.Deps, now)
		chk := NewDeploymentRolloutWedgeCheck(p.Deps).(*deploymentRolloutWedgeCheck)

		_, _ = chk.unwedgeDeployment(probetest.SweepCtx(t.Context(), chk.Deps), logr.Discard(), dep, nil, false, false, now)
		if ok, _ := heal.Gate(t.Context(), logr.Discard(), nil, cs, p.Dyn, "sibling", now); !ok {
			t.Fatal("deployment_rollout_wedge leaked fleet budget grant on 403 patch")
		}
		_ = kube.AnnoLastDeploymentUnstick
	})
}
