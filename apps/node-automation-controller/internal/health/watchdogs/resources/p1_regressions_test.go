// p1_regressions_test.go — regression coverage for TargetBreaker & Budget credit refunds
// in pod_resize_wedge_guard.
package resources

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestCreditRefundsOn403PodResize(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})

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
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPodResizeWedgeGuardCheck(p).(*podResizeWedgeGuardCheck)

	probetest.Drive(t, t.Context(), chk.Deps, chk)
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
	probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !evicted {
		t.Fatal("expected eviction to proceed after 403 refund of Budget and TargetBreaker")
	}
}
