package linkerd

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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestLinkerdProtocolDetectionStall403RefundsBudgetAndSuppressesIncError(t *testing.T) {
	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pg-client", UID: "dep-1"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{}},
		},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pg-client-abc", UID: "rs-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "pg-client", UID: "dep-1", Controller: ptr.To(true)}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pg-client-abc-1", UID: types.UID("pod-1"),
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "pg-client-abc", UID: "rs-1", Controller: ptr.To(true)}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(dep, rs, pod)
	cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "pg-client", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Name = "test-linkerd-403"
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, time.Hour)
	d.Policy = pol
	probetest.FreezeNow(d, base)

	beforeErrs := testutil.QueueErrorCount(t, d.Name)
	chk := &linkerdProtocolDetectionStallCheck{Deps: d}
	var rep probefw.SweepReport
	chk.healLinkerdOpaquePorts(t.Context(), logr.Discard(), pod, []int{5432}, base, []corev1.Pod{*pod}, &rep, map[string][]string{})

	afterErrs := testutil.QueueErrorCount(t, d.Name)
	if afterErrs != beforeErrs {
		t.Fatalf("403 template patch must NOT call IncError, got delta=%v", afterErrs-beforeErrs)
	}
	// Budget cap is 1: because 403 refunded the grant, a fresh HealAllowed must still succeed!
	if proceed, unver := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "other-heal", Now: base}); !proceed || unver {
		t.Fatalf("403 template patch MUST refund fleet budget grant (proceed=%v, unver=%v)", proceed, unver)
	}
}
