// calico_node_patch_test.go — coverage for calico-node DaemonSet
// IP_AUTODETECTION_METHOD=kubernetes-internal-ip drift detection and patching.
package calicocontrollerspatcher

import (
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func calicoNodeDS(autoMethod string, ready int32) *appsv1.DaemonSet {
	var env []corev1.EnvVar
	if autoMethod != "" {
		env = []corev1.EnvVar{{Name: calicoIPAutoEnvName, Value: autoMethod}}
	}
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:       calicoNodeName,
			Namespace:  calicoControllersNamespace,
			Generation: 1,
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  calicoNodeContainer,
						Image: "quay.io/k0sproject/calico-node:v3.32.2-1",
						Env:   env,
					}},
				},
			},
		},
		Status: appsv1.DaemonSetStatus{
			ObservedGeneration:     1,
			DesiredNumberScheduled: 3,
			UpdatedNumberScheduled: 3,
			NumberReady:            ready,
		},
	}
}

func TestCalicoNodeNeedsPatch(t *testing.T) {
	if !calicoNodeNeedsPatch(calicoNodeDS("", 3)) {
		t.Fatal("missing IP_AUTODETECTION_METHOD must read drifted")
	}
	if !calicoNodeNeedsPatch(calicoNodeDS("first-found", 3)) {
		t.Fatal("first-found IP_AUTODETECTION_METHOD must read drifted")
	}
	if calicoNodeNeedsPatch(calicoNodeDS(calicoIPAutoEnvWant, 3)) {
		t.Fatal("kubernetes-internal-ip must not read drifted")
	}
}

func TestCalicoControllersPatcherPatchesCalicoNodeDS(t *testing.T) {
	cs := fake.NewSimpleClientset(calicoDeployPinned(), calicoNodeDS("first-found", 3))
	var dsPatch string
	cs.PrependReactor("patch", "daemonsets", func(action ktesting.Action) (bool, runtime.Object, error) {
		pa := action.(ktesting.PatchAction)
		dsPatch = string(pa.GetPatch())
		return false, nil, nil
	})

	r := &calicoControllersPatcher{cs: cs}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !strings.Contains(dsPatch, calicoIPAutoEnvWant) {
		t.Fatalf("calico-node DaemonSet was not patched with %s, patch=%q", calicoIPAutoEnvWant, dsPatch)
	}
}

func TestCalicoControllersPatcherSkipsCalicoNodeMidRollout(t *testing.T) {
	cs := fake.NewSimpleClientset(calicoDeployPinned(), calicoNodeDS("first-found", 1))
	patched := false
	cs.PrependReactor("patch", "daemonsets", func(action ktesting.Action) (bool, runtime.Object, error) {
		patched = true
		return false, nil, nil
	})
	r := &calicoControllersPatcher{cs: cs}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if patched {
		t.Fatal("must not patch calico-node DaemonSet while rollout is unsettled")
	}
}

func TestCalicoNodeDaemonSetPredicate(t *testing.T) {
	match := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: calicoNodeName, Namespace: calicoControllersNamespace}}
	otherName := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "konnectivity-agent", Namespace: calicoControllersNamespace}}
	otherNS := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: calicoNodeName, Namespace: "default"}}

	if !onlyCalicoNodeDaemonSet.Create(event.CreateEvent{Object: match}) {
		t.Fatal("predicate rejected kube-system/calico-node")
	}
	if onlyCalicoNodeDaemonSet.Create(event.CreateEvent{Object: otherName}) {
		t.Fatal("predicate accepted kube-system/konnectivity-agent")
	}
	if onlyCalicoNodeDaemonSet.Create(event.CreateEvent{Object: otherNS}) {
		t.Fatal("predicate accepted default/calico-node")
	}
}

func TestCalicoControllersPatcherDeploymentErrorStillReconcilesDS(t *testing.T) {
	cs := fake.NewSimpleClientset(calicoDeployBare(), calicoNodeDS("first-found", 3))
	wantDepErr := errors.New("deployment patch timeout")
	cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, wantDepErr
	})
	var dsPatch string
	cs.PrependReactor("patch", "daemonsets", func(action ktesting.Action) (bool, runtime.Object, error) {
		dsPatch = string(action.(ktesting.PatchAction).GetPatch())
		return false, nil, nil
	})

	r := &calicoControllersPatcher{cs: cs}
	res, err := r.Reconcile(t.Context(), reconcile.Request{})
	if !errors.Is(err, wantDepErr) {
		t.Fatalf("err = %v, want errors.Is(%v)", err, wantDepErr)
	}
	if !strings.Contains(dsPatch, calicoIPAutoEnvWant) {
		t.Fatalf("calico-node DaemonSet was skipped when Deployment errored; patch=%q", dsPatch)
	}
	if res.RequeueAfter != 0 {
		t.Fatalf("expected zero RequeueAfter when error returned, got %s", res.RequeueAfter)
	}
}

func TestMergeReconcileResults(t *testing.T) {
	got := mergeReconcileResults(ctrl.Result{}, ctrl.Result{RequeueAfter: 15 * time.Minute})
	if got.RequeueAfter != 15*time.Minute {
		t.Fatalf("got %s, want 15m", got.RequeueAfter)
	}
	got = mergeReconcileResults(ctrl.Result{RequeueAfter: 10 * time.Minute}, ctrl.Result{RequeueAfter: 5 * time.Minute})
	if got.RequeueAfter != 5*time.Minute {
		t.Fatalf("got %s, want shorter 5m", got.RequeueAfter)
	}
	got = mergeReconcileResults(ctrl.Result{RequeueAfter: 5 * time.Minute}, ctrl.Result{})
	if got.RequeueAfter != 5*time.Minute {
		t.Fatalf("got %s, want 5m", got.RequeueAfter)
	}
}
