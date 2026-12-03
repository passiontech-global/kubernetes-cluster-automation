package autoscaler

import (
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	resourcev1 "k8s.io/api/resource/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeTestResourceSlice(name, uid, driver, nodeName string, created time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "resource.k8s.io/v1",
			"kind":       "ResourceSlice",
			"metadata": map[string]any{
				"name":              name,
				"uid":               uid,
				"creationTimestamp": created.UTC().Format(time.RFC3339),
			},
			"spec": map[string]any{
				"driver":   driver,
				"nodeName": nodeName,
				"pool": map[string]any{
					"name":               nodeName,
					"generation":         int64(1),
					"resourceSliceCount": int64(1),
				},
			},
		},
	}
}

func TestDRAResourceSliceGuard(t *testing.T) {
	t.Cleanup(func() {
		draClaimWedgedGauge.Reset()
		draResourceSliceStaleGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(0, 0)
	})
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("CRD absent returns clean Pass", func(t *testing.T) {
		draResourceSliceStaleGauge.Reset()
		p := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
		chkPDraClaimWedgeGuardCheck := NewDRAClaimWedgeGuardCheck(p).(*draClaimWedgeGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPDraClaimWedgeGuardCheck
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("expected clean Pass when CRDs empty, got %+v", res)
		}
	})

	t.Run("missing node slice flagged >=15m and UID-deleted on 2nd confirmed sweep", func(t *testing.T) {
		draResourceSliceStaleGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(10, time.Minute)
		rs := makeTestResourceSlice("gpu-slice-dead", "uid-slice-1", "gpu.example.com", "dead-node-1", base.Add(-time.Hour))
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewDynamicClient(rs)
		p := probetest.NewDeps(cs, dyn)
		chkPDraClaimWedgeGuardCheck := NewDRAClaimWedgeGuardCheck(p).(*draClaimWedgeGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPDraClaimWedgeGuardCheck
		// T0: arms FirstSeen, passes.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("T0 expected Pass (arming), got %+v", res)
		}

		// T0 + 16m: 1st confirmed stale sweep -> flags metric/event, streak=1 (not deleted yet).
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatalf("T0+16m expected FAIL, got %+v", res1)
		}
		// H4: cluster-scoped ResourceSlice WarningEvent must land in NamespaceDefault ("default").
		evs, evErr := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
		if evErr != nil || len(evs.Items) != 1 || evs.Items[0].Reason != draSliceEventReason {
			t.Fatalf("H4: expected 1 DRAResourceSliceStale event in default namespace, got %d (err=%v)", len(evs.Items), evErr)
		}
		if g := probetest.FindMetric(t, "node_automation_dra_resourceslice_stale",
			map[string]string{"driver": "gpu.example.com", "node": "dead-node-1", "reason": draSliceReasonNodeMissing}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected stale slice metric=1, got %v", g)
		}
		if _, err := dyn.Resource(resourcev1.SchemeGroupVersion.WithResource("resourceslices")).Get(t.Context(), "gpu-slice-dead", metav1.GetOptions{}); err != nil {
			t.Fatalf("slice should not be deleted on sweep 1, err=%v", err)
		}

		// T0 + 21m: 2nd confirmed stale sweep + live Nodes.Get NotFound -> deleted!
		probetest.FreezeNow(p, base.Add(21*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := dyn.Resource(resourcev1.SchemeGroupVersion.WithResource("resourceslices")).Get(t.Context(), "gpu-slice-dead", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ResourceSlice deleted on 2nd sweep, err=%v", err)
		}
	})

	t.Run("out-of-service node slice deleted after 2 sweeps, respects disable flag", func(t *testing.T) {
		draResourceSliceStaleGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(10, time.Minute)
		t.Setenv("NODE_AUTOMATION_DRA_SLICE_REMEDIATE_ENABLED", "false")

		taintAt := metav1.NewTime(base.Add(-20 * time.Minute))
		oosNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "oos-node-1"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:       corev1.TaintNodeOutOfService,
					Effect:    corev1.TaintEffectNoExecute,
					TimeAdded: &taintAt,
				}},
			},
		}
		rs := makeTestResourceSlice("gpu-slice-oos", "uid-slice-2", "gpu.example.com", "oos-node-1", base.Add(-time.Hour))
		cs := fake.NewSimpleClientset(oosNode)
		dyn := testutil.NewDynamicClient(rs)
		p := probetest.NewDeps(cs, dyn)
		chkPDraClaimWedgeGuardCheck := NewDRAClaimWedgeGuardCheck(p).(*draClaimWedgeGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPDraClaimWedgeGuardCheck
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatalf("expected FAIL for out-of-service node slice, got %+v", res1)
		}
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		// Remediation disabled -> slice must remain.
		if _, err := dyn.Resource(resourcev1.SchemeGroupVersion.WithResource("resourceslices")).Get(t.Context(), "gpu-slice-oos", metav1.GetOptions{}); err != nil {
			t.Fatalf("expected slice preserved when remediation disabled, err=%v", err)
		}
	})

	t.Run("live node unready DRA driver pod bounced", func(t *testing.T) {
		draResourceSliceStaleGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(10, time.Minute)

		liveNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "live-node-1"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
		ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "dra-system", Name: "dra-gpu-driver"}}
		driverPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "dra-system",
				Name:      "dra-gpu-driver-abc",
				UID:       "uid-drv-pod",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: ds.Name, UID: "u-ds", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{
				NodeName:   liveNode.Name,
				Containers: []corev1.Container{{Name: "driver", Image: "registry/dra-driver:v1"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodReady,
					Status:             corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(base.Add(-20 * time.Minute)),
				}},
			},
		}
		rs := makeTestResourceSlice("gpu-slice-live", "uid-slice-3", "gpu.example.com", liveNode.Name, base.Add(-time.Hour))
		cs := fake.NewSimpleClientset(liveNode, ds, driverPod)
		dyn := testutil.NewDynamicClient(rs)
		p := probetest.NewDeps(cs, dyn)
		chkPDraClaimWedgeGuardCheck := NewDRAClaimWedgeGuardCheck(p).(*draClaimWedgeGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPDraClaimWedgeGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for unready DRA driver pod, got %+v", res)
		}
		if g := probetest.FindMetric(t, "node_automation_dra_resourceslice_stale",
			map[string]string{"driver": "gpu.example.com", "node": liveNode.Name, "reason": draSliceReasonDriverPod}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected driver_pod_not_ready metric=1, got %v", g)
		}
		if _, err := cs.CoreV1().Pods("dra-system").Get(t.Context(), driverPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected unready DRA driver pod deleted, err=%v", err)
		}
	})

	t.Run("transient ResourceClaim or Pod error preserves live slice metric", func(t *testing.T) {
		draClaimWedgedGauge.Reset()
		draResourceSliceStaleGauge.Reset()

		liveNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "gpu-live-2"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
		ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "dra-system", Name: "gpu-driver"}}
		driverPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "dra-system",
				Name:      "gpu-driver-z9x",
				UID:       "uid-drv-pod-hold",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: ds.Name, UID: "u-ds", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{
				NodeName:   liveNode.Name,
				Containers: []corev1.Container{{Name: "driver", Image: "registry/dra-driver:v1"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodReady,
					Status:             corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(base.Add(-15 * time.Minute)),
				}},
			},
		}
		rs := makeTestResourceSlice("gpu-slice-hold", "uid-slice-hold", "gpu.example.com", liveNode.Name, base.Add(-time.Hour))
		cs := fake.NewSimpleClientset(liveNode, ds, driverPod)
		dyn := testutil.NewDynamicClient(rs)
		p := probetest.NewDeps(cs, dyn)
		chkPDraClaimWedgeGuardCheck := NewDRAClaimWedgeGuardCheck(p).(*draClaimWedgeGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPDraClaimWedgeGuardCheck
		chk.sliceRemediateEnabled = false

		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatalf("sweep 1 expected FAIL for unready DRA driver pod, got %+v", res)
		}
		if g := probetest.FindMetric(t, "node_automation_dra_resourceslice_stale",
			map[string]string{"driver": "gpu.example.com", "node": liveNode.Name, "reason": draSliceReasonDriverPod}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 1 expected driver_pod_not_ready metric=1, got %v", g)
		}

		// Sweep 2: transient ResourceClaim list error must return Infra WITHOUT deleting slice gauge.
		var injectClaimErr = true
		dyn.PrependReactor("list", "resourceclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			if injectClaimErr {
				return true, nil, apierrors.NewInternalError(errors.New("transient apiserver blip"))
			}
			return false, nil, nil
		})
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Infra == nil {
			t.Fatalf("sweep 2 expected Infra error on ResourceClaim failure, got %+v", res2)
		}
		if g := probetest.FindMetric(t, "node_automation_dra_resourceslice_stale",
			map[string]string{"driver": "gpu.example.com", "node": liveNode.Name, "reason": draSliceReasonDriverPod}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 2 must hold live slice metric across ResourceClaim error, got %v", g)
		}

		// Sweep 3: ResourceClaim exists and AllPods errors -> must also preserve live slice metric.
		injectClaimErr = false
		claim := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": resourcev1.SchemeGroupVersion.String(),
			"kind":       "ResourceClaim",
			"metadata":   map[string]any{"namespace": "default", "name": "rc-1"},
		}}
		if err := dyn.Tracker().Add(claim); err != nil {
			t.Fatalf("add claim: %v", err)
		}
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("pod list blip"))
		})
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if res3.Infra == nil {
			t.Fatalf("sweep 3 expected Infra error on AllPods failure, got %+v", res3)
		}
		if g := probetest.FindMetric(t, "node_automation_dra_resourceslice_stale",
			map[string]string{"driver": "gpu.example.com", "node": liveNode.Name, "reason": draSliceReasonDriverPod}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 3 must hold live slice metric across AllPods error, got %v", g)
		}
	})
}
