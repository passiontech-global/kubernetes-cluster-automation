package cilium

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestCiliumGrayFailureSingleNodeOn3And4WorkersDoesNotFalseTriggerPartition(t *testing.T) {
	for _, workerCount := range []int{3, 4} {
		t.Run("workers_"+string(rune('0'+workerCount)), func(t *testing.T) {
			ciliumGrayFailurePartitionGauge.Set(0)
			ciliumGrayFailureGauge.Reset()
			ciliumGrayFailureShedGauge.Reset()
			t.Cleanup(func() {
				ciliumGrayFailurePartitionGauge.Set(0)
				ciliumGrayFailureGauge.Reset()
				ciliumGrayFailureShedGauge.Reset()
			})

			base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
			var objs []runtime.Object
			var samples []probetest.PromTestSample
			for i := 1; i <= workerCount; i++ {
				name := "w" + string(rune('0'+i))
				objs = append(objs, &corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: name},
					Status: corev1.NodeStatus{
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
					},
				})
				if i > 1 {
					samples = append(samples, probetest.PromTestSample{
						Labels: map[string]string{"node": name, "target_node": "w1"},
						Value:  1,
					})
				}
			}

			promSrv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return samples })
			cs := fake.NewSimpleClientset(objs...)
			d := probetest.NewDeps(cs, probetest.OpDyn())
			d.Cfg.HTTPContent.URL = promSrv.URL
			d.Prom.HTTP = promSrv.Client()
			probetest.FreezeNow(d, base)

			gf := newCiliumDataplaneGrayFailure(d)
			mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
				Name: CheckNameCiliumDatapathMapGuard,
				Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
					gf.run(ctx, sc)
					return sc.Finish()
				},
			})

			_ = probetest.Drive(t, t.Context(), d, mc)
			probetest.FreezeNow(d, base.Add(6*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, mc)

			if pm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_partition", nil); pm != nil && pm.GetGauge().GetValue() != 0 {
				t.Fatalf("1/%d failing node must NOT trigger partition abort, got partition gauge=%v", workerCount, pm.GetGauge().GetValue())
			}
			w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
			if !kube.HasTaint(w1.Spec.Taints, ciliumGrayFailureTaintKey) {
				t.Fatalf("expected w1 to be tainted on %d-worker cluster (1 failing node), taints=%v", workerCount, w1.Spec.Taints)
			}
		})
	}
}

func TestCiliumCTGCSingleNodeOn3And4WorkersDoesNotFalseTriggerFleetCap(t *testing.T) {
	t.Setenv(EnvCiliumCTGCTaintEnabled, "true")
	for _, workerCount := range []int{3, 4} {
		t.Run("workers_"+string(rune('0'+workerCount)), func(t *testing.T) {
			ciliumCTGCStallSecondsGauge.Reset()
			t.Cleanup(ciliumCTGCStallSecondsGauge.Reset)

			base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
			var objs []runtime.Object
			for i := 1; i <= workerCount; i++ {
				objs = append(objs, &corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: "w" + string(rune('0'+i))},
					Status: corev1.NodeStatus{
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
					},
				})
			}
			promSrv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
				if q == ciliumCTGCDurationQuery {
					return []probetest.PromTestSample{{Labels: map[string]string{"node": "w1"}, Value: 20}}
				}
				return nil
			})
			cs := fake.NewSimpleClientset(objs...)
			d := probetest.NewDeps(cs, probetest.OpDyn())
			d.Cfg.HTTPContent.URL = promSrv.URL
			d.Prom.HTTP = promSrv.Client()
			probetest.FreezeNow(d, base)
			chk := NewCiliumBPFMapPressureCheck(d)

			_ = probetest.Drive(t, t.Context(), d, chk)
			probetest.FreezeNow(d, base.Add(5*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)

			w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
			if !kube.HasTaint(w1.Spec.Taints, ciliumCTGCStallTaintKey) {
				t.Fatalf("1/%d stalling worker must be tainted (not false-vetoed by 20%% cap), taints=%v", workerCount, w1.Spec.Taints)
			}
		})
	}
}

func TestCiliumEnvoyConfigGuard403NoInfiniteEventEscalateLoop(t *testing.T) {
	var eventCreates, escCalls atomic.Int32
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escCalls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	base := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	cec := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumEnvoyConfig",
			"metadata":   map[string]any{"namespace": "apps", "name": "broken-cec", "uid": "cec-1"},
			"spec": map[string]any{
				"services": []any{map[string]any{"name": "missing-svc"}},
			},
		},
	}
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		eventCreates.Add(1)
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "events.k8s.io", Resource: "events"}, "ev", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn(cec))
	d.Policy = pol
	probetest.FreezeNow(d, base)

	guard := &ciliumEnvoyConfigGuard{}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNameCiliumPolicyBGPGuard,
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			guard.run(ctx, sc, &sc.Report)
			return sc.Finish()
		},
	})

	_ = probetest.Drive(t, t.Context(), d, mc)
	_ = probetest.Drive(t, t.Context(), d, mc)
	pol.ShutdownEscalation(t.Context())

	if eventCreates.Load() != 1 {
		t.Fatalf("403 Event create must not loop on sweep 2, got %d create attempts", eventCreates.Load())
	}
	if escCalls.Load() != 1 {
		t.Fatalf("403 Event create must not trigger infinite Escalate loop, got %d escalations", escCalls.Load())
	}
}

func TestCiliumMissingEndpointsInvalidatesCEPGVRAndSuppresses403(t *testing.T) {
	ciliumMissingCEPPodsGauge.Reset()
	t.Cleanup(ciliumMissingCEPPodsGauge.Reset)

	base := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "live-pod", UID: "live-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-10 * time.Minute)),
		},
		Spec:   corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.0.99"},
	}
	liveCEP := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2", "kind": "CiliumEndpoint",
			"metadata": map[string]any{"namespace": "apps", "name": "live-pod", "uid": "cep-live"},
			"status": map[string]any{
				"identity":   map[string]any{"id": int64(1234)},
				"networking": map[string]any{"addressing": []any{map[string]any{"ipv4": "10.244.0.99"}}},
			},
		},
	}
	orphanCEP := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2", "kind": "CiliumEndpoint",
			"metadata": map[string]any{
				"namespace": "apps", "name": "dead-pod", "uid": "cep-orphan",
				"ownerReferences": []any{map[string]any{"kind": "Pod", "name": "dead-pod", "uid": "dead-uid"}},
			},
			"status": map[string]any{
				"identity":   map[string]any{"id": int64(1234)},
				"networking": map[string]any{"addressing": []any{map[string]any{"ipv4": "10.244.0.99"}}},
			},
		},
	}

	var cepLists atomic.Int32
	cs := fake.NewSimpleClientset(livePod)
	dyn := probetest.OpDyn(liveCEP, orphanCEP)
	dyn.PrependReactor("list", "ciliumendpoints", func(ktesting.Action) (bool, runtime.Object, error) {
		cepLists.Add(1)
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	chk := NewCiliumMissingEndpointsCheck(d)

	_ = probetest.Drive(t, t.Context(), d, chk)
	cepLists.Store(0)
	sweepCtx := probefw.WithSweepSnapshot(t.Context(), d)
	_ = chk.Run(sweepCtx)
	if cepLists.Load() != 1 {
		t.Fatalf("expected 1 CEP list during sweep 2, got %d", cepLists.Load())
	}
	after, err := d.AllUnstructured(sweepCtx, k8smeta.GVRCiliumEndpoint)
	if err != nil {
		t.Fatalf("AllUnstructured after invalidation: %v", err)
	}
	if cepLists.Load() != 2 {
		t.Fatalf("expected GVRCiliumEndpoint to be invalidated after orphan CEP delete (lists=%d, want 2)", cepLists.Load())
	}
	if len(after) != 1 {
		t.Fatalf("expected orphan CEP gone after re-list, got %d items", len(after))
	}
}
