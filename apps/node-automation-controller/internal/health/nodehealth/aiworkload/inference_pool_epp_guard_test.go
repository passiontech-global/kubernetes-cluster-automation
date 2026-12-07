package aiworkload

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func infEPPMakePoolV1(ns, name, refName string, matchLabels map[string]any, conds ...map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "inference.networking.x-k8s.io/v1",
		"kind":       "InferencePool",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "pool-" + ns + "-" + name,
		},
		"spec": map[string]any{
			"selector": map[string]any{
				"matchLabels": matchLabels,
			},
			"endpointPickerRef": map[string]any{
				"name": refName,
			},
		},
	}}
	if len(conds) > 0 {
		raw := make([]any, 0, len(conds))
		for _, c := range conds {
			raw = append(raw, c)
		}
		_ = unstructured.SetNestedSlice(obj.Object, []any{
			map[string]any{"conditions": raw},
		}, "status", "parents")
	}
	return obj
}

func infEPPMakePoolV1Alpha2(ns, name, refName string, sel map[string]any, conds ...map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "inference.networking.x-k8s.io/v1alpha2",
		"kind":       "InferencePool",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "pool-a2-" + ns + "-" + name,
		},
		"spec": map[string]any{
			"selector": sel,
			"extensionRef": map[string]any{
				"name": refName,
			},
		},
	}}
	if len(conds) > 0 {
		raw := make([]any, 0, len(conds))
		for _, c := range conds {
			raw = append(raw, c)
		}
		_ = unstructured.SetNestedSlice(obj.Object, raw, "status", "conditions")
	}
	return obj
}

func infEPPMakePod(ns, name string, labels map[string]string, ready bool, unreadySince time.Time, crashLoop bool) *corev1.Pod {
	readyCond := corev1.ConditionTrue
	if !ready {
		readyCond = corev1.ConditionFalse
	}
	var cStatuses []corev1.ContainerStatus
	if crashLoop {
		cStatuses = append(cStatuses, corev1.ContainerStatus{
			Name: "epp",
			State: corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
			},
		})
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			Labels:            labels,
			CreationTimestamp: metav1.NewTime(unreadySince),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       name + "-rs",
				UID:        types.UID("rs-" + name),
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReady,
				Status:             readyCond,
				LastTransitionTime: metav1.NewTime(unreadySince),
			}},
			ContainerStatuses: cStatuses,
		},
	}
}

func TestInferencePoolEPPGuardPresenceGate(t *testing.T) {
	infEPPDegradedGauge.Reset()
	t.Cleanup(infEPPDegradedGauge.Reset)

	var coreCalls atomic.Int32
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "*", func(_ ktesting.Action) (bool, runtime.Object, error) {
		coreCalls.Add(1)
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	chk := NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass=true when no InferencePool exists, got %+v", res)
	}
	if coreCalls.Load() != 0 {
		t.Fatalf("expected 0 core API list calls when InferencePool is absent, got %d", coreCalls.Load())
	}
}

func TestInferencePoolEPPGuardV1Alpha2ConditionsAndEndpoints(t *testing.T) {
	infEPPDegradedGauge.Reset()
	t.Cleanup(infEPPDegradedGauge.Reset)
	now := time.Now()

	pool := infEPPMakePoolV1Alpha2("ml", "vllm-pool", "vllm-epp",
		map[string]any{"app": "vllm-model"},
		map[string]any{
			"type":               "Accepted",
			"status":             "False",
			"lastTransitionTime": now.Add(-6 * time.Minute).UTC().Format(time.RFC3339),
			"message":            "gateway invalid",
		},
	)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "vllm-epp"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "vllm-epp"}},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml",
			Name:      "vllm-epp-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "vllm-epp"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.5"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)},
		}},
	}
	modelPod := infEPPMakePod("ml", "vllm-model-0", map[string]string{"app": "vllm-model"}, true, now.Add(-30*time.Minute), false)
	eppPod0 := infEPPMakePod("ml", "vllm-epp-0", map[string]string{"app": "vllm-epp"}, false, now.Add(-6*time.Minute), true)
	eppPod1 := infEPPMakePod("ml", "vllm-epp-1", map[string]string{"app": "vllm-epp"}, true, now.Add(-20*time.Minute), false)

	cs := fake.NewSimpleClientset(svc, es, modelPod, eppPod0, eppPod1)
	var evictedPods []string
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evictedPods = append(evictedPods, act.(ktesting.CreateAction).GetObject().GetObjectKind().GroupVersionKind().Kind)
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
	probetest.FreezeNow(p, now)
	chk := NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on v1alpha2 Accepted=False + 0 ready endpoints + unhealthy EPP pod, got %+v", res)
	}
	if len(evictedPods) != 1 {
		t.Fatalf("expected default-on eviction of 1 wedged EPP pod when >=2 replicas exist, got %d", len(evictedPods))
	}
	if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "vllm-pool", infEPPReasonNotAccepted)); got != 1 {
		t.Fatalf("expected metric %s=1, got %v", infEPPReasonNotAccepted, got)
	}
	if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "vllm-pool", infEPPReasonZeroEndpoints)); got != 1 {
		t.Fatalf("expected metric %s=1, got %v", infEPPReasonZeroEndpoints, got)
	}
	if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "vllm-pool", infEPPReasonPodUnhealthy)); got != 1 {
		t.Fatalf("expected metric %s=1, got %v", infEPPReasonPodUnhealthy, got)
	}
}

func TestInferencePoolEPPGuardHealGatesAndPromSpike(t *testing.T) {
	now := time.Now()

	t.Run("single replica unready >=5m evicts; dry-run and disable gate block eviction", func(t *testing.T) {
		infEPPDegradedGauge.Reset()
		t.Cleanup(infEPPDegradedGauge.Reset)

		pool := infEPPMakePoolV1("ml", "qwen", "qwen-epp", map[string]any{"model": "qwen"})
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "qwen-epp"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "qwen-epp"}},
		}
		modelPod := infEPPMakePod("ml", "qwen-0", map[string]string{"model": "qwen"}, true, now.Add(-30*time.Minute), false)
		soloEPP := infEPPMakePod("ml", "qwen-epp-0", map[string]string{"app": "qwen-epp"}, false, now.Add(-6*time.Minute), false)

		// Dry-run suppresses eviction.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameInferencePoolEPPGuard: true})
		csDry := fake.NewSimpleClientset(svc, modelPod, soloEPP)
		var dryEvicts atomic.Int32
		csDry.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				dryEvicts.Add(1)
			}
			return false, nil, nil
		})
		pDry := probetest.NewDeps(csDry, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		probetest.FreezeNow(pDry, now)
		if res := probetest.Drive(t, t.Context(), pDry, NewInferencePoolEPPGuardCheck(pDry).(*infEPPGuardCheck)); res.Pass {
			t.Fatal("expected FAIL under dry-run")
		}
		if dryEvicts.Load() != 0 {
			t.Fatalf("expected 0 evictions under dry-run, got %d", dryEvicts.Load())
		}
		heal.ConfigureDryRun(false, nil)

		// NODE_AUTOMATION_INFERENCE_EPP_HEAL_ENABLED=false disables eviction.
		t.Setenv(infEPPHealEnv, "false")
		csDis := fake.NewSimpleClientset(svc, modelPod, soloEPP)
		var disEvicts atomic.Int32
		csDis.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				disEvicts.Add(1)
			}
			return false, nil, nil
		})
		pDis := probetest.NewDeps(csDis, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		probetest.FreezeNow(pDis, now)
		if res := probetest.Drive(t, t.Context(), pDis, NewInferencePoolEPPGuardCheck(pDis).(*infEPPGuardCheck)); res.Pass {
			t.Fatal("expected FAIL when heal disabled")
		}
		if disEvicts.Load() != 0 {
			t.Fatalf("expected 0 evictions when %s=false, got %d", infEPPHealEnv, disEvicts.Load())
		}

		// Enabled (default): singleton unready >=5m triggers eviction.
		t.Setenv(infEPPHealEnv, "true")
		csLive := fake.NewSimpleClientset(svc, modelPod, soloEPP)
		var liveEvicts atomic.Int32
		csLive.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				liveEvicts.Add(1)
			}
			return false, nil, nil
		})
		pLive := probetest.NewDeps(csLive, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		probetest.FreezeNow(pLive, now)
		if res := probetest.Drive(t, t.Context(), pLive, NewInferencePoolEPPGuardCheck(pLive).(*infEPPGuardCheck)); res.Pass {
			t.Fatal("expected FAIL on unhealthy singleton EPP")
		}
		if liveEvicts.Load() != 1 {
			t.Fatalf("expected 1 eviction on singleton EPP unready >=5m, got %d", liveEvicts.Load())
		}
	})

	t.Run("ext_proc error spike alerts only when backend model pods remain Ready", func(t *testing.T) {
		infEPPDegradedGauge.Reset()
		t.Cleanup(infEPPDegradedGauge.Reset)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"ml","pool":"llama","service":"llama-epp"},"value":[1700000000,"2.5"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		pool := infEPPMakePoolV1("ml", "llama", "llama-epp", map[string]any{"model": "llama"},
			map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
			map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "llama-epp"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "llama-epp"}},
		}
		es := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ml",
				Name:      "llama-epp-0",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "llama-epp"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.9"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		eppPod := infEPPMakePod("ml", "llama-epp-0", map[string]string{"app": "llama-epp"}, true, now.Add(-time.Hour), false)

		// Backend unready -> no ext_proc alert.
		unreadyModel := infEPPMakePod("ml", "llama-0", map[string]string{"model": "llama"}, false, now.Add(-2*time.Minute), false)
		csUnready := fake.NewSimpleClientset(svc, es, eppPod, unreadyModel)
		pUnready := probetest.NewDeps(csUnready, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		pUnready.Cfg.HTTPContent.URL = srv.URL
		pUnready.HTTPClient = srv.Client()
		probetest.FreezeNow(pUnready, now)
		if res := probetest.Drive(t, t.Context(), pUnready, NewInferencePoolEPPGuardCheck(pUnready).(*infEPPGuardCheck)); !res.Pass {
			t.Fatalf("expected Pass=true when backend model pods are all Unready, got %+v", res)
		}

		// Backend ready -> ext_proc error spike FAILs.
		readyModel := infEPPMakePod("ml", "llama-0", map[string]string{"model": "llama"}, true, now.Add(-time.Hour), false)
		csReady := fake.NewSimpleClientset(svc, es, eppPod, readyModel)
		pReady := probetest.NewDeps(csReady, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		pReady.Cfg.HTTPContent.URL = srv.URL
		pReady.HTTPClient = srv.Client()
		probetest.FreezeNow(pReady, now)
		if res := probetest.Drive(t, t.Context(), pReady, NewInferencePoolEPPGuardCheck(pReady).(*infEPPGuardCheck)); res.Pass {
			t.Fatalf("expected FAIL on ext_proc error spike with Ready backend model pods")
		}
		if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "llama", infEPPReasonExtProcErrors)); got != 1 {
			t.Fatalf("expected %s=1, got %v", infEPPReasonExtProcErrors, got)
		}
	})
}

func TestInferencePoolEPPGuardH7SkipsYoungStartingHAPods(t *testing.T) {
	infEPPDegradedGauge.Reset()
	t.Cleanup(infEPPDegradedGauge.Reset)
	now := time.Now()

	pool := infEPPMakePoolV1("ml", "ha-pool", "ha-epp", map[string]any{"model": "ha"},
		map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
	)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ha-epp"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ha-epp"}},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml",
			Name:      "ha-epp-0",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "ha-epp"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	modelPod := infEPPMakePod("ml", "ha-model-0", map[string]string{"model": "ha"}, true, now.Add(-time.Hour), false)
	eppReady := infEPPMakePod("ml", "ha-epp-0", map[string]string{"app": "ha-epp"}, true, now.Add(-time.Hour), false)
	eppStarting := infEPPMakePod("ml", "ha-epp-1", map[string]string{"app": "ha-epp"}, false, now.Add(-2*time.Minute), false)

	cs := fake.NewSimpleClientset(svc, es, modelPod, eppReady, eppStarting)
	var evicts atomic.Int32
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evicts.Add(1)
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
	probetest.FreezeNow(p, now)
	chk := NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass=true when HA EPP pod is <5m old during rollout, got %+v", res)
	}
	if evicts.Load() != 0 {
		t.Fatalf("expected 0 evictions for <5m starting HA EPP pod, got %d", evicts.Load())
	}
}

func TestInferencePoolEPPGuardCarriesExtProcGaugeOnPromError(t *testing.T) {
	infEPPDegradedGauge.Reset()
	t.Cleanup(infEPPDegradedGauge.Reset)
	now := time.Now()

	var failProm atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failProm.Load() {
			http.Error(w, "prom down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"ml","pool":"llama","service":"llama-epp"},"value":[1700000000,"2.5"]}]}}`))
	}))
	t.Cleanup(srv.Close)

	pool := infEPPMakePoolV1("ml", "llama", "llama-epp", map[string]any{"model": "llama"},
		map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
	)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "llama-epp"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "llama-epp"}},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml", Name: "llama-epp-0",
			Labels: map[string]string{discoveryv1.LabelServiceName: "llama-epp"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.9"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	eppPod := infEPPMakePod("ml", "llama-epp-0", map[string]string{"app": "llama-epp"}, true, now.Add(-time.Hour), false)
	readyModel := infEPPMakePod("ml", "llama-0", map[string]string{"model": "llama"}, true, now.Add(-time.Hour), false)

	cs := fake.NewSimpleClientset(svc, es, eppPod, readyModel)
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected FAIL on ext_proc spike")
	}
	if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "llama", infEPPReasonExtProcErrors)); got != 1 {
		t.Fatalf("sweep 1 expected %s=1, got %v", infEPPReasonExtProcErrors, got)
	}

	// Sweep 2: Prom fails 503 -> must carry ext_proc_error_spike gauge at 1!
	failProm.Store(true)
	probetest.FreezeNow(p, now.Add(time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 2 expected carried failure while ext_proc PromQL errored")
	}
	if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "llama", infEPPReasonExtProcErrors)); got != 1 {
		t.Fatalf("Prom error must carry active %s gauge=1, got %v", infEPPReasonExtProcErrors, got)
	}
}

func TestInferencePoolEPPGuardM23AndM30(t *testing.T) {
	infEPPDegradedGauge.Reset()
	t.Cleanup(infEPPDegradedGauge.Reset)
	now := time.Now()

	t.Run("M23 empty-label ext_proc spike suppressed in multi-pool namespace", func(t *testing.T) {
		infEPPDegradedGauge.Reset()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"ml"},"value":[1700000000,"2.5"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		p1 := infEPPMakePoolV1("ml", "pool-a", "epp-a", map[string]any{"model": "a"},
			map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
			map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		)
		p2 := infEPPMakePoolV1("ml", "pool-b", "epp-b", map[string]any{"model": "b"},
			map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
			map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), p1, p2))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, now)
		if res := probetest.Drive(t, t.Context(), p, NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)); !res.Pass {
			t.Fatalf("expected Pass when empty-label metric spans multi-pool namespace, got %+v", res)
		}
	})

	t.Run("M23 inference_pool label matches specific pool cleanly", func(t *testing.T) {
		infEPPDegradedGauge.Reset()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"ml","inference_pool":"pool-b"},"value":[1700000000,"2.5"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		p1 := infEPPMakePoolV1("ml", "pool-a", "epp-a", map[string]any{"model": "a"},
			map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
			map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		)
		p2 := infEPPMakePoolV1("ml", "pool-b", "epp-b", map[string]any{"model": "b"},
			map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
			map[string]any{"type": "ResolvedRefs", "status": "True", "lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), p1, p2))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck))
		if res.Pass {
			t.Fatal("expected FAIL only for pool-b")
		}
		if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "pool-a", infEPPReasonExtProcErrors)); got != 0 {
			t.Fatalf("expected pool-a gauge=0, got %v", got)
		}
		if got := promtestutil.ToFloat64(infEPPDegradedGauge.WithLabelValues("ml", "pool-b", infEPPReasonExtProcErrors)); got != 1 {
			t.Fatalf("expected pool-b gauge=1, got %v", got)
		}
	})

	t.Run("M30 unowned standalone EPP pod is never evicted", func(t *testing.T) {
		infEPPDegradedGauge.Reset()
		pool := infEPPMakePoolV1("ml", "solo", "solo-epp", map[string]any{"model": "solo"})
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "solo-epp"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "solo-epp"}},
		}
		modelPod := infEPPMakePod("ml", "solo-0", map[string]string{"model": "solo"}, true, now.Add(-time.Hour), false)
		unownedEPP := infEPPMakePod("ml", "solo-epp-0", map[string]string{"app": "solo-epp"}, false, now.Add(-10*time.Minute), false)
		unownedEPP.OwnerReferences = nil

		cs := fake.NewSimpleClientset(svc, modelPod, unownedEPP)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds(), pool))
		probetest.FreezeNow(p, now)
		if res := probetest.Drive(t, t.Context(), p, NewInferencePoolEPPGuardCheck(p).(*infEPPGuardCheck)); res.Pass {
			t.Fatal("expected FAIL due to unhealthy EPP")
		}
		if evicts.Load() != 0 {
			t.Fatalf("M30 expected 0 evictions for unowned EPP pod, got %d", evicts.Load())
		}
	})
}
