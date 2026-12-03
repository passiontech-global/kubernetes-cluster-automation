package aiworkload

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func aiInfListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[aiInfGVRLWS] = "LeaderWorkerSetList"
	kinds[aiInfGVRISVC] = "InferenceServiceList"
	return kinds
}

func aiInfMakeLWS(ns, name string, conds ...map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "leaderworkerset.x-k8s.io/v1",
		"kind":       "LeaderWorkerSet",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "lws-" + ns + "-" + name,
		},
		"spec": map[string]any{"replicas": int64(2)},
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

func aiInfMakeISVC(ns, name string, ready string, since time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "serving.kserve.io/v1beta1",
		"kind":       "InferenceService",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "isvc-" + ns + "-" + name,
		},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "Ready",
				"status":             ready,
				"message":            "predictor not ready",
				"lastTransitionTime": since.Format(time.RFC3339),
			}},
		},
	}}
}

func aiInfMakePod(ns, name, lwsName, groupIdx, workerIdx string, phase corev1.PodPhase, ready corev1.ConditionStatus, since time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("pod-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(since),
			Labels: map[string]string{
				aiInfLabelLWSName:    lwsName,
				aiInfLabelGroupIndex: groupIdx,
				aiInfLabelWorkIndex:  workerIdx,
			},
		},
		Spec: corev1.PodSpec{NodeName: "gpu-1"},
		Status: corev1.PodStatus{
			Phase: phase,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReady,
				Status:             ready,
				LastTransitionTime: metav1.NewTime(since),
			}},
		},
	}
}

func TestAIInferenceLWSGuardStrictPresenceGate(t *testing.T) {
	aiInfDegradedGauge.Reset()
	t.Cleanup(aiInfDegradedGauge.Reset)

	var podLists, promCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promCalls.Add(1)
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})
	dyn := testutil.NewFakeDyn(aiInfListKinds())
	dyn.PrependReactor("list", "leaderworkersets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "leaderworkerset.x-k8s.io", Resource: "leaderworkersets"}, "")
	})
	dyn.PrependReactor("list", "inferenceservices", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "serving.kserve.io", Resource: "inferenceservices"}, "")
	})

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when CRDs absent, got %+v", res)
	}
	if podLists.Load() != 0 || promCalls.Load() != 0 {
		t.Fatalf("expected ZERO pod lists and PromQL calls when CRDs absent, got pods=%d prom=%d", podLists.Load(), promCalls.Load())
	}
}

func TestAIInferenceLWSGuardDetectionAndVLLM(t *testing.T) {
	aiInfDegradedGauge.Reset()
	t.Cleanup(aiInfDegradedGauge.Reset)
	t.Setenv(aiInfHealEnv, "false")
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "vllm:num_requests_waiting") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "ml", "pod": "llama-0"},
				Value:  18,
			}}
		}
		if strings.Contains(query, "vllm:generation_tokens_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "ml", "pod": "llama-0"},
				Value:  0,
			}}
		}
		return nil
	})

	lws := aiInfMakeLWS("ml", "llama", map[string]any{
		"type":               "Progressing",
		"status":             "False",
		"message":            "worker rollout stalled",
		"lastTransitionTime": now.Add(-15 * time.Minute).Format(time.RFC3339),
	})
	isvc := aiInfMakeISVC("ml", "embed-svc", "False", now.Add(-12*time.Minute))
	isvcYoung := aiInfMakeISVC("ml", "young-svc", "False", now.Add(-3*time.Minute))

	// Group 0: leader Ready, worker NotReady >= 5m (inference blackhole)
	g0Leader := aiInfMakePod("ml", "llama-0", "llama", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
	g0Worker := aiInfMakePod("ml", "llama-0-1", "llama", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-7*time.Minute))
	// Group 1: healthy replica
	g1Leader := aiInfMakePod("ml", "llama-1", "llama", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
	g1Worker := aiInfMakePod("ml", "llama-1-1", "llama", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

	cs := fake.NewSimpleClientset(g0Leader, g0Worker, g1Leader, g1Worker)
	dyn := testutil.NewFakeDyn(aiInfListKinds(), lws, isvc, isvcYoung)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL, got %+v", res)
	}
	if strings.Contains(res.Why, "young-svc") {
		t.Fatalf("young InferenceService should not trigger before 10m: %s", res.Why)
	}

	for _, want := range []struct{ kind, name, reason string }{
		{"LeaderWorkerSet", "llama", aiInfReasonLeaderWorkerDead},
		{"LeaderWorkerSet", "llama", aiInfReasonLWSNotProgress},
		{"LeaderWorkerSet", "llama", aiInfReasonVLLMStalled},
		{"InferenceService", "embed-svc", aiInfReasonISVCNotReady},
	} {
		if g := probetest.FindMetric(t, "node_automation_ai_inference_degraded", map[string]string{
			"kind": want.kind, "namespace": "ml", "name": want.name, "reason": want.reason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, g)
		}
	}

	evs, err := cs.EventsV1().Events("ml").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 AIInferenceDegraded Warning Events, got %d (err=%v)", len(evs.Items), err)
	}
}

func TestAIInferenceLWSGuardOptInHealAndSafety(t *testing.T) {
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	t.Run("evicts degraded LWS leader by default when >=1 other healthy replica exists", func(t *testing.T) {
		aiInfDegradedGauge.Reset()
		t.Cleanup(aiInfDegradedGauge.Reset)

		lws := aiInfMakeLWS("ml", "qwen")
		g0Leader := aiInfMakePod("ml", "qwen-0", "qwen", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g0Worker := aiInfMakePod("ml", "qwen-0-1", "qwen", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		g1Leader := aiInfMakePod("ml", "qwen-1", "qwen", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g1Worker := aiInfMakePod("ml", "qwen-1-1", "qwen", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

		cs := fake.NewSimpleClientset(g0Leader, g0Worker, g1Leader, g1Worker)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(aiInfListKinds(), lws))
		chkPAiInfGuardCheck := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPAiInfGuardCheck
		if !chk.healEnabled {
			t.Fatalf("expected %s default true", aiInfHealEnv)
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 1 {
			t.Fatalf("expected 1 leader eviction when healthy sibling group exists, got %d", evicts.Load())
		}
	})

	t.Run("skips eviction when opted out via false", func(t *testing.T) {
		aiInfDegradedGauge.Reset()
		t.Cleanup(aiInfDegradedGauge.Reset)
		t.Setenv(aiInfHealEnv, "false")

		lws := aiInfMakeLWS("ml", "qwen")
		g0Leader := aiInfMakePod("ml", "qwen-0", "qwen", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g0Worker := aiInfMakePod("ml", "qwen-0-1", "qwen", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		g1Leader := aiInfMakePod("ml", "qwen-1", "qwen", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g1Worker := aiInfMakePod("ml", "qwen-1-1", "qwen", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

		cs := fake.NewSimpleClientset(g0Leader, g0Worker, g1Leader, g1Worker)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(aiInfListKinds(), lws))
		chkPAiInfGuardCheck := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPAiInfGuardCheck
		if chk.healEnabled {
			t.Fatalf("expected healEnabled=false when %s=false", aiInfHealEnv)
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions when opted out via false, got %d", evicts.Load())
		}
	})

	t.Run("skips eviction when no healthy sibling group exists, in system ns, or dry-run", func(t *testing.T) {
		aiInfDegradedGauge.Reset()
		t.Cleanup(aiInfDegradedGauge.Reset)
		t.Setenv(aiInfHealEnv, "true")

		// Singleton degraded LWS (no healthy replica)
		lwsSingle := aiInfMakeLWS("ml", "solo")
		s0Leader := aiInfMakePod("ml", "solo-0", "solo", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		s0Worker := aiInfMakePod("ml", "solo-0-1", "solo", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))

		// System namespace LWS even with healthy sibling
		lwsSys := aiInfMakeLWS("kube-system", "sys-lws")
		sys0L := aiInfMakePod("kube-system", "sys-lws-0", "sys-lws", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		sys0W := aiInfMakePod("kube-system", "sys-lws-0-1", "sys-lws", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		sys1L := aiInfMakePod("kube-system", "sys-lws-1", "sys-lws", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		sys1W := aiInfMakePod("kube-system", "sys-lws-1-1", "sys-lws", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

		cs := fake.NewSimpleClientset(s0Leader, s0Worker, sys0L, sys0W, sys1L, sys1W)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(aiInfListKinds(), lwsSingle, lwsSys))
		chkPAiInfGuardCheck := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPAiInfGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions for singleton or system ns, got %d", evicts.Load())
		}

		// Dry-run suppresses eviction even with healthy sibling.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameAIInferenceLWSGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		lwsOK := aiInfMakeLWS("ml", "qwen")
		g0L := aiInfMakePod("ml", "qwen-0", "qwen", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g0W := aiInfMakePod("ml", "qwen-0-1", "qwen", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		g1L := aiInfMakePod("ml", "qwen-1", "qwen", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g1W := aiInfMakePod("ml", "qwen-1-1", "qwen", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		cs2 := fake.NewSimpleClientset(g0L, g0W, g1L, g1W)
		cs2.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		p2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(aiInfListKinds(), lwsOK))
		probetest.FreezeNow(p2, now)
		chk2 := NewAIInferenceLWSGuardCheck(p2).(*aiInfGuardCheck)
		_ = probetest.Drive(t, t.Context(), p2, chk2)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions under dry-run, got %d", evicts.Load())
		}
	})

	t.Run("403 releases workload disruption and self-heal opt-out continues to next candidate", func(t *testing.T) {
		aiInfDegradedGauge.Reset()
		t.Cleanup(aiInfDegradedGauge.Reset)
		t.Setenv(aiInfHealEnv, "true")

		// 1) 403 releases disruption slot.
		lws := aiInfMakeLWS("ml", "qwen")
		g0L := aiInfMakePod("ml", "qwen-0", "qwen", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g0W := aiInfMakePod("ml", "qwen-0-1", "qwen", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		g1L := aiInfMakePod("ml", "qwen-1", "qwen", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		g1W := aiInfMakePod("ml", "qwen-1-1", "qwen", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		cs403 := fake.NewSimpleClientset(g0L, g0W, g1L, g1W)
		cs403.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "qwen-0", errors.New("rbac"))
			}
			return false, nil, nil
		})
		p403 := probetest.NewDeps(cs403, testutil.NewFakeDyn(aiInfListKinds(), lws))
		probetest.FreezeNow(p403, now)
		chk403 := NewAIInferenceLWSGuardCheck(p403).(*aiInfGuardCheck)
		sctx := probetest.SweepCtx(t.Context(), chk403.Deps)
		_ = chk403.Run(sctx)
		if !kube.TryReserveWorkloadDisruption(sctx, g0L) {
			t.Fatal("403 Forbidden eviction must release workload disruption slot")
		}
		probetest.VerifySweep(sctx)

		// 2) Self-heal opt-out on first candidate continues to second eligible LWS leader.
		lwsA := aiInfMakeLWS("ml-a", "alpha")
		a0L := aiInfMakePod("ml-a", "alpha-0", "alpha", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		a0L.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		a0W := aiInfMakePod("ml-a", "alpha-0-1", "alpha", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		a1L := aiInfMakePod("ml-a", "alpha-1", "alpha", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		a1W := aiInfMakePod("ml-a", "alpha-1-1", "alpha", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

		lwsB := aiInfMakeLWS("ml-b", "beta")
		b0L := aiInfMakePod("ml-b", "beta-0", "beta", "0", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		b0W := aiInfMakePod("ml-b", "beta-0-1", "beta", "0", "1", corev1.PodRunning, corev1.ConditionFalse, now.Add(-8*time.Minute))
		b1L := aiInfMakePod("ml-b", "beta-1", "beta", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))
		b1W := aiInfMakePod("ml-b", "beta-1-1", "beta", "1", "1", corev1.PodRunning, corev1.ConditionTrue, now.Add(-20*time.Minute))

		csOpt := fake.NewSimpleClientset(a0L, a0W, a1L, a1W, b0L, b0W, b1L, b1W)
		var evictedNS []string
		csOpt.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictedNS = append(evictedNS, act.GetNamespace())
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		pOpt := probetest.NewDeps(csOpt, testutil.NewFakeDyn(aiInfListKinds(), lwsA, lwsB))
		probetest.FreezeNow(pOpt, now)
		_ = probetest.Drive(t, t.Context(), pOpt, NewAIInferenceLWSGuardCheck(pOpt).(*aiInfGuardCheck))
		if len(evictedNS) != 1 || evictedNS[0] != "ml-b" {
			t.Fatalf("expected opt-out in ml-a to continue and evict ml-b leader, got %v", evictedNS)
		}
	})

	t.Run("M8 does not reset TargetBreaker when leader is unready and preserves firstSeen on AllPods error", func(t *testing.T) {
		aiInfDegradedGauge.Reset()
		t.Cleanup(aiInfDegradedGauge.Reset)
		t.Setenv(aiInfHealEnv, "false")

		lws := aiInfMakeLWS("ml", "qwen")
		// Group 0 leader is NotReady (restarting) -> must NOT call RecordTargetHealthy.
		g0L := aiInfMakePod("ml", "qwen-0", "qwen", "0", "0", corev1.PodPending, corev1.ConditionFalse, now.Add(-2*time.Minute))
		g0W := aiInfMakePod("ml", "qwen-0-1", "qwen", "0", "1", corev1.PodRunning, corev1.ConditionFalse, time.Time{})
		g0W.CreationTimestamp = metav1.Time{}

		// Group 1 is healthy while Group 0 leader is ready? Wait: evaluateLWS only checks workers when leader is Ready!
		// So test firstSeen preservation across AllPods error with Group 1 having a Ready leader and an unready worker (zero timestamps),
		// while Group 0 has a NotReady leader (so lws/qwen breaker does NOT reset).
		g1L := aiInfMakePod("ml", "qwen-1", "qwen", "1", "0", corev1.PodRunning, corev1.ConditionTrue, now.Add(-2*time.Minute))
		g1W := aiInfMakePod("ml", "qwen-1-1", "qwen", "1", "1", corev1.PodRunning, corev1.ConditionFalse, time.Time{})
		g1W.CreationTimestamp = metav1.Time{}

		cs := fake.NewSimpleClientset(g0L, g0W, g1L, g1W)
		failPods := false
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			if failPods {
				return true, nil, apierrors.NewInternalError(errors.New("pods list error"))
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(aiInfListKinds(), lws)
		p := probetest.NewDeps(cs, dyn)
		p.Policy = heal.NewPolicy()
		p.Policy.ConfigureTargetBreaker(1, time.Hour)
		p.Policy.TryAcquireTarget(CheckNameAIInferenceLWSGuard, "ml/qwen", now.Add(-time.Minute))

		cur := now
		p.Now = func() time.Time { return cur }
		chk := NewAIInferenceLWSGuardCheck(p).(*aiInfGuardCheck)

		// Sweep 1: leader g0L unready -> breaker must NOT be reset; g1W arms firstSeen at t0.
		_ = probetest.Drive(t, t.Context(), p, chk)
		if ok, _ := p.Policy.TryAcquireTarget(CheckNameAIInferenceLWSGuard, "ml/qwen", cur); ok {
			t.Fatal("M8: TargetBreaker must not reset while a group leader is NotReady")
		}

		// Sweep 2: AllPods errors -> must NOT prune lws-worker/* firstSeen.
		failPods = true
		cur = now.Add(3 * time.Minute)
		_ = probetest.Drive(t, t.Context(), p, chk)

		// Sweep 3: AllPods recovers at t0+6m -> g1W has persisted >=5m from Sweep 1!
		failPods = false
		cur = now.Add(6 * time.Minute)
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if res3.Pass {
			t.Fatal("M8: expected FAIL on worker unready >=5m after AllPods error preserved firstSeen")
		}
	})
}
