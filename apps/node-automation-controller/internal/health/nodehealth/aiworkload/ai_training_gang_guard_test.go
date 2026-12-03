package aiworkload

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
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

func aiGangListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[aiGangGVRJobSet] = "JobSetList"
	kinds[aiGangGVRPyTorchJob] = "PyTorchJobList"
	kinds[aiGangGVRRayCluster] = "RayClusterList"
	return kinds
}

func aiGangMakeCR(apiVersion, kind, ns, name string, conds ...map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       kind + "-" + ns + "-" + name,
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

func aiGangMakePod(ns, name string, labels map[string]string, phase corev1.PodPhase, ready corev1.ConditionStatus, condSince time.Time) *corev1.Pod {
	var nodeName string
	if phase == corev1.PodRunning {
		nodeName = "gpu-node-1"
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("pod-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(condSince),
			Labels:            labels,
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
		},
		Status: corev1.PodStatus{
			Phase: phase,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReady,
				Status:             ready,
				LastTransitionTime: metav1.NewTime(condSince),
			}},
		},
	}
}

func TestAITrainingGangGuardStrictPresenceGate(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("all 3 CRDs absent skips AllPods and PromQL completely", func(t *testing.T) {
		aiGangStallGauge.Reset()
		cases := []struct {
			name string
			err  error
		}{
			{
				name: "404 NotFound",
				err:  apierrors.NewNotFound(schema.GroupResource{Group: "jobset.x-k8s.io", Resource: "jobsets"}, ""),
			},
			{
				name: "NoResourceMatch",
				err:  &meta.NoResourceMatchError{PartialResource: aiGangGVRJobSet},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var promHits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					promHits.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(srv.Close)

				cs := fake.NewSimpleClientset()
				cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("AllPods must NOT be called when all 3 CRDs absent")
				})
				dyn := testutil.NewFakeDyn(aiGangListKinds())
				for _, resName := range []string{"jobsets", "pytorchjobs", "rayclusters"} {
					dyn.PrependReactor("list", resName, func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, tc.err
					})
				}

				d := probetest.NewDeps(cs, dyn)
				d.Cfg.HTTPContent.URL = srv.URL
				d.HTTPClient = srv.Client()
				probetest.FreezeNow(d, now)

				chk := NewAITrainingGangGuardCheck(d)
				res := probetest.Drive(t, t.Context(), d, chk)
				if !res.Pass || res.Infra != nil {
					t.Fatalf("expected Pass=true Infra=nil when all 3 CRDs absent, got %+v", res)
				}
				if promHits.Load() != 0 {
					t.Fatalf("expected 0 PromQL calls, got %d", promHits.Load())
				}
			})
		}
	})

	t.Run("empty active gang CRs skips AllPods", func(t *testing.T) {
		aiGangStallGauge.Reset()
		cs := fake.NewSimpleClientset()
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("AllPods must NOT be called when 0 active gangs")
		})
		completedJS := aiGangMakeCR("jobset.x-k8s.io/v1alpha2", "JobSet", "ml", "done-js", map[string]any{
			"type": "Completed", "status": "True",
		})
		dyn := testutil.NewFakeDyn(aiGangListKinds(), completedJS)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, now)
		chk := NewAITrainingGangGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true when only completed JobSet exists, got %+v", res)
		}
	})
}

func TestAITrainingGangGuardDetectionAcrossAllThreeCRDs(t *testing.T) {
	aiGangStallGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	jsActive := aiGangMakeCR("jobset.x-k8s.io/v1alpha2", "JobSet", "ml", "train-js")
	ptActive := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "train-pt")
	ptYoung := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "young-pt")
	rayActive := aiGangMakeCR("ray.io/v1", "RayCluster", "ml", "train-ray")
	jsDone := aiGangMakeCR("jobset.x-k8s.io/v1alpha2", "JobSet", "ml", "done-js", map[string]any{
		"type": "Completed", "status": "True",
	})

	old := base.Add(-20 * time.Minute)
	young := base.Add(-5 * time.Minute)

	// JobSet: 1 Running sibling + 1 Failed rank >=15m.
	jsRun := aiGangMakePod("ml", "train-js-0", map[string]string{aiGangLabelJobSet: "train-js"}, corev1.PodRunning, corev1.ConditionTrue, old)
	jsFail := aiGangMakePod("ml", "train-js-1", map[string]string{aiGangLabelJobSet: "train-js"}, corev1.PodFailed, corev1.ConditionFalse, old)

	// PyTorchJob: 1 Running sibling + 1 NotReady rank >=15m.
	ptRun := aiGangMakePod("ml", "train-pt-master-0", map[string]string{aiGangLabelPyTorch: "train-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	ptStuck := aiGangMakePod("ml", "train-pt-worker-0", map[string]string{aiGangLabelPyTorch: "train-pt"}, corev1.PodPending, corev1.ConditionFalse, old)

	// Young PyTorchJob (<15m): must NOT flag.
	ptYRun := aiGangMakePod("ml", "young-pt-0", map[string]string{aiGangLabelPyTorch: "young-pt"}, corev1.PodRunning, corev1.ConditionTrue, young)
	ptYStuck := aiGangMakePod("ml", "young-pt-1", map[string]string{aiGangLabelPyTorch: "young-pt"}, corev1.PodPending, corev1.ConditionFalse, young)

	// RayCluster: 1 Running head + 1 Terminating worker >=15m.
	rayHead := aiGangMakePod("ml", "train-ray-head", map[string]string{aiGangLabelRayCluster: "train-ray"}, corev1.PodRunning, corev1.ConditionTrue, old)
	rayTerm := aiGangMakePod("ml", "train-ray-worker-0", map[string]string{aiGangLabelRayCluster: "train-ray"}, corev1.PodRunning, corev1.ConditionFalse, old)
	delTS := metav1.NewTime(old)
	rayTerm.DeletionTimestamp = &delTS

	// Completed JobSet pods: must NOT flag.
	doneRun := aiGangMakePod("ml", "done-js-0", map[string]string{aiGangLabelJobSet: "done-js"}, corev1.PodRunning, corev1.ConditionTrue, old)
	doneFail := aiGangMakePod("ml", "done-js-1", map[string]string{aiGangLabelJobSet: "done-js"}, corev1.PodFailed, corev1.ConditionFalse, old)

	cs := fake.NewSimpleClientset(jsRun, jsFail, ptRun, ptStuck, ptYRun, ptYStuck, rayHead, rayTerm, doneRun, doneFail)
	dyn := testutil.NewFakeDyn(aiGangListKinds(), jsActive, ptActive, ptYoung, rayActive, jsDone)
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)

	chk := NewAITrainingGangGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failure for deadlocked gangs, got %+v", res)
	}
	if strings.Contains(res.Why, "young-pt") || strings.Contains(res.Why, "done-js") {
		t.Fatalf("unexpected young or completed gang in Why: %s", res.Why)
	}

	for _, want := range []struct{ kind, name, reason string }{
		{"JobSet", "train-js", aiGangReasonFailed},
		{"PyTorchJob", "train-pt", aiGangReasonNotReady},
		{"RayCluster", "train-ray", aiGangReasonTerminating},
	} {
		if m := probetest.FindMetric(t, "node_automation_ai_training_gang_stall", map[string]string{
			"namespace": "ml", "kind": want.kind, "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, m)
		}
	}

	evs, err := cs.EventsV1().Events("ml").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 3 {
		t.Fatalf("expected 3 %s events, got %d err=%v", aiGangEventReason, len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != aiGangEventReason {
			t.Fatalf("event reason = %q, want %q", ev.Reason, aiGangEventReason)
		}
	}
	// Default evict=false -> zero eviction calls.
	for _, act := range cs.Actions() {
		if act.GetSubresource() == "eviction" {
			t.Fatalf("unexpected eviction when %s=false", aiGangEvictEnv)
		}
	}
}

func TestAITrainingGangGuardOptInEvictionAndDryRunGuardrails(t *testing.T) {
	aiGangStallGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	old := base.Add(-20 * time.Minute)

	ptCR := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "evict-pt")
	podRun := aiGangMakePod("ml", "evict-pt-master-0", map[string]string{aiGangLabelPyTorch: "evict-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	podWedged := aiGangMakePod("ml", "evict-pt-worker-0", map[string]string{aiGangLabelPyTorch: "evict-pt"}, corev1.PodRunning, corev1.ConditionFalse, old)

	t.Setenv(aiGangEvictEnv, "true")

	t.Run("dry-run and self-heal=audit suppress eviction", func(t *testing.T) {
		pAudit := podWedged.DeepCopy()
		pAudit.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeAudit}
		cs := fake.NewSimpleClientset(podRun.DeepCopy(), pAudit)
		dyn := testutil.NewFakeDyn(aiGangListKinds(), ptCR.DeepCopy())
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)

		var signals []heal.DryRunSignal
		heal.SetDryRunHook(func(sig heal.DryRunSignal) { signals = append(signals, sig) })
		t.Cleanup(func() { heal.SetDryRunHook(nil) })

		chk := NewAITrainingGangGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatalf("expected deadlock failure")
		}
		if len(signals) != 1 || signals[0].Action != "evict-pod" {
			t.Fatalf("expected 1 evict-pod dry-run signal under self-heal=audit, got %+v", signals)
		}
		for _, act := range cs.Actions() {
			if act.GetSubresource() == "eviction" {
				t.Fatalf("self-heal=audit must suppress eviction")
			}
		}

		// Force dry-run on non-annotated pod.
		signals = nil
		cs2 := fake.NewSimpleClientset(podRun.DeepCopy(), podWedged.DeepCopy())
		d2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(aiGangListKinds(), ptCR.DeepCopy()))
		probetest.FreezeNow(d2, base)
		chk2 := NewAITrainingGangGuardCheck(d2)
		sctxDR := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), d2))
		_ = chk2.Run(sctxDR)
		probetest.VerifySweep(sctxDR)
		if len(signals) != 1 || signals[0].Action != "evict-pod" {
			t.Fatalf("expected 1 evict-pod dry-run signal under ForceDryRun, got %+v", signals)
		}
	})

	t.Run("live eviction executes EvictV1 with TargetBreaker and maintenance guard", func(t *testing.T) {
		var evictCount atomic.Int32
		cs := fake.NewSimpleClientset(podRun.DeepCopy(), podWedged.DeepCopy())
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictCount.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})

		dyn := testutil.NewFakeDyn(aiGangListKinds(), ptCR.DeepCopy())
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewAITrainingGangGuardCheck(d)

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatalf("expected deadlock failure")
		}
		if evictCount.Load() != 1 {
			t.Fatalf("expected 1 eviction call via EvictPodNotFound, got %d", evictCount.Load())
		}

		// Maintenance hold suppresses eviction.
		csHold := fake.NewSimpleClientset(podRun.DeepCopy(), podWedged.DeepCopy(), &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		})
		var holdEvicts atomic.Int32
		csHold.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				holdEvicts.Add(1)
			}
			return false, nil, nil
		})
		dHold := probetest.NewDeps(csHold, testutil.NewFakeDyn(aiGangListKinds(), ptCR.DeepCopy()))
		probetest.FreezeNow(dHold, base)
		chkHold := NewAITrainingGangGuardCheck(dHold)
		_ = probetest.Drive(t, t.Context(), dHold, chkHold)
		if holdEvicts.Load() != 0 {
			t.Fatalf("maintenance hold must suppress eviction, got %d", holdEvicts.Load())
		}
	})
}

func TestAITrainingGangGuardB8UnschedulableAndB28ForbiddenRefund(t *testing.T) {
	aiGangStallGauge.Reset()
	t.Cleanup(aiGangStallGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	old := base.Add(-25 * time.Minute)
	t.Setenv(aiGangEvictEnv, "true")

	// 1) B8: Pending pod with PodScheduled=False (Unschedulable) must NOT be treated as wedged or evicted.
	ptUnsched := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "scale-pt")
	podRun := aiGangMakePod("ml", "scale-pt-master-0", map[string]string{aiGangLabelPyTorch: "scale-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	podUnsched := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml", Name: "scale-pt-worker-0", UID: "pod-unsched",
			CreationTimestamp: metav1.NewTime(old),
			Labels:            map[string]string{aiGangLabelPyTorch: "scale-pt"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable", LastTransitionTime: metav1.NewTime(old)},
				{Type: corev1.PodReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(old)},
			},
		},
	}
	cs1 := fake.NewSimpleClientset(podRun.DeepCopy(), podUnsched)
	var evict1 atomic.Int32
	cs1.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evict1.Add(1)
		}
		return false, nil, nil
	})
	d1 := probetest.NewDeps(cs1, testutil.NewFakeDyn(aiGangListKinds(), ptUnsched))
	probetest.FreezeNow(d1, base)
	res1 := probetest.Drive(t, t.Context(), d1, NewAITrainingGangGuardCheck(d1))
	if !res1.Pass || evict1.Load() != 0 {
		t.Fatalf("Unschedulable Pending pod must be excluded from wedgedPods/eviction, got res=%+v evicts=%d", res1, evict1.Load())
	}

	// 2) B8: evictOneWedgedRank must NOT evict an unscheduled (NodeName == "") pod.
	ptNoNode := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "nonode-pt")
	podRun2 := aiGangMakePod("ml", "nonode-pt-master-0", map[string]string{aiGangLabelPyTorch: "nonode-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	podPendingNoNode := aiGangMakePod("ml", "nonode-pt-worker-0", map[string]string{aiGangLabelPyTorch: "nonode-pt"}, corev1.PodPending, corev1.ConditionFalse, old)
	podPendingNoNode.Spec.NodeName = ""
	cs2 := fake.NewSimpleClientset(podRun2, podPendingNoNode)
	var evict2 atomic.Int32
	cs2.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evict2.Add(1)
		}
		return false, nil, nil
	})
	d2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(aiGangListKinds(), ptNoNode))
	probetest.FreezeNow(d2, base)
	res2 := probetest.Drive(t, t.Context(), d2, NewAITrainingGangGuardCheck(d2))
	if res2.Pass {
		t.Fatal("expected gang deadlock detected on scheduled-less non-Unschedulable Pending pod")
	}
	if evict2.Load() != 0 {
		t.Fatalf("unscheduled pod (NodeName==\"\") must NOT be evicted, got %d evictions", evict2.Load())
	}

	// 3) B28: 403 Forbidden from EvictPodNotFound refunds fleet budget + TargetBreaker and skips metrics.IncError.
	heal.ConfigureBudget(1, time.Hour)
	heal.ConfigureTargetBreaker(1, time.Hour)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})
	pt403 := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "forbidden-pt")
	podRun3 := aiGangMakePod("ml", "forbidden-pt-master-0", map[string]string{aiGangLabelPyTorch: "forbidden-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	podWedged := aiGangMakePod("ml", "forbidden-pt-worker-0", map[string]string{aiGangLabelPyTorch: "forbidden-pt"}, corev1.PodRunning, corev1.ConditionFalse, old)
	cs3 := fake.NewSimpleClientset(podRun3, podWedged)
	cs3.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, podWedged.Name, errors.New("rbac"))
		}
		return false, nil, nil
	})
	d3 := probetest.NewDeps(cs3, testutil.NewFakeDyn(aiGangListKinds(), pt403))
	d3.Name = "test-ai-gang-403"
	probetest.FreezeNow(d3, base)
	chk3 := NewAITrainingGangGuardCheck(d3)
	sctx3 := probetest.SweepCtx(t.Context(), d3)
	_ = chk3.Run(sctx3)
	if !kube.TryReserveWorkloadDisruption(sctx3, podWedged) {
		t.Fatal("403 Forbidden eviction must release workload disruption slot")
	}
	probetest.VerifySweep(sctx3)

	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total", map[string]string{"queue": "test-ai-gang-403"}); m != nil && m.GetCounter().GetValue() != 0 {
		t.Fatalf("403 Forbidden eviction must not call metrics.IncError, got %v", m.GetCounter().GetValue())
	}
	if proceed, unverifiable := d3.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "probe-budget", Cooldown: time.Minute, Now: base}); !proceed || unverifiable {
		t.Fatalf("403 Forbidden eviction must refund fleet budget grant (proceed=%v unverifiable=%v)", proceed, unverifiable)
	}
	if allowed, reason := heal.TryAcquireTarget(CheckNameAITrainingGangGuard, "ml/PyTorchJob/forbidden-pt", base); !allowed {
		t.Fatalf("403 Forbidden eviction must refund TargetBreaker (reason=%q)", reason)
	}
}

func TestAITrainingGangGuardM7OptOutContinueAndBreakerReset(t *testing.T) {
	aiGangStallGauge.Reset()
	t.Cleanup(aiGangStallGauge.Reset)
	t.Setenv(aiGangEvictEnv, "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	old := base.Add(-20 * time.Minute)

	// Two PyTorchJobs: first has self-heal=disabled on wedged pod, second should still be evicted.
	ptA := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "aaa-pt")
	aRun := aiGangMakePod("ml", "aaa-pt-master-0", map[string]string{aiGangLabelPyTorch: "aaa-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	aWedged := aiGangMakePod("ml", "aaa-pt-worker-0", map[string]string{aiGangLabelPyTorch: "aaa-pt"}, corev1.PodRunning, corev1.ConditionFalse, old)
	aWedged.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}

	ptB := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "bbb-pt")
	bRun := aiGangMakePod("ml", "bbb-pt-master-0", map[string]string{aiGangLabelPyTorch: "bbb-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	bWedged := aiGangMakePod("ml", "bbb-pt-worker-0", map[string]string{aiGangLabelPyTorch: "bbb-pt"}, corev1.PodRunning, corev1.ConditionFalse, old)

	// Healthy PyTorchJob with prior breaker strike must clear under normalized key "ml/PyTorchJob/healthy-pt".
	ptHealthy := aiGangMakeCR("kubeflow.org/v1", "PyTorchJob", "ml", "healthy-pt")
	hRun0 := aiGangMakePod("ml", "healthy-pt-0", map[string]string{aiGangLabelPyTorch: "healthy-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)
	hRun1 := aiGangMakePod("ml", "healthy-pt-1", map[string]string{aiGangLabelPyTorch: "healthy-pt"}, corev1.PodRunning, corev1.ConditionTrue, old)

	var evictedNames []string
	cs := fake.NewSimpleClientset(aRun, aWedged, bRun, bWedged, hRun0, hRun1)
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			obj := act.(ktesting.CreateAction).GetObject()
			if acc, err := meta.Accessor(obj); err == nil {
				evictedNames = append(evictedNames, acc.GetName())
			}
			return true, obj, nil
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, testutil.NewFakeDyn(aiGangListKinds(), ptA, ptB, ptHealthy))
	d.Policy = heal.NewPolicy()
	d.Policy.ConfigureTargetBreaker(1, time.Hour)
	d.Policy.TryAcquireTarget(CheckNameAITrainingGangGuard, "ml/PyTorchJob/healthy-pt", base.Add(-time.Minute))
	probetest.FreezeNow(d, base)

	_ = probetest.Drive(t, t.Context(), d, NewAITrainingGangGuardCheck(d))
	if len(evictedNames) != 1 || evictedNames[0] != "bbb-pt-worker-0" {
		t.Fatalf("expected self-heal=disabled on aaa-pt to continue and evict bbb-pt-worker-0, got %v", evictedNames)
	}
	if ok, reason := d.Policy.TryAcquireTarget(CheckNameAITrainingGangGuard, "ml/PyTorchJob/healthy-pt", base); !ok {
		t.Fatalf("healthy gang must clear TargetBreaker under normalized key, got reason=%q", reason)
	}
}
