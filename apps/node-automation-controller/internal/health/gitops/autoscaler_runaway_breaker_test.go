package gitops

import (
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeDeploymentPods(ns, depName, rsName string, readyCount, crashCount, oomCount, pendingCount int) []runtime.Object {
	var objs []runtime.Object
	objs = append(objs, &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: rsName,
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: depName, Controller: ptr.To(true)}},
		},
	})
	idx := 0
	newPod := func(suffix string) *corev1.Pod {
		idx++
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: depName + "-" + suffix,
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rsName, Controller: ptr.To(true)}},
			},
		}
	}
	for range readyCount {
		p := newPod("ready-" + string(rune('a'+idx)))
		p.Status = corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		}
		objs = append(objs, p)
	}
	for range crashCount {
		p := newPod("crash-" + string(rune('a'+idx)))
		p.Status = corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "app",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}},
		}
		objs = append(objs, p)
	}
	for range oomCount {
		p := newPod("oom-" + string(rune('a'+idx)))
		p.Status = corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:                 "app",
				LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}},
			}},
		}
		objs = append(objs, p)
	}
	for range pendingCount {
		p := newPod("pend-" + string(rune('a'+idx)))
		p.Status = corev1.PodStatus{Phase: corev1.PodPending}
		objs = append(objs, p)
	}
	return objs
}

func TestAutoscalerRunawayHPAAndKEDACRDSafe(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "api", "hpa")
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "worker", "keda")
	})

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api", UID: "dep-1"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
		},
	}
	kedaDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker", UID: "dep-2"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}

	objs := append([]runtime.Object{dep, hpa, kedaDep}, makeDeploymentPods("apps", "api", "api-rs", 2, 0, 0, 0)...)
	objs = append(objs, makeDeploymentPods("apps", "worker", "worker-rs", 2, 0, 0, 0)...)
	cs := fake.NewSimpleClientset(objs...)

	so := probetest.UnstructuredObj("keda.sh/v1alpha1", "ScaledObject", "apps", "worker-so", 1, 1)
	so.Object["spec"] = map[string]any{
		"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "worker"},
	}
	dyn := probetest.OpDyn(so)

	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	// Sweep 1: baseline 2 replicas -> Pass.
	probetest.FreezeNow(p, base)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if !res1.Pass {
		t.Fatalf("expected Pass at baseline, got %+v", res1)
	}

	// Surge both targets to 8 replicas within 5m with 1 Ready + 7 failing pods.
	dep8 := dep.DeepCopy()
	dep8.Spec.Replicas = ptr.To(int32(8))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep8, metav1.UpdateOptions{})
	kedaDep8 := kedaDep.DeepCopy()
	kedaDep8.Spec.Replicas = ptr.To(int32(8))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), kedaDep8, metav1.UpdateOptions{})
	for _, podObj := range append(
		makeDeploymentPods("apps", "api", "api-rs", 0, 4, 2, 1)[1:],
		makeDeploymentPods("apps", "worker", "worker-rs", 0, 3, 2, 2)[1:]...,
	) {
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), podObj.(*corev1.Pod), metav1.CreateOptions{})
	}

	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected failure on >=2x surge with collapsed ready ratio, got Pass")
	}
	for _, want := range []struct{ name, scaler string }{{"api", "hpa"}, {"worker", "keda"}} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_autoscaler_runaway", map[string]string{
			"namespace": "apps", "kind": "Deployment", "name": want.name, "scaler": want.scaler,
		}); !ok || v != 1 {
			t.Fatalf("missing runaway gauge for %+v: (%v, %v)", want, v, ok)
		}
	}
	// Default detect-only: Deployment must NOT be paused.
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotDep.Spec.Paused {
		t.Fatal("default detect-only must not pause Deployment")
	}
}

func TestAutoscalerRunawayOptInPauseAutoUnpauseAndMutex(t *testing.T) {
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "api", "hpa")
		heal.ConfigureFluxConflictLoop(0, 0)
	})
	heal.ConfigureFluxConflictLoop(3, 30*time.Minute)

	// Opt-in via workload annotation (env gate stays default false).
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api", UID: "dep-1",
			Annotations: map[string]string{annoAutoscalerRunawayOptIn: "true"},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	manualPaused := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "manual-paused", UID: "dep-manual"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2)), Paused: true},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
		},
	}
	objs := append([]runtime.Object{dep, manualPaused, hpa}, makeDeploymentPods("apps", "api", "api-rs", 1, 0, 0, 0)...)
	objs = append(objs, makeDeploymentPods("apps", "manual-paused", "mp-rs", 2, 0, 0, 0)...)
	cs := fake.NewSimpleClientset(objs...)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	// Sweep 1: baseline.
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Surge to 6 replicas with 1 Ready + 5 CrashLoopBackOff -> paused + stamped.
	dep6 := dep.DeepCopy()
	dep6.Spec.Replicas = ptr.To(int32(6))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep6, metav1.UpdateOptions{})
	for _, podObj := range makeDeploymentPods("apps", "api", "api-rs", 0, 5, 0, 0)[1:] {
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), podObj.(*corev1.Pod), metav1.CreateOptions{})
	}
	probetest.FreezeNow(p, base.Add(4*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	gotHPA, _ := cs.AutoscalingV2().HorizontalPodAutoscalers("apps").Get(t.Context(), "api-hpa", metav1.GetOptions{})
	if gotHPA.Spec.Behavior == nil || gotHPA.Spec.Behavior.ScaleUp == nil || gotHPA.Spec.Behavior.ScaleUp.SelectPolicy == nil ||
		*gotHPA.Spec.Behavior.ScaleUp.SelectPolicy != autoscalingv2.DisabledPolicySelect ||
		gotHPA.Annotations[annoAutoscalerRunawayPaused] == "" {
		t.Fatalf("expected api-hpa ScaleUp.SelectPolicy=Disabled with restore annotation, got behavior=%+v annos=%v",
			gotHPA.Spec.Behavior, gotHPA.Annotations)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotDep.Spec.Paused {
		t.Fatal("breaker must pause the HPA itself, NOT Deployment.Spec.Paused")
	}
	gotManual, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "manual-paused", metav1.GetOptions{})
	if !gotManual.Spec.Paused {
		t.Fatal("manually paused Deployment without stamp must not be unpaused")
	}

	// Recover pods (make all pods Ready) while maintenance hold is active -> restore MUST defer!
	podList, _ := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	for i := range podList.Items {
		pod := podList.Items[i].DeepCopy()
		if pod.Labels == nil && len(pod.OwnerReferences) > 0 && pod.OwnerReferences[0].Name == "api-rs" {
			pod.Status.Phase = corev1.PodRunning
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: true}}
			pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
			_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), pod, metav1.UpdateOptions{})
		}
	}
	maintNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-maint"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}
	_, _ = cs.CoreV1().Nodes().Create(t.Context(), maintNode, metav1.CreateOptions{})

	probetest.FreezeNow(p, base.Add(15*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotHPA, _ = cs.AutoscalingV2().HorizontalPodAutoscalers("apps").Get(t.Context(), "api-hpa", metav1.GetOptions{})
	if gotHPA.Spec.Behavior == nil || gotHPA.Spec.Behavior.ScaleUp == nil || gotHPA.Spec.Behavior.ScaleUp.SelectPolicy == nil ||
		*gotHPA.Spec.Behavior.ScaleUp.SelectPolicy != autoscalingv2.DisabledPolicySelect {
		t.Fatal("restore unpause must defer while maintenance mutex is active")
	}

	// Lift maintenance hold -> auto-unpauses HPA and removes restore annotation.
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "worker-maint", metav1.DeleteOptions{})
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	resRecovered := probetest.Drive(t, t.Context(), p, chk)
	if !resRecovered.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", resRecovered)
	}
	gotHPA, _ = cs.AutoscalingV2().HorizontalPodAutoscalers("apps").Get(t.Context(), "api-hpa", metav1.GetOptions{})
	if (gotHPA.Spec.Behavior != nil && gotHPA.Spec.Behavior.ScaleUp != nil && gotHPA.Spec.Behavior.ScaleUp.SelectPolicy != nil) ||
		gotHPA.Annotations[annoAutoscalerRunawayPaused] != "" {
		t.Fatalf("expected api-hpa behavior restored and stamp cleared, got behavior=%+v annos=%v",
			gotHPA.Spec.Behavior, gotHPA.Annotations)
	}
}

func TestAutoscalerRunawayIgnoresYoungPendingPods(t *testing.T) {
	base := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "surge", "hpa")
	})

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "surge", UID: "dep-surge"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "surge-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "surge"},
		},
	}
	objs := append([]runtime.Object{dep, hpa}, makeDeploymentPods("apps", "surge", "surge-rs", 2, 0, 0, 0)...)
	cs := fake.NewSimpleClientset(objs...)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Normal scale-up 2 -> 8 with 6 newly created Pending pods (2m old < 5m threshold).
	dep8 := dep.DeepCopy()
	dep8.Spec.Replicas = ptr.To(int32(8))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep8, metav1.UpdateOptions{})
	createdAt := metav1.NewTime(base.Add(3 * time.Minute))
	for _, podObj := range makeDeploymentPods("apps", "surge", "surge-rs", 0, 0, 0, 6)[1:] {
		pod := podObj.(*corev1.Pod)
		pod.CreationTimestamp = createdAt
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), pod, metav1.CreateOptions{})
	}

	probetest.FreezeNow(p, base.Add(5*time.Minute)) // Pending pods are only 2m old
	resYoung := probetest.Drive(t, t.Context(), p, chk)
	if !resYoung.Pass {
		t.Fatalf("young Pending scale-up pods (<5m) must NOT false-trigger runaway: %+v", resYoung)
	}

	// Once Pending pods age >= 5m (created +3m, now +9m => 6m old), runaway triggers.
	probetest.FreezeNow(p, base.Add(9*time.Minute))
	resAged := probetest.Drive(t, t.Context(), p, chk)
	if resAged.Pass {
		t.Fatal("expected runaway failure once Pending pods persist >=5m")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_autoscaler_runaway", map[string]string{
		"namespace": "apps", "kind": "Deployment", "name": "surge", "scaler": "hpa",
	}); !ok || v != 1 {
		t.Fatalf("runaway gauge = (%v, %v), want (1, true)", v, ok)
	}
}

func TestAutoscalerRunawayB15ScaledObjectFailurePreservesKEDAHistoryAndGauges(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "worker", "keda")
	})

	hpaDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api", UID: "dep-api"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
		},
	}
	kedaDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker", UID: "dep-worker"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	so := probetest.UnstructuredObj("keda.sh/v1alpha1", "ScaledObject", "apps", "worker-so", 1, 1)
	so.Object["spec"] = map[string]any{
		"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "worker"},
	}

	objs := append([]runtime.Object{hpaDep, hpa, kedaDep}, makeDeploymentPods("apps", "api", "api-rs", 2, 0, 0, 0)...)
	objs = append(objs, makeDeploymentPods("apps", "worker", "worker-rs", 2, 0, 0, 0)...)
	cs := fake.NewSimpleClientset(objs...)
	dyn := probetest.OpDyn(so)
	forbidKEDA := false
	dyn.PrependReactor("list", "scaledobjects", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidKEDA {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "keda.sh", Resource: "scaledobjects"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	// Sweep 1: baseline 2 replicas -> Pass.
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Surge KEDA worker to 8 failing replicas -> emits keda gauge.
	w8 := kedaDep.DeepCopy()
	w8.Spec.Replicas = ptr.To(int32(8))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), w8, metav1.UpdateOptions{})
	for _, podObj := range makeDeploymentPods("apps", "worker", "worker-rs", 0, 4, 2, 0)[1:] {
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), podObj.(*corev1.Pod), metav1.CreateOptions{})
	}
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected KEDA runaway failure")
	}

	// Sweep 3: HPA still succeeds (>=1 targets), ScaledObject list gets 403 ->
	// must carry KEDA gauge AND preserve KEDA replicaHistory entry!
	forbidKEDA = true
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatal("expected carried KEDA runaway gauge on ScaledObject 403")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_autoscaler_runaway", map[string]string{
		"namespace": "apps", "kind": "Deployment", "name": "worker", "scaler": "keda",
	}); !ok || v != 1 {
		t.Fatalf("expected carried KEDA runaway gauge=1 when HPA succeeds and ScaledObject 403s, got (%v, %v)", v, ok)
	}
	if _, ok := chk.replicaHistory["apps/Deployment/worker"]; !ok {
		t.Fatal("expected KEDA replicaHistory entry preserved across ScaledObject 403")
	}
}

func TestAutoscalerRunawayDryRunBeforeFluxGateAndKEDAScalerPause(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "api", "hpa")
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "worker", "keda")
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureFluxConflictLoop(0, 0)
	})
	heal.ConfigureFluxConflictLoop(1, 30*time.Minute)

	// Part 1 (H1): Dry-run must suppress BEFORE FluxPatchGate records a sighting.
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api", UID: "dep-api",
			Annotations: map[string]string{annoAutoscalerRunawayOptIn: "true"},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-hpa",
			Labels: map[string]string{"kustomize.toolkit.fluxcd.io/name": "apps"},
		},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
		},
	}
	cs := fake.NewSimpleClientset(append([]runtime.Object{dep, hpa}, makeDeploymentPods("apps", "api", "api-rs", 1, 0, 0, 0)...)...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	dep6 := dep.DeepCopy()
	dep6.Spec.Replicas = ptr.To(int32(6))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep6, metav1.UpdateOptions{})
	for _, podObj := range makeDeploymentPods("apps", "api", "api-rs", 0, 5, 0, 0)[1:] {
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), podObj.(*corev1.Pod), metav1.CreateOptions{})
	}
	heal.ConfigureDryRun(false, map[string]bool{CheckNameAutoscalerRunawayBreaker: true})
	probetest.FreezeNow(p, base.Add(4*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Disabling dry-run afterward must still allow the FIRST Flux-managed patch (dry-run didn't burn the Flux conflict budget).
	heal.ConfigureDryRun(false, nil)
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotHPA, _ := cs.AutoscalingV2().HorizontalPodAutoscalers("apps").Get(t.Context(), "api-hpa", metav1.GetOptions{})
	if gotHPA.Spec.Behavior == nil || gotHPA.Spec.Behavior.ScaleUp == nil || gotHPA.Spec.Behavior.ScaleUp.SelectPolicy == nil ||
		*gotHPA.Spec.Behavior.ScaleUp.SelectPolicy != autoscalingv2.DisabledPolicySelect {
		t.Fatalf("dry-run must not advance FluxConflictLoop; live HPA pause after dry-run off failed, got %+v", gotHPA.Spec.Behavior)
	}

	// Part 2 (H37a): KEDA ScaledObject paused via autoscaling.keda.sh/paused-replicas, leaving Deployment.Spec.Paused=false.
	workerDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "worker", UID: "dep-w",
			Annotations: map[string]string{annoAutoscalerRunawayOptIn: "true"},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	so := probetest.UnstructuredObj("keda.sh/v1alpha1", "ScaledObject", "apps", "worker-so", 1, 1)
	so.Object["spec"] = map[string]any{"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "worker"}}
	soGVR := so.GroupVersionKind().GroupVersion().WithResource("scaledobjects")
	cs2 := fake.NewSimpleClientset(append([]runtime.Object{workerDep}, makeDeploymentPods("apps", "worker", "w-rs", 1, 0, 0, 0)...)...)
	dyn2 := probetest.OpDyn(so)
	p2 := probetest.NewDeps(cs2, dyn2)
	chk2 := NewAutoscalerRunawayBreaker(p2).(*autoscalerRunawayBreakerCheck)
	probetest.FreezeNow(p2, base)
	_ = probetest.Drive(t, t.Context(), p2, chk2)

	w6 := workerDep.DeepCopy()
	w6.Spec.Replicas = ptr.To(int32(6))
	_, _ = cs2.AppsV1().Deployments("apps").Update(t.Context(), w6, metav1.UpdateOptions{})
	for _, podObj := range makeDeploymentPods("apps", "worker", "w-rs", 0, 5, 0, 0)[1:] {
		_, _ = cs2.CoreV1().Pods("apps").Create(t.Context(), podObj.(*corev1.Pod), metav1.CreateOptions{})
	}
	probetest.FreezeNow(p2, base.Add(4*time.Minute))
	_ = probetest.Drive(t, t.Context(), p2, chk2)

	gotSO, _ := dyn2.Resource(soGVR).Namespace("apps").Get(t.Context(), "worker-so", metav1.GetOptions{})
	if gotSO.GetAnnotations()["autoscaling.keda.sh/paused-replicas"] == "" || gotSO.GetAnnotations()[annoAutoscalerRunawayPaused] == "" {
		t.Fatalf("expected ScaledObject paused via autoscaling.keda.sh/paused-replicas, got annos=%v", gotSO.GetAnnotations())
	}
	gotW, _ := cs2.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotW.Spec.Paused {
		t.Fatal("KEDA breaker must pause ScaledObject, NOT Deployment.Spec.Paused")
	}
}

func TestAutoscalerRunawayRestoresBypassPartitionGuard(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "api", "hpa")
		autoscalerRunawayGauge.DeleteLabelValues("apps", "Deployment", "worker", "keda")
	})

	pol := heal.NewPolicy()
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	mkWorker := func(name string, ready corev1.ConditionStatus) corev1.Node {
		return corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: ready}}},
		}
	}
	pol.ObserveClusterNodes([]corev1.Node{
		mkWorker("pw-1", corev1.ConditionTrue),
		mkWorker("pw-2", corev1.ConditionTrue),
		mkWorker("pw-3", corev1.ConditionTrue),
	}, base.Add(-2*time.Minute))
	pol.ObserveClusterNodes([]corev1.Node{
		mkWorker("pw-1", corev1.ConditionFalse),
		mkWorker("pw-2", corev1.ConditionFalse),
		mkWorker("pw-3", corev1.ConditionTrue),
	}, base.Add(-time.Minute))
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api", UID: "dep-api"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-hpa",
			Annotations: map[string]string{
				annoAutoscalerRunawayPaused:           "true",
				annoAutoscalerRunawayPrevSelectPolicy: string(autoscalingv2.MaxChangePolicySelect),
			},
		},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
			Behavior: &autoscalingv2.HorizontalPodAutoscalerBehavior{
				ScaleUp: &autoscalingv2.HPAScalingRules{
					SelectPolicy: ptr.To(autoscalingv2.DisabledPolicySelect),
				},
			},
		},
	}
	workerDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker", UID: "dep-worker"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	so := probetest.UnstructuredObj("keda.sh/v1alpha1", "ScaledObject", "apps", "worker-so", 1, 1)
	so.SetAnnotations(map[string]string{
		annoAutoscalerRunawayPaused: "true",
		annoKEDAPausedReplicas:      "2",
	})
	so.Object["spec"] = map[string]any{
		"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "worker"},
	}

	objs := append([]runtime.Object{dep, hpa, workerDep}, makeDeploymentPods("apps", "api", "api-rs", 2, 0, 0, 0)...)
	objs = append(objs, makeDeploymentPods("apps", "worker", "worker-rs", 2, 0, 0, 0)...)
	cs := fake.NewSimpleClientset(objs...)
	dyn := probetest.OpDyn(so)
	p := probetest.NewDeps(cs, dyn)
	p.Policy = pol
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerRunawayBreaker(p).(*autoscalerRunawayBreakerCheck)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass on recovered autoscaler restore sweep, got %+v", res)
	}

	gotHPA, err := cs.AutoscalingV2().HorizontalPodAutoscalers("apps").Get(t.Context(), "api-hpa", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotHPA.Spec.Behavior == nil || gotHPA.Spec.Behavior.ScaleUp == nil || gotHPA.Spec.Behavior.ScaleUp.SelectPolicy == nil ||
		*gotHPA.Spec.Behavior.ScaleUp.SelectPolicy != autoscalingv2.MaxChangePolicySelect {
		t.Fatalf("expected HPA selectPolicy restored to Max despite frozen PartitionGuard, got %+v", gotHPA.Spec.Behavior)
	}
	if gotHPA.Annotations[annoAutoscalerRunawayPaused] != "" || gotHPA.Annotations[annoAutoscalerRunawayPrevSelectPolicy] != "" {
		t.Fatalf("expected HPA pause annotations cleared, got %+v", gotHPA.Annotations)
	}

	gotSO, err := dyn.Resource(so.GroupVersionKind().GroupVersion().WithResource("scaledobjects")).Namespace("apps").Get(t.Context(), "worker-so", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotSO.GetAnnotations()[annoAutoscalerRunawayPaused] != "" || gotSO.GetAnnotations()[annoKEDAPausedReplicas] != "" {
		t.Fatalf("expected ScaledObject pause annotations cleared despite frozen PartitionGuard, got %+v", gotSO.GetAnnotations())
	}
}
