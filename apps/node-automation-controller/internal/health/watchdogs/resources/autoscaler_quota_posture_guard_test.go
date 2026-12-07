package resources

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func autoscalerPostureTestVPA(ns, name, mode, targetKind, targetName string, controlled []string) *unstructured.Unstructured {
	spec := map[string]any{
		"targetRef": map[string]any{
			"apiVersion": "apps/v1",
			"kind":       targetKind,
			"name":       targetName,
		},
	}
	if mode != "" {
		spec["updatePolicy"] = map[string]any{"updateMode": mode}
	}
	if controlled != nil {
		items := make([]any, 0, len(controlled))
		for _, r := range controlled {
			items = append(items, r)
		}
		spec["resourcePolicy"] = map[string]any{
			"containerPolicies": []any{
				map[string]any{
					"containerName":       "*",
					"controlledResources": items,
				},
			},
		}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "autoscaling.k8s.io/v1",
		"kind":       "VerticalPodAutoscaler",
		"metadata":   map[string]any{"namespace": ns, "name": name},
		"spec":       spec,
	}}
}

func autoscalerPostureTestScaledObj(ns, name, targetKind, targetName string, triggers ...string) *unstructured.Unstructured {
	trigs := make([]any, 0, len(triggers))
	for _, t := range triggers {
		trigs = append(trigs, map[string]any{"type": t})
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "keda.sh/v1alpha1",
		"kind":       "ScaledObject",
		"metadata":   map[string]any{"namespace": ns, "name": name},
		"spec": map[string]any{
			"scaleTargetRef": map[string]any{
				"kind": targetKind,
				"name": targetName,
			},
			"triggers": trigs,
		},
	}}
}

func TestAutoscalerQuotaPostureGuardVPAConflicts(t *testing.T) {
	t.Run("VPA Off and Initial skipped, VPA Auto + HPA CPU flagged, custom-metric-only NOT flagged", func(t *testing.T) {
		vpaOff := autoscalerPostureTestVPA("app", "vpa-off", "Off", "Deployment", "web-off", nil)
		vpaInitial := autoscalerPostureTestVPA("app", "vpa-init", "Initial", "Deployment", "web-init", nil)
		vpaAutoCPU := autoscalerPostureTestVPA("app", "vpa-auto", "Auto", "Deployment", "web-cpu", nil)
		vpaCustom := autoscalerPostureTestVPA("app", "vpa-custom", "Auto", "Deployment", "web-custom", nil)
		vpaMemOnly := autoscalerPostureTestVPA("app", "vpa-mem", "Recreate", "StatefulSet", "db", []string{"memory"})

		hpaOff := &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "hpa-off"},
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web-off"},
				Metrics: []autoscalingv2.MetricSpec{{
					Type:     autoscalingv2.ResourceMetricSourceType,
					Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceCPU},
				}},
			},
		}
		hpaInit := &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "hpa-init"},
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web-init"},
				Metrics: []autoscalingv2.MetricSpec{{
					Type:     autoscalingv2.ResourceMetricSourceType,
					Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceMemory},
				}},
			},
		}
		hpaCPU := &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "hpa-cpu"},
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web-cpu"},
				Metrics: []autoscalingv2.MetricSpec{{
					Type:     autoscalingv2.ResourceMetricSourceType,
					Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceCPU},
				}},
			},
		}
		hpaCustom := &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "hpa-custom"},
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web-custom"},
				Metrics: []autoscalingv2.MetricSpec{{
					Type: autoscalingv2.PodsMetricSourceType,
					Pods: &autoscalingv2.PodsMetricSource{Metric: autoscalingv2.MetricIdentifier{Name: "http_requests_per_second"}},
				}},
			},
		}
		// Mem-only VPA + CPU-only HPA -> NO overlap -> NOT flagged.
		hpaCPUForMemVPA := &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "hpa-db-cpu"},
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "StatefulSet", Name: "db"},
				Metrics: []autoscalingv2.MetricSpec{{
					Type:     autoscalingv2.ResourceMetricSourceType,
					Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceCPU},
				}},
			},
		}

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpaOff, vpaInitial, vpaAutoCPU, vpaCustom, vpaMemOnly)
		cs := fake.NewSimpleClientset(hpaOff, hpaInit, hpaCPU, hpaCustom, hpaCPUForMemVPA)
		p := probetest.NewDeps(cs, dyn)
		chkPAutoscalerPostureCheck := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)
		chk := chkPAutoscalerPostureCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL for VPA Auto + HPA CPU conflict")
		}
		if !strings.Contains(res.Why, "VPA app/vpa-auto + HPA hpa-cpu on Deployment/web-cpu (cpu)") {
			t.Fatalf("unexpected Why: %s", res.Why)
		}
		if strings.Contains(res.Why, "vpa-off") || strings.Contains(res.Why, "vpa-init") ||
			strings.Contains(res.Why, "vpa-custom") || strings.Contains(res.Why, "vpa-mem") {
			t.Fatalf("non-conflicting VPAs should not appear in Why: %s", res.Why)
		}
		if m := probetest.FindMetric(t, "node_automation_vpa_hpa_conflict", map[string]string{
			"namespace": "app", "vpa": "vpa-auto", "autoscaler_kind": "HorizontalPodAutoscaler",
			"autoscaler": "hpa-cpu", "target": "Deployment/web-cpu",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected vpa_hpa_conflict=1, got %v", m)
		}
		evs, _ := cs.EventsV1().Events("app").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != autoscalerPostureEventReasonConflict {
			t.Fatalf("expected 1 AutoscalerConflict event, got %+v", evs.Items)
		}
	})

	t.Run("KEDA cpu trigger + VPA flagged, prometheus trigger skipped", func(t *testing.T) {
		vpaCPU := autoscalerPostureTestVPA("keda-ns", "vpa-worker", "InPlaceOrRecreate", "Deployment", "worker", nil)
		vpaProm := autoscalerPostureTestVPA("keda-ns", "vpa-queue", "", "Deployment", "queue-worker", nil)
		soCPU := autoscalerPostureTestScaledObj("keda-ns", "so-worker", "Deployment", "worker", "cpu")
		soProm := autoscalerPostureTestScaledObj("keda-ns", "so-queue", "Deployment", "queue-worker", "prometheus")

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpaCPU, vpaProm, soCPU, soProm)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPAutoscalerPostureCheck := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)
		chk := chkPAutoscalerPostureCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL for VPA + KEDA cpu trigger conflict")
		}
		if !strings.Contains(res.Why, "VPA keda-ns/vpa-worker + ScaledObject so-worker on Deployment/worker (cpu)") {
			t.Fatalf("unexpected Why: %s", res.Why)
		}
		if strings.Contains(res.Why, "so-queue") {
			t.Fatalf("KEDA prometheus trigger must not conflict: %s", res.Why)
		}
	})
}

func TestAutoscalerQuotaPostureGuardResourceQuotaWithoutLimitRange(t *testing.T) {
	nsMissing := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-a"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}
	nsWithLR := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-b"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}
	nsTerm := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "team-dead"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating},
	}
	nsSys := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-system"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}

	rqTeamA := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "compute-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{
				corev1.ResourceRequestsCPU: resource.MustParse("4"),
			},
		},
	}
	rqTeamB := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-b", Name: "compute-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{
				corev1.ResourceLimitsMemory: resource.MustParse("8Gi"),
			},
		},
	}
	lrTeamB := &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-b", Name: "defaults"},
		Spec: corev1.LimitRangeSpec{
			Limits: []corev1.LimitRangeItem{{
				Type: corev1.LimitTypeContainer,
				DefaultRequest: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("128Mi"),
				},
			}},
		},
	}
	// Non-compute ResourceQuota (pods only) without LimitRange -> NOT flagged.
	rqPodsOnly := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-b", Name: "pods-only"},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("50")},
		},
	}
	rqTerm := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-dead", Name: "compute-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2")},
		},
	}
	rqSys := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "sys-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("4Gi")},
		},
	}

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
	dyn := testutil.NewFakeDyn(kinds)
	cs := fake.NewSimpleClientset(nsMissing, nsWithLR, nsTerm, nsSys, rqTeamA, rqTeamB, lrTeamB, rqPodsOnly, rqTerm, rqSys)
	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatal("expected FAIL for team-a ResourceQuota without LimitRange")
	}
	if !strings.Contains(res.Why, "ResourceQuota team-a/compute-quota") {
		t.Fatalf("unexpected Why: %s", res.Why)
	}
	if strings.Contains(res.Why, "team-b") || strings.Contains(res.Why, "team-dead") || strings.Contains(res.Why, "kube-system") {
		t.Fatalf("unexpected namespaces flagged in Why: %s", res.Why)
	}
	if m := probetest.FindMetric(t, "node_automation_quota_without_limitrange", map[string]string{
		"namespace": "team-a", "quota": "compute-quota",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected quota_without_limitrange=1 for team-a, got %v", m)
	}

	// Add LimitRange to team-a -> PASS and stale gauge pruned.
	_, err := cs.CoreV1().LimitRanges("team-a").Create(t.Context(), &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "defaults"},
		Spec: corev1.LimitRangeSpec{
			Limits: []corev1.LimitRangeItem{{
				Type: corev1.LimitTypeContainer,
				Default: corev1.ResourceList{
					corev1.ResourceCPU: resource.MustParse("500m"),
				},
			}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after LimitRange added to team-a, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_quota_without_limitrange", map[string]string{
		"namespace": "team-a", "quota": "compute-quota",
	}); m != nil {
		t.Fatalf("stale quota gauge not pruned: %v", m)
	}
}

func TestAutoscalerQuotaPostureGuard403And404Skip(t *testing.T) {
	// Missing VPA CRD (404) + 403 on ResourceQuotas -> graceful Pass with nil Infra.
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
	dyn := testutil.NewFakeDyn(kinds)
	dyn.PrependReactor("list", "verticalpodautoscalers", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "autoscaling.k8s.io", Resource: "verticalpodautoscalers"}, "")
	})
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "resourcequotas", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "resourcequotas"}, "", errors.New("forbidden"))
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected PASS with nil Infra on 404/403 skip, got %+v", res)
	}
}

func TestAutoscalerQuotaPostureGuardScopesAndKEDAMemUtil(t *testing.T) {
	// BestEffort and Terminating scoped ResourceQuotas must NOT require LimitRange.
	rqBestEffort := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "be-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Scopes: []corev1.ResourceQuotaScope{corev1.ResourceQuotaScopeBestEffort},
			Hard:   corev1.ResourceList{corev1.ResourceRequestsCPU: resource.MustParse("1")},
		},
	}
	rqTerm := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "term-quota"},
		Spec: corev1.ResourceQuotaSpec{
			Scopes: []corev1.ResourceQuotaScope{corev1.ResourceQuotaScopeTerminating},
			Hard:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("2Gi")},
		},
	}

	// VPA + KEDA memory-utilization trigger conflict.
	vpaMem := autoscalerPostureTestVPA("keda-ns", "vpa-mem", "Auto", "Deployment", "mem-worker", nil)
	soMemUtil := autoscalerPostureTestScaledObj("keda-ns", "so-mem", "Deployment", "mem-worker", "memory-utilization")

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
	dyn := testutil.NewFakeDyn(kinds, vpaMem, soMemUtil)
	cs := fake.NewSimpleClientset(rqBestEffort, rqTerm)
	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatal("expected FAIL for VPA + KEDA memory-utilization conflict")
	}
	if strings.Contains(res.Why, "batch/") {
		t.Fatalf("BestEffort/Terminating ResourceQuota falsely flagged: %s", res.Why)
	}
	if !strings.Contains(res.Why, "VPA keda-ns/vpa-mem + ScaledObject so-mem on Deployment/mem-worker (memory)") {
		t.Fatalf("missing memory-utilization conflict in Why: %s", res.Why)
	}
}

func TestAutoscalerQuotaPostureGuardGitOpsReplicaConflictAndClamping(t *testing.T) {
	autoscalerPostureGitOpsConflictGauge.Reset()
	t.Cleanup(autoscalerPostureGitOpsConflictGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// 1. ArgoCD selfHeal=true missing ignoreDifferences vs HPA on Deployment (with active clamping).
	depClamped := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web", UID: "dep-web"},
		Status:     appsv1.DeploymentStatus{Replicas: 2},
	}
	hpaClamped := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-hpa", UID: "hpa-web"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web"},
			MinReplicas:    ptr.To(int32(2)),
			MaxReplicas:    10,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{
			CurrentReplicas: 2,
			DesiredReplicas: 6,
		},
	}
	argoAppMissing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"namespace": "argocd", "name": "web-app"},
		"spec": map[string]any{
			"destination": map[string]any{"namespace": "prod"},
			"syncPolicy":  map[string]any{"automated": map[string]any{"selfHeal": true}},
		},
		"status": map[string]any{
			"operationState": map[string]any{"finishedAt": base.Add(-2 * time.Minute).UTC().Format(time.RFC3339)},
			"resources": []any{
				map[string]any{"group": "apps", "kind": "Deployment", "namespace": "prod", "name": "web"},
				map[string]any{"group": "argoproj.io", "kind": "Rollout", "namespace": "prod", "name": "canary"},
			},
		},
	}}
	// Rollout targeted by KEDA ScaledObject, also managed by argoAppMissing.
	roCanary := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Rollout",
		"metadata":   map[string]any{"namespace": "prod", "name": "canary", "uid": "ro-canary"},
		"status":     map[string]any{"replicas": int64(1)},
	}}
	soCanary := autoscalerPostureTestScaledObj("prod", "canary-so", "Rollout", "canary", "prometheus")

	// 2. ArgoCD selfHeal=true WITH ignoreDifferences for /spec/replicas -> clean!
	depIgnored := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "safe-web", UID: "dep-safe"},
		Status:     appsv1.DeploymentStatus{Replicas: 4},
	}
	hpaSafe := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "safe-hpa", UID: "hpa-safe"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "safe-web"},
			MinReplicas:    ptr.To(int32(2)),
			MaxReplicas:    10,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{CurrentReplicas: 4, DesiredReplicas: 4},
	}
	argoAppIgnored := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"namespace": "argocd", "name": "safe-app"},
		"spec": map[string]any{
			"destination": map[string]any{"namespace": "prod"},
			"syncPolicy":  map[string]any{"automated": map[string]any{"selfHeal": true}},
			"ignoreDifferences": []any{
				map[string]any{
					"group":        "apps",
					"kind":         "Deployment",
					"jsonPointers": []any{"/spec/replicas"},
				},
			},
		},
		"status": map[string]any{
			"resources": []any{
				map[string]any{"group": "apps", "kind": "Deployment", "namespace": "prod", "name": "safe-web"},
			},
		},
	}}

	// 3. Workload with managedFields dual ownership (kustomize-controller + kube-controller-manager on spec.replicas).
	stsDual := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "worker-sts",
			UID:       "sts-worker",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:    "kustomize-controller",
					Time:       &metav1.Time{Time: base.Add(-1 * time.Minute)},
					FieldsType: "FieldsV1",
					FieldsV1:   metav1.NewFieldsV1(`{"f:spec":{"f:replicas":{}}}`),
				},
				{
					Manager:     "kube-controller-manager",
					Subresource: "scale",
					Time:        &metav1.Time{Time: base.Add(-30 * time.Second)},
					FieldsType:  "FieldsV1",
					FieldsV1:    metav1.NewFieldsV1(`{"f:spec":{"f:replicas":{}}}`),
				},
			},
		},
		Status: appsv1.StatefulSetStatus{Replicas: 3},
	}
	hpaSts := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "sts-hpa", UID: "hpa-sts"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "StatefulSet", Name: "worker-sts"},
			MinReplicas:    ptr.To(int32(1)),
			MaxReplicas:    5,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{CurrentReplicas: 3, DesiredReplicas: 3},
	}

	dyn := testutil.NewFakeDyn(testutil.DynListKinds(), argoAppMissing, argoAppIgnored, roCanary, soCanary)
	cs := fake.NewSimpleClientset(depClamped, hpaClamped, depIgnored, hpaSafe, stsDual, hpaSts)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	// Sweep 1: static conflicts flagged, active_clamping not yet >=10m.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected FAIL on GitOps/autoscaler conflicts")
	}
	if strings.Contains(res1.Why, "safe-web") {
		t.Fatalf("safe-web with ignoreDifferences must not be flagged: %s", res1.Why)
	}
	if strings.Contains(res1.Why, "active_clamping") {
		t.Fatalf("active_clamping must require >=10m persistence: %s", res1.Why)
	}
	for _, want := range []map[string]string{
		{"namespace": "prod", "workload": "web", "kind": "Deployment", "gitops": "argocd", "autoscaler": "HPA/web-hpa"},
		{"namespace": "prod", "workload": "canary", "kind": "Rollout", "gitops": "argocd", "autoscaler": "ScaledObject/canary-so"},
		{"namespace": "prod", "workload": "worker-sts", "kind": "StatefulSet", "gitops": "kustomize-controller", "autoscaler": "HPA/sts-hpa"},
	} {
		if m := probetest.FindMetric(t, "node_automation_gitops_autoscaler_conflict", want); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gitops conflict gauge=1 for %v, got %v", want, m)
		}
	}

	// Sweep 2 at +11m with fresh ArgoCD sync -> escalates active_clamping.
	t2 := base.Add(11 * time.Minute)
	argoAppUpdated := argoAppMissing.DeepCopy()
	_ = unstructured.SetNestedField(argoAppUpdated.Object, t2.Add(-1*time.Minute).UTC().Format(time.RFC3339), "status", "operationState", "finishedAt")
	_, _ = dyn.Resource(argoAppMissing.GroupVersionKind().GroupVersion().WithResource("applications")).Namespace("argocd").Update(t.Context(), argoAppUpdated, metav1.UpdateOptions{})
	probetest.FreezeNow(p, t2)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || !strings.Contains(res2.Why, `reason="active_clamping"`) {
		t.Fatalf("expected active_clamping escalation at +11m, got %+v", res2)
	}

	evs, _ := cs.EventsV1().Events("prod").List(t.Context(), metav1.ListOptions{})
	hasClampEv := false
	for _, ev := range evs.Items {
		if ev.Reason == autoscalerGitOpsEventReason && strings.Contains(ev.Note, `reason="active_clamping"`) {
			hasClampEv = true
		}
	}
	if !hasClampEv {
		t.Fatalf("expected GitOpsAutoscalerReplicaConflict event with active_clamping, got %+v", evs.Items)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "delete" || act.GetVerb() == "update" {
			t.Fatalf("autoscaler guard must be detect-only, saw %s on %s", act.GetVerb(), act.GetResource())
		}
	}
}

func TestAutoscalerQuotaPostureGuardVPAUnschedulableAndThrash(t *testing.T) {
	autoscalerPostureVPAUnschedGauge.Reset()
	t.Cleanup(autoscalerPostureVPAUnschedGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// Control-plane & virtual nodes have huge capacity and MUST be skipped.
	cpNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "cp-1", Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("64"), corev1.ResourceMemory: resource.MustParse("256Gi")},
		},
	}
	virtualNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "vk-1", Labels: map[string]string{"virtual-kubelet.io/provider": "fargate"}},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("128"), corev1.ResourceMemory: resource.MustParse("512Gi")},
		},
	}
	// Ready worker node has 4 CPU / 16Gi allocatable; notReady worker has 32 CPU (must be skipped).
	workerReady := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-1"},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("4"), corev1.ResourceMemory: resource.MustParse("16Gi")},
		},
	}
	workerNotReady := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-2"},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("32"), corev1.ResourceMemory: resource.MustParse("128Gi")},
		},
	}

	vpaBig := autoscalerPostureTestVPA("ml", "vpa-big", "Auto", "Deployment", "trainer", nil)
	vpaBig.Object["metadata"].(map[string]any)["uid"] = "vpa-big-uid"
	vpaBig.Object["status"] = map[string]any{
		"recommendation": map[string]any{
			"containerRecommendations": []any{
				map[string]any{
					"containerName": "trainer",
					"target":        map[string]any{"cpu": "6", "memory": "24Gi"},
				},
			},
		},
	}
	vpaThrash := autoscalerPostureTestVPA("ml", "vpa-thrash", "Auto", "Deployment", "api", nil)
	vpaThrash.Object["metadata"].(map[string]any)["uid"] = "vpa-thrash-uid"

	// 5 recent EvictedByVPA events in trailing 1h for deleted pods of Deployment/api, plus 1 stale >2h event on another VPA.
	objs := []runtime.Object{cpNode, virtualNode, workerReady, workerNotReady}
	for i := range 5 {
		objs = append(objs, &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: fmt.Sprintf("ev-vpa-%d", i)},
			Reason:         "EvictedByVPA",
			EventTime:      metav1.MicroTime{Time: base.Add(-time.Duration(i*5) * time.Minute)},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "ml", Name: fmt.Sprintf("api-7d9c-%d", i)},
		})
	}
	for i := range 4 {
		objs = append(objs, &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: fmt.Sprintf("ev-old-%d", i)},
			Reason:         "EvictedByVPA",
			EventTime:      metav1.MicroTime{Time: base.Add(-2 * time.Hour)},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "ml", Name: fmt.Sprintf("trainer-7d9c-%d", i)},
		})
	}

	dyn := testutil.NewFakeDyn(testutil.DynListKinds(), vpaBig, vpaThrash)
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL for VPA unschedulable recommendation & eviction thrash")
	}
	for _, want := range []map[string]string{
		{"namespace": "ml", "vpa": "vpa-big", "reason": vpaReasonCPUExceedsAlloc},
		{"namespace": "ml", "vpa": "vpa-big", "reason": vpaReasonMemExceedsAlloc},
		{"namespace": "ml", "vpa": "vpa-thrash", "reason": vpaReasonEvictionThrash},
	} {
		if m := probetest.FindMetric(t, "node_automation_vpa_unschedulable_recommendation", want); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected vpa_unschedulable_recommendation=1 for %v, got %v", want, m)
		}
	}
	if m := probetest.FindMetric(t, "node_automation_vpa_unschedulable_recommendation", map[string]string{
		"namespace": "ml", "vpa": "vpa-big", "reason": vpaReasonEvictionThrash,
	}); m != nil {
		t.Fatalf("stale >1h EvictedByVPA events must not trigger eviction_thrash: %v", m)
	}

	evs, _ := cs.EventsV1().Events("ml").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 3 {
		t.Fatalf("expected 3 VPAUnschedulableRecommendation events, got %d", len(evs.Items))
	}
	// 2nd sweep inside 6h cooldown must dedup Warning Events.
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	evs2, _ := cs.EventsV1().Events("ml").List(t.Context(), metav1.ListOptions{})
	if len(evs2.Items) != 3 {
		t.Fatalf("expected 6h Warning Event dedup, got %d events", len(evs2.Items))
	}
}

func TestAutoscalerQuotaPostureGuardVPASeriesWindowAndSkew(t *testing.T) {
	autoscalerPostureVPAUnschedGauge.Reset()
	t.Cleanup(autoscalerPostureVPAUnschedGauge.Reset)
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	vpaSeries := autoscalerPostureTestVPA("ml", "vpa-series", "Auto", "Deployment", "series-app", nil)
	vpaMultiDay := autoscalerPostureTestVPA("ml", "vpa-multiday", "Auto", "Deployment", "multiday-app", nil)
	vpaFuture := autoscalerPostureTestVPA("ml", "vpa-future", "Auto", "Deployment", "future-app", nil)
	vpaOldCreated := autoscalerPostureTestVPA("ml", "vpa-oldcreated", "Auto", "Deployment", "oldcreated-app", nil)

	// 1. events.k8s.io Series within 1h with Series.Count=5 -> MUST fire eviction_thrash.
	evSeries := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-series"},
		Reason:         "EvictedByVPA",
		EventTime:      metav1.MicroTime{Time: base.Add(-45 * time.Minute)},
		Series:         &corev1.EventSeries{Count: 5, LastObservedTime: metav1.MicroTime{Time: base.Add(-5 * time.Minute)}},
		InvolvedObject: corev1.ObjectReference{Kind: "VerticalPodAutoscaler", Namespace: "ml", Name: "vpa-series"},
	}
	// 2. Multi-day legacy Event with Count=12 and FirstTimestamp 3 days ago -> counts as 1, NOT >=5.
	evMultiDay := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-multiday"},
		Reason:         "EvictedByVPA",
		Count:          12,
		FirstTimestamp: metav1.NewTime(base.Add(-72 * time.Hour)),
		LastTimestamp:  metav1.NewTime(base.Add(-5 * time.Minute)),
		InvolvedObject: corev1.ObjectReference{Kind: "VerticalPodAutoscaler", Namespace: "ml", Name: "vpa-multiday"},
	}
	// 3. Future-skewed Event (> now + 1m) -> rejected.
	evFuture := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-future"},
		Reason:         "EvictedByVPA",
		Count:          10,
		EventTime:      metav1.MicroTime{Time: base.Add(10 * time.Minute)},
		InvolvedObject: corev1.ObjectReference{Kind: "VerticalPodAutoscaler", Namespace: "ml", Name: "vpa-future"},
	}
	// 4. Legacy Event with zero FirstTimestamp, Series==nil, Count=10, and CreationTimestamp 3 days ago -> falls back to CreationTimestamp and counts as 1.
	evOldCreated := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-oldcreated", CreationTimestamp: metav1.NewTime(base.Add(-72 * time.Hour))},
		Reason:         "EvictedByVPA",
		Count:          10,
		LastTimestamp:  metav1.NewTime(base.Add(-5 * time.Minute)),
		InvolvedObject: corev1.ObjectReference{Kind: "VerticalPodAutoscaler", Namespace: "ml", Name: "vpa-oldcreated"},
	}

	dyn := testutil.NewFakeDyn(testutil.DynListKinds(), vpaSeries, vpaMultiDay, vpaFuture, vpaOldCreated)
	cs := fake.NewSimpleClientset(evSeries, evMultiDay, evFuture, evOldCreated)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerQuotaPostureGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL for vpa-series")
	}
	if m := probetest.FindMetric(t, "node_automation_vpa_unschedulable_recommendation", map[string]string{
		"namespace": "ml", "vpa": "vpa-series", "reason": vpaReasonEvictionThrash,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Series.Count=5 + LastObservedTime to trigger eviction_thrash, got %v", m)
	}
	for _, vpaName := range []string{"vpa-multiday", "vpa-future", "vpa-oldcreated"} {
		if m := probetest.FindMetric(t, "node_automation_vpa_unschedulable_recommendation", map[string]string{
			"namespace": "ml", "vpa": vpaName, "reason": vpaReasonEvictionThrash,
		}); m != nil {
			t.Fatalf("expected %s NOT to trigger eviction_thrash, got %v", vpaName, m)
		}
	}
}

func TestAutoscalerQuotaPostureGuardRecentSyncAndHPABlockedNoDuplicate(t *testing.T) {
	autoscalerPostureGitOpsConflictGauge.Reset()
	t.Cleanup(autoscalerPostureGitOpsConflictGauge.Reset)
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "web",
			UID:       "dep-web",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:    "argocd-controller",
					FieldsType: "FieldsV1",
					FieldsV1:   metav1.NewFieldsV1(`{"f:spec":{"f:replicas":{}}}`),
				},
				{
					Manager:     "kube-controller-manager",
					Subresource: "scale",
					FieldsType:  "FieldsV1",
					FieldsV1:    metav1.NewFieldsV1(`{"f:spec":{"f:replicas":{}}}`),
				},
			},
		},
		Status: appsv1.DeploymentStatus{Replicas: 1},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-hpa", UID: "hpa-web"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web"},
			MinReplicas:    ptr.To(int32(1)),
			MaxReplicas:    10,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{CurrentReplicas: 1, DesiredReplicas: 4},
	}
	// ArgoCD app with ZERO finishedAt and ZERO managedFields time -> must NOT escalate active_clamping.
	argoNoSync := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"namespace": "argocd", "name": "web-app"},
		"spec": map[string]any{
			"destination": map[string]any{"namespace": "prod"},
			"syncPolicy":  map[string]any{"automated": map[string]any{"selfHeal": true}},
		},
		"status": map[string]any{
			"resources": []any{
				map[string]any{"group": "apps", "kind": "Deployment", "namespace": "prod", "name": "web"},
			},
		},
	}}

	dyn := testutil.NewFakeDyn(testutil.DynListKinds(), argoNoSync)
	cs := fake.NewSimpleClientset(dep, hpa)
	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	// Sweep 1 + Sweep 2 (+12m) with zero sync timestamp -> conflict fires, active_clamping MUST NOT fire.
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected static conflict FAIL")
	}
	if strings.Contains(res2.Why, `reason="active_clamping"`) {
		t.Fatalf("zero latestSync must not trigger active_clamping: %s", res2.Why)
	}

	// Sweep 3: HPA list fails 403 (hpaBlocked=true) -> carried HPA/web-hpa series must NOT duplicate into kube-controller-manager.
	cs.PrependReactor("list", "horizontalpodautoscalers", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "autoscaling", Resource: "horizontalpodautoscalers"}, "", errors.New("forbidden"))
	})
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if m := probetest.FindMetric(t, "node_automation_gitops_autoscaler_conflict", map[string]string{
		"namespace": "prod", "workload": "web", "kind": "Deployment", "gitops": "argocd", "autoscaler": "HPA/web-hpa",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected carried HPA/web-hpa conflict gauge=1, got %v", m)
	}
	if dup := probetest.FindMetric(t, "node_automation_gitops_autoscaler_conflict", map[string]string{
		"namespace": "prod", "workload": "web", "kind": "Deployment", "gitops": "argocd-controller", "autoscaler": "kube-controller-manager",
	}); dup != nil {
		t.Fatalf("hpaBlocked must not emit duplicate extraKeys series: %v", dup)
	}
}

func TestAutoscalerPostureOptionalCRD403CarriesLedgerGauges(t *testing.T) {
	autoscalerPostureGitOpsConflictGauge.Reset()
	autoscalerPostureVPAUnschedGauge.Reset()
	t.Cleanup(func() {
		autoscalerPostureGitOpsConflictGauge.Reset()
		autoscalerPostureVPAUnschedGauge.Reset()
	})

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-small"},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("4"), corev1.ResourceMemory: resource.MustParse("8Gi")},
		},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			MinReplicas: ptr.To(int32(1)), MaxReplicas: 5,
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web"},
		},
	}
	argo := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"namespace": "argocd", "name": "web-app"},
		"spec": map[string]any{
			"destination": map[string]any{"namespace": "prod"},
			"syncPolicy":  map[string]any{"automated": map[string]any{"selfHeal": true}},
		},
		"status": map[string]any{
			"resources": []any{map[string]any{"group": "apps", "kind": "Deployment", "namespace": "prod", "name": "web"}},
		},
	}}
	vpa := autoscalerPostureTestVPA("prod", "web-vpa", "Off", "Deployment", "web", []string{"cpu"})
	_ = unstructured.SetNestedSlice(vpa.Object, []any{
		map[string]any{"containerName": "app", "target": map[string]any{"cpu": "16"}},
	}, "status", "recommendation", "containerRecommendations")

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
	dyn := testutil.NewFakeDyn(kinds, argo, vpa)
	denyCRD := false
	dyn.PrependReactor("list", "applications", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyCRD {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "argoproj.io", Resource: "applications"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	dyn.PrependReactor("list", "verticalpodautoscalers", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyCRD {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "autoscaling.k8s.io", Resource: "verticalpodautoscalers"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})

	cs := fake.NewSimpleClientset(node, dep, hpa)
	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)

	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected argocd gitops conflict + VPA unschedulable failure")
	}

	// Sweep 2: Optional CRDs return 403 -> passing non-nil Ledgers to ListOptionalCRD must carry both gauges!
	denyCRD = true
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("sweep 2 expected carried failures without Infra error, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_gitops_autoscaler_conflict", map[string]string{
		"namespace": "prod", "workload": "web", "kind": "Deployment", "gitops": "argocd", "autoscaler": "HPA/web-hpa",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 Application list must carry gitops_autoscaler_conflict gauge=1 via Ledger, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_vpa_unschedulable_recommendation", map[string]string{
		"namespace": "prod", "vpa": "web-vpa", "reason": vpaReasonCPUExceedsAlloc,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 VPA list must carry vpa_unschedulable_recommendation gauge=1 via Ledger, got %v", m)
	}
}

func TestAutoscalerQuotaPostureGuardM38EmptyControlledResources(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1", Labels: map[string]string{"node-role.kubernetes.io/worker": ""}},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("2"),
				corev1.ResourceMemory: resource.MustParse("4Gi"),
			},
		},
	}
	// controlledResources: [] explicitly opts out of container CPU/memory management.
	vpa := autoscalerPostureTestVPA("prod", "empty-res-vpa", "Auto", "Deployment", "web", []string{})
	_ = unstructured.SetNestedSlice(vpa.Object, []any{
		map[string]any{
			"containerName": "app",
			"target":        map[string]any{"cpu": "500m", "memory": "512Mi"},
		},
	}, "status", "recommendation", "containerRecommendations")

	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web"},
			Metrics: []autoscalingv2.MetricSpec{{
				Type:     autoscalingv2.ResourceMetricSourceType,
				Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceCPU},
			}},
		},
	}

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
	dyn := testutil.NewFakeDyn(kinds, vpa)
	cs := fake.NewSimpleClientset(node, hpa)
	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerQuotaPostureGuardCheck(p).(*autoscalerPostureCheck)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("M38 expected Pass=true when VPA has controlledResources:[], got %+v", res)
	}
}
