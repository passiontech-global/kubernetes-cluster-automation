package gitops

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func customMetricHPA(ns, name string, stabSec *int32, condReason string) *autoscalingv2.HorizontalPodAutoscaler {
	hpa := &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-hpa-" + name),
		},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       name + "-deploy",
			},
			MinReplicas: ptr.To(int32(2)),
			MaxReplicas: 10,
			Metrics: []autoscalingv2.MetricSpec{{
				Type: autoscalingv2.PodsMetricSourceType,
				Pods: &autoscalingv2.PodsMetricSource{
					Metric: autoscalingv2.MetricIdentifier{Name: "http_requests_per_second"},
				},
			}},
		},
	}
	if stabSec != nil {
		hpa.Spec.Behavior = &autoscalingv2.HorizontalPodAutoscalerBehavior{
			ScaleDown: &autoscalingv2.HPAScalingRules{
				StabilizationWindowSeconds: stabSec,
			},
		}
	}
	if condReason != "" {
		hpa.Status.Conditions = []autoscalingv2.HorizontalPodAutoscalerCondition{{
			Type:   autoscalingv2.ScalingActive,
			Status: corev1.ConditionFalse,
			Reason: condReason,
		}}
	}
	return hpa
}

func promAdapterPod(ns, name string, ready bool, age time.Duration, now time.Time) *corev1.Pod {
	ctrl := true
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
			Labels:            map[string]string{"app.kubernetes.io/name": "prometheus-adapter"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "prometheus-adapter-rs",
				UID:        "owner-prom-adapter",
				Controller: &ctrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
		},
	}
}

func hpaCountEvictions(cs *fake.Clientset) []string {
	var out []string
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
			ev := a.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			out = append(out, ev.Namespace+"/"+ev.Name)
		}
	}
	return out
}

func TestHPACustomMetricStabilizationAuditAndPromAdapterBounce(t *testing.T) {
	hpaCustomMetricPostureGauge.Reset()
	t.Cleanup(hpaCustomMetricPostureGauge.Reset)
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	t.Run("audits custom-metric HPA without scaleDown stabilizationWindowSeconds >= 180", func(t *testing.T) {
		hpaCustomMetricPostureGauge.Reset()
		badHPA := customMetricHPA("apps", "api-low-stab", ptr.To(int32(60)), "")
		unsetHPA := customMetricHPA("apps", "api-unset-stab", nil, "")
		okHPA := customMetricHPA("apps", "api-good-stab", ptr.To(int32(300)), "")
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-deploy"},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
		}

		cs := fake.NewSimpleClientset(badHPA, unsetHPA, okHPA, dep)
		chk := NewHPAScalingGuardCheck(probetest.NewDeps(cs, probetest.OpDyn()))
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res.Pass {
			t.Fatalf("expected FAIL for custom-metric HPAs without stabilization >=180s, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_hpa_custom_metric_posture", map[string]string{
			"namespace": "apps", "name": "api-low-stab", "reason": hpaCustomPostureLowStabKey,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected custom metric posture gauge for api-low-stab, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_hpa_custom_metric_posture", map[string]string{
			"namespace": "apps", "name": "api-unset-stab", "reason": hpaCustomPostureLowStabKey,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected custom metric posture gauge for api-unset-stab, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_hpa_custom_metric_posture", map[string]string{
			"namespace": "apps", "name": "api-good-stab", "reason": hpaCustomPostureLowStabKey,
		}); m != nil {
			t.Fatalf("healthy >=180s stabilization HPA must not emit posture gauge: %v", m)
		}
	})

	t.Run("bounces 1 prometheus-adapter pod on FailedGetPodsMetric when ReadySiblings>=1, blocked when 0 siblings", func(t *testing.T) {
		hpaCustomMetricPostureGauge.Reset()
		blindHPA := customMetricHPA("apps", "api-blind", ptr.To(int32(180)), "FailedGetPodsMetric")
		paUnready := promAdapterPod("monitoring", "prometheus-adapter-0", false, 2*time.Hour, now)
		paReady := promAdapterPod("monitoring", "prometheus-adapter-1", true, time.Hour, now)

		cs := fake.NewSimpleClientset(blindHPA, paUnready, paReady)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		inner, chk := newHPAScalingGuardCheckForTest(d)
		if !inner.promAdapterBounceEnabled {
			t.Fatal("promAdapterBounceEnabled must default to true")
		}
		probetest.FreezeNow(d, now)

		_ = probetest.Drive(t, t.Context(), d, chk)
		if evs := hpaCountEvictions(cs); len(evs) != 1 || evs[0] != "monitoring/prometheus-adapter-0" {
			t.Fatalf("expected bounce of wedged prometheus-adapter-0, got %v", evs)
		}

		// 0 Ready siblings -> blocked!
		hpaCustomMetricPostureGauge.Reset()
		blindExt := customMetricHPA("apps", "api-ext-blind", ptr.To(int32(180)), "FailedGetExternalMetric")
		soleUnready := promAdapterPod("monitoring", "prometheus-adapter-0", false, 2*time.Hour, now)
		csSole := fake.NewSimpleClientset(blindExt, soleUnready)
		chkSole := NewHPAScalingGuardCheck(probetest.NewDeps(csSole, probetest.OpDyn()))
		probetest.FreezeNow(chkSole.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkSole.(*probefw.ManagedCheck).Deps(), chkSole)
		if evs := hpaCountEvictions(csSole); len(evs) != 0 {
			t.Fatalf("0 Ready siblings must block prometheus-adapter bounce, got %v", evs)
		}
	})

	t.Run("all-Ready adapters require sustained >=5m blindness or >=2 blind HPAs before bounce", func(t *testing.T) {
		hpaCustomMetricPostureGauge.Reset()
		singleFresh := customMetricHPA("apps", "api-fresh", ptr.To(int32(180)), "FailedGetPodsMetric")
		singleFresh.Status.Conditions[0].LastTransitionTime = metav1.NewTime(now.Add(-time.Minute))
		pa0 := promAdapterPod("monitoring", "prometheus-adapter-0", true, 2*time.Hour, now)
		pa1 := promAdapterPod("monitoring", "prometheus-adapter-1", true, time.Hour, now)

		cs := fake.NewSimpleClientset(singleFresh, pa0, pa1)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		d.Policy = pol
		chk := NewHPAScalingGuardCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		// Sweep 1 (<5m, single blind HPA, all adapters Ready): no bounce!
		_ = probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if evs := hpaCountEvictions(cs); len(evs) != 0 {
			t.Fatalf("single fresh blind HPA with all-Ready adapters must not bounce immediately, got %v", evs)
		}

		// Sweep 2 at +5m (>=5m sustained blindness): bounces oldest Ready adapter with ReadySiblings>=1!
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if evs := hpaCountEvictions(cs); len(evs) != 1 || evs[0] != "monitoring/prometheus-adapter-0" {
			t.Fatalf("sustained >=5m blindness with ReadySiblings>=1 must bounce adapter, got %v", evs)
		}
	})
}
