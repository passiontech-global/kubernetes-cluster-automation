package services

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestLBLocalDrainRaceAudit(t *testing.T) {
	lbLocalDrainRaceRiskGauge.Reset()
	t.Cleanup(lbLocalDrainRaceRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	svcGood := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-good", UID: "svc-good"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Selector:              map[string]string{"app": "api-good"},
		},
	}
	podGood := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-good-0", Labels: map[string]string{"app": "api-good"}},
		Spec: corev1.PodSpec{
			TerminationGracePeriodSeconds: ptr.To(int64(35)),
			Containers: []corev1.Container{{
				Name: "api",
				Lifecycle: &corev1.Lifecycle{
					PreStop: &corev1.LifecycleHandler{
						Exec: &corev1.ExecAction{Command: []string{"/bin/sh", "-c", "sleep 20"}},
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	svcGoodSleepAction := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-sleep", UID: "svc-sleep"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Selector:              map[string]string{"app": "api-sleep"},
		},
	}
	podGoodSleepAction := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-sleep-0", Labels: map[string]string{"app": "api-sleep"}},
		Spec: corev1.PodSpec{
			TerminationGracePeriodSeconds: ptr.To(int64(30)),
			Containers: []corev1.Container{{
				Name: "api",
				Lifecycle: &corev1.Lifecycle{
					PreStop: &corev1.LifecycleHandler{
						Sleep: &corev1.SleepAction{Seconds: 15},
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	svcMissingPreStop := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-no-prestop", UID: "svc-nopre"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Selector:              map[string]string{"app": "api-no-prestop"},
		},
	}
	podMissingPreStop := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-no-prestop-0", Labels: map[string]string{"app": "api-no-prestop"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "api"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	svcShortGrace := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-short-grace", UID: "svc-short"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Selector:              map[string]string{"app": "api-short-grace"},
		},
	}
	podShortGrace := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-short-grace-0", Labels: map[string]string{"app": "api-short-grace"}},
		Spec: corev1.PodSpec{
			TerminationGracePeriodSeconds: ptr.To(int64(25)), // 25 < 15 + 15
			Containers: []corev1.Container{{
				Name: "api",
				Lifecycle: &corev1.Lifecycle{
					PreStop: &corev1.LifecycleHandler{
						Exec: &corev1.ExecAction{Command: []string{"sleep", "15"}},
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	svcClusterPolicy := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-cluster", UID: "svc-cluster"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyCluster,
			Selector:              map[string]string{"app": "api-no-prestop"},
		},
	}

	cs := fake.NewSimpleClientset(
		svcGood, podGood,
		svcGoodSleepAction, podGoodSleepAction,
		svcMissingPreStop, podMissingPreStop,
		svcShortGrace, podShortGrace,
		svcClusterPolicy,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewLBLocalDrainRaceAudit(d)

	if tier := probefw.ResolveShedTier(CheckNameLBLocalDrainRaceAudit, chk); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without InfraErr, got %+v", res)
	}
	for _, svcName := range []string{"api-no-prestop", "api-short-grace"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_local_drain_race_risk", map[string]string{
			"namespace": "prod", "service": svcName,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %s, got (%v, %v)", svcName, v, ok)
		}
	}
	for _, svcName := range []string{"api-good", "api-sleep", "api-cluster"} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_local_drain_race_risk", map[string]string{
			"namespace": "prod", "service": svcName,
		}); ok {
			t.Fatalf("healthy/non-Local service %s must not emit risk gauge", svcName)
		}
	}
	evs, err := cs.EventsV1().Events("prod").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 ExternalTrafficLocalDrainRaceRisk events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != lbLocalEventReason {
			t.Fatalf("unexpected event reason %q, want %q", ev.Reason, lbLocalEventReason)
		}
	}
}

func TestLBLocalDrainRaceAuditEnvOverrideAnd403(t *testing.T) {
	lbLocalDrainRaceRiskGauge.Reset()
	t.Cleanup(lbLocalDrainRaceRiskGauge.Reset)

	t.Setenv(EnvLBLocalMinPreStopSeconds, "25")
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api", UID: "svc-1"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			Selector:              map[string]string{"app": "api"},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-0", Labels: map[string]string{"app": "api"}},
		Spec: corev1.PodSpec{
			TerminationGracePeriodSeconds: ptr.To(int64(45)),
			Containers: []corev1.Container{{
				Name: "api",
				Lifecycle: &corev1.Lifecycle{
					PreStop: &corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 20}},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(svc, pod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewLBLocalDrainRaceAudit(d)

	if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
		t.Fatalf("expected FAIL when preStop=20s < configured min=25s")
	}

	// Native sidecar proxy in Spec.InitContainers (RestartPolicy=Always) without preStop must also fail.
	podNativeSidecar := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-sidecar-0", Labels: map[string]string{"app": "api"}},
		Spec: corev1.PodSpec{
			TerminationGracePeriodSeconds: ptr.To(int64(45)),
			InitContainers: []corev1.Container{{
				Name:          "nginx-sidecar",
				RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways),
			}},
			Containers: []corev1.Container{{
				Name: "api",
				Lifecycle: &corev1.Lifecycle{
					PreStop: &corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 25}},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	csSidecar := fake.NewSimpleClientset(svc, podNativeSidecar)
	dSidecar := probetest.NewDeps(csSidecar, probetest.OpDyn())
	chkSidecar := NewLBLocalDrainRaceAudit(dSidecar)
	if res := probetest.Drive(t, t.Context(), dSidecar, chkSidecar); res.Pass {
		t.Fatal("expected FAIL when native sidecar InitContainer lacks preStop sleep")
	}

	cs403 := fake.NewSimpleClientset()
	cs403.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "services"}, "", nil)
	})
	d403 := probetest.NewDeps(cs403, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), d403, NewLBLocalDrainRaceAudit(d403)); !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass without InfraErr on 403 services list, got %+v", res)
	}
}
