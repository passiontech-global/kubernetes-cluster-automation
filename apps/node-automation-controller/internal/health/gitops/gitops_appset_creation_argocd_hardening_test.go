// gitops_appset_creation_argocd_hardening_test.go — unit tests for Wave 19 #12:
//  1. ArgoCD ApplicationSet runaway mass-creation detection (>=5 baseline, >=3x
//     AND >=+25 Apps without passiontech.dev/mass-create-expected="true").
//  2. Externally exposed argocd-server unauthenticated /api/webhook posture
//     check inspecting argocd-secret key names only (403-graceful).
//  3. argocd-server / argocd-application-controller panic & OOMKilled burst
//     (>=3 restarts in 15m) + workqueue saturation PromQL guard.
package gitops

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestGitOpsMassPruneGuardApplicationSetRunawayMassCreation(t *testing.T) {
	argoAppSetUnhealthyGauge.Reset()
	t.Cleanup(argoAppSetUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makeAppSet := func(name string, annos map[string]any) *unstructured.Unstructured {
		meta := map[string]any{"namespace": "argocd", "name": name, "uid": "as-" + name}
		if annos != nil {
			meta["annotations"] = annos
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "ApplicationSet",
			"metadata":   meta,
		}}
	}
	makeChildApp := func(asName string, idx int) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Application",
			"metadata": map[string]any{
				"namespace": "argocd",
				"name":      fmt.Sprintf("%s-app-%d", asName, idx),
				"labels":    map[string]any{"argocd.argoproj.io/application-set-name": asName},
			},
		}}
	}

	asRunaway := makeAppSet("tenants", nil)
	asExempt := makeAppSet("bulk-onboard", map[string]any{annoMassCreateExpected: "true"})

	objs := []runtime.Object{asRunaway, asExempt}
	// Baseline: 6 apps each (>=5).
	for i := range 6 {
		objs = append(objs, makeChildApp("tenants", i), makeChildApp("bulk-onboard", i))
	}

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		k8smeta.GVRFluxKustomization: "KustomizationList",
		k8smeta.GVRArgoCDApplication: "ApplicationList",
		argoApplicationSetGVR:        "ApplicationSetList",
		k8smeta.GVRFluxResourceSet:   "ResourceSetList",
	}, objs...)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	_, chk := newGitOpsMassPruneGuardCheckForTest(p)

	// Sweep 1: warm baseline at 6 apps each -> PASS.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 expected PASS, got %+v", res)
	}

	// Surge both ApplicationSets from 6 -> 35 (>=3x AND >=+25).
	for i := 6; i < 35; i++ {
		_, _ = dyn.Resource(k8smeta.GVRArgoCDApplication).Namespace("argocd").Create(t.Context(), makeChildApp("tenants", i), metav1.CreateOptions{})
		_, _ = dyn.Resource(k8smeta.GVRArgoCDApplication).Namespace("argocd").Create(t.Context(), makeChildApp("bulk-onboard", i), metav1.CreateOptions{})
	}

	probetest.FreezeNow(p, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("sweep 2 expected FAIL on runaway mass creation, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "tenants", "reason": appSetReasonRunawayMassCreate,
	}); !ok || v != 1 {
		t.Fatalf("expected runaway_mass_creation=1 for tenants, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "bulk-onboard", "reason": appSetReasonRunawayMassCreate,
	}); ok {
		t.Fatal("annotated mass-create-expected ApplicationSet must be exempt")
	}
}

func TestArgoCDWebhookPostureAndControlPlanePanicWorkqueue(t *testing.T) {
	argoCDWebhookUnauthenticatedGauge.Reset()
	argoCDControlPlaneDegradedGauge.Reset()
	t.Cleanup(func() {
		argoCDWebhookUnauthenticatedGauge.Reset()
		argoCDControlPlaneDegradedGauge.Reset()
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Externally exposed argocd-server (via Ingress) with NO webhook.*.secret key -> flag.
	svcUnauth := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "argocd-server"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP},
	}
	ingExpose := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "argocd-ing"},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{
							Path: "/",
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{Name: "argocd-server"},
							},
						}},
					},
				},
			}},
		},
	}
	secUnauth := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "argocd-secret"},
		Data:       map[string][]byte{"admin.password": []byte("hash")},
	}

	// 2. Externally exposed argocd-server (LoadBalancer) WITH webhook.github.secret -> clean.
	svcAuth := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd-ok", Name: "argocd-server"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}
	secAuth := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd-ok", Name: "argocd-secret"},
		Data:       map[string][]byte{"webhook.github.secret": []byte("never-logged")},
	}

	// 3. Externally exposed argocd-server where Secret Get returns 403 -> graceful skip.
	svc403 := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "argocd-403", Name: "argocd-server"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}

	// 4. argocd-server panic crash loop (>=3 restarts in 15m) & controller OOMKilled loop.
	podPanic := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "argocd",
			Name:              "argocd-server-abc",
			UID:               "pod-panic",
			CreationTimestamp: metav1.NewTime(base.Add(-10 * time.Minute)),
			Labels:            map[string]string{"app.kubernetes.io/name": "argocd-server"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "argocd-server",
				RestartCount: 4,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "Error",
						ExitCode:   2,
						Message:    "panic: runtime error: nil pointer dereference",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
					},
				},
			}},
		},
	}
	podOOM := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "argocd",
			Name:              "argocd-application-controller-0",
			UID:               "pod-oom",
			CreationTimestamp: metav1.NewTime(base.Add(-12 * time.Minute)),
			Labels:            map[string]string{"app.kubernetes.io/name": "argocd-application-controller"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "application-controller",
				RestartCount: 3,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						ExitCode:   137,
						FinishedAt: metav1.NewTime(base.Add(-1 * time.Minute)),
					},
				},
			}},
		},
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "workqueue_depth") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "argocd", "name": "app_reconciliation_queue"},
				Value:  250,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(svcUnauth, ingExpose, secUnauth, svcAuth, secAuth, svc403, podPanic, podOOM)
	cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetNamespace() == "argocd-403" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "argocd-secret", errors.New("denied"))
		}
		return false, nil, nil
	})

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		k8smeta.GVRArgoCDApplication: "ApplicationList",
	})

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	_, chk := newArgoCDAppStuckCheckForTest(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on unauthenticated webhook & control-plane degradation, got %+v", res)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_argocd_webhook_unauthenticated", map[string]string{
		"namespace": "argocd", "service": "argocd-server",
	}); !ok || v != 1 {
		t.Fatalf("expected argocd_webhook_unauthenticated=1 for argocd/argocd-server, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_argocd_webhook_unauthenticated", map[string]string{
		"namespace": "argocd-ok", "service": "argocd-server",
	}); ok {
		t.Fatal("argocd-ok with webhook.github.secret must not alert")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_argocd_webhook_unauthenticated", map[string]string{
		"namespace": "argocd-403", "service": "argocd-server",
	}); ok {
		t.Fatal("403 forbidden Secret Get must gracefully skip")
	}

	for _, want := range []struct{ target, reason string }{
		{"argocd-server-abc", argocdReasonPanicCrashLoop},
		{"argocd-application-controller-0", argocdReasonOOMKilledLoop},
		{"app_reconciliation_queue", argocdReasonWorkqueueSaturated},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_argocd_controlplane_degraded", map[string]string{
			"namespace": "argocd", "target": want.target, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected argocd_controlplane_degraded=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}
}
