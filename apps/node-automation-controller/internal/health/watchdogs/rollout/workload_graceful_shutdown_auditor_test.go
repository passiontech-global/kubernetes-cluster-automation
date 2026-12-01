// workload_graceful_shutdown_auditor_test.go — unit and race tests for
// workload-graceful-shutdown-auditor (LoadBalancer/NodePort/Ingress/HTTPRoute/
// GRPCRoute exposure resolution, missing_prestop + opt-out, prestop_exceeds_grace
// parser across Exec/shell/SleepAction, FailedPreStopHook events, CRD-absent
// no-op, HeavyCadence carry-forward, and gauge cleanup).
package rollout

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func gracefulShutdownTestDeployment(ns, name string, labels map[string]string, preStop *corev1.LifecycleHandler, graceSec *int64) *appsv1.Deployment {
	var lc *corev1.Lifecycle
	if preStop != nil {
		lc = &corev1.Lifecycle{PreStop: preStop}
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-dep-" + name)},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					TerminationGracePeriodSeconds: graceSec,
					Containers: []corev1.Container{
						{Name: "app", Image: "app:v1", Lifecycle: lc},
					},
				},
			},
		},
	}
}

func TestGracefulShutdownHealthyAndInternalIgnored(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Exposed LB Deployment with safe 5s preStop (default 30s grace).
	lbSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-lb"},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeLoadBalancer,
			Selector: map[string]string{"app": "api"},
			Ports:    []corev1.ServicePort{{Port: 80}},
		},
	}
	apiDep := gracefulShutdownTestDeployment("prod", "api", map[string]string{"app": "api"},
		&corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}}, nil)

	// Internal ClusterIP Deployment without preStop -> must NOT be flagged.
	internalSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "internal"},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: map[string]string{"app": "internal"},
			Ports:    []corev1.ServicePort{{Port: 80}},
		},
	}
	internalDep := gracefulShutdownTestDeployment("prod", "internal", map[string]string{"app": "internal"}, nil, nil)

	cs := fake.NewSimpleClientset(lbSvc, apiDep, internalSvc, internalDep)
	// Nil dyn / CRD absent is handled cleanly.
	p := probetest.NewCheckProber(cs, nil, NewWorkloadGracefulShutdownAuditorCheck)
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass, got %+v", res)
	}
}

func TestGracefulShutdownExposureSourcesMissingAndExceedsGraceAndExempt(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1) NodePort -> Deployment missing preStop.
	npSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "frontend"},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeNodePort,
			Selector: map[string]string{"app": "frontend"},
		},
	}
	depFrontend := gracefulShutdownTestDeployment("web", "frontend", map[string]string{"app": "frontend"}, nil, nil)

	// 2) Ingress -> StatefulSet with preStop sleep 35 >= default 30s grace.
	ingSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "ing-svc"},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: map[string]string{"app": "store"},
		},
	}
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "store-ing"},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{
							Path: "/",
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{Name: "ing-svc"},
							},
						}},
					},
				},
			}},
		},
	}
	stsStore := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "store", UID: "uid-sts-store"},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(2)),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "store"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "store"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "store",
						Image: "store:v1",
						Lifecycle: &corev1.Lifecycle{
							PreStop: &corev1.LifecycleHandler{
								Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "sleep 35"}},
							},
						},
					}},
				},
			},
		},
	}

	// 3) HTTPRoute -> Deployment with SleepAction 15s >= grace 10s.
	httpSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: "http-svc"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "http-app"}},
	}
	depHTTP := gracefulShutdownTestDeployment("gw", "http-app", map[string]string{"app": "http-app"},
		&corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 15}}, ptr.To(int64(10)))
	httpRoute := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"namespace": "gw", "name": "http-route"},
		"spec": map[string]any{
			"rules": []any{
				map[string]any{
					"backendRefs": []any{
						map[string]any{"name": "http-svc", "port": int64(80)},
					},
				},
			},
		},
	}}

	// 4) GRPCRoute -> Deployment without preStop, opted out via exempt annotation.
	grpcSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: "grpc-svc"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "grpc-app"}},
	}
	depGRPC := gracefulShutdownTestDeployment("gw", "grpc-app", map[string]string{"app": "grpc-app"}, nil, nil)
	depGRPC.Annotations = map[string]string{gracefulShutdownExemptAnno: "true"}
	grpcRoute := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "GRPCRoute",
		"metadata":   map[string]any{"namespace": "gw", "name": "grpc-route"},
		"spec": map[string]any{
			"rules": []any{
				map[string]any{
					"backendRefs": []any{
						map[string]any{"name": "grpc-svc", "port": int64(9000)},
					},
				},
			},
		},
	}}

	cs := fake.NewSimpleClientset(npSvc, depFrontend, ingSvc, ing, stsStore, httpSvc, depHTTP, grpcSvc, depGRPC)
	dyn := probetest.OpDyn(httpRoute, grpcRoute)
	p := probetest.NewCheckProber(cs, dyn, NewWorkloadGracefulShutdownAuditorCheck)
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected hazards, got %+v", res)
	}

	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "web", "workload": "frontend", "reason": "missing_prestop",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected frontend missing_prestop=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "web", "workload": "store", "reason": "prestop_exceeds_grace",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected store prestop_exceeds_grace=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "gw", "workload": "http-app", "reason": "prestop_exceeds_grace",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected http-app prestop_exceeds_grace=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "gw", "workload": "grpc-app", "reason": "missing_prestop",
	}); m != nil {
		t.Fatalf("exempt grpc-app must NOT emit missing_prestop, got %v", m)
	}

	// Clean up by adding valid preStop and advancing past HeavyScanInterval (30m).
	depFrontend.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
		PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}},
	}
	stsStore.Spec.Template.Spec.Containers[0].Lifecycle.PreStop.Exec.Command = []string{"sleep", "5"}
	depHTTP.Spec.Template.Spec.Containers[0].Lifecycle.PreStop.Sleep.Seconds = 2
	_, _ = cs.AppsV1().Deployments("web").Update(ctx, depFrontend, metav1.UpdateOptions{})
	_, _ = cs.AppsV1().StatefulSets("web").Update(ctx, stsStore, metav1.UpdateOptions{})
	_, _ = cs.AppsV1().Deployments("gw").Update(ctx, depHTTP, metav1.UpdateOptions{})

	// Within 30m HeavyCadence: still returns cached failing Result without re-scanning.
	probetest.FreezeNow(p.Deps, now.Add(10*time.Minute))
	cached := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if cached.Pass {
		t.Fatalf("expected HeavyCadence cached failure at +10m, got Pass")
	}

	// Past 30m HeavyCadence: re-audits and clears gauges.
	probetest.FreezeNow(p.Deps, now.Add(31*time.Minute))
	recovered := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !recovered.Pass {
		t.Fatalf("expected Pass after recovery at +31m, got %+v", recovered)
	}
}

func TestGracefulShutdownFailedPreStopHookEventAndCRDAbsent(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	lbSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "checkout-lb"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Selector: map[string]string{"app": "checkout"}},
	}
	dep := gracefulShutdownTestDeployment("prod", "checkout", map[string]string{"app": "checkout"},
		&corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"/bin/sh", "-c", "sleep 5"}}}, nil)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "checkout-6f7b9c8d4-x9k2m",
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "checkout-6f7b9c8d4", Controller: ptr.To(true)},
			},
		},
	}
	recentEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "failed-prestop-1"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: pod.Name},
		Reason:         "FailedPreStopHook",
		Type:           corev1.EventTypeWarning,
		LastTimestamp:  metav1.NewTime(now.Add(-5 * time.Minute)),
	}
	staleEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "failed-prestop-old"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: pod.Name},
		Reason:         "FailedPreStopHook",
		Type:           corev1.EventTypeWarning,
		LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Hour)),
	}

	cs := fake.NewSimpleClientset(lbSvc, dep, pod, recentEv, staleEv)
	// Also simulate HTTPRoute/GRPCRoute CRD absent (404) cleanly via dynamic fake reactor.
	dyn := probetest.OpDyn()
	dyn.PrependReactor("list", "httproutes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "httproutes"}, "")
	})
	dyn.PrependReactor("list", "grpcroutes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "grpcroutes"}, "")
	})

	p := probetest.NewCheckProber(cs, dyn, NewWorkloadGracefulShutdownAuditorCheck)
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failed_prestop_hook failure, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "prod", "workload": "checkout", "reason": "failed_prestop_hook",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected failed_prestop_hook=1, got %v", m)
	}

	// Verify cleanup.
	_ = cs.CoreV1().Events("prod").Delete(ctx, recentEv.Name, metav1.DeleteOptions{})
	probetest.FreezeNow(p.Deps, now.Add(31*time.Minute))
	res2 := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res2.Pass {
		t.Fatalf("expected Pass after event aged out/deleted, got %+v", res2)
	}
}

func TestGracefulShutdownSameNameDeploymentAndStatefulSet(t *testing.T) {
	t.Cleanup(func() {
		gracefulShutdownHazardGauge.DeleteLabelValues("apps", "shared", gracefulShutdownReasonMissingPreStop)
	})
	now := time.Now()
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared-svc"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Selector: map[string]string{"app": "shared"}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "shared",
			UID:         "dep-uid",
			Annotations: map[string]string{gracefulShutdownExemptAnno: "true"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "shared"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "web", Image: "nginx"}},
				},
			},
		},
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared", UID: "sts-uid"},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(2)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "shared"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "web", Image: "nginx"}},
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(svc, dep, sts)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewWorkloadGracefulShutdownAuditorCheck)
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass {
		t.Fatalf("StatefulSet sharing Deployment name must NOT be dropped: %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_workload_graceful_shutdown_hazard", map[string]string{
		"namespace": "apps", "workload": "shared", "reason": gracefulShutdownReasonMissingPreStop,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected missing_prestop gauge=1 for shared StatefulSet, got %v", m)
	}
}
