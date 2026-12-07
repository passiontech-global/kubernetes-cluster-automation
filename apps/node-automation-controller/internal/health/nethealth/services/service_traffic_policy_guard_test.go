// service_traffic_policy_guard_test.go — coverage for service-traffic-policy-guard (#71):
// externalTrafficPolicy=Local single_node_concentration and all_ready_on_unschedulable (>=10m),
// stuck Terminating EndpointSlice entries (missing/UID-mismatch/grace+60s), passive-only
// missing_prestop (LoadBalancer/HTTPRoute/Ingress, never fails check), 403/404 graceful skip,
// lazy Pod loading, and GaugeLedger stale label cleanup.
package services

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	networkingv1client "k8s.io/client-go/kubernetes/typed/networking/v1"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func trafficPolicyDegradedSeries(t *testing.T, ns, svc, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_service_traffic_policy_degraded",
		map[string]string{"namespace": ns, "service": svc, "reason": reason})
}

func endpointSliceTerminatingStuckSeries(t *testing.T, ns, svc string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_endpointslice_terminating_stuck",
		map[string]string{"namespace": ns, "service": svc})
}

func workloadMissingPreStopSeries(t *testing.T, ns, dep string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_workload_missing_prestop",
		map[string]string{"namespace": ns, "deployment": dep})
}

func makeLocalService(ns, name string, svcType corev1.ServiceType, policy corev1.ServiceExternalTrafficPolicy) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.ServiceSpec{
			Type:                  svcType,
			ExternalTrafficPolicy: policy,
			Selector:              map[string]string{"app": name},
			Ports:                 []corev1.ServicePort{{Port: 80}},
		},
	}
}

func makeNode(name string, unschedulable bool) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.NodeSpec{Unschedulable: unschedulable},
	}
}

func makeEndpointSlice(ns, name, svcName string, eps ...discoveryv1.Endpoint) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			Labels:    map[string]string{discoveryv1.LabelServiceName: svcName},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   eps,
	}
}

func TestServiceTrafficPolicyLocalConcentrationAndUnschedulable(t *testing.T) {
	now := time.Now()
	svcConc := makeLocalService("prod", "api-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
	svcDraining := makeLocalService("prod", "web-np", corev1.ServiceTypeNodePort, corev1.ServiceExternalTrafficPolicyLocal)
	svcCluster := makeLocalService("prod", "cluster-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)

	n1 := makeNode("w-1", false)
	n2 := makeNode("w-2", true)

	esConc := makeEndpointSlice("prod", "api-lb-1", "api-lb",
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.2"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		// Terminating endpoint on w-2 must not count as healthy spread.
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.3"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true), Terminating: ptr.To(true)}},
	)
	esDraining := makeEndpointSlice("prod", "web-np-1", "web-np",
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.4"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
	)
	esCluster := makeEndpointSlice("prod", "cluster-lb-1", "cluster-lb",
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.5"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		discoveryv1.Endpoint{Addresses: []string{"10.1.0.6"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
	)

	// Note: esConc has a Terminating endpoint without TargetRef.Kind=="Pod", so Pods is not touched either.
	cs := fake.NewSimpleClientset(svcConc, svcDraining, svcCluster, n1, n2, esConc, esDraining, esCluster)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("t=0s must arm inside 10m window, got %+v", res)
	}

	probetest.FreezeNow(p, now.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatal("t=11m expected failure for single_node_concentration and all_ready_on_unschedulable")
	}
	if v, ok := trafficPolicyDegradedSeries(t, "prod", "api-lb", "single_node_concentration"); !ok || v != 1 {
		t.Fatalf("missing single_node_concentration series: v=%v ok=%v", v, ok)
	}
	if v, ok := trafficPolicyDegradedSeries(t, "prod", "web-np", "all_ready_on_unschedulable"); !ok || v != 1 {
		t.Fatalf("missing all_ready_on_unschedulable series: v=%v ok=%v", v, ok)
	}
	if _, ok := trafficPolicyDegradedSeries(t, "prod", "cluster-lb", "single_node_concentration"); ok {
		t.Fatal("ExternalTrafficPolicy=Cluster must not be flagged")
	}

	// Spread api-lb to w-2 (schedulable) and un-drain w-2 -> both must recover and delete series.
	n2.Spec.Unschedulable = false
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), n2, metav1.UpdateOptions{})
	esConc.Endpoints[1].NodeName = ptr.To("w-2")
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Update(t.Context(), esConc, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(15*time.Minute))
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("recovered sweep must pass: %+v", res)
	}
	if _, ok := trafficPolicyDegradedSeries(t, "prod", "api-lb", "single_node_concentration"); ok {
		t.Fatal("stale single_node_concentration series not deleted")
	}
	if _, ok := trafficPolicyDegradedSeries(t, "prod", "web-np", "all_ready_on_unschedulable"); ok {
		t.Fatal("stale all_ready_on_unschedulable series not deleted")
	}
}

func TestServiceTrafficPolicyStuckTerminatingEndpoints(t *testing.T) {
	now := time.Now()
	svcMissing := makeLocalService("apps", "svc-missing", corev1.ServiceTypeClusterIP, "")
	svcUID := makeLocalService("apps", "svc-uid", corev1.ServiceTypeClusterIP, "")
	svcLongGrace := makeLocalService("apps", "svc-grace", corev1.ServiceTypeClusterIP, "")
	svcStuck := makeLocalService("apps", "svc-stuck", corev1.ServiceTypeClusterIP, "")

	podUIDMismatch := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-uid", UID: types.UID("new-uid")},
	}
	podGraceOK := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-grace", UID: types.UID("uid-grace"),
			DeletionTimestamp: &metav1.Time{Time: now.Add(-6 * time.Minute)},
		},
		Spec: corev1.PodSpec{TerminationGracePeriodSeconds: ptr.To(int64(600))}, // 600+60 = 660s > 360s
	}
	podStuck := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-stuck", UID: types.UID("uid-stuck"),
			DeletionTimestamp: &metav1.Time{Time: now.Add(-6 * time.Minute)},
		},
		Spec: corev1.PodSpec{TerminationGracePeriodSeconds: ptr.To(int64(30))}, // max(90s, 5m) = 5m < 6m
	}

	es1 := makeEndpointSlice("apps", "es-missing", "svc-missing", discoveryv1.Endpoint{
		Addresses:  []string{"10.2.0.1"},
		Conditions: discoveryv1.EndpointConditions{Terminating: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "gone-pod", UID: "gone"},
	})
	es2 := makeEndpointSlice("apps", "es-uid", "svc-uid", discoveryv1.Endpoint{
		Addresses:  []string{"10.2.0.2"},
		Conditions: discoveryv1.EndpointConditions{Terminating: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "pod-uid", UID: "old-uid"},
	})
	es3 := makeEndpointSlice("apps", "es-grace", "svc-grace", discoveryv1.Endpoint{
		Addresses:  []string{"10.2.0.3"},
		Conditions: discoveryv1.EndpointConditions{Terminating: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "pod-grace", UID: "uid-grace"},
	})
	es4 := makeEndpointSlice("apps", "es-stuck", "svc-stuck", discoveryv1.Endpoint{
		Addresses:  []string{"10.2.0.4"},
		Conditions: discoveryv1.EndpointConditions{Terminating: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "pod-stuck", UID: "uid-stuck"},
	})

	cs := fake.NewSimpleClientset(svcMissing, svcUID, svcLongGrace, svcStuck, podUIDMismatch, podGraceOK, podStuck, es1, es2, es3, es4)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatal("expected failure for stuck terminating endpoints")
	}
	for _, svcName := range []string{"svc-uid", "svc-stuck"} {
		if v, ok := endpointSliceTerminatingStuckSeries(t, "apps", svcName); !ok || v != 1 {
			t.Fatalf("missing stuck terminating series for %s: v=%v ok=%v", svcName, v, ok)
		}
	}
	// pod == nil must gate behind 2m FirstSeenLedger before flagging.
	if _, ok := endpointSliceTerminatingStuckSeries(t, "apps", "svc-missing"); ok {
		t.Fatal("svc-missing (pod == nil) must arm inside 2m window before flagging")
	}
	if _, ok := endpointSliceTerminatingStuckSeries(t, "apps", "svc-grace"); ok {
		t.Fatal("pod still within terminationGracePeriodSeconds+60s must not be flagged")
	}

	probetest.FreezeNow(p, now.Add(stuckTerminatingMissingMinAge+time.Second))
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res2.Pass {
		t.Fatal("expected failure after 2m missing-pod window")
	}
	if v, ok := endpointSliceTerminatingStuckSeries(t, "apps", "svc-missing"); !ok || v != 1 {
		t.Fatalf("missing stuck terminating series for svc-missing after 2m: v=%v ok=%v", v, ok)
	}

	// Clean up stuck slices -> series must be deleted.
	_ = cs.DiscoveryV1().EndpointSlices("apps").Delete(t.Context(), "es-missing", metav1.DeleteOptions{})
	_ = cs.DiscoveryV1().EndpointSlices("apps").Delete(t.Context(), "es-uid", metav1.DeleteOptions{})
	_ = cs.DiscoveryV1().EndpointSlices("apps").Delete(t.Context(), "es-stuck", metav1.DeleteOptions{})
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("cleaned sweep must pass: %+v", res)
	}
	for _, svcName := range []string{"svc-missing", "svc-uid", "svc-stuck"} {
		if _, ok := endpointSliceTerminatingStuckSeries(t, "apps", svcName); ok {
			t.Fatalf("stale stuck terminating series not deleted for %s", svcName)
		}
	}
}

func TestServiceTrafficPolicyPassivePreStopAnd403GracefulSkip(t *testing.T) {
	now := time.Now()
	svcLB := makeLocalService("web", "svc-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)
	svcRoute := makeLocalService("web", "svc-route", corev1.ServiceTypeClusterIP, "")
	svcIng := makeLocalService("web", "svc-ing", corev1.ServiceTypeClusterIP, "")

	makeDep := func(name string, replicas int32, withPreStop bool) *appsv1.Deployment {
		var lc *corev1.Lifecycle
		if withPreStop {
			lc = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}}}
		}
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(replicas),
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "app", Image: "nginx", Lifecycle: lc}},
					},
				},
			},
		}
	}

	depLB := makeDep("svc-lb", 2, false)
	depRoute := makeDep("svc-route", 3, false)
	depIng := makeDep("svc-ing", 2, false)
	depSingle := makeDep("svc-single", 1, false)
	svcSingle := makeLocalService("web", "svc-single", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)
	depWithHook := makeDep("svc-hook", 2, true)
	svcHook := makeLocalService("web", "svc-hook", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)

	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "web-ing"},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{Name: "svc-ing"},
							},
						}},
					},
				},
			}},
		},
	}

	route := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"namespace": "web", "name": "web-route"},
		"spec": map[string]any{
			"rules": []any{
				map[string]any{
					"backendRefs": []any{
						map[string]any{"name": "svc-route", "port": int64(80)},
					},
				},
			},
		},
	}}

	cs := fake.NewSimpleClientset(svcLB, svcRoute, svcIng, svcSingle, svcHook, depLB, depRoute, depIng, depSingle, depWithHook, ing)
	// Empty-cluster / no-terminating-slice path must never list pods.
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pods must not be listed when no endpoint lacks NodeName or is Terminating")
	})
	dyn := probetest.OpDyn(route)
	p := probetest.NewDeps(cs, dyn)
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("missing_prestop is PASSIVE-ONLY and must pass with nil Infra, got %+v", res)
	}
	for _, depName := range []string{"svc-lb", "svc-route", "svc-ing"} {
		if v, ok := workloadMissingPreStopSeries(t, "web", depName); !ok || v != 1 {
			t.Fatalf("missing prestop series for %s: v=%v ok=%v", depName, v, ok)
		}
	}
	for _, depName := range []string{"svc-single", "svc-hook"} {
		if _, ok := workloadMissingPreStopSeries(t, "web", depName); ok {
			t.Fatalf("%s must not emit missing_prestop series", depName)
		}
	}

	// Next sweep: 403 Forbidden on Ingress and HTTPRoute must carry held tuples without failing!
	cs.PrependReactor("list", "ingresses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingresses"}, "", errors.New("forbidden"))
	})
	dyn403 := probetest.OpDyn()
	dyn403.PrependReactor("list", "httproutes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "httproutes"}, "", errors.New("forbidden"))
	})
	chk.Dyn = dyn403
	res403 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res403.Pass || res403.Infra != nil {
		t.Fatalf("403 on Ingress/HTTPRoute must pass with nil Infra, got %+v", res403)
	}
	if _, ok := workloadMissingPreStopSeries(t, "web", "svc-ing"); !ok {
		t.Fatal("403 on Ingress must carry held prestop series")
	}

	// Clean up gauges for subsequent tests.
	workloadMissingPreStopGauge.DeleteLabelValues("web", "svc-lb")
	workloadMissingPreStopGauge.DeleteLabelValues("web", "svc-route")
	workloadMissingPreStopGauge.DeleteLabelValues("web", "svc-ing")
}

func TestServiceTrafficPolicyPreStopPrunesRecoveredScaledDeletedUnder403(t *testing.T) {
	now := time.Now()
	svcLBPreStop := makeLocalService("web", "lb-prestop", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)
	svcLBScale := makeLocalService("web", "lb-scale", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)
	svcLBDel := makeLocalService("web", "lb-del", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyCluster)

	makeDep := func(name string, replicas int32) *appsv1.Deployment {
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(replicas),
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "app", Image: "nginx"}},
					},
				},
			},
		}
	}

	depPreStop := makeDep("lb-prestop", 2)
	depScale := makeDep("lb-scale", 2)
	depDel := makeDep("lb-del", 2)

	cs := fake.NewSimpleClientset(svcLBPreStop, svcLBScale, svcLBDel, depPreStop, depScale, depDel)
	dyn403 := probetest.OpDyn()
	dyn403.PrependReactor("list", "httproutes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "httproutes"}, "", errors.New("forbidden"))
	})
	p := probetest.NewDeps(cs, dyn403)
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 1 must pass with nil Infra, got %+v", res)
	}
	for _, depName := range []string{"lb-prestop", "lb-scale", "lb-del"} {
		if v, ok := workloadMissingPreStopSeries(t, "web", depName); !ok || v != 1 {
			t.Fatalf("sweep 1 missing prestop series for %s: v=%v ok=%v", depName, v, ok)
		}
	}

	// Sweep 2 (while HTTPRoute still returns 403):
	// - lb-prestop adds preStop
	// - lb-scale scales down to 1 replica
	// - lb-del is deleted
	uPreStop, _ := cs.AppsV1().Deployments("web").Get(t.Context(), "lb-prestop", metav1.GetOptions{})
	uPreStop.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
		PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}},
	}
	_, _ = cs.AppsV1().Deployments("web").Update(t.Context(), uPreStop, metav1.UpdateOptions{})

	uScale, _ := cs.AppsV1().Deployments("web").Get(t.Context(), "lb-scale", metav1.GetOptions{})
	uScale.Spec.Replicas = ptr.To(int32(1))
	_, _ = cs.AppsV1().Deployments("web").Update(t.Context(), uScale, metav1.UpdateOptions{})

	_ = cs.AppsV1().Deployments("web").Delete(t.Context(), "lb-del", metav1.DeleteOptions{})

	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 2 must pass with nil Infra, got %+v", res)
	}
	for _, depName := range []string{"lb-prestop", "lb-scale", "lb-del"} {
		if _, ok := workloadMissingPreStopSeries(t, "web", depName); ok {
			t.Fatalf("%s series must be pruned even while HTTPRoute returns 403", depName)
		}
	}
	if cnt := ptestutil.CollectAndCount(workloadMissingPreStopGauge); cnt != 0 {
		t.Fatalf("expected 0 workloadMissingPreStopGauge series after recovery, got %d", cnt)
	}
}

func TestServiceTrafficPolicyIngressCRDAbsentDoesNotPinPreStop(t *testing.T) {
	now := time.Now()
	svcIng := makeLocalService("web", "svc-ing-absent", corev1.ServiceTypeClusterIP, "")
	depIng := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "dep-ing-absent"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "svc-ing-absent"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx"}},
				},
			},
		},
	}
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "ing-absent"},
		Spec: networkingv1.IngressSpec{
			DefaultBackend: &networkingv1.IngressBackend{
				Service: &networkingv1.IngressServiceBackend{Name: "svc-ing-absent"},
			},
		},
	}

	cs := fake.NewSimpleClientset(svcIng, depIng, ing)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 1 must pass with nil Infra, got %+v", res)
	}
	if v, ok := workloadMissingPreStopSeries(t, "web", "dep-ing-absent"); !ok || v != 1 {
		t.Fatalf("expected missing_prestop=1 on sweep 1, got v=%v ok=%v", v, ok)
	}

	// Ingress list returns 404 (IsCRDAbsent): must NOT pin dep-ing-absent.
	cs.PrependReactor("list", "ingresses", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingresses"}, "")
	})
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 2 must pass with nil Infra, got %+v", res)
	}
	if _, ok := workloadMissingPreStopSeries(t, "web", "dep-ing-absent"); ok {
		t.Fatal("Ingress IsCRDAbsent must not pin previously flagged missing_prestop series")
	}
	if cnt := ptestutil.CollectAndCount(workloadMissingPreStopGauge); cnt != 0 {
		t.Fatalf("expected 0 workloadMissingPreStopGauge series when Ingress CRD absent, got %d", cnt)
	}
}

func TestServiceTrafficPolicyDualStackSingleReplicaNoFalsePositive(t *testing.T) {
	now := time.Now()
	svc := makeLocalService("prod", "dual-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
	n1 := makeNode("w-1", false)
	n2 := makeNode("w-2", false)

	epDual0V4 := discoveryv1.Endpoint{
		Addresses:  []string{"10.1.0.10"},
		NodeName:   ptr.To("w-1"),
		Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "dual-0", UID: "uid-dual-0"},
	}
	epDual0V6 := discoveryv1.Endpoint{
		Addresses:  []string{"fd00::10"},
		NodeName:   ptr.To("w-1"),
		Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "dual-0", UID: "uid-dual-0"},
	}

	esV4 := makeEndpointSlice("prod", "dual-lb-v4", "dual-lb", epDual0V4)
	esV4.AddressType = discoveryv1.AddressTypeIPv4
	esV6 := makeEndpointSlice("prod", "dual-lb-v6", "dual-lb", epDual0V6)
	esV6.AddressType = discoveryv1.AddressTypeIPv6

	cs := fake.NewSimpleClientset(svc, n1, n2, esV4, esV6)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceTrafficPolicyGuardCheck(p).(*serviceTrafficPolicyGuardCheck)

	// 1 Pod on 1 node across IPv4+IPv6 slices must NEVER trigger single_node_concentration.
	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("t=0s expected PASS for single dual-stack Pod, got %+v", res)
	}
	probetest.FreezeNow(p, now.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("t=11m expected PASS (no dual-stack false positive), got %+v", res)
	}
	if _, ok := trafficPolicyDegradedSeries(t, "prod", "dual-lb", "single_node_concentration"); ok {
		t.Fatal("single dual-stack Pod must not emit single_node_concentration")
	}

	// Add a second distinct Pod (dual-1) on the SAME node w-1 across IPv4+IPv6 slices -> must flag after 10m!
	epDual1V4 := discoveryv1.Endpoint{
		Addresses:  []string{"10.1.0.11"},
		NodeName:   ptr.To("w-1"),
		Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "dual-1", UID: "uid-dual-1"},
	}
	epDual1V6 := discoveryv1.Endpoint{
		Addresses:  []string{"fd00::11"},
		NodeName:   ptr.To("w-1"),
		Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "dual-1", UID: "uid-dual-1"},
	}
	esV4.Endpoints = append(esV4.Endpoints, epDual1V4)
	esV6.Endpoints = append(esV6.Endpoints, epDual1V6)
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Update(t.Context(), esV4, metav1.UpdateOptions{})
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Update(t.Context(), esV6, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(12*time.Minute))
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("t=12m must arm inside 10m window, got %+v", res)
	}
	probetest.FreezeNow(p, now.Add(23*time.Minute))
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatal("t=23m expected failure when 2 distinct dual-stack Pods are co-located on 1 node")
	}
	if v, ok := trafficPolicyDegradedSeries(t, "prod", "dual-lb", "single_node_concentration"); !ok || v != 1 {
		t.Fatalf("expected single_node_concentration=1 for 2 distinct dual-stack Pods, got v=%v ok=%v", v, ok)
	}

	// Spread dual-1 to w-2 -> recovers and prunes series.
	esV4.Endpoints[1].NodeName = ptr.To("w-2")
	esV6.Endpoints[1].NodeName = ptr.To("w-2")
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Update(t.Context(), esV4, metav1.UpdateOptions{})
	_, _ = cs.DiscoveryV1().EndpointSlices("prod").Update(t.Context(), esV6, metav1.UpdateOptions{})
	probetest.FreezeNow(p, now.Add(24*time.Minute))
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("recovered dual-stack sweep must pass: %+v", res)
	}
	if _, ok := trafficPolicyDegradedSeries(t, "prod", "dual-lb", "single_node_concentration"); ok {
		t.Fatal("stale single_node_concentration series not deleted after spread")
	}
}

type stpListOptsCS struct {
	kubernetes.Interface
	ingOpts []metav1.ListOptions
}

func (r *stpListOptsCS) NetworkingV1() networkingv1client.NetworkingV1Interface {
	return &stpNetworkingV1{NetworkingV1Interface: r.Interface.NetworkingV1(), r: r}
}

type stpNetworkingV1 struct {
	networkingv1client.NetworkingV1Interface
	r *stpListOptsCS
}

func (n *stpNetworkingV1) Ingresses(ns string) networkingv1client.IngressInterface {
	return &stpIngresses{IngressInterface: n.NetworkingV1Interface.Ingresses(ns), r: n.r}
}

type stpIngresses struct {
	networkingv1client.IngressInterface
	r *stpListOptsCS
}

func (i *stpIngresses) List(ctx context.Context, opts metav1.ListOptions) (*networkingv1.IngressList, error) {
	i.r.ingOpts = append(i.r.ingOpts, opts)
	return i.IngressInterface.List(ctx, opts)
}

func TestServiceTrafficPolicyGuardIngressListUsesResourceVersionZero(t *testing.T) {
	rawCS := fake.NewSimpleClientset()
	rec := &stpListOptsCS{Interface: rawCS}
	d := probetest.NewDeps(rec, probetest.OpDyn())
	chk := NewServiceTrafficPolicyGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("unexpected check result: %+v", res)
	}
	if len(rec.ingOpts) != 1 {
		t.Fatalf("ingresses List call count = %d, want 1", len(rec.ingOpts))
	}
	if rec.ingOpts[0].ResourceVersion != "0" {
		t.Fatalf("ingresses List ResourceVersion = %q, want \"0\"", rec.ingOpts[0].ResourceVersion)
	}
	if rec.ingOpts[0].Limit != 0 {
		t.Fatalf("ingresses List Limit = %d, want 0 (cleared by kube.pageOpts when RV=0)", rec.ingOpts[0].Limit)
	}
}

func TestReadyEndpointBackendKeyDefaultsEmptyNonPodNamespace(t *testing.T) {
	ep := &discoveryv1.Endpoint{
		TargetRef: &corev1.ObjectReference{Kind: "Node", Name: "node-1"},
	}
	if got := readyEndpointBackendKey("s1", 0, "prod", ep); got != "ref/Node/prod/node-1" {
		t.Fatalf("readyEndpointBackendKey = %q, want ref/Node/prod/node-1", got)
	}
}

func makeOwnedServicePod(ns, name, node string, ready bool, age time.Duration, now time.Time) *corev1.Pod {
	cond := corev1.ConditionFalse
	if ready {
		cond = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "rs-" + name,
				UID:        "rs-uid",
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: cond}},
		},
	}
}

func TestServiceTrafficPolicyWedgedLocalPodHealAndGuards(t *testing.T) {
	base := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	t.Run("evicts 1 wedged local pod with Ready sibling, never mutates ExternalTrafficPolicy Local, honors TargetBreaker", func(t *testing.T) {
		svc := makeLocalService("apps", "edge-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		p1 := makeOwnedServicePod("apps", "edge-0", "w-1", true, time.Hour, base)
		p2 := makeOwnedServicePod("apps", "edge-1", "w-2", false, time.Hour, base)
		n1 := makeNode("w-1", false)
		n2 := makeNode("w-2", false)
		es := makeEndpointSlice("apps", "edge-lb-1", "edge-lb",
			discoveryv1.Endpoint{
				Addresses: []string{"10.1.0.1"}, NodeName: ptr.To("w-1"),
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
				TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "edge-0", UID: p1.UID},
			},
			discoveryv1.Endpoint{
				Addresses: []string{"10.1.0.2"}, NodeName: ptr.To("w-2"),
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)},
				TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "edge-1", UID: p2.UID},
			},
		)
		cs := fake.NewSimpleClientset(svc, n1, n2, p1, p2, es)
		var evicted []string
		var svcPatches atomic.Int32
		cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(k8stesting.CreateAction).GetObject().(*policyv1.Eviction)
				evicted = append(evicted, ev.Namespace+"/"+ev.Name)
			}
			return false, nil, nil
		})
		cs.PrependReactor("patch", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
			svcPatches.Add(1)
			return false, nil, nil
		})
		cs.PrependReactor("update", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
			svcPatches.Add(1)
			return false, nil, nil
		})

		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, 24*time.Hour)
		pol.ConfigureTargetBreaker(1, 24*time.Hour)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		chk := NewServiceTrafficPolicyGuardCheck(d)

		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if len(evicted) != 1 || evicted[0] != "apps/edge-1" {
			t.Fatalf("expected eviction of apps/edge-1, got %v", evicted)
		}
		if svcPatches.Load() != 0 {
			t.Fatalf("must NEVER mutate Service Local->Cluster, got %d writes", svcPatches.Load())
		}
		gotSvc, _ := cs.CoreV1().Services("apps").Get(t.Context(), "edge-lb", metav1.GetOptions{})
		if gotSvc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
			t.Fatalf("Service ExternalTrafficPolicy changed to %v", gotSvc.Spec.ExternalTrafficPolicy)
		}

		// Recreate edge-1 and advance past 30m cooldown (+40m): TargetBreaker limit=1 blocks repeat eviction!
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), makeOwnedServicePod("apps", "edge-1", "w-2", false, time.Hour, base), metav1.CreateOptions{})
		probetest.FreezeNow(d, base.Add(40*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if len(evicted) != 1 {
			t.Fatalf("TargetBreaker limit=1 must block 2nd eviction, got %v", evicted)
		}
	})

	t.Run("ScopeNode maintenance hold, 0 ReadySiblings, protectedSystemNamespaces, and kmc-* exclusion", func(t *testing.T) {
		// 1. ScopeNode: cordoned w-2 blocks eviction on w-2, does NOT fail.
		svc := makeLocalService("apps", "edge-maint", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		p1 := makeOwnedServicePod("apps", "edge-0", "w-1", true, time.Hour, base)
		p2 := makeOwnedServicePod("apps", "edge-1", "w-2", false, time.Hour, base)
		n1 := makeNode("w-1", false)
		n2 := makeNode("w-2", true)
		n2.Spec.Taints = []corev1.Taint{{Key: corev1.TaintNodeUnschedulable, Effect: corev1.TaintEffectNoSchedule, TimeAdded: ptr.To(metav1.NewTime(base.Add(-5 * time.Minute)))}}
		es := makeEndpointSlice("apps", "edge-maint-1", "edge-maint",
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "edge-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "edge-1"}},
		)

		// 2. 0 ReadySiblings in ns2.
		svcNoSib := makeLocalService("apps2", "nosib", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pNoSib := makeOwnedServicePod("apps2", "nosib-0", "w-3", false, time.Hour, base)
		esNoSib := makeEndpointSlice("apps2", "nosib-1", "nosib",
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.3"}, NodeName: ptr.To("w-3"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps2", Name: "nosib-0"}},
		)

		// 3. kmc-* and kube-system exclusions.
		svcKMC := makeLocalService("kmc-prod", "kcp-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pKMC0 := makeOwnedServicePod("kmc-prod", "kcp-0", "w-1", true, time.Hour, base)
		pKMC1 := makeOwnedServicePod("kmc-prod", "kcp-1", "w-4", false, time.Hour, base)
		esKMC := makeEndpointSlice("kmc-prod", "kcp-lb-1", "kcp-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.4"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "kmc-prod", Name: "kcp-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.5"}, NodeName: ptr.To("w-4"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "kmc-prod", Name: "kcp-1"}},
		)
		svcSys := makeLocalService("kube-system", "sys-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pSys0 := makeOwnedServicePod("kube-system", "sys-0", "w-1", true, time.Hour, base)
		pSys1 := makeOwnedServicePod("kube-system", "sys-1", "w-4", false, time.Hour, base)
		esSys := makeEndpointSlice("kube-system", "sys-lb-1", "sys-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.6"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "kube-system", Name: "sys-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.1.0.7"}, NodeName: ptr.To("w-4"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "kube-system", Name: "sys-1"}},
		)

		cs := fake.NewSimpleClientset(svc, n1, n2, makeNode("w-3", false), makeNode("w-4", false), p1, p2, es, svcNoSib, pNoSib, esNoSib, svcKMC, pKMC0, pKMC1, esKMC, svcSys, pSys0, pSys1, esSys)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictions.Add(1)
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewServiceTrafficPolicyGuardCheck(d))
		if evictions.Load() != 0 {
			t.Fatalf("expected 0 evictions for ScopeNode/0-siblings/kmc-*/kube-system, got %d", evictions.Load())
		}
	})

	t.Run("<2m NotReady blip blocked, Pending/Job/DB quorum skipped, recreated RS pod name blocked by cooldown and TargetBreaker", func(t *testing.T) {
		n1 := makeNode("w-1", false)
		n2 := makeNode("w-2", false)

		// Old pod created 1h ago, Ready went False only 30s ago (<2m NotReady hysteresis).
		svcBlip := makeLocalService("apps", "blip-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pBlipOK := makeOwnedServicePod("apps", "blip-0", "w-1", true, time.Hour, base)
		pBlipNewUnready := makeOwnedServicePod("apps", "blip-1", "w-2", false, time.Hour, base)
		pBlipNewUnready.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-30 * time.Second))
		esBlip := makeEndpointSlice("apps", "blip-lb-1", "blip-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.2.0.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "blip-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.2.0.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "blip-1"}},
		)

		// Pending phase pod, Job-owned pod, and DB quorum workload pod must all be skipped.
		svcSkip := makeLocalService("apps2", "skip-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pSkipOK := makeOwnedServicePod("apps2", "skip-ok", "w-1", true, time.Hour, base)
		pPend := makeOwnedServicePod("apps2", "skip-pend", "w-2", false, time.Hour, base)
		pPend.Status.Phase = corev1.PodPending
		svcJob := makeLocalService("apps3", "job-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pJobOK := makeOwnedServicePod("apps3", "job-ok", "w-1", true, time.Hour, base)
		pJob := makeOwnedServicePod("apps3", "job-bad", "w-2", false, time.Hour, base)
		pJob.OwnerReferences = []metav1.OwnerReference{{Kind: "Job", Name: "batch-1", UID: "job-uid", Controller: ptr.To(true)}}
		svcDB := makeLocalService("apps4", "db-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pDBOK := makeOwnedServicePod("apps4", "db-ok", "w-1", true, time.Hour, base)
		pDB := makeOwnedServicePod("apps4", "db-bad", "w-2", false, time.Hour, base)
		pDB.Labels = map[string]string{"cnpg.io/cluster": "pg-main"}
		esSkip := makeEndpointSlice("apps2", "skip-lb-1", "skip-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.2.1.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps2", Name: "skip-ok"}},
			discoveryv1.Endpoint{Addresses: []string{"10.2.1.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps2", Name: "skip-pend"}},
		)
		esJob := makeEndpointSlice("apps3", "job-lb-1", "job-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.2.2.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps3", Name: "job-ok"}},
			discoveryv1.Endpoint{Addresses: []string{"10.2.2.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps3", Name: "job-bad"}},
		)
		esDB := makeEndpointSlice("apps4", "db-lb-1", "db-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.2.3.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps4", Name: "db-ok"}},
			discoveryv1.Endpoint{Addresses: []string{"10.2.3.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps4", Name: "db-bad"}},
		)

		cs := fake.NewSimpleClientset(n1, n2, svcBlip, pBlipOK, pBlipNewUnready, esBlip,
			svcSkip, pSkipOK, pPend, esSkip, svcJob, pJobOK, pJob, esJob, svcDB, pDBOK, pDB, esDB)
		var blockedEvictions atomic.Int32
		cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				blockedEvictions.Add(1)
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewServiceTrafficPolicyGuardCheck(d))
		if blockedEvictions.Load() != 0 {
			t.Fatalf("expected 0 evictions for <2m NotReady/Pending/Job/DB-quorum, got %d", blockedEvictions.Load())
		}

		// Recreated ReplicaSet pod with DIFFERENT name on same node must stay blocked by cooldown + TargetBreaker.
		rsOwner := []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "edge-rs", UID: "rs-edge-uid", Controller: ptr.To(true)}}
		svcRS := makeLocalService("apps5", "rs-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pRS0 := makeOwnedServicePod("apps5", "edge-a-0", "w-1", true, time.Hour, base)
		pRS0.OwnerReferences = rsOwner
		pRS1 := makeOwnedServicePod("apps5", "edge-a-1", "w-2", false, time.Hour, base)
		pRS1.OwnerReferences = rsOwner
		esRS := makeEndpointSlice("apps5", "rs-lb-1", "rs-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.2.4.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps5", Name: "edge-a-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.2.4.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps5", Name: "edge-a-1"}},
		)
		csRS := fake.NewSimpleClientset(n1, n2, svcRS, pRS0, pRS1, esRS)
		var evicted []string
		csRS.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(k8stesting.CreateAction).GetObject().(*policyv1.Eviction)
				evicted = append(evicted, ev.Namespace+"/"+ev.Name)
			}
			return false, nil, nil
		})
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, 24*time.Hour)
		pol.ConfigureTargetBreaker(1, 24*time.Hour)
		dRS := probetest.NewDeps(csRS, probetest.OpDyn())
		dRS.Policy = pol
		chkRS := NewServiceTrafficPolicyGuardCheck(dRS)

		probetest.FreezeNow(dRS, base)
		_ = probetest.Drive(t, t.Context(), dRS, chkRS)
		if len(evicted) != 1 || evicted[0] != "apps5/edge-a-1" {
			t.Fatalf("expected 1st eviction of apps5/edge-a-1, got %v", evicted)
		}

		// Recreate pod under a DIFFERENT pod name ("edge-a-2") sharing the same ReplicaSet on w-2.
		pRS2 := makeOwnedServicePod("apps5", "edge-a-2", "w-2", false, time.Hour, base.Add(time.Hour))
		pRS2.OwnerReferences = rsOwner
		_, _ = csRS.CoreV1().Pods("apps5").Create(t.Context(), pRS2, metav1.CreateOptions{})
		esRS.Endpoints[1].TargetRef.Name = "edge-a-2"
		_, _ = csRS.DiscoveryV1().EndpointSlices("apps5").Update(t.Context(), esRS, metav1.UpdateOptions{})

		probetest.FreezeNow(dRS, base.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), dRS, chkRS)
		if len(evicted) != 1 {
			t.Fatalf("cooldown keyed on RS+node must block recreated pod edge-a-2 at +10m, got %v", evicted)
		}

		probetest.FreezeNow(dRS, base.Add(40*time.Minute))
		_ = probetest.Drive(t, t.Context(), dRS, chkRS)
		if len(evicted) != 1 {
			t.Fatalf("TargetBreaker keyed on RS+node must block recreated pod edge-a-2 at +40m, got %v", evicted)
		}
	})

	t.Run("booting pod with Started=false is skipped and Deployment pod respects non-node cordon (M16)", func(t *testing.T) {
		n1 := makeNode("w-1", false)
		n2 := makeNode("w-2", false)
		svc := makeLocalService("apps", "boot-lb", corev1.ServiceTypeLoadBalancer, corev1.ServiceExternalTrafficPolicyLocal)
		pOK := makeOwnedServicePod("apps", "boot-0", "w-1", true, time.Hour, base)
		pBoot := makeOwnedServicePod("apps", "boot-1", "w-2", false, time.Hour, base)
		pBoot.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name:    "app",
			Started: ptr.To(false),
		}}
		es := makeEndpointSlice("apps", "boot-lb-1", "boot-lb",
			discoveryv1.Endpoint{Addresses: []string{"10.3.0.1"}, NodeName: ptr.To("w-1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "boot-0"}},
			discoveryv1.Endpoint{Addresses: []string{"10.3.0.2"}, NodeName: ptr.To("w-2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "boot-1"}},
		)
		cs := fake.NewSimpleClientset(n1, n2, svc, pOK, pBoot, es)
		var evicted []string
		cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(k8stesting.CreateAction).GetObject().(*policyv1.Eviction)
				evicted = append(evicted, ev.Name)
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewServiceTrafficPolicyGuardCheck(d))
		if len(evicted) != 0 {
			t.Fatalf("booting pod (Started=false) must not be evicted, got %v", evicted)
		}

		// When Started=true, a Deployment pod on w-2 must still be blocked if w-1 (sibling node) is cordoned (ScopeAny, not ScopeNode).
		pBoot.Status.ContainerStatuses[0].Started = ptr.To(true)
		_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), pBoot, metav1.UpdateOptions{})
		n1.Spec.Unschedulable = true
		_, _ = cs.CoreV1().Nodes().Update(t.Context(), n1, metav1.UpdateOptions{})
		d2 := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d2, base)
		_ = probetest.Drive(t, t.Context(), d2, NewServiceTrafficPolicyGuardCheck(d2))
		if len(evicted) != 0 {
			t.Fatalf("Deployment pod must use ScopeAny and pause when sibling node w-1 is cordoned, got %v", evicted)
		}
	})
}
