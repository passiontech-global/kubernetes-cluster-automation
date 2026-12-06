package services

import (
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestServiceLBLifecycleGuardDetectionAndPruning(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	liveNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}
	termNS := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "dying-ns", DeletionTimestamp: new(metav1.NewTime(base.Add(-30 * time.Minute)))},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating},
	}

	svcTerm := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "lb-term", UID: "s1",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-20 * time.Minute))),
		},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}
	svcTermInDyingNS := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "dying-ns", Name: "lb-dying-ns", UID: "s2",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-20 * time.Minute))),
		},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}
	svcPending := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "lb-pending", UID: "s3",
			CreationTimestamp: metav1.NewTime(base.Add(-12 * time.Minute)),
		},
		Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
	}
	svcHealthy := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "lb-ok", UID: "s4",
			CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Hour)),
		},
		Spec:   corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "1.2.3.4"}}}},
	}
	ingTerm := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "ing-term", UID: "i1",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-16 * time.Minute))),
		},
	}

	cs := fake.NewSimpleClientset(liveNS, termNS, svcTerm, svcTermInDyingNS, svcPending, svcHealthy, ingTerm)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected failure, got pass")
	}
	if strings.Contains(res.Why, "lb-dying-ns") || strings.Contains(res.Why, "lb-ok") {
		t.Fatalf("unexpected dying-ns or healthy svc in Why: %s", res.Why)
	}
	for _, want := range []struct{ kind, name, reason string }{
		{"Service", "lb-term", svcLBReasonTerminatingStuck},
		{"Service", "lb-pending", svcLBReasonPendingIngress},
		{"Ingress", "ing-term", svcLBReasonTerminatingStuck},
	} {
		if m := probetest.FindMetric(t, "node_automation_service_lb_lifecycle_stuck", map[string]string{
			"namespace": "apps", "kind": want.kind, "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("missing gauge for %+v: %v", want, m)
		}
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 3 {
		t.Fatalf("expected 3 ServiceLBLifecycleStuck events, got %d err=%v", len(evs.Items), err)
	}

	// Resolve all findings -> pass + pruned gauges.
	_ = cs.CoreV1().Services("apps").Delete(t.Context(), "lb-term", metav1.DeleteOptions{})
	_ = cs.NetworkingV1().Ingresses("apps").Delete(t.Context(), "ing-term", metav1.DeleteOptions{})
	svcPendingUpdated := svcPending.DeepCopy()
	svcPendingUpdated.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "1.2.3.5"}}
	_, _ = cs.CoreV1().Services("apps").UpdateStatus(t.Context(), svcPendingUpdated, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected pass after resolution, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_service_lb_lifecycle_stuck", map[string]string{
		"namespace": "apps", "kind": "Service", "name": "lb-pending", "reason": svcLBReasonPendingIngress,
	}); m != nil {
		t.Fatalf("expected pruned gauge, got %v", m)
	}
}

func TestServiceLBLifecycleGuardIngress403Skip(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}})
	cs.PrependReactor("list", "ingresses", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure,
			Code:   http.StatusForbidden,
			Reason: metav1.StatusReasonForbidden,
		}}
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected graceful pass on 403 ingresses, got %+v", res)
	}
}

func TestServiceLBLifecycleGuardVIPConflictAndIPPoolOccupancy(t *testing.T) {
	t.Cleanup(func() {
		serviceLBVIPConflictGauge.Reset()
		serviceLBIPPoolWarningGauge.Reset()
		serviceLBIPPoolExhaustedGauge.Reset()
		serviceLBLifecycleStuckGauge.Reset()
	})
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("static VIP conflict flags and skips intentionally shared VIPs", func(t *testing.T) {
		serviceLBVIPConflictGauge.Reset()
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}
		mkLBSvc := func(name, staticVIP, shareAnno string) *corev1.Service {
			s := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "apps", Name: name,
					CreationTimestamp: metav1.NewTime(base.Add(-time.Hour)),
				},
				Spec:   corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, LoadBalancerIP: staticVIP},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: staticVIP}}}},
			}
			if shareAnno != "" {
				s.Annotations = map[string]string{"lbipam.cilium.io/sharing-key": shareAnno}
			}
			return s
		}
		cs := fake.NewSimpleClientset(ns,
			mkLBSvc("svc-a", "10.0.0.5", ""),
			mkLBSvc("svc-b", "10.0.0.5", ""),
			mkLBSvc("shared-1", "10.0.0.6", "shared-gw"),
			mkLBSvc("shared-2", "10.0.0.6", "shared-gw"),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPServiceLBLifecycleGuardCheck := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chkPServiceLBLifecycleGuardCheck)
		if res.Pass || !strings.Contains(res.Why, "vip_conflict/10.0.0.5") {
			t.Fatalf("expected VIP conflict on 10.0.0.5, got %+v", res)
		}
		if strings.Contains(res.Why, "10.0.0.6") {
			t.Fatalf("shared VIP unexpectedly flagged: %q", res.Why)
		}
	})

	t.Run("IPPool >=80% warns (Pass) and >=90% fails with CarryLedger on 403", func(t *testing.T) {
		serviceLBIPPoolWarningGauge.Reset()
		serviceLBIPPoolExhaustedGauge.Reset()
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "metallb-system"}}
		// Cilium /29 pool = 8 IPs; 7 used = 87.5% (warn). MetalLB range .10-.19 = 10 IPs; 9 used = 90% (fail).
		ciliumPool := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumLoadBalancerIPPool",
			"metadata":   map[string]any{"name": "pool-warn"},
			"spec":       map[string]any{"blocks": []any{map[string]any{"cidr": "10.10.1.0/29"}}},
		}}
		metallbPool := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "metallb.io/v1beta1",
			"kind":       "IPAddressPool",
			"metadata":   map[string]any{"namespace": "metallb-system", "name": "pool-crit"},
			"spec":       map[string]any{"addresses": []any{"10.20.1.10-10.20.1.19"}},
		}}

		objs := []runtime.Object{ns}
		for i := 0; i < 7; i++ {
			objs = append(objs, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "metallb-system", Name: "c-" + string(rune('a'+i))},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
					Ingress: []corev1.LoadBalancerIngress{{IP: "10.10.1." + string(rune('0'+i))}},
				}},
			})
		}
		for i := 0; i < 9; i++ {
			objs = append(objs, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "metallb-system", Name: "m-" + string(rune('a'+i))},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
					Ingress: []corev1.LoadBalancerIngress{{IP: "10.20.1.1" + string(rune('0'+i))}},
				}},
			})
		}
		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[ciliumLBPoolV2GVR] = "CiliumLoadBalancerIPPoolList"
		kinds[ciliumLBPoolV2Alpha1GVR] = "CiliumLoadBalancerIPPoolList"
		kinds[metallbIPPoolGVR] = "IPAddressPoolList"
		dyn := testutil.NewFakeDyn(kinds, ciliumPool, metallbPool)
		p := probetest.NewDeps(cs, dyn)
		chkPServiceLBLifecycleGuardCheck := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPServiceLBLifecycleGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || !strings.Contains(res.Why, "IPAddressPool/pool-crit") {
			t.Fatalf("expected >=90%% critical failure for MetalLB pool, got %+v", res)
		}
		if strings.Contains(res.Why, "pool-warn") {
			t.Fatalf("87.5%% pool should warn only without failing Why: %q", res.Why)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_ippool_warning",
			map[string]string{"kind": "CiliumLoadBalancerIPPool", "namespace": "", "name": "pool-warn"}); !ok || v != 1 {
			t.Fatalf("expected pool-warn gauge=1, got (%v, %v)", v, ok)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_ippool_exhausted",
			map[string]string{"kind": "IPAddressPool", "namespace": "metallb-system", "name": "pool-crit"}); !ok || v != 1 {
			t.Fatalf("expected pool-crit gauge=1, got (%v, %v)", v, ok)
		}

		// 403 on ipaddresspools carries held pool-crit failure.
		dyn.PrependReactor("list", "ipaddresspools", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "metallb.io", Resource: "ipaddresspools"}, "", nil)
		})
		// 403 on ciliumloadbalancerippools carries held 80% pool-warn series without dropping it.
		dyn.PrependReactor("list", "ciliumloadbalancerippools", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumloadbalancerippools"}, "", nil)
		})
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		resCarry := probetest.Drive(t, t.Context(), p, chk)
		if resCarry.Pass || resCarry.Infra != nil {
			t.Fatalf("expected FAIL carry-forward on 403 ipaddresspools, got %+v", resCarry)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_ippool_warning",
			map[string]string{"kind": "CiliumLoadBalancerIPPool", "namespace": "", "name": "pool-warn"}); !ok || v != 1 {
			t.Fatalf("expected pool-warn gauge=1 carried on 403 ciliumloadbalancerippools, got (%v, %v)", v, ok)
		}
	})

	t.Run("warn-only pool carry on 403 keeps Pass=true", func(t *testing.T) {
		ciliumPool := probetest.UnstructuredObj("cilium.io/v2", "CiliumLoadBalancerIPPool", "", "pool-warn-only", 1, 1)
		ciliumPool.Object["spec"] = map[string]any{
			"blocks": []any{map[string]any{"cidr": "10.30.1.0/29"}}, // 8 IPs
		}
		var objs []runtime.Object
		for i := range 7 {
			objs = append(objs, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cw-" + string(rune('a'+i))},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
					Ingress: []corev1.LoadBalancerIngress{{IP: "10.30.1." + string(rune('0'+i))}},
				}},
			})
		}
		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[ciliumLBPoolV2GVR] = "CiliumLoadBalancerIPPoolList"
		kinds[ciliumLBPoolV2Alpha1GVR] = "CiliumLoadBalancerIPPoolList"
		kinds[metallbIPPoolGVR] = "IPAddressPoolList"
		dyn := testutil.NewFakeDyn(kinds, ciliumPool)
		p := probetest.NewDeps(cs, dyn)
		chkPServiceLBLifecycleGuardCheck := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPServiceLBLifecycleGuardCheck
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if !res1.Pass {
			t.Fatalf("warn-only pool must pass: %+v", res1)
		}

		dyn.PrependReactor("list", "ciliumloadbalancerippools", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumloadbalancerippools"}, "", nil)
		})
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if !res2.Pass || res2.Infra != nil {
			t.Fatalf("warn-only carry on 403 must keep Pass=true with nil Infra, got %+v", res2)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_lb_ippool_warning",
			map[string]string{"kind": "CiliumLoadBalancerIPPool", "namespace": "", "name": "pool-warn-only"}); !ok || v != 1 {
			t.Fatalf("expected pool-warn-only gauge=1 carried on 403, got (%v, %v)", v, ok)
		}
	})
}

func TestServiceLBLifecycleGuardIngress403CarriesActiveGauge(t *testing.T) {
	serviceLBLifecycleStuckGauge.Reset()
	t.Cleanup(serviceLBLifecycleStuckGauge.Reset)

	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	liveNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}
	ingTerm := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "ing-403", UID: "i403",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-16 * time.Minute))),
		},
	}
	var denyIng atomic.Bool
	cs := fake.NewSimpleClientset(liveNS, ingTerm)
	cs.PrependReactor("list", "ingresses", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyIng.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingresses"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceLBLifecycleGuardCheck(p).(*serviceLBLifecycleGuardCheck)

	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected stuck Ingress failure")
	}

	denyIng.Store(true)
	probetest.FreezeNow(p, base.Add(time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("403 ingress list must carry active Ingress finding without Infra error, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_service_lb_lifecycle_stuck", map[string]string{
		"namespace": "apps", "kind": "Ingress", "name": "ing-403", "reason": svcLBReasonTerminatingStuck,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 ingress list must carry active Ingress gauge=1, got %v", m)
	}
}
