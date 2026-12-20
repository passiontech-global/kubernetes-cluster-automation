// lb_healthcheck_skew_test.go — Wave 19 (#10) externalTrafficPolicy: Local
// healthCheckNodePort skew probe tests: 200-vs-0-pods, 503-vs-ready-pods,
// 403 RBAC graceful skip, and 20-service per-cycle cap.
package nethealth

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func newLBTestNetHealth(t *testing.T, cs *fake.Clientset, probeFn func(context.Context, int32, time.Duration) (int, error)) (*NetHealth, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	n, err := New(Config{
		Base: subframe.Base{
			HostRoot:         root,
			WatchdogStateDir: root,
			WatchdogLogFile:  root + "/watchdog.log",
			Clock:            timex.NewCell(func() time.Time { return now }),
		},
		NodeName:             "node-a",
		Client:               cs,
		lbHealthCheckProbeFn: probeFn,
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return n, &now
}

func TestLBHealthCheckPortSkew200WithZeroLocalPods(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ingress"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:   31234,
		},
	}
	// Endpoint exists only on another node ("node-b").
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "ingress-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "ingress"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.2.10"},
			NodeName:   ptr.To("node-b"),
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	cs := fake.NewClientset(svc, eps)
	status := http.StatusOK
	n, now := newLBTestNetHealth(t, cs, func(_ context.Context, port int32, _ time.Duration) (int, error) {
		if port != 31234 {
			t.Fatalf("unexpected port %d", port)
		}
		return status, nil
	})

	ctx := context.Background()
	// Cycles 1 and 2: below 3-cycle confirmation threshold.
	n.checkLBHealthCheckPort(ctx)
	n.checkLBHealthCheckPort(ctx)
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("prod", "ingress")); got != 0 {
		t.Fatalf("expected gauge=0 before 3 cycles, got %v", got)
	}

	// Cycle 3: confirmed skew -> gauge=1 + Warning Event.
	*now = now.Add(time.Minute)
	n.checkLBHealthCheckPort(ctx)
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("prod", "ingress")); got != 1 {
		t.Fatalf("expected gauge=1 on cycle 3, got %v", got)
	}
	evs, err := cs.CoreV1().Events("prod").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != lbHealthCheckEventReason || evs.Items[0].Type != corev1.EventTypeWarning {
		t.Fatalf("expected 1 Warning LBHealthCheckNodePortSkew event, got %+v", evs.Items)
	}

	// Recovery (healthz returns 503 matching 0 local pods) resets gauge to 0.
	status = http.StatusServiceUnavailable
	n.checkLBHealthCheckPort(ctx)
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("prod", "ingress")); got != 0 {
		t.Fatalf("expected gauge=0 after recovery, got %v", got)
	}
}

func TestLBHealthCheckPortSkew503WithLocalReadyPods(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "api-lb"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:   31999,
		},
	}
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app",
			Name:      "api-lb-1",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "api-lb"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.1.5"},
			NodeName:   ptr.To("node-a"),
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	cs := fake.NewClientset(svc, eps)
	n, _ := newLBTestNetHealth(t, cs, func(context.Context, int32, time.Duration) (int, error) {
		return http.StatusServiceUnavailable, nil
	})

	ctx := context.Background()
	for range 3 {
		n.checkLBHealthCheckPort(ctx)
	}
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("app", "api-lb")); got != 1 {
		t.Fatalf("expected gauge=1 on 503-vs-ready skew, got %v", got)
	}
	evs, err := cs.CoreV1().Events("app").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != lbHealthCheckEventReason {
		t.Fatalf("expected Warning event for 503 skew, got %+v", evs.Items)
	}
}

func TestLBHealthCheckPortRBACForbiddenGracefulSkip(t *testing.T) {
	cs := fake.NewClientset()
	listCalls := 0
	cs.PrependReactor("list", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
		listCalls++
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "services"}, "", fmt.Errorf("rbac denied"))
	})
	probed := false
	n, _ := newLBTestNetHealth(t, cs, func(context.Context, int32, time.Duration) (int, error) {
		probed = true
		return http.StatusOK, nil
	})

	ctx := context.Background()
	n.checkLBHealthCheckPort(ctx)
	n.checkLBHealthCheckPort(ctx)

	if probed {
		t.Fatal("403 Forbidden must skip healthz probing")
	}
	if listCalls != 1 {
		t.Fatalf("403 Forbidden must back off cleanly instead of spamming apiserver, listCalls=%d", listCalls)
	}
}

func TestLBHealthCheckPortCapsAt20ServicesPerCycle(t *testing.T) {
	var objs []runtime.Object
	for i := range 25 {
		objs = append(objs, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("lb-%02d", i)},
			Spec: corev1.ServiceSpec{
				Type:                  corev1.ServiceTypeLoadBalancer,
				ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
				HealthCheckNodePort:   int32(31000 + i),
			},
		})
	}
	cs := fake.NewClientset(objs...)
	probed := 0
	n, _ := newLBTestNetHealth(t, cs, func(context.Context, int32, time.Duration) (int, error) {
		probed++
		return http.StatusServiceUnavailable, nil
	})

	n.checkLBHealthCheckPort(context.Background())
	if probed != lbHealthCheckMaxServicesPerCycle {
		t.Fatalf("probed %d services, want cap %d", probed, lbHealthCheckMaxServicesPerCycle)
	}
}

func TestLBHealthCheckPortCtxCancelPreservesUnvisitedGauges(t *testing.T) {
	svcA := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "svc-a"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:   31101,
		},
	}
	svcB := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "svc-b"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:   31102,
		},
	}
	cs := fake.NewClientset(svcA, svcB)
	var cancel context.CancelFunc
	cancelOnFirst := false
	n, _ := newLBTestNetHealth(t, cs, func(_ context.Context, port int32, _ time.Duration) (int, error) {
		if cancelOnFirst && port == 31101 {
			cancel()
			return 0, context.Canceled
		}
		return http.StatusOK, nil // 200 with 0 local pods -> skew
	})

	// Establish confirmed skew (gauge=1) on both services over 3 cycles.
	for range 3 {
		n.checkLBHealthCheckPort(context.Background())
	}
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("prod", "svc-b")); got != 1 {
		t.Fatalf("expected svc-b gauge=1 before cancel, got %v", got)
	}

	// Cycle 4 cancels ctx on svc-a before svc-b is visited; svc-b gauge & streak MUST be preserved.
	ctx, cfn := context.WithCancel(context.Background())
	cancel = cfn
	cancelOnFirst = true
	n.checkLBHealthCheckPort(ctx)

	if !n.lbHealthCheck.knownKeys[lbServiceKey{namespace: "prod", service: "svc-b"}] {
		t.Fatal("ctx cancellation deleted unvisited svc-b from knownKeys")
	}
	if n.lbHealthCheck.streaks[lbServiceKey{namespace: "prod", service: "svc-b"}] != 3 {
		t.Fatalf("ctx cancellation wiped unvisited svc-b streak, got %d", n.lbHealthCheck.streaks[lbServiceKey{namespace: "prod", service: "svc-b"}])
	}
	if got := promtest.ToFloat64(n.lbHealthCheckPortSkew.WithLabelValues("prod", "svc-b")); got != 1 {
		t.Fatalf("ctx cancellation deleted/reset unvisited svc-b gauge, got %v", got)
	}
}

func TestLBHealthCheckPort403And404AndBoundedEventCreate(t *testing.T) {
	t.Run("404 on EndpointSlices backs off gracefully", func(t *testing.T) {
		cs := fake.NewClientset()
		epsCalls := 0
		cs.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
			epsCalls++
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "")
		})
		n, _ := newLBTestNetHealth(t, cs, func(context.Context, int32, time.Duration) (int, error) {
			t.Fatal("should not probe when EndpointSlices returns 404")
			return 0, nil
		})
		n.checkLBHealthCheckPort(context.Background())
		n.checkLBHealthCheckPort(context.Background())
		if epsCalls != 1 {
			t.Fatalf("404 EndpointSlices should back off, got %d calls", epsCalls)
		}
	})

	t.Run("403 and 404 healthz responses are treated gracefully without skew", func(t *testing.T) {
		for _, code := range []int{http.StatusForbidden, http.StatusNotFound} {
			if skewed, _ := evalLBHealthCheckSkew(1, code, nil); skewed {
				t.Fatalf("status %d with localReady=1 should not flag skew", code)
			}
			if skewed, _ := evalLBHealthCheckSkew(0, code, nil); skewed {
				t.Fatalf("status %d with localReady=0 should not flag skew", code)
			}
		}
	})

	t.Run("Events.Create is bounded by short timeout and handles 403 backoff", func(t *testing.T) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "gw"},
			Spec: corev1.ServiceSpec{
				Type:                  corev1.ServiceTypeLoadBalancer,
				ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
				HealthCheckNodePort:   31555,
			},
		}
		cs := fake.NewClientset(svc)
		eventCalls := 0
		cs.PrependReactor("create", "events", func(action k8stesting.Action) (bool, runtime.Object, error) {
			eventCalls++
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", fmt.Errorf("events denied"))
		})
		n, now := newLBTestNetHealth(t, cs, func(context.Context, int32, time.Duration) (int, error) {
			return http.StatusOK, nil
		})
		for range 3 {
			n.checkLBHealthCheckPort(context.Background())
		}
		if eventCalls != 1 {
			t.Fatalf("expected 1 event create attempt, got %d", eventCalls)
		}
		if n.lbHealthCheck.eventForbiddenUntil.IsZero() {
			t.Fatal("expected 403 on Events.Create to set eventForbiddenUntil backoff")
		}
		// Advance past 30m event cooldown? No, still inside 15m forbidden backoff first:
		*now = now.Add(5 * time.Minute)
		n.checkLBHealthCheckPort(context.Background())
		if eventCalls != 1 {
			t.Fatalf("expected cooldown/backoff to suppress repeat event creates, got %d", eventCalls)
		}
	})
}
