// stale_recover_apiserver_veto_test.go — unit tests verifying that
// corednswatchdog vetoes CoreDNS pod evictions and rollout restarts
// whenever apiserver-endpoint-guard reports degraded/quarantined
// control-plane backends (preserving warm CoreDNS caches during
// control-plane brownouts).
package corednswatchdog

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestCoreDNSRecoverVetosWhenEndpointGuardQuarantinesBackendSlice(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: metav1.NamespaceDefault,
			Name:      "kubernetes",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
			Annotations: map[string]string{
				kube.AnnoQuarantinedEndpoints: "10.0.0.2",
			},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses:  []string{"10.0.0.1"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			},
		},
	}
	cs := fake.NewSimpleClientset(
		slice,
		cdnsPod("cdns-a", "10.0.0.1"),
		cdnsPod("cdns-b", "10.0.0.2"),
		cdnsDeployment(2, 2, nil),
	)
	w := newCDNSWatchdog(cs)
	w.now = func() time.Time { return now }

	// Partial eviction vetoed: warm CoreDNS cache stays intact.
	if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
		t.Fatalf("recover partial: %v", err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
		t.Fatal("stale pod evicted while apiserver-endpoint-guard quarantined backend on EndpointSlice")
	}

	// Whole-fleet rollout restart ALSO vetoed.
	if err := w.recover(ctx, []string{"cdns-a", "cdns-b"}, nil, nil, 2); err != nil {
		t.Fatalf("recover fleet: %v", err)
	}
	dep := getCDNSDeployment(t, cs)
	if dep.Annotations[corednsTSAnno] != "" || dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] != "" {
		t.Fatalf("coredns deployment bounced while control-plane backend quarantined: %+v", dep.Annotations)
	}

	// Once apiserver-endpoint-guard clears the quarantine annotation, recovery proceeds.
	delete(slice.Annotations, kube.AnnoQuarantinedEndpoints)
	if _, err := cs.DiscoveryV1().EndpointSlices(metav1.NamespaceDefault).Update(ctx, slice, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update slice: %v", err)
	}
	if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
		t.Fatalf("recover after recovery: %v", err)
	}
	if testutil.PodExists(t, cs, corednsNS, "cdns-a") {
		t.Fatal("stale pod should be evicted once apiserver-endpoint-guard clears quarantine")
	}
}

func TestLoopRecoverAndNXDOMAINVetoOnAPIServerDegraded(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	quarantinedSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: metav1.NamespaceDefault,
			Name:      "kubernetes",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
			Annotations: map[string]string{
				kube.AnnoQuarantinedEndpoints: "10.0.0.2",
			},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}

	t.Run("loop recovery defers on apiserver degraded EndpointSlice", func(t *testing.T) {
		pLoop := cdnsPod("cdns-loop", "10.0.0.1")
		pLoop.UID = "uid-loop"
		pLoop.Spec.NodeName = "w1"
		pOK := cdnsPod("cdns-ok", "10.0.0.2")
		pOK.Spec.NodeName = "w2"
		cs := fake.NewSimpleClientset(quarantinedSlice, pLoop, pOK, cdnsDeployment(2, 2, nil))
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return now }
		if err := w.recoverLoopCrashPods(ctx, []string{"cdns-loop"},
			map[string]types.UID{"cdns-loop": "uid-loop"},
			map[string]string{"cdns-loop": "w1"}, 2); err != nil {
			t.Fatalf("recoverLoopCrashPods: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-loop") {
			t.Fatal("loop recovery deleted CoreDNS pod while apiserver backend was quarantined")
		}
	})

	t.Run("nxdomain bounce defers on apiserver degraded EndpointSlice", func(t *testing.T) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              "api",
				CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute)),
			},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.1.10"},
		}
		appSlice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "api-slice",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "api"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.244.1.5"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		pA := cdnsPod("cdns-a", "10.0.0.1")
		pA.UID = "uid-a"
		pB := cdnsPod("cdns-b", "10.0.0.2")
		pB.UID = "uid-b"
		cs := fake.NewSimpleClientset(quarantinedSlice, svc, appSlice, pA, pB, cdnsDeployment(2, 2, nil))
		testutil.EmulateEviction(cs)
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return now }
		w.dnsNXDOMAINFn = func(_ context.Context, podIP, _ string) (bool, error) {
			return podIP == "10.0.0.1", nil
		}
		if err := w.sweepNXDOMAINStale(ctx,
			map[string]string{"cdns-a": "10.0.0.1", "cdns-b": "10.0.0.2"},
			map[string]types.UID{"cdns-a": "uid-a", "cdns-b": "uid-b"},
			map[string]string{"cdns-a": "w1", "cdns-b": "w2"},
			map[string]*corev1.Pod{"cdns-a": pA, "cdns-b": pB}); err != nil {
			t.Fatalf("sweepNXDOMAINStale: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("nxdomain bounce evicted CoreDNS pod while apiserver backend was quarantined")
		}
	})
}

func TestCoreDNSRecoverVetosOnUnreadyEndpointSliceBackend(t *testing.T) {
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: metav1.NamespaceDefault,
			Name:      "kubernetes-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses:  []string{"10.0.0.1"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			},
			{
				Addresses:  []string{"10.0.0.2"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)},
			},
		},
	}
	cs := fake.NewSimpleClientset(
		slice,
		cdnsPod("cdns-a", "10.0.0.1"),
		cdnsPod("cdns-b", "10.0.0.2"),
		cdnsDeployment(2, 2, nil),
	)
	w := newCDNSWatchdog(cs)
	if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
		t.Fatal("coredns pod evicted while apiserver EndpointSlice has unready backend")
	}
}

func TestCoreDNSRecoverVetosWhenEndpointGuardQuarantinesLegacyEndpoints(t *testing.T) {
	ep := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Endpoints",
			"metadata": map[string]any{
				"namespace": metav1.NamespaceDefault,
				"name":      "kubernetes",
				"annotations": map[string]any{
					kube.AnnoQuarantinedEndpoints: "10.0.0.9",
				},
			},
			"subsets": []any{
				map[string]any{
					"addresses": []any{map[string]any{"ip": "10.0.0.8"}},
				},
			},
		},
	}
	ep.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "Endpoints"})

	cs := fake.NewSimpleClientset(
		cdnsPod("cdns-a", "10.0.0.1"),
		cdnsPod("cdns-b", "10.0.0.2"),
		cdnsDeployment(2, 2, nil),
	)
	w := newCDNSWatchdog(cs)
	w.dyn = testutil.NewDynamicClient(ep)

	if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
		t.Fatal("coredns pod evicted while apiserver-endpoint-guard quarantined backend on Endpoints")
	}
}

func TestCoreDNSRecoverVetosOnEtcdQuorumDegradedNodeCondition(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cp := testutil.Node("cp-1", corev1.ConditionTrue, nil)
	cp.Status.Conditions = append(cp.Status.Conditions, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(-time.Minute)),
	})
	cs := fake.NewSimpleClientset(
		cp,
		cdnsPod("cdns-a", "10.0.0.1"),
		cdnsPod("cdns-b", "10.0.0.2"),
		cdnsDeployment(2, 2, nil),
	)
	w := newCDNSWatchdog(cs)
	w.now = func() time.Time { return now }

	if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
		t.Fatal("coredns pod evicted while EtcdQuorumDegraded=True is fresh")
	}
}

func TestCoreDNSRecoverVetosOnAPIServerEndpointGuardMetrics(t *testing.T) {
	t.Run("probe failure rv_gap < 0 vetoes bounce even without EndpointSlice quarantine", func(t *testing.T) {
		const backendIP = "10.99.0.1"
		metrics.ObserveAPIBackend(backendIP, -1, false)
		t.Cleanup(func() { metrics.ForgetAPIBackend(backendIP) })

		cs := fake.NewSimpleClientset(
			cdnsPod("cdns-a", "10.0.0.1"),
			cdnsPod("cdns-b", "10.0.0.2"),
			cdnsDeployment(2, 2, nil),
		)
		w := newCDNSWatchdog(cs)
		if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
			t.Fatalf("recover: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("coredns pod evicted while node_automation_apiserver_rv_gap < 0")
		}

		// Clearing degraded backend gauge allows recovery.
		metrics.ForgetAPIBackend(backendIP)
		if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
			t.Fatalf("recover after gauge cleared: %v", err)
		}
		if testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("stale coredns pod should be evicted once backend gauge clears")
		}
	})

	t.Run("jwks_kid_skew > 0 vetoes bounce", func(t *testing.T) {
		const backendIP = "10.99.0.2"
		metrics.ObserveAPIBackendJWKSSkew(backendIP, true)
		t.Cleanup(func() { metrics.ForgetAPIBackend(backendIP) })

		cs := fake.NewSimpleClientset(
			cdnsPod("cdns-a", "10.0.0.1"),
			cdnsPod("cdns-b", "10.0.0.2"),
			cdnsDeployment(2, 2, nil),
		)
		w := newCDNSWatchdog(cs)
		if err := w.recover(ctx, []string{"cdns-a"}, nil, nil, 2); err != nil {
			t.Fatalf("recover: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("coredns pod evicted while node_automation_apiserver_jwks_kid_skew > 0")
		}
	})
}
