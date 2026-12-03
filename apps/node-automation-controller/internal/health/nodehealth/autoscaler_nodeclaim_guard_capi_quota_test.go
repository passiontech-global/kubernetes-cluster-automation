package nodehealth

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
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

func makeCAPIPausedObj(apiVersion, kind, ns, name, uid string, paused string) *unstructured.Unstructured {
	annos := map[string]any{}
	if paused != "" {
		annos[nodeClaimCAPIPausedAnno] = paused
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]any{
			"namespace":   ns,
			"name":        name,
			"uid":         uid,
			"annotations": annos,
		},
	}}
}

func TestAutoscalerNodeClaimGuard_CAPIPausedForgotten(t *testing.T) {
	t.Cleanup(func() { capiPausedForgottenGauge.Reset() })
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	cl := makeCAPIPausedObj("cluster.x-k8s.io/v1beta1", "Cluster", "capi-clusters", "prod-eu", "cl-1", "true")
	md := makeCAPIPausedObj("cluster.x-k8s.io/v1beta1", "MachineDeployment", "capi-clusters", "workers-a", "md-1", "true")
	kcp := makeCAPIPausedObj("controlplane.cluster.x-k8s.io/v1beta1", "KubeadmControlPlane", "capi-clusters", "prod-cp", "kcp-1", "true")
	mhc := makeCAPIPausedObj("cluster.x-k8s.io/v1beta1", "MachineHealthCheck", "capi-clusters", "workers-mhc", "mhc-1", "true")
	unpaused := makeCAPIPausedObj("cluster.x-k8s.io/v1beta1", "MachineDeployment", "capi-clusters", "active-md", "md-2", "false")

	kinds := testutil.DynListKinds()
	for _, target := range nodeClaimCAPIPausedTargets {
		kinds[target.gvr] = target.kind + "List"
	}
	dyn := testutil.NewFakeDyn(kinds, cl, md, kcp, mhc, unpaused)
	cs := fake.NewSimpleClientset()

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	// Sweep 1 (T0): arms FirstSeenLedger, passes without gauge or event.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if !res1.Pass {
		t.Fatalf("sweep 1 must arm without failing, got %+v", res1)
	}
	if g := probetest.FindMetric(t, "node_automation_capi_paused_forgotten",
		map[string]string{"kind": "Cluster", "namespace": "capi-clusters", "name": "prod-eu"}); g != nil {
		t.Fatalf("expected no gauge before 24h, got %v", g)
	}

	// Sweep 2 (+23h): still <24h -> passes.
	probetest.FreezeNow(p, base.Add(23*time.Hour))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass at +23h, got %+v", res)
	}

	// Sweep 3 (+24h01m): all 4 paused CAPI kinds flagged, unpaused skipped.
	probetest.FreezeNow(p, base.Add(24*time.Hour+time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatalf("expected FAIL after 24h paused, got %+v", res3)
	}
	for _, tc := range []struct{ kind, name string }{
		{"Cluster", "prod-eu"},
		{"MachineDeployment", "workers-a"},
		{"KubeadmControlPlane", "prod-cp"},
		{"MachineHealthCheck", "workers-mhc"},
	} {
		if g := probetest.FindMetric(t, "node_automation_capi_paused_forgotten",
			map[string]string{"kind": tc.kind, "namespace": "capi-clusters", "name": tc.name}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected paused gauge=1 for %s/%s, got %v", tc.kind, tc.name, g)
		}
	}
	if g := probetest.FindMetric(t, "node_automation_capi_paused_forgotten",
		map[string]string{"kind": "MachineDeployment", "namespace": "capi-clusters", "name": "active-md"}); g != nil {
		t.Fatalf("unexpected paused gauge for paused=false MachineDeployment, got %v", g)
	}

	evs, err := cs.EventsV1().Events("capi-clusters").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 CAPIPausedForgotten events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != nodeClaimCAPIPausedEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Sweep 4: unpause Cluster -> gauge pruned for Cluster while others stay.
	uCl, err := dyn.Resource(nodeClaimCAPIPausedTargets[0].gvr).Namespace("capi-clusters").Get(t.Context(), "prod-eu", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	delete(uCl.Object["metadata"].(map[string]any)["annotations"].(map[string]any), nodeClaimCAPIPausedAnno)
	if _, err := dyn.Resource(nodeClaimCAPIPausedTargets[0].gvr).Namespace("capi-clusters").Update(t.Context(), uCl, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(24*time.Hour+10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if g := probetest.FindMetric(t, "node_automation_capi_paused_forgotten",
		map[string]string{"kind": "Cluster", "namespace": "capi-clusters", "name": "prod-eu"}); g != nil {
		t.Fatalf("expected unpaused Cluster gauge pruned, got %v", g)
	}
}

func TestAutoscalerNodeClaimGuard_CloudNetworkQuotaPresenceAndDetection(t *testing.T) {
	t.Cleanup(func() { cloudNetworkQuotaExhaustedGauge.Reset() })
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("bare-metal cluster without cloud providerID or Karpenter/CAPI objects skips event scan", func(t *testing.T) {
		cloudNetworkQuotaExhaustedGauge.Reset()
		bmNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "baremetal-01"},
			Spec:       corev1.NodeSpec{ProviderID: "k0s://baremetal-01"},
		}
		strayEv := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "stray-ev", CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "InsufficientFreeAddressesInSubnet",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "p1"},
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		}
		cs := fake.NewSimpleClientset(bmNode, strayEv)
		eventsListed := false
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			eventsListed = true
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || eventsListed {
			t.Fatalf("expected clean Pass with zero Event LISTs on bare-metal cluster, got res=%+v eventsListed=%v", res, eventsListed)
		}
	})

	t.Run("cloud providerID node scans Warning Events with RV=0 and detects all 4 quota signatures", func(t *testing.T) {
		cloudNetworkQuotaExhaustedGauge.Reset()
		awsNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "ip-10-0-1-12"},
			Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-0123456789abcdef0"},
		}
		evSubnet := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-subnet", CreationTimestamp: metav1.NewTime(base.Add(-3 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "FailedCreatePodSandBox",
			Message:        "rpc error: InsufficientFreeAddressesInSubnet: Not enough IP addresses available",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
			LastTimestamp:  metav1.NewTime(base.Add(-3 * time.Minute)),
		}
		evRoute := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "kube-system", Name: "ev-route", CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "RouteLimitExceeded",
			Message:        "The maximum number of routes has been reached",
			InvolvedObject: corev1.ObjectReference{Kind: "Node", Name: "ip-10-0-1-12"},
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		}
		evENI := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "kube-system", Name: "ev-eni", CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "MaxENIsExceeded",
			InvolvedObject: corev1.ObjectReference{Kind: "Node", Name: "ip-10-0-1-12"},
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		}
		evQuota := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "capi-system", Name: "ev-quota", CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "FailedCreate",
			Message:        "QuotaExceeded for vCPU/ENI allocation",
			InvolvedObject: corev1.ObjectReference{Kind: "Machine", Namespace: "capi-system", Name: "m-1"},
			LastTimestamp:  metav1.NewTime(base.Add(-1 * time.Minute)),
		}
		evStale := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-stale", CreationTimestamp: metav1.NewTime(base.Add(-45 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "InsufficientFreeAddressesInSubnet",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "old-pod"},
			LastTimestamp:  metav1.NewTime(base.Add(-45 * time.Minute)),
		}
		evNormal := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-normal", CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Minute))},
			Type:           corev1.EventTypeNormal,
			Reason:         "QuotaExceeded",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "normal-pod"},
			LastTimestamp:  metav1.NewTime(base.Add(-1 * time.Minute)),
		}

		cs := fake.NewSimpleClientset(awsNode, evSubnet, evRoute, evENI, evQuota, evStale, evNormal)
		var eventListCalls int
		cs.PrependReactor("list", "events", func(action ktesting.Action) (bool, runtime.Object, error) {
			if _, ok := action.(ktesting.ListAction); ok {
				eventListCalls++
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || eventListCalls != 1 {
			t.Fatalf("expected FAIL with 1 shared AllEvents list, got res=%+v eventListCalls=%d", res, eventListCalls)
		}
		for _, tc := range []struct{ ns, kind, name, reason string }{
			{"apps", "Pod", "api-0", "InsufficientFreeAddressesInSubnet"},
			{"kube-system", "Node", "ip-10-0-1-12", "RouteLimitExceeded"},
			{"kube-system", "Node", "ip-10-0-1-12", "MaxENIsExceeded"},
			{"capi-system", "Machine", "m-1", "QuotaExceeded"},
		} {
			if g := probetest.FindMetric(t, "node_automation_cloud_network_quota_exhausted",
				map[string]string{"namespace": tc.ns, "kind": tc.kind, "name": tc.name, "reason": tc.reason}); g == nil || g.GetGauge().GetValue() != 1 {
				t.Fatalf("expected quota gauge=1 for %+v, got %v", tc, g)
			}
		}
		if g := probetest.FindMetric(t, "node_automation_cloud_network_quota_exhausted",
			map[string]string{"namespace": "apps", "kind": "Pod", "name": "old-pod", "reason": "InsufficientFreeAddressesInSubnet"}); g != nil {
			t.Fatalf("stale >30m event must not be flagged, got %v", g)
		}
		if g := probetest.FindMetric(t, "node_automation_cloud_network_quota_exhausted",
			map[string]string{"namespace": "apps", "kind": "Pod", "name": "normal-pod", "reason": "QuotaExceeded"}); g != nil {
			t.Fatalf("Normal event must not be flagged, got %v", g)
		}

		evsApps, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evsApps.Items) != 1 || evsApps.Items[0].Reason != nodeClaimCloudQuotaEventReason {
			t.Fatalf("expected 1 %s event in apps, got %+v", nodeClaimCloudQuotaEventReason, evsApps.Items)
		}

		// Advance +40m so all events age out -> gauges pruned and check passes.
		probetest.FreezeNow(p, base.Add(40*time.Minute))
		resAged := probetest.Drive(t, t.Context(), p, chk)
		if !resAged.Pass {
			t.Fatalf("expected Pass after events aged out, got %+v", resAged)
		}
		if g := probetest.FindMetric(t, "node_automation_cloud_network_quota_exhausted",
			map[string]string{"namespace": "apps", "kind": "Pod", "name": "api-0", "reason": "InsufficientFreeAddressesInSubnet"}); g != nil {
			t.Fatalf("expected aged quota gauge pruned, got %v", g)
		}
	})

	t.Run("Karpenter object presence triggers event scan even on non-cloud node", func(t *testing.T) {
		cloudNetworkQuotaExhaustedGauge.Reset()
		np := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "karpenter.sh/v1",
			"kind":       "NodePool",
			"metadata":   map[string]any{"name": "default", "uid": "np-1"},
		}}
		ev := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "kube-system", Name: "ev-karp", CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
			Type:           corev1.EventTypeWarning,
			Reason:         "QuotaExceeded",
			InvolvedObject: corev1.ObjectReference{Kind: "NodeClaim", Name: "nc-1"},
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		}
		kinds := testutil.DynListKinds()
		kinds[nodeClaimGVRNodePool] = "NodePoolList"
		dyn := testutil.NewFakeDyn(kinds, np)
		cs := fake.NewSimpleClientset(ev)

		p := probetest.NewDeps(cs, dyn)
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || !strings.Contains(res.Why, "QuotaExceeded") {
			t.Fatalf("expected QuotaExceeded failure when Karpenter NodePool exists, got %+v", res)
		}
	})
}

func TestAutoscalerNodeClaimGuard_PreservesFirstSeenOnTransientErrorAnd403(t *testing.T) {
	t.Cleanup(func() {
		capiPausedForgottenGauge.Reset()
		nodeClaimStuckGauge.Reset()
	})
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	cl := makeCAPIPausedObj("cluster.x-k8s.io/v1beta1", "Cluster", "capi-clusters", "prod-eu", "cl-1", "true")
	casCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: nodeClaimCASConfigMapNS, Name: nodeClaimCASConfigMapName},
		Data:       map[string]string{"status": "Health: Unhealthy\nFailedToScaleDown: nodegroup-a"},
	}

	kinds := testutil.DynListKinds()
	for _, target := range nodeClaimCAPIPausedTargets {
		kinds[target.gvr] = target.kind + "List"
	}
	dyn := testutil.NewFakeDyn(kinds, cl)
	cs := fake.NewSimpleClientset(casCM)

	var clusterErr error
	var cmErr error
	dyn.PrependReactor("list", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
		if clusterErr != nil {
			return true, nil, clusterErr
		}
		return false, nil, nil
	})
	cs.PrependReactor("get", "configmaps", func(action ktesting.Action) (bool, runtime.Object, error) {
		ga := action.(ktesting.GetAction)
		if ga.GetNamespace() == nodeClaimCASConfigMapNS && ga.GetName() == nodeClaimCASConfigMapName && cmErr != nil {
			return true, nil, cmErr
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	// Sweep 1 (T0): arms capi-paused/Cluster/capi-clusters/prod-eu and cas/FailedToScaleDown.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 must arm cleanly, got %+v", res)
	}

	// Sweep 2 (+10m): transient errors -> firstSeen timestamps must NOT be wiped.
	clusterErr = fmt.Errorf("apiserver timeout")
	cmErr = fmt.Errorf("apiserver timeout")
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Sweep 3 (+20m): 403 Forbidden -> firstSeen timestamps must STILL be preserved.
	clusterErr = apierrors.NewForbidden(schema.GroupResource{Group: "cluster.x-k8s.io", Resource: "clusters"}, "", fmt.Errorf("rbac"))
	cmErr = apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, nodeClaimCASConfigMapName, fmt.Errorf("rbac"))
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	res403 := probetest.Drive(t, t.Context(), p, chk)
	if res403.Infra != nil {
		t.Fatalf("403 must not emit Infra error, got %v", res403.Infra)
	}

	// Sweep 4 (+61m): errors clear -> cas/FailedToScaleDown (>=1h from T0!) fires immediately.
	clusterErr = nil
	cmErr = nil
	probetest.FreezeNow(p, base.Add(61*time.Minute))
	resCAS := probetest.Drive(t, t.Context(), p, chk)
	if resCAS.Pass || !strings.Contains(resCAS.Why, "FailedToScaleDown") {
		t.Fatalf("expected cas/FailedToScaleDown clock preserved from T0, got %+v", resCAS)
	}

	// Sweep 5 (+24h01m): Cluster paused >=24h from T0 fires, AND 403 on Sweep 6 carries the gauge!
	probetest.FreezeNow(p, base.Add(24*time.Hour+time.Minute))
	resCAPI := probetest.Drive(t, t.Context(), p, chk)
	if resCAPI.Pass || !strings.Contains(resCAPI.Why, "CAPI Cluster") {
		t.Fatalf("expected capi-paused/Cluster clock preserved from T0, got %+v", resCAPI)
	}
	clusterErr = apierrors.NewForbidden(schema.GroupResource{Group: "cluster.x-k8s.io", Resource: "clusters"}, "", fmt.Errorf("rbac"))
	probetest.FreezeNow(p, base.Add(24*time.Hour+5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if g := probetest.FindMetric(t, "node_automation_capi_paused_forgotten",
		map[string]string{"kind": "Cluster", "namespace": "capi-clusters", "name": "prod-eu"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected CarryLedgerTo on 403 to preserve paused gauge=1, got %v", g)
	}
}
