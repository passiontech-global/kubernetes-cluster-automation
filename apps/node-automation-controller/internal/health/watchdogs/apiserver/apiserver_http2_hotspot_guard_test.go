package apiserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestAPIServerHTTP2HotspotGuardSkewPersistenceAndRecovery(t *testing.T) {
	apiserverHTTP2HotspotSkewGauge.Reset()
	t.Cleanup(apiserverHTTP2HotspotSkewGauge.Reset)

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	skewed := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "apiserver_request_total"):
			if skewed {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"instance": "10.0.0.1:6443"}, Value: 40},
					{Labels: map[string]string{"instance": "10.0.0.2:6443"}, Value: 10},
					// Unready backend must be filtered out when EndpointSlice is present.
					{Labels: map[string]string{"instance": "10.0.0.3:6443"}, Value: 0},
				}
			}
			return []probetest.PromTestSample{
				{Labels: map[string]string{"instance": "10.0.0.1:6443"}, Value: 20},
				{Labels: map[string]string{"instance": "10.0.0.2:6443"}, Value: 18},
			}
		case strings.Contains(query, "apiserver_longrunning_requests"):
			if skewed {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"instance": "10.0.0.1:6443"}, Value: 200},
					{Labels: map[string]string{"instance": "10.0.0.2:6443"}, Value: 40},
				}
			}
			return []probetest.PromTestSample{
				{Labels: map[string]string{"instance": "10.0.0.1:6443"}, Value: 100},
				{Labels: map[string]string{"instance": "10.0.0.2:6443"}, Value: 90},
			}
		default:
			return nil
		}
	})

	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "kubernetes",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"10.0.0.3"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}},
		},
	}

	var escalated atomic.Int32
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escalated.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(escSrv.Close)

	cs := fake.NewSimpleClientset(es)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, HTTPClient: escSrv.Client()}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })
	d.Policy = pol
	chk := NewAPIServerHTTP2HotspotGuard(d)

	if tier := probefw.ResolveShedTier(CheckNameAPIServerHTTP2HotspotGuard, chk); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}

	// Sweep 1 at T0: tracks first-seen, does not fire yet.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass {
		t.Fatalf("expected PASS before 15m persistence window, got %+v", res1)
	}

	// Sweep 2 at T+16m: both request_rate (4.0x) and longrunning_requests (5.0x) fire.
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected FAIL after >=15m >3:1 skew")
	}
	if got := testutil.ToFloat64(apiserverHTTP2HotspotSkewGauge.WithLabelValues("request_rate", "10.0.0.1:6443")); got != 4.0 {
		t.Fatalf("request_rate skew gauge = %v, want 4.0", got)
	}
	if got := testutil.ToFloat64(apiserverHTTP2HotspotSkewGauge.WithLabelValues("longrunning_requests", "10.0.0.1:6443")); got != 5.0 {
		t.Fatalf("longrunning_requests skew gauge = %v, want 5.0", got)
	}
	evs, err := cs.EventsV1().Events("kube-system").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 APIServerHTTP2HotspotSkew Warning events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != apiserverHTTP2EventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}
	pol.ShutdownEscalation(context.Background())
	if got := escalated.Load(); got != 2 {
		t.Fatalf("expected 2 heal.Escalate deliveries on persisted skew, got %d", got)
	}

	// Recovery prunes gauges.
	skewed = false
	probetest.FreezeNow(d, base.Add(20*time.Minute))
	res3 := probetest.Drive(t, context.Background(), d, chk)
	if !res3.Pass {
		t.Fatalf("expected PASS on recovery, got %+v", res3)
	}
	if m := probetest.FindMetric(t, "node_automation_apiserver_http2_hotspot_skew", map[string]string{
		"signal": "request_rate", "hot_instance": "10.0.0.1:6443",
	}); m != nil {
		t.Fatalf("expected skew gauge pruned after recovery, got %v", m)
	}
}

func TestAPIServerHTTP2HotspotHostnameAndIdleZeroBackend(t *testing.T) {
	// Hostname/node-labeled Prometheus instance matching Ready backend aliases,
	// with a second Ready backend emitting no series (seeded as 0 -> 100%-vs-0% skew).
	backends := []readyAPIServerBackend{
		{canonical: "10.0.0.1", aliases: map[string]bool{"10.0.0.1": true, "cp-1": true, "kube-apiserver-cp-1": true}},
		{canonical: "10.0.0.2", aliases: map[string]bool{"10.0.0.2": true, "cp-2": true, "kube-apiserver-cp-2": true}},
	}
	samples := []promq.Sample{
		{Metric: map[string]string{"instance": "cp-1:6443"}, Value: 50},
	}
	skewed, _, hot, cold, maxV, minV := evaluateBackendSkew(samples, backends, apiserverHTTP2ReqRateFloor)
	if !skewed || hot != "cp-1:6443" || cold != "10.0.0.2" || maxV != 50 || minV != 0 {
		t.Fatalf("evaluateBackendSkew hostname+idle = (%v, hot=%q cold=%q max=%v min=%v), want skewed hot=cp-1:6443 cold=10.0.0.2 min=0",
			skewed, hot, cold, maxV, minV)
	}
}

func TestEtcdEarlyBoltDBFragAndMVCCCompactionLag(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	etcdBoltDBFragWarnGauge.Reset()
	etcdMVCCCompactionLagGauge.Reset()
	t.Cleanup(func() {
		etcdClusterIssueGauge.Reset()
		etcdBoltDBFragWarnGauge.Reset()
		etcdMVCCCompactionLagGauge.Reset()
	})

	base := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	compactionVal := 12345.0
	etcd0DBBytes := float64(600 * 1024 * 1024)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "etcd_mvcc_db_total_size_in_bytes"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: etcd0DBBytes},      // >512MiB
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 256 * 1024 * 1024}, // <512MiB
			}
		case strings.Contains(query, "etcd_mvcc_db_total_size_in_use_in_bytes"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 200 * 1024 * 1024}, // 66.7% frag
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 100 * 1024 * 1024}, // 60.9% frag, <512MiB
			}
		case strings.Contains(query, "etcd_debugging_mvcc_db_compaction_keys_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: compactionVal},
			}
		default:
			return nil
		}
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewEtcdClusterHealthGuardCheck(d)

	// Cycle 1: BoltDB >512MiB early warn fires for etcd-0 only; MVCC compaction lag needs 3 cycles.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)
	if got := testutil.ToFloat64(etcdBoltDBFragWarnGauge.WithLabelValues("main", "etcd-0")); got != 1 {
		t.Fatalf("expected boltdb frag warning=1 for etcd-0 (>512MiB), got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_etcd_boltdb_fragmentation_warning", map[string]string{"cluster": "main", "member": "etcd-1"}); m != nil {
		t.Fatalf("etcd-1 (<512MiB) must not fire early BoltDB warning")
	}
	if m := probetest.FindMetric(t, "node_automation_etcd_mvcc_compaction_lag", map[string]string{"cluster": "main", "member": "etcd-0"}); m != nil {
		t.Fatalf("MVCC compaction lag must not fire on cycle 1")
	}

	// Cycle 2 (+8m): still stalled (2 cycles, <15m) -> not yet.
	probetest.FreezeNow(d, base.Add(8*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if m := probetest.FindMetric(t, "node_automation_etcd_mvcc_compaction_lag", map[string]string{"cluster": "main", "member": "etcd-0"}); m != nil {
		t.Fatalf("MVCC compaction lag must not fire on cycle 2 (<15m)")
	}

	// Cycle 3 (+16m) with FLAT DB size -> must NOT fire without DB growth.
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if m := probetest.FindMetric(t, "node_automation_etcd_mvcc_compaction_lag", map[string]string{"cluster": "main", "member": "etcd-0"}); m != nil {
		t.Fatalf("MVCC compaction lag must not fire when DB size has not grown")
	}

	// Cycle 4 (+18m) with DB growth while compaction keys remain stalled -> fires metric, Finding (Pass=false), + Warning Event!
	etcd0DBBytes = float64(640 * 1024 * 1024)
	probetest.FreezeNow(d, base.Add(18*time.Minute))
	resLag := probetest.Drive(t, context.Background(), d, chk)
	if resLag.Pass || !strings.Contains(resLag.Why, "MVCC compaction lag") {
		t.Fatalf("expected MVCC compaction lag finding (Pass=false), got %+v", resLag)
	}
	if got := testutil.ToFloat64(etcdMVCCCompactionLagGauge.WithLabelValues("main", "etcd-0")); got != 1 {
		t.Fatalf("expected mvcc compaction lag=1 after >=15m stall with DB growth, got %v", got)
	}
	evs, err := cs.EventsV1().Events(etcdEventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list kube-system events: %v", err)
	}
	hasFragEv, hasCompactEv := false, false
	for _, ev := range evs.Items {
		if ev.Reason == etcdBoltDBFragWarnEventReason {
			hasFragEv = true
		}
		if ev.Reason == etcdMVCCCompactionLagEventReason {
			hasCompactEv = true
		}
	}
	if !hasFragEv || !hasCompactEv {
		t.Fatalf("expected both EtcdBoltDBFragmentationWarning and EtcdMVCCCompactionLag events, got frag=%v compact=%v", hasFragEv, hasCompactEv)
	}

	// Cycle 5: compaction counter advances -> gauge clears.
	compactionVal = 20000.0
	probetest.FreezeNow(d, base.Add(22*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if m := probetest.FindMetric(t, "node_automation_etcd_mvcc_compaction_lag", map[string]string{"cluster": "main", "member": "etcd-0"}); m != nil {
		t.Fatalf("expected MVCC compaction lag cleared once counter advances")
	}
}

func TestFluxProgressingGate5FailClosedOnSecret403(t *testing.T) {
	cs := fake.NewSimpleClientset()
	forbid := func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("rbac denied"))
	}
	cs.PrependReactor("list", "secrets", forbid)
	dyn := probetest.OpDyn()
	dyn.PrependReactor("list", "secrets", forbid)
	d := probetest.NewDeps(cs, dyn)
	c, _ := newOperatorWorkqueueCheckWithSpec(d)
	hr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata":   map[string]any{"namespace": "apps", "name": "demo"},
	}}
	pending, err := c.hasRecentPendingHelmSecret(context.Background(), hr, 5*time.Minute, time.Now(), map[string]fluxProgSecretMemoEntry{})
	if err != nil {
		t.Fatalf("expected nil error on 403 fail-closed, got %v", err)
	}
	if !pending {
		t.Fatal("Gate 5 must fail CLOSED (return true) on 403 Forbidden listing Helm secrets")
	}
}

func TestOperatorWorkqueueObserveOnlyKRONDoesNotPatchCR(t *testing.T) {
	base := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	rgd := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kro.run/v1",
		"kind":       "ResourceGraphDefinition",
		"metadata": map[string]any{
			"name":              "webapp",
			"uid":               "rgd-uid-1",
			"generation":        int64(2),
			"creationTimestamp": base.Add(-1 * time.Hour).Format(time.RFC3339),
		},
		"status": map[string]any{
			"conditions": []any{},
		},
	}}
	kroPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kro-system",
			Name:      "kro-0",
			Labels:    map[string]string{"app.kubernetes.io/name": "kro"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(kroPod)
	dyn := probetest.OpDyn(rgd)
	patchCount := 0
	dyn.PrependReactor("patch", "resourcegraphdefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	chk := NewOperatorWorkqueueCheck(d)

	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(25*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)

	if patchCount != 0 {
		t.Fatalf("observeOnly kro target must NOT patch %s onto CRs, saw %d patches", kube.AnnoFirstSeenOperatorWorkqueue, patchCount)
	}
	_ = k8smeta.GVRKRORGD
}

func TestAPIServerHTTP2HotspotPodFallbackIncludesAllReadyPods(t *testing.T) {
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-apiserver-cp1", Labels: map[string]string{"component": "kube-apiserver"}},
		Spec:       corev1.PodSpec{NodeName: "cp1"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.0.0.1",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-apiserver-cp2", Labels: map[string]string{"component": "kube-apiserver"}},
		Spec:       corev1.PodSpec{NodeName: "cp2"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.0.0.2",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	d := probetest.NewDeps(fake.NewSimpleClientset(pod1, pod2), probetest.OpDyn())
	backends := readyAPIServerBackends(t.Context(), d)
	if len(backends) != 2 {
		t.Fatalf("readyAPIServerBackends without EndpointSlices = %d backends (%+v), want 2", len(backends), backends)
	}
}

func TestAPIServerHTTP2HotspotDualStackNoFalsePositive(t *testing.T) {
	sliceV4 := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "kubernetes-v4",
			Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.0.0.1", "fd00::1"}, NodeName: ptr.To("cp1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"10.0.0.2", "fd00::2"}, NodeName: ptr.To("cp2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		},
	}
	d := probetest.NewDeps(fake.NewSimpleClientset(sliceV4), probetest.OpDyn())
	backends := readyAPIServerBackends(t.Context(), d)
	if len(backends) != 2 {
		t.Fatalf("dual-stack readyAPIServerBackends = %d, want 2 (1 per physical backend)", len(backends))
	}
	// Prometheus scrapes only IPv4 addresses; neither backend should be seeded as 0.
	samples := []promq.Sample{
		{Metric: map[string]string{"instance": "10.0.0.1:6443"}, Value: 100},
		{Metric: map[string]string{"instance": "10.0.0.2:6443"}, Value: 95},
	}
	skewed, ratio, hot, cold, _, _ := evaluateBackendSkew(samples, backends, 10)
	if skewed {
		t.Fatalf("dual-stack balanced IPv4 scrape falsely flagged skew: ratio=%.2f hot=%s cold=%s", ratio, hot, cold)
	}
}

func TestAPIServerHTTP2HotspotDualStackSeparateEndpointSlicesMergeViaPods(t *testing.T) {
	// Realistic dual-stack default/kubernetes EndpointSlices: separate IPv4 and
	// IPv6 slices with NO TargetRef and NO NodeName (Addresses only).
	sliceV4 := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "kubernetes-ipv4",
			Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		},
	}
	sliceV6 := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "kubernetes-ipv6",
			Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
		},
		AddressType: discoveryv1.AddressTypeIPv6,
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"fd00::1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"fd00::2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		},
	}
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "kube-apiserver-cp1",
			Labels: map[string]string{"component": "kube-apiserver"},
		},
		Spec: corev1.PodSpec{NodeName: "cp1"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.0.0.1",
			PodIPs:     []corev1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}},
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "kube-apiserver-cp2",
			Labels: map[string]string{"component": "kube-apiserver"},
		},
		Spec: corev1.PodSpec{NodeName: "cp2"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.0.0.2",
			PodIPs:     []corev1.PodIP{{IP: "10.0.0.2"}, {IP: "fd00::2"}},
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	d := probetest.NewDeps(fake.NewSimpleClientset(sliceV4, sliceV6, pod1, pod2), probetest.OpDyn())
	// Run multiple iterations to verify determinism against Go map iteration order.
	for i := 0; i < 20; i++ {
		backends := readyAPIServerBackends(t.Context(), d)
		if len(backends) != 2 {
			t.Fatalf("iter %d: dual-stack separate EndpointSlices = %d backends (%+v), want 2 merged", i, len(backends), backends)
		}
		if backends[0].canonical != "10.0.0.1" || backends[1].canonical != "10.0.0.2" {
			t.Fatalf("iter %d: non-deterministic canonicals = [%q, %q], want [10.0.0.1, 10.0.0.2]",
				i, backends[0].canonical, backends[1].canonical)
		}
		if !backends[0].aliases["fd00::1"] || !backends[1].aliases["fd00::2"] {
			t.Fatalf("iter %d: IPv6 aliases not merged into primary backends: %+v", i, backends)
		}
		// Prometheus scrapes IPv4 only -> no phantom 0-RPS backend!
		samples := []promq.Sample{
			{Metric: map[string]string{"instance": "10.0.0.1:6443"}, Value: 100},
			{Metric: map[string]string{"instance": "10.0.0.2:6443"}, Value: 95},
		}
		if skewed, ratio, hot, cold, _, _ := evaluateBackendSkew(samples, backends, 10); skewed {
			t.Fatalf("iter %d: dual-stack separate slices falsely flagged skew: ratio=%.2f hot=%s cold=%s", i, ratio, hot, cold)
		}
	}
}
