package lifecycle

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	nacTestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

func makeWorkerWithReady(name string, ready bool, lbls map[string]string) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: lbls,
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: status},
			},
		},
	}
}

func makeFARTemplate(ns, name, agent, secretName string, shared map[string]any, nodePlug map[string]any, selector map[string]any) *unstructured.Unstructured {
	tmplSpec := map[string]any{
		"agent":            agent,
		"sharedparameters": shared,
		"nodeparameters": map[string]any{
			"--plug": nodePlug,
		},
	}
	if secretName != "" {
		tmplSpec["secretName"] = secretName
	}
	if selector != nil {
		tmplSpec["nodeSelector"] = selector
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata": map[string]any{
				"namespace": ns,
				"name":      name,
				"uid":       "tmpl-uid-" + name,
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": tmplSpec,
				},
			},
		},
	}
}

func TestFenceReadinessGuardCRDAbsentNoop(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	// NewDynamicClient (without FAR Template GVR) simulates CRD not installed.
	cs := fake.NewSimpleClientset(makeWorkerWithReady("worker-1", true, nil))
	dyn := nacTestutil.NewDynamicClient()
	d := probetest.NewDeps(cs, dyn)
	chk := NewFenceReadinessGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean PASS no-op when CRD absent, got %+v", res)
	}
}

func TestFenceReadinessGuardHealthyContaboAndHeavyCadence(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-1","expires_in":300}`))
		case strings.HasPrefix(r.URL.Path, "/v1/compute/instances"):
			listCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"instanceId":101,"name":"worker-1","displayName":"w1","status":"running","ipConfig":{"v4":{"ip":"10.0.0.10"}}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, map[string]string{"fence-provider": "contabo"}),
		// Non-matching Ready worker should not trigger missing_node_mapping.
		makeWorkerWithReady("worker-other", true, map[string]string{"fence-provider": "datahub"}),
		// Control plane should not be checked as worker.
		makeWorkerWithReady("cp-1", true, map[string]string{"node-role.kubernetes.io/control-plane": ""}),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "contabo-creds"},
			Data: map[string][]byte{
				"client-id":     []byte("cid"),
				"client-secret": []byte("csec"),
				"username":      []byte("user"),
				"password":      []byte("pass"),
			},
		},
	)
	tmpl := makeFARTemplate("medik8s", "contabo-tmpl", "fence_contabo", "contabo-creds",
		map[string]any{
			"--api-url":  srv.URL + "/v1",
			"--auth-url": srv.URL + "/token",
		},
		map[string]any{"worker-1": "101"},
		map[string]any{"fence-provider": "contabo"},
	)
	dyn := probetest.OpDyn(tmpl)

	base := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	// Inject srv.Client() so httptest.Server on 127.0.0.1 is reachable in tests;
	// production BlockLoopbackLinkLocal SSRF rejection is covered by dedicated tests.
	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(_ string, params map[string]string) (fenceprobe.StatusLister, error) {
			return fenceprobe.NewContaboClient(fenceprobe.ContaboConfig{
				APIURL:       params["api-url"],
				AuthURL:      params["auth-url"],
				ClientID:     params["client-id"],
				ClientSecret: params["client-secret"],
				Username:     params["username"],
				Password:     params["password"],
				HTTPClient:   srv.Client(),
			})
		},
	})

	// Run 1 at T0 executes provider list once.
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass {
		t.Fatalf("expected PASS on healthy Contabo template, got %+v", res1)
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 provider list call, got %d", got)
	}

	// Run 2 at T+5m is inside 30m HeavyCadence -> cached PASS without calling provider.
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if !res2.Pass || listCalls.Load() != 1 {
		t.Fatalf("expected cached HeavyCadence PASS at +5m (calls=%d), got %+v", listCalls.Load(), res2)
	}

	// Run 3 at T+31m refreshes provider call.
	probetest.FreezeNow(d, base.Add(31*time.Minute))
	res3 := probetest.Drive(t, context.Background(), d, chk)
	if !res3.Pass || listCalls.Load() != 2 {
		t.Fatalf("expected refreshed PASS at +31m (calls=%d), got %+v", listCalls.Load(), res3)
	}
}

func TestFenceReadinessGuardMissingMappingMissingSecretAndEscalationAfter1h(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var (
		escMu   sync.Mutex
		escEvts []heal.EscalationEvent
	)
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		escMu.Lock()
		escEvts = append(escEvts, ev)
		escMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	base := time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)
	now := base
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        clock,
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	var listCalls atomic.Int32
	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-unmapped", true, nil),
	)
	// Template has no Secret created yet -> BOTH missing_node_mapping AND missing_secret!
	tmpl := makeFARTemplate("medik8s", "datahub-tmpl", "fence_datahub", "missing-sec",
		map[string]any{},
		map[string]any{},
		nil,
	)
	dyn := probetest.OpDyn(tmpl)

	d := probetest.NewDeps(cs, dyn)
	d.Policy = pol
	probetest.FreezeNow(d, now)

	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
			listCalls.Add(1)
			return &stubFenceLister{}, nil
		},
	})

	// Sweep 1 at T0: emits gauges + Warning Event, NO escalation yet (<1h).
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected FAIL on missing mapping and missing secret")
	}
	if listCalls.Load() != 0 {
		t.Fatalf("expected 0 provider API calls when secret is missing, got %d", listCalls.Load())
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/datahub-tmpl", "worker-unmapped", "datahub", fenceReasonMissingNodeMapping)); got != 1 {
		t.Fatalf("missing_node_mapping gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/datahub-tmpl", "", "datahub", fenceReasonMissingSecret)); got != 1 {
		t.Fatalf("missing_secret gauge = %v, want 1", got)
	}
	evs, err := cs.EventsV1().Events("medik8s").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 {
		t.Fatalf("expected FenceReadinessDegraded Warning Events, got %d (err=%v)", len(evs.Items), err)
	}

	// Sweep 2 at T+61m (>1h) escalates via heal.Escalate!
	nowMu.Lock()
	now = base.Add(61 * time.Minute)
	nowMu.Unlock()
	probetest.FreezeNow(d, now)

	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected FAIL at T+61m")
	}
	pol.ShutdownEscalation(context.Background())

	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvts) != 2 {
		t.Fatalf("expected 2 escalations after >1h (missing_node_mapping + missing_secret), got %d: %+v", len(escEvts), escEvts)
	}
}

func TestFenceReadinessGuardAuthFailedUnreachableAndInstanceNotFound(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		makeWorkerWithReady("worker-2", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "virt-creds"},
			Data: map[string][]byte{
				"api-url":  []byte("https://panel.example.com:4083"),
				"api-key":  []byte("vk"),
				"api-pass": []byte("vp"),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "dh-creds"},
			Data: map[string][]byte{
				"api-key": []byte("dhk"),
			},
		},
	)

	t1 := makeFARTemplate("medik8s", "virt-auth", "fence_virtualizor", "virt-creds",
		map[string]any{}, map[string]any{"worker-1": "11", "worker-2": "12"}, nil)
	t2 := makeFARTemplate("medik8s", "dh-inst", "fence_datahub", "dh-creds",
		map[string]any{}, map[string]any{"worker-1": "10.0.0.1", "worker-2": "10.0.0.99"}, nil)

	d := probetest.NewDeps(cs, probetest.OpDyn(t1, t2))
	base := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)

	var calls sync.Mutex
	counts := map[string]int{}
	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(provider string, _ map[string]string) (fenceprobe.StatusLister, error) {
			calls.Lock()
			counts[provider]++
			calls.Unlock()
			switch provider {
			case fenceProviderVirtualizr:
				return &stubFenceLister{listErr: errors.New("HTTP 401 unauthorized")}, nil
			case fenceProviderDatahub:
				return &stubFenceLister{instances: []fenceprobe.Instance{{ID: "vps-1", IPs: []string{"10.0.0.1"}}}}, nil
			default:
				return &stubFenceLister{listErr: errors.New("connection refused")}, nil
			}
		},
	})

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL for auth_failed + instance_not_found")
	}
	if counts[fenceProviderVirtualizr] != 1 || counts[fenceProviderDatahub] != 1 {
		t.Fatalf("expected max 1 provider list call per template, got %v", counts)
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/virt-auth", "", "virtualizor", fenceReasonAuthFailed)); got != 1 {
		t.Fatalf("auth_failed gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/dh-inst", "worker-2", "datahub", fenceReasonInstanceNotFound)); got != 1 {
		t.Fatalf("instance_not_found gauge for worker-2 = %v, want 1", got)
	}
	if m := probetest.FindMetric(t, "node_automation_fence_readiness_unhealthy", map[string]string{
		"template": "medik8s/dh-inst", "node": "worker-1",
	}); m != nil {
		t.Fatal("worker-1 found in instances must not emit unhealthy gauge")
	}
	if got := classifyFenceError(errors.New("dial tcp 10.0.0.5:443: i/o timeout")); got != fenceReasonProviderUnreachable {
		t.Fatalf("classify timeout = %q, want provider_unreachable", got)
	}
}

type stubFenceLister struct {
	instances []fenceprobe.Instance
	listErr   error
}

func (s *stubFenceLister) CheckAuth(context.Context) error { return s.listErr }
func (s *stubFenceLister) ListInstances(context.Context) ([]fenceprobe.Instance, error) {
	return s.instances, s.listErr
}
func (s *stubFenceLister) GetPowerStatus(context.Context, string) (fenceprobe.PowerState, error) {
	return fenceprobe.PowerOn, s.listErr
}

func captureEscalationServer(t *testing.T) (*httptest.Server, *sync.Mutex, *[]heal.EscalationEvent) {
	t.Helper()
	var mu sync.Mutex
	var events []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &events
}

func TestFenceReadinessGuardInstanceAmbiguousAndEscalation(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	escSrv, escMu, escEvts := captureEscalationServer(t)
	base := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "contabo-creds"},
			Data: map[string][]byte{
				"client-id":     []byte("cid"),
				"client-secret": []byte("csec"),
				"username":      []byte("u"),
				"password":      []byte("p"),
			},
		},
	)
	tmpl := makeFARTemplate("medik8s", "contabo-tmpl", "fence_contabo", "contabo-creds",
		map[string]any{}, map[string]any{"worker-1": "worker-dup"}, nil)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	d.Policy = pol
	probetest.FreezeNow(d, base)

	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
			return &stubFenceLister{
				instances: []fenceprobe.Instance{
					{ID: "101", Alias: "worker-dup", Names: []string{"worker-dup"}, IPs: []string{"10.0.0.1"}},
					{ID: "102", Alias: "worker-dup", Names: []string{"worker-dup"}, IPs: []string{"10.0.0.2"}},
				},
			}, nil
		},
	})

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL on instance_ambiguous")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/contabo-tmpl", "worker-1", "contabo", fenceReasonInstanceAmbiguous)); got != 1 {
		t.Fatalf("instance_ambiguous gauge = %v, want 1", got)
	}
	pol.ShutdownEscalation(context.Background())

	escMu.Lock()
	defer escMu.Unlock()
	if len(*escEvts) != 1 || (*escEvts)[0].GuardrailReason != fenceReasonInstanceAmbiguous {
		t.Fatalf("expected 1 instance_ambiguous escalation, got %+v", *escEvts)
	}
}

func TestFenceReadinessGuardTemplateAmbiguousAndEscalation(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	escSrv, escMu, escEvts := captureEscalationServer(t)
	base := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, map[string]string{"pool": "a"}),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "dh-creds"},
			Data:       map[string][]byte{"api-key": []byte("dhk")},
		},
	)
	t1 := makeFARTemplate("medik8s", "dh-a", "fence_datahub", "dh-creds",
		map[string]any{}, map[string]any{"worker-1": "10.0.0.1"}, map[string]any{"pool": "a"})
	t2 := makeFARTemplate("medik8s", "dh-b", "fence_datahub", "dh-creds",
		map[string]any{}, map[string]any{"worker-1": "10.0.0.1"}, map[string]any{"pool": "a"})

	d := probetest.NewDeps(cs, probetest.OpDyn(t1, t2))
	d.Policy = pol
	probetest.FreezeNow(d, base)

	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
			return &stubFenceLister{
				instances: []fenceprobe.Instance{{ID: "vps-1", IPs: []string{"10.0.0.1"}}},
			}, nil
		},
	})

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL on template_ambiguous")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/dh-a", "worker-1", "datahub", fenceReasonTemplateAmbiguous)); got != 1 {
		t.Fatalf("template_ambiguous gauge = %v, want 1", got)
	}
	// Repeat sweep 10m later -> immediate-escalation cooldown dedup emits no duplicate.
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	pol.ShutdownEscalation(context.Background())

	escMu.Lock()
	defer escMu.Unlock()
	if len(*escEvts) != 1 || (*escEvts)[0].GuardrailReason != fenceReasonTemplateAmbiguous {
		t.Fatalf("expected 1 deduplicated template_ambiguous escalation, got %+v", *escEvts)
	}
}

func TestFenceReadinessGuardIPDrift(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	wDrift := makeWorkerWithReady("worker-drift", true, nil)
	wDrift.Status.Addresses = []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: "198.51.100.10"},
	}
	wOK := makeWorkerWithReady("worker-ok", true, nil)
	wOK.Status.Addresses = []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: "::ffff:198.51.100.30"},
		{Type: corev1.NodeExternalIP, Address: "2001:db8::42"},
	}
	wEmpty := makeWorkerWithReady("worker-empty", true, nil)
	wEmpty.Status.Addresses = []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: "198.51.100.40"},
	}

	cs := fake.NewSimpleClientset(
		wDrift,
		wOK,
		wEmpty,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "virt-creds"},
			Data: map[string][]byte{
				"api-url":  []byte("https://panel.example.com:4083"),
				"api-key":  []byte("vk"),
				"api-pass": []byte("vp"),
			},
		},
	)
	tmpl := makeFARTemplate("medik8s", "virt-tmpl", "fence_virtualizor", "virt-creds",
		map[string]any{},
		map[string]any{"worker-drift": "vps-drift", "worker-ok": "vps-ok", "worker-empty": "vps-empty"},
		nil,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	base := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)

	chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
		newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
			return &stubFenceLister{
				instances: []fenceprobe.Instance{
					{ID: "vps-drift", Names: []string{"worker-drift"}, IPs: []string{"198.51.100.20/32"}},
					{ID: "vps-ok", Names: []string{"worker-ok"}, IPs: []string{"198.51.100.30/32", "2001:0db8::42/64"}},
					{ID: "vps-empty", Names: []string{"worker-empty"}, IPs: nil},
				},
			}, nil
		},
	})

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected degraded FAIL finding for ip_drift")
	}
	if !strings.Contains(res.Why, "ip_drift") && !strings.Contains(res.Why, "worker-drift") {
		t.Fatalf("expected Why to reference ip_drift/worker-drift, got %q", res.Why)
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/virt-tmpl", "worker-drift", "virtualizor", fenceReasonIPDrift)); got != 1 {
		t.Fatalf("ip_drift gauge for worker-drift = %v, want 1", got)
	}
	for _, healthyNode := range []string{"worker-ok", "worker-empty"} {
		if m := probetest.FindMetric(t, "node_automation_fence_readiness_unhealthy", map[string]string{
			"template": "medik8s/virt-tmpl",
			"node":     healthyNode,
			"provider": "virtualizor",
			"reason":   fenceReasonIPDrift,
		}); m != nil {
			t.Fatalf("%s must not emit ip_drift unhealthy gauge, got %v", healthyNode, m)
		}
	}
}
