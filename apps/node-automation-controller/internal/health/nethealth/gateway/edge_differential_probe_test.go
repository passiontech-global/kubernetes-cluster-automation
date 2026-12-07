// edge_differential_probe_test.go — unit tests for P09 edge-ingress-differential-probe.
package gateway

import (
	"context"
	json "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func makeHTTPResp(status int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func resetEdgeDiffGauges(t *testing.T) {
	t.Helper()
	edgeDifferentialOutageGauge.Reset()
	t.Cleanup(edgeDifferentialOutageGauge.Reset)
}

func makeCFDeploymentAndPods(ns, name string, readyCount int, base time.Time) (*appsv1.Deployment, *appsv1.ReplicaSet, []*corev1.Pod) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("dep-" + ns + "-" + name),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(readyCount)),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
		},
		Status: appsv1.DeploymentStatus{
			Replicas:      int32(readyCount),
			ReadyReplicas: int32(readyCount),
		},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name + "-rs1",
			UID:       "rs-" + dep.UID,
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment")),
			},
		},
	}
	var pods []*corev1.Pod
	for i := range readyCount {
		pods = append(pods, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         ns,
				Name:              name + "-pod-" + string(rune('a'+i)),
				UID:               types.UID("pod-uid-" + string(dep.UID) + "-" + string(rune('a'+i))),
				CreationTimestamp: metav1.NewTime(base.Add(-time.Duration(readyCount-i) * time.Hour)),
				Labels:            map[string]string{"app": name},
				OwnerReferences: []metav1.OwnerReference{
					*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet")),
				},
			},
			Spec: corev1.PodSpec{NodeName: "w1"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionTrue},
				},
			},
		})
	}
	return dep, rs, pods
}

func TestEdgeDifferentialProbeEmptyAndSSRFRejection(t *testing.T) {
	resetEdgeDiffGauges(t)

	// 1. Empty targets -> O(1) clean Pass.
	t.Setenv(envEdgeDiffTargets, "")
	cs := fake.NewClientset()
	d := probetest.NewDeps(cs, nil)
	var httpCalls atomic.Int32
	d.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		httpCalls.Add(1)
		return makeHTTPResp(200, "ok", nil), nil
	})}
	chk := NewEdgeDifferentialProbe(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil || httpCalls.Load() != 0 {
		t.Fatalf("empty targets: res=%+v httpCalls=%d", res, httpCalls.Load())
	}

	// 2. SSRF / non-HTTPS URLs must be rejected with zero HTTP calls.
	t.Setenv(envEdgeDiffTargets, strings.Join([]string{
		"http-only,http://app.example.com/healthz,apps/web:8080/healthz,edge/cloudflared",
		"loopback,https://127.0.0.1/healthz,apps/web:8080/healthz,edge/cloudflared",
		"imds,https://169.254.169.254/latest/meta-data,apps/web:8080/healthz,edge/cloudflared",
		"private-ip,https://10.0.0.12/healthz,apps/web:8080/healthz,edge/cloudflared",
		"localhost,https://localhost/healthz,apps/web:8080/healthz,edge/cloudflared",
		"v4mapped,https://[::ffff:127.0.0.1]/healthz,apps/web:8080/healthz,edge/cloudflared",
	}, ";"))
	chkSSRF := NewEdgeDifferentialProbe(d)
	res = probetest.Drive(t, context.Background(), d, chkSSRF)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("SSRF rejection should stay clean Pass without InfraErr, got %+v", res)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("SSRF targets must never trigger HTTP requests, got %d", httpCalls.Load())
	}
}

func TestEdgeDifferentialMatrixStreakForensicsAndBackendDown(t *testing.T) {
	resetEdgeDiffGauges(t)

	var mu sync.Mutex
	var escalations []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			escalations = append(escalations, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer escSrv.Close()

	targetsJSON := `[
		{"name":"api-edge","externalURL":"https://api.example.com/healthz","internal":"apps/api:8080/healthz","deployment":"edge/cf-api"},
		{"name":"app-down","externalURL":"https://down.example.com/healthz","internal":"apps/down:8080/healthz","deployment":"edge/cf-down"}
	]`
	t.Setenv(envEdgeDiffTargets, targetsJSON)
	t.Setenv(envEdgeDiffHealEnabled, "false")

	cs := fake.NewClientset()
	d := probetest.NewDeps(cs, nil)
	d.Policy = heal.NewPolicy()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return d.Now() },
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Policy.ShutdownEscalation(context.Background())
	})

	largeBody := strings.Repeat("X", 6000)
	d.HTTPClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() == "esc" || strings.HasPrefix("http://"+req.URL.Host, escSrv.URL) {
			return http.DefaultTransport.RoundTrip(req)
		}
		switch req.URL.Hostname() {
		case "api.apps.svc.cluster.local":
			return makeHTTPResp(200, "ok", nil), nil
		case "api.example.com":
			return makeHTTPResp(530, largeBody, map[string]string{"CF-Ray": "8f12345abc-LAX", "Server": "cloudflare"}), nil
		case "down.apps.svc.cluster.local":
			return makeHTTPResp(503, "db down", nil), nil
		case "down.example.com":
			return makeHTTPResp(502, "bad gateway", map[string]string{"CF-Ray": "8f999-LAX"}), nil
		default:
			return makeHTTPResp(404, "unknown host "+req.URL.String(), nil), nil
		}
	})}

	chk := NewEdgeDifferentialProbe(d)

	// Sweep 1 & 2: below streak=3 -> Pass=true, gauge=0.
	for sweep := range 2 {
		probetest.FreezeNow(d, base.Add(time.Duration(sweep)*5*time.Minute))
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("sweep %d (<3) must not fail yet, got %+v", sweep+1, res)
		}
	}

	// Sweep 3: api-edge reaches streak=3 -> FAIL, gauge=1, P03 ForensicBundle escalated.
	// app-down has Internal FAIL + External FAIL -> backend_down, gauge stays 0.
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected Pass=false on 3rd consecutive differential failure")
	}
	if got := testutil.ToFloat64(edgeDifferentialOutageGauge.WithLabelValues("api-edge")); got != 1 {
		t.Fatalf("api-edge gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(edgeDifferentialOutageGauge.WithLabelValues("app-down")); got != 0 {
		t.Fatalf("app-down gauge = %v, want 0 (both sides failed)", got)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(escalations)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(escalations) != 1 {
		t.Fatalf("expected 1 escalation, got %d (%+v)", len(escalations), escalations)
	}
	ev := escalations[0]
	if ev.GuardrailReason != "edge_differential_outage" || ev.Forensics == nil {
		t.Fatalf("unexpected escalation: %+v", ev)
	}
	if ev.Forensics.Snippets["cf_ray"] != "8f12345abc-LAX" {
		t.Fatalf("cf_ray snippet = %q, want 8f12345abc-LAX", ev.Forensics.Snippets["cf_ray"])
	}
	if body := ev.Forensics.Snippets["external_body"]; !strings.Contains(body, "...(truncated)") || len(body) > edgeDiffMaxBodyBytes+32 {
		t.Fatalf("expected 4KiB-capped external_body snippet, got len=%d", len(body))
	}
}

func TestEdgeDifferentialMultiCanaryUpstreamVetoAndOptInBounce(t *testing.T) {
	resetEdgeDiffGauges(t)

	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	dep1, rs1, pods1 := makeCFDeploymentAndPods("edge", "cf-a", 2, base)
	dep2, rs2, pods2 := makeCFDeploymentAndPods("edge", "cf-b", 2, base)

	objs := []runtime.Object{dep1, rs1, dep2, rs2}
	for _, p := range pods1 {
		objs = append(objs, p)
	}
	for _, p := range pods2 {
		objs = append(objs, p)
	}

	// Subcase A: 2 independent targets on different Deployments fail -> upstream veto freezes ALL bounces.
	t.Run("multi-canary upstream veto freezes bounces", func(t *testing.T) {
		resetEdgeDiffGauges(t)
		t.Setenv(envEdgeDiffTargets, "a,https://a.example.com/healthz,apps/a:80/healthz,edge/cf-a;b,https://b.example.com/healthz,apps/b:80/healthz,edge/cf-b")
		t.Setenv(envEdgeDiffHealEnabled, "true")

		cs := fake.NewClientset(objs...)
		var evictions int
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evictions++
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.HTTPClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Hostname(), ".svc.cluster.local") {
				return makeHTTPResp(200, "ok", nil), nil
			}
			return makeHTTPResp(502, "cf edge down", map[string]string{"CF-Ray": "upstream-outage"}), nil
		})}

		chk := NewEdgeDifferentialProbe(d)
		for i := range 3 {
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			_ = probetest.Drive(t, context.Background(), d, chk)
		}
		if evictions != 0 {
			t.Fatalf("multi-canary upstream veto must freeze all bounces, got %d evictions", evictions)
		}
	})

	// Subcase B: single target fails >=3 sweeps with ReadyReplicas>=2 -> evicts oldest 1 replica once (1h cooldown).
	t.Run("single target opt-in bounce evicts oldest replica", func(t *testing.T) {
		resetEdgeDiffGauges(t)
		t.Setenv(envEdgeDiffTargets, "a,https://a.example.com/healthz,apps/a:80/healthz,edge/cf-a")
		t.Setenv(envEdgeDiffHealEnabled, "true")

		cs := fake.NewClientset(dep1, rs1, pods1[0], pods1[1])
		var evictedPods []string
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			ev := a.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			evictedPods = append(evictedPods, ev.Namespace+"/"+ev.Name)
			return true, ev, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.HTTPClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Hostname(), ".svc.cluster.local") {
				return makeHTTPResp(200, "ok", nil), nil
			}
			return makeHTTPResp(530, "tunnel down", map[string]string{"CF-Ray": "edge-desync"}), nil
		})}

		chk := NewEdgeDifferentialProbe(d)
		for i := range 4 {
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			_ = probetest.Drive(t, context.Background(), d, chk)
		}
		// Sweep 3 evicts once; sweep 4 is blocked by 1h cooldown.
		if len(evictedPods) != 1 || evictedPods[0] != "edge/cf-a-pod-a" {
			t.Fatalf("expected 1 eviction of oldest pod edge/cf-a-pod-a, got %v", evictedPods)
		}
	})
}
