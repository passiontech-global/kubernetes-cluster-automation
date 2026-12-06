// helpers_test.go — unit coverage for probefw's shared helpers: the
// "selfheal/<check>/<target>" key format, the RequireDyn preamble's
// byte-stable messages, the pod readiness/lookup helpers, the linkerd
// component matcher, PromEndpoint's override/fallback resolution and
// PromQuery's wire shape, and the DeletePodHeal
// preamble→delete→stamp sequence (incl. the fail-closed paths).
package probefw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestSelfHealKey(t *testing.T) {
	got := SelfHealKey("mesh-watchdog", "linkerd/linkerd-destination-abc")
	if got != "selfheal/mesh-watchdog/linkerd/linkerd-destination-abc" {
		t.Fatalf("SelfHealKey = %q", got)
	}
}

func TestRequireDyn(t *testing.T) {
	d := &Deps{}

	r := d.RequireDyn("")
	if r == nil || r.Infra == nil ||
		r.Infra.Error() != "no dynamic client" {
		t.Fatalf("RequireDyn(\"\") = %+v, want bare Infra result", r)
	}

	r = d.RequireDyn("scylla health check")
	if r == nil || r.Infra == nil || r.Infra.Error() !=
		"no dynamic client — scylla health check unverifiable" {
		t.Fatalf("RequireDyn = %+v, want descriptive Infra result", r)
	}

	d.Dyn = testhelp.NewDynamicClient()
	if r := d.RequireDyn("anything"); r != nil {
		t.Fatalf("RequireDyn with Dyn set = %+v, want nil", r)
	}
}

func TestPodUnreadySince(t *testing.T) {
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	transition := created.Add(30 * time.Minute)
	mk := func(conds ...corev1.PodCondition) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				CreationTimestamp: metav1.NewTime(created)},
			Status: corev1.PodStatus{Conditions: conds},
		}
	}
	cases := []struct {
		name    string
		pod     *corev1.Pod
		want    time.Time
		unready bool
	}{
		{"ready true reports not-unready", mk(corev1.PodCondition{
			Type:               corev1.PodReady,
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(transition)}),
			time.Time{}, false},
		{"ready false uses transition time", mk(corev1.PodCondition{
			Type:               corev1.PodReady,
			Status:             corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(transition)}),
			transition, true},
		{"ready false without transition falls back to creation", mk(
			corev1.PodCondition{
				Type:   corev1.PodReady,
				Status: corev1.ConditionFalse}),
			created, true},
		{"no ready condition is unready since creation", mk(
			corev1.PodCondition{
				Type:   corev1.PodScheduled,
				Status: corev1.ConditionTrue}),
			created, true},
		{"no conditions at all", mk(), created, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, unready := PodUnreadySince(tc.pod)
			if unready != tc.unready || !got.Equal(tc.want) {
				t.Fatalf("PodUnreadySince = (%v,%v), want (%v,%v)",
					got, unready, tc.want, tc.unready)
			}
		})
	}
}

func TestPodFromList(t *testing.T) {
	items := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "p1"}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "p2"}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "p1"}},
	}
	if p := PodFromList(items, "a", "p2"); p == nil || p.Name != "p2" {
		t.Fatalf("PodFromList hit = %v", p)
	}
	if p := PodFromList(items, "b", "p2"); p != nil {
		t.Fatalf("PodFromList ns miss = %v, want nil", p)
	}
	if p := PodFromList(items, "a", "gone"); p != nil {
		t.Fatalf("PodFromList name miss = %v, want nil", p)
	}
	if p := PodFromList(nil, "a", "p1"); p != nil {
		t.Fatalf("PodFromList empty = %v, want nil", p)
	}
}

func TestLinkerdPodMatchesComponent(t *testing.T) {
	mk := func(name string, labels map[string]string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "linkerd", Name: name, Labels: labels}}
	}
	cases := []struct {
		name      string
		pod       *corev1.Pod
		component string
		want      bool
	}{
		{"exact deployment name",
			mk("linkerd-destination", nil), "linkerd-destination", true},
		{"replicaset pod prefix",
			mk("linkerd-destination-7d8f9b-x2abc", nil),
			"linkerd-destination", true},
		{"prefix without dash does not match",
			mk("linkerd-destinationextra", nil),
			"linkerd-destination", false},
		{"other component pod",
			mk("linkerd-identity-abc12", nil),
			"linkerd-destination", false},
		{"control-plane-component label short name",
			mk("pod-1", map[string]string{
				"linkerd.io/control-plane-component": "destination"}),
			"linkerd-destination", true},
		{"label for a different component",
			mk("pod-2", map[string]string{
				"linkerd.io/control-plane-component": "identity"}),
			"linkerd-destination", false},
		{"identity by label",
			mk("pod-3", map[string]string{
				"linkerd.io/control-plane-component": "identity"}),
			"linkerd-identity", true},
		{"unrelated pod",
			mk("web-1", map[string]string{"app": "web"}),
			"linkerd-destination", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LinkerdPodMatchesComponent(tc.pod, tc.component); got != tc.want {
				t.Fatalf("LinkerdPodMatchesComponent(%s,%s) = %v, want %v",
					tc.pod.Name, tc.component, got, tc.want)
			}
		})
	}
}

func TestPromEndpoint(t *testing.T) {
	t.Run("env override wins verbatim", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL",
			"http://prom.internal:9090/api/v1/query")
		// The override is captured at NewDeps — the env freeze the
		// construction-time resolution exists to guarantee.
		d := NewDeps("", nil, nil, nil, Config{HTTPContent: HTTPContentConfig{
			URL: "http://ignored/path"}})
		got, err := d.PromEndpointCtx(t.Context())
		if err != nil || got != "http://prom.internal:9090/api/v1/query" {
			t.Fatalf("PromEndpoint = (%q,%v)", got, err)
		}
	})
	t.Run("derives scheme://host from http-content target", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		d := &Deps{Cfg: Config{HTTPContent: HTTPContentConfig{
			URL: "http://prom:9090/-/healthy"}}}
		got, err := d.PromEndpointCtx(t.Context())
		if err != nil || got != "http://prom:9090/api/v1/query" {
			t.Fatalf("PromEndpoint = (%q,%v)", got, err)
		}
	})
	t.Run("keeps a reverse-proxy subpath mount", func(t *testing.T) {
		// VictoriaMetrics/Thanos behind an ingress subpath: the
		// mount prefix survives into the derived query endpoint.
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		d := &Deps{Cfg: Config{HTTPContent: HTTPContentConfig{
			URL: "https://mon.example.com/prometheus/-/healthy"}}}
		got, err := d.PromEndpointCtx(t.Context())
		if err != nil ||
			got != "https://mon.example.com/prometheus/api/v1/query" {
			t.Fatalf("PromEndpoint = (%q,%v)", got, err)
		}
	})
	t.Run("unresolvable fallback errors", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		d := &Deps{Cfg: Config{HTTPContent: HTTPContentConfig{
			URL: "no-scheme"}}}
		if got, err := d.PromEndpointCtx(t.Context()); err == nil {
			t.Fatalf("PromEndpoint = (%q,nil), want error", got)
		}
	})
}

func TestPromQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = r.ParseForm()
		if q := r.FormValue("query"); q != `up{job="x"}` {
			t.Errorf("query = %q", q)
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"p1"},"value":[1700000000,"3.5"]}]}}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", srv.URL+"/api/v1/query")

	// Built through NewDeps so the env override lands in the frozen
	// field; the HTTPClient seam swaps post-construction as in prod.
	d := NewDeps("", nil, nil, nil, Config{})
	d.HTTPClient = srv.Client()
	d.Prom.HTTP = d.HTTPClient
	samples, err := d.PromQuery(t.Context(), `up{job="x"}`)
	if err != nil {
		t.Fatalf("PromQuery: %v", err)
	}
	if len(samples) != 1 || samples[0].Metric["pod"] != "p1" ||
		samples[0].Value != 3.5 {
		t.Fatalf("PromQuery samples = %+v", samples)
	}
}

func TestPromQueryUnresolvableEndpoint(t *testing.T) {
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
	d := &Deps{HTTPClient: &http.Client{}, Cfg: Config{
		HTTPContent: HTTPContentConfig{URL: "no-scheme"}}}
	if _, err := d.PromQuery(t.Context(), "up"); err == nil {
		t.Fatal("PromQuery with unresolvable endpoint = nil error")
	}
}

// NewDeps resolves the HEALTH_PROMETHEUS_QUERY_URL override ONCE at
// construction — env churn mid-run (what per-call re-reads allowed)
// can no longer flip the endpoint under a running sweep. The
// Cfg.HTTPContent.URL fallback stays live (config, not env), so
// tests re-pointing Cfg keep working. Literally-constructed Deps
// carry no override and fall through to the derivation
// (TestPromEndpoint covers that fold).
func TestPromEndpointResolvedOnceAtConstruction(t *testing.T) {
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL",
		"http://prom.internal:9090/api/v1/query")
	d := NewDeps("", nil, nil, nil, Config{HTTPContent: HTTPContentConfig{
		URL: "http://ignored/path"}})

	if got, err := d.PromEndpointCtx(t.Context()); err != nil ||
		got != "http://prom.internal:9090/api/v1/query" {
		t.Fatalf("NewDeps PromEndpoint = (%q,%v)", got, err)
	}
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "http://other:9090/api/v1/query")
	if got, err := d.PromEndpointCtx(t.Context()); err != nil ||
		got != "http://prom.internal:9090/api/v1/query" {
		t.Fatalf("endpoint re-resolved after construction = (%q,%v)", got, err)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestObsTargetAndPromBackendMemoization(t *testing.T) {
	t.Run("literal Deps without AutoDetect never issues network probes", func(t *testing.T) {
		d := &Deps{
			Cfg: Config{HTTPContent: HTTPContentConfig{
				URL:      "http://127.0.0.1:1/",
				Expected: "Healthy",
			}},
			HTTPClient: &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected HTTP probe when AutoDetect is false")
				return nil, nil
			})},
		}
		target, detected := d.ObsTarget(t.Context())
		if detected || target.HealthURL != "http://127.0.0.1:1/" || target.ExpectedBody != "Healthy" {
			t.Fatalf("ObsTarget = (%+v, %v)", target, detected)
		}
	})

	t.Run("AutoDetect memoizes positive target per sweep and honors overrides", func(t *testing.T) {
		promq.InvalidateAutoDetectCache()
		t.Cleanup(promq.InvalidateAutoDetectCache)

		var probeCalls atomic.Int32
		client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			probeCalls.Add(1)
			switch r.URL.Host {
			case "kube-prometheus-stack-prometheus.prometheus-operator.svc:9090":
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Body:       io.NopCloser(strings.NewReader("down")),
					Header:     make(http.Header),
				}, nil
			case "vmauth-victoria-metrics-k8s-stack.victoria-metrics.svc:8427":
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("OK")),
					Header:     make(http.Header),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			}
		})}

		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		d := NewDeps("test", nil, nil, nil, Config{
			HTTPContent: HTTPContentConfig{
				AutoDetect:       true,
				ExpectedExplicit: true,
				Expected:         "CustomExpected",
			},
			ObsBackendMode: promq.ObsBackendAuto,
		})
		d.HTTPClient = client

		sctx := WithSweepSnapshot(t.Context(), d)
		t1, ok1 := d.ObsTarget(sctx)
		t2, ok2 := d.ObsTarget(sctx)
		if !ok1 || !ok2 || t1.Backend != promq.BackendVictoriaMetrics || t1.ExpectedBody != "CustomExpected" {
			t.Fatalf("ObsTarget = (%+v,%v) / (%+v,%v)", t1, ok1, t2, ok2)
		}
		if probeCalls.Load() != 2 {
			t.Fatalf("probeCalls = %d, want 2 (1 failed Prom + 1 OK VMAuth, memoized on second ObsTarget)", probeCalls.Load())
		}
		if ep, err := d.PromEndpointCtx(sctx); err != nil || ep != promq.DefaultVMAuthTarget().QueryURL {
			t.Fatalf("PromEndpointCtx = (%q, %v)", ep, err)
		}
		if b := d.PromBackend(sctx); b != promq.BackendVictoriaMetrics {
			t.Fatalf("PromBackend = %v, want BackendVictoriaMetrics", b)
		}
		if probeCalls.Load() != 2 {
			t.Fatalf("PromBackend/PromEndpointCtx triggered extra probes: %d", probeCalls.Load())
		}
	})

	t.Run("all-down detection is memoized per sweep and recovers on next sweep", func(t *testing.T) {
		promq.InvalidateAutoDetectCache()
		t.Cleanup(promq.InvalidateAutoDetectCache)

		var healthy atomic.Bool
		var probeCalls atomic.Int32
		client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			probeCalls.Add(1)
			if healthy.Load() && r.URL.Host == "vmauth-victoria-metrics-k8s-stack.victoria-metrics.svc:8427" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("OK")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Body:       io.NopCloser(strings.NewReader("down")),
				Header:     make(http.Header),
			}, nil
		})}

		d := &Deps{
			Cfg: Config{
				HTTPContent:    HTTPContentConfig{AutoDetect: true},
				ObsBackendMode: promq.ObsBackendAuto,
			},
			HTTPClient: client,
		}
		sctx1 := WithSweepSnapshot(t.Context(), d)
		if _, ok := d.ObsTarget(sctx1); ok {
			t.Fatal("expected detected=false while all targets are down")
		}
		if got := probeCalls.Load(); got != 3 {
			t.Fatalf("first ObsTarget probeCalls = %d, want 3 (Prom, VMAuth, VMSingle)", got)
		}
		// Repeated ObsTarget, PromEndpointCtx, and PromBackend inside the same sweep
		// must reuse the per-sweep memo instead of re-probing all 3 candidates.
		if _, ok := d.ObsTarget(sctx1); ok {
			t.Fatal("expected memoized detected=false within same sweep")
		}
		if ep, err := d.PromEndpointCtx(sctx1); err != nil || ep != promq.DefaultPrometheusTarget().QueryURL {
			t.Fatalf("PromEndpointCtx = (%q, %v)", ep, err)
		}
		if b := d.PromBackend(sctx1); b != promq.BackendPrometheus {
			t.Fatalf("PromBackend = %v, want BackendPrometheus fallback", b)
		}
		if got := probeCalls.Load(); got != 3 {
			t.Fatalf("same-sweep calls amplified probes: probeCalls = %d, want 3", got)
		}

		// Recovery on a subsequent sweep succeeds immediately because
		// promq.TargetDetector never caches negative detections across sweeps.
		healthy.Store(true)
		sctx2 := WithSweepSnapshot(t.Context(), d)
		target, ok := d.ObsTarget(sctx2)
		if !ok || target.Backend != promq.BackendVictoriaMetrics {
			t.Fatalf("expected recovery on next sweep: (%+v, %v)", target, ok)
		}
	})

	t.Run("PromBackend respects explicit URL and promEndpointOverride", func(t *testing.T) {
		var queryCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			queryCalls.Add(1)
			_ = r.ParseForm()
			if r.FormValue("query") == "count(vm_app_version)" {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		defer srv.Close()

		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", srv.URL+"/api/v1/query")
		d := NewDeps("test", nil, nil, nil, Config{
			HTTPContent: HTTPContentConfig{AutoDetect: true},
		})
		d.HTTPClient = srv.Client()
		sctx := WithSweepSnapshot(t.Context(), d)
		if got := d.PromBackend(sctx); got != promq.BackendVictoriaMetrics {
			t.Fatalf("PromBackend with promEndpointOverride = %v, want BackendVictoriaMetrics", got)
		}
		if queryCalls.Load() == 0 {
			t.Fatal("expected DetectBackend queries against promEndpointOverride")
		}
	})

	t.Run("PromBackend does not memoize query transport error", func(t *testing.T) {
		var fail atomic.Bool
		fail.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fail.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("query") == "count(vm_app_version)" {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		defer srv.Close()

		d := &Deps{
			Cfg:        Config{HTTPContent: HTTPContentConfig{URL: srv.URL + "/health"}},
			HTTPClient: srv.Client(),
		}
		sctx := WithSweepSnapshot(t.Context(), d)
		if got := d.PromBackend(sctx); got != promq.BackendUnknown {
			t.Fatalf("first PromBackend = %v, want BackendUnknown on 502", got)
		}
		fail.Store(false)
		if got := d.PromBackend(sctx); got != promq.BackendVictoriaMetrics {
			t.Fatalf("recovered PromBackend = %v, want BackendVictoriaMetrics", got)
		}
	})
}

// healPod is the pod DeletePodHeal bounces in these tests — seeded in
// the fake clientset so the UID-preconditioned delete lands.
func healPod() *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "linkerd", Name: "linkerd-destination-abc", UID: "u1"}}
}

func TestDeletePodHealDeletesAndStamps(t *testing.T) {
	pod := healPod()
	cs := fake.NewSimpleClientset(pod)
	// The maintenance mutex evaluates clear: no cordoned nodes, no
	// kured lock, empty autopilot Plan list.
	d := &Deps{Name: "test-queue", CS: cs, Dyn: testhelp.NewDynamicClient()}
	now := time.Now()

	d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{Check: "mesh-watchdog", TargetKey: "linkerd/linkerd-destination-abc", Pod: pod, Cooldown: time.Hour, Now: now})

	if _, err := cs.CoreV1().Pods(pod.Namespace).
		Get(t.Context(), pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("pod not deleted (get err = %v)", err)
	}
	if _, ok := d.Heals.Last(
		SelfHealKey("mesh-watchdog", "linkerd/linkerd-destination-abc")); !ok {
		t.Fatal("heal ledger not stamped after delete")
	}
}

func TestDeletePodHealHonorsCooldown(t *testing.T) {
	pod := healPod()
	cs := fake.NewSimpleClientset(pod)
	d := &Deps{Name: "test-queue", CS: cs, Dyn: testhelp.NewDynamicClient()}
	now := time.Now()
	// A stamp inside the window must suppress the heal entirely —
	// the delete never reaches the apiserver.
	d.Heals.Stamp(SelfHealKey("mesh-watchdog", "linkerd/linkerd-destination-abc"),
		now.Add(-time.Minute))

	d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{Check: "mesh-watchdog", TargetKey: "linkerd/linkerd-destination-abc", Pod: pod, Cooldown: time.Hour, Now: now})

	if _, err := cs.CoreV1().Pods(pod.Namespace).
		Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("pod deleted inside cooldown (get err = %v)", err)
	}
}

func TestDeletePodHealFailsClosedWhenUnverifiable(t *testing.T) {
	pod := healPod()
	cs := fake.NewSimpleClientset(pod)
	// Dyn=nil makes the autopilot-Plan mutex signal unverifiable —
	// the heal must defer rather than delete blind.
	d := &Deps{Name: "test-queue", CS: cs}

	d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{Check: "mesh-watchdog", TargetKey: "linkerd/linkerd-destination-abc", Pod: pod, Cooldown: time.Hour, Now: time.Now()})

	if _, err := cs.CoreV1().Pods(pod.Namespace).
		Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("pod deleted while mutex unverifiable (get err = %v)", err)
	}
}

func TestDeletePodHealFailedDeleteLeavesNoStamp(t *testing.T) {
	pod := healPod()
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("delete", "pods",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("delete boom")
		})
	d := &Deps{Name: "test-queue", CS: cs, Dyn: testhelp.NewDynamicClient()}
	now := time.Now()

	d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{Check: "mesh-watchdog", TargetKey: "linkerd/linkerd-destination-abc", Pod: pod, Cooldown: time.Hour, Now: now})

	// A failed delete must NOT stamp the ledger — stamping would let
	// one transient error suppress the heal for the whole window.
	if _, ok := d.Heals.Last(
		SelfHealKey("mesh-watchdog", "linkerd/linkerd-destination-abc")); ok {
		t.Fatal("heal ledger stamped after a failed delete")
	}
}

func TestMergeAnnoPatchLocally(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "apps", Name: "p1",
		Annotations: map[string]string{
			"keep": "1", "del": "x", "over": "old"}}}

	// A merge-patch doc: set two keys, delete one — applied to the
	// listed copy exactly like the apiserver merge would.
	MergeAnnoPatchLocally(t.Context(), pod, []byte(
		`{"metadata":{"annotations":{"new":"v","over":"new","del":null}}}`))

	want := map[string]string{"keep": "1", "new": "v", "over": "new"}
	got := pod.GetAnnotations()
	if !maps.Equal(got, want) {
		t.Fatalf("annotations = %v, want %v (all: %v)", got, want, got)
	}

	// A nil annotation map materializes on first write.
	bare := &corev1.Pod{}
	MergeAnnoPatchLocally(t.Context(), bare, []byte(
		`{"metadata":{"annotations":{"k":"v"}}}`))
	if bare.GetAnnotations()["k"] != "v" {
		t.Fatalf("nil-map annotations = %v", bare.GetAnnotations())
	}

	// Malformed payloads are ignored — the input is always
	// kube.MergePatchAnnos output, but a bad read must never corrupt
	// the listed copy.
	MergeAnnoPatchLocally(t.Context(), pod, []byte(`{not json`))
	if pod.GetAnnotations()["new"] != "v" {
		t.Fatal("malformed patch mutated the object")
	}
}

func TestSection(t *testing.T) {
	if got := Section("found: %s", nil); got != "" {
		t.Fatalf("Section with no findings = %q, want empty", got)
	}
	got := Section("stuck %d: %s", []string{"b", "a"}, 2)
	if got != "stuck 2: b, a" {
		t.Fatalf("Section = %q", got)
	}
}

func TestWhyFold(t *testing.T) {
	if res := WhyFold(); !res.Pass || res.Why != "" {
		t.Fatalf("WhyFold() = %+v, want pass", res)
	}
	if res := WhyFold("", "  ", "x"); res.Pass || res.Why != "   | x" {
		t.Fatalf(`WhyFold("", "  ", "x") = %+v — only empty strings drop`, res)
	}
	res := WhyFold("a", "", "b")
	if res.Pass || res.Why != "a | b" {
		t.Fatalf("WhyFold = %+v, want Why 'a | b'", res)
	}
}

// HealAllowedPersisted is the wider-of cooldown gate: the in-RAM
// ledger stamp OR the object's persisted annotation inside the window
// defers; a clear cooldown falls through to the maintenance mutex
// (clear here) and proceeds. nil obj/empty annoKey collapses to the
// plain ledger+mutex gate.
func TestHealAllowedPersisted(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	log := logr.Discard()
	newDeps := func(cs *fake.Clientset) *Deps {
		return &Deps{Name: "test-queue", CS: cs,
			Dyn: testhelp.NewDynamicClient()}
	}
	objWith := func(stamp time.Time) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "target",
			Annotations: map[string]string{
				"passiontech.dev/last-heal": stamp.UTC().Format(time.RFC3339)}}}
	}

	t.Run("no stamps proceeds", func(t *testing.T) {
		d := newDeps(fake.NewSimpleClientset())
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Obj: objWith(now.Add(-time.Hour)), AnnoKey: "passiontech.dev/last-heal", Heals: &d.Heals, Key: "selfheal/check/target", Cooldown: time.Hour, Now: now})
		if !proceed || unverifiable {
			t.Fatalf("clear cooldown = (%v,%v), want (true,false)", proceed, unverifiable)
		}
	})

	t.Run("fresh persisted stamp defers", func(t *testing.T) {
		d := newDeps(fake.NewSimpleClientset())
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Obj: objWith(now.Add(-time.Minute)), AnnoKey: "passiontech.dev/last-heal", Heals: &d.Heals, Key: "selfheal/check/target", Cooldown: time.Hour, Now: now})
		if proceed || unverifiable {
			t.Fatalf("persisted stamp inside window = (%v,%v), want (false,false)",
				proceed, unverifiable)
		}
	})

	t.Run("ledger stamp defers with stale annotation", func(t *testing.T) {
		d := newDeps(fake.NewSimpleClientset())
		d.Heals.Stamp("selfheal/check/target", now.Add(-time.Minute))
		proceed, _ := d.HealAllowed(ctx, log, heal.GateOpts{Obj: objWith(now.Add(-2 * time.Hour)), AnnoKey: "passiontech.dev/last-heal", Heals: &d.Heals, Key: "selfheal/check/target", Cooldown: time.Hour, Now: now})
		if proceed {
			t.Fatal("in-RAM stamp inside window did not defer")
		}
	})

	t.Run("nil object collapses to ledger+mutex", func(t *testing.T) {
		d := newDeps(fake.NewSimpleClientset())
		d.Heals.Stamp("selfheal/check/target", now.Add(-time.Minute))
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Obj: nil, AnnoKey: "", Heals: &d.Heals, Key: "selfheal/check/target", Cooldown: time.Hour, Now: now})
		if proceed || unverifiable {
			t.Fatalf("nil obj + ledger stamp = (%v,%v), want (false,false)",
				proceed, unverifiable)
		}
	})

	t.Run("unverifiable mutex fails closed", func(t *testing.T) {
		// Dyn=nil makes the autopilot-Plan signal unverifiable — the
		// gate must report it, never read "cannot verify" as clear.
		d := &Deps{Name: "test-queue",
			CS: fake.NewSimpleClientset()}
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Obj: objWith(now.Add(-time.Hour)), AnnoKey: "passiontech.dev/last-heal", Heals: &d.Heals, Key: "selfheal/check/target", Cooldown: time.Hour, Now: now})
		if proceed || !unverifiable {
			t.Fatalf("unverifiable mutex = (%v,%v), want (false,true)",
				proceed, unverifiable)
		}
	})
}

// A sweep's maintSnapshot evaluation must stay isolated on the
// sweepSnapshot's local Verdict so frozen sweep censuses never poison
// the process-global shared.Deps.Maintenance used by non-sweep modules.
func TestSweepVerdictDoesNotPoisonGlobalMaintenance(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}})
	dyn := testhelp.NewDynamicClient()
	globalVerdict := &maintenance.Verdict{}
	d := &Deps{
		Name:        "cluster-health-probes",
		CS:          cs,
		Dyn:         dyn,
		Maintenance: globalVerdict,
	}

	sweepCtx := WithSweepSnapshot(t.Context(), d)
	// Warm the sweep's node census while cluster is clear.
	if _, err := d.AllNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}

	// Now cordon w1 in live apiserver state AFTER the sweep census froze.
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n.Spec.Unschedulable = true
	tAdded := metav1.NewTime(now.Add(-time.Minute))
	n.Spec.Taints = []corev1.Taint{{Key: kube.UnschedulableTaintKey, TimeAdded: &tAdded}}
	if _, err := cs.CoreV1().Nodes().Update(t.Context(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	// Inside the sweep, HealAllowed reads the frozen clear census via
	// the sweep-local Verdict and proceeds.
	proceed, unverifiable := d.HealAllowed(sweepCtx, logr.Discard(), heal.GateOpts{Key: "k", Cooldown: time.Minute, Now: now})
	if !proceed || unverifiable {
		t.Fatalf("sweep HealAllowed = (%v,%v), want (true,false) on frozen clear census",
			proceed, unverifiable)
	}

	// Outside the sweep, the global Maintenance Verdict must NOT have
	// been poisoned with the sweep's stale "clear" scope — evaluating
	// it live must observe the active cordon on w1.
	held, why, err := globalVerdict.Active(t.Context(), cs, dyn, now)
	if err != nil {
		t.Fatalf("globalVerdict.Active err = %v", err)
	}
	if !held {
		t.Fatalf("globalVerdict.Active = (false, %q) — sweep maintSnapshot poisoned global Verdict", why)
	}
}

func TestSharedMedianAndClassifiers(t *testing.T) {
	for _, tc := range []struct {
		vals []float64
		want float64
	}{
		{nil, 0},
		{[]float64{0.01}, 0.01},
		{[]float64{0.01, 0.9, 0.03}, 0.03},
		{[]float64{0.01, 0.02, 0.03, 0.04}, 0.025},
		{[]float64{0.5, 0.6, 0.9}, 0.6},
	} {
		orig := append([]float64(nil), tc.vals...)
		if got := MedianF64(tc.vals); got != tc.want {
			t.Fatalf("MedianF64(%v) = %v, want %v", tc.vals, got, tc.want)
		}
		for i := range orig {
			if tc.vals[i] != orig[i] {
				t.Fatalf("MedianF64 mutated input slice: got %v, want %v", tc.vals, orig)
			}
		}
	}

	if !IsCoreSystemNamespace("kube-system") || !IsCoreSystemNamespace("k0s-system") || IsCoreSystemNamespace("apps") {
		t.Fatal("IsCoreSystemNamespace returned unexpected result")
	}
	if !IsProtectedSystemNamespace("flux-system") || !IsProtectedSystemNamespace("cilium") ||
		!IsProtectedSystemNamespace("k0smotron") || !IsProtectedSystemNamespace("capi-system") ||
		IsProtectedSystemNamespace("apps") {
		t.Fatal("IsProtectedSystemNamespace returned unexpected result")
	}
	if !IsK0smotronHostedCPNamespace("kmc-nonprod") || IsK0smotronHostedCPNamespace("default") {
		t.Fatal("IsK0smotronHostedCPNamespace returned unexpected result")
	}
	if !IsDBQuorumWorkload(map[string]string{"cnpg.io/cluster": "pg"}) ||
		!IsDBQuorumWorkload(map[string]string{"postgresql.cnpg.io/cluster": "pg"}) ||
		!IsDBQuorumWorkload(map[string]string{"operator.crunchydata.com/cluster": "pg"}) ||
		!IsDBQuorumWorkload(map[string]string{"app.kubernetes.io/part-of": "dragonfly"}) ||
		IsDBQuorumWorkload(map[string]string{"app": "web"}) {
		t.Fatal("IsDBQuorumWorkload returned unexpected result")
	}
}

func TestDepsIncErrorSkipsCanceledAllowsDeadlineExceeded(t *testing.T) {
	const queue = "test-probefw-inc-error-ctx"
	d := &Deps{Name: queue}
	errCount := func() float64 {
		fams, err := ctrlmetrics.Registry.Gather()
		if err != nil {
			t.Fatalf("gather: %v", err)
		}
		for _, f := range fams {
			if f.GetName() != "shell_operator_hook_run_errors_total" {
				continue
			}
			for _, m := range f.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == "queue" && l.GetValue() == queue {
						return m.GetCounter().GetValue()
					}
				}
			}
		}
		return 0
	}

	before := errCount()
	d.IncError(t.Context())
	if got := errCount() - before; got != 1 {
		t.Fatalf("active ctx IncError delta = %v, want 1", got)
	}

	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	beforeCancel := errCount()
	d.IncError(cctx)
	if got := errCount() - beforeCancel; got != 0 {
		t.Fatalf("canceled ctx IncError delta = %v, want 0", got)
	}

	dctx, dcancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer dcancel()
	beforeDeadline := errCount()
	d.IncError(dctx)
	if got := errCount() - beforeDeadline; got != 1 {
		t.Fatalf("DeadlineExceeded ctx IncError delta = %v, want 1", got)
	}
}

func TestPromQueryDecouplesFlightFromFirstCallerCtx(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var reqCtxErr atomic.Value
	var reqCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqCount.Add(1) == 1 {
			close(started)
			<-release
		}
		if r.Context().Err() != nil {
			reqCtxErr.Store(r.Context().Err())
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"p1"},"value":[1700000000,"1"]}]}}`)
	}))
	t.Cleanup(srv.Close)

	d := NewDeps("test", nil, nil, nil, Config{
		HTTPContent: HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true},
	})
	d.HTTPClient = srv.Client()

	sweepCtx := WithSweepSnapshot(t.Context(), d)
	ctx1, cancel1 := context.WithCancel(sweepCtx)
	ctx2 := context.Background()
	ctx2 = WithSweepSnapshot(ctx2, d)
	_ = ctx2 // both callers share sweepCtx below
	ctx2, cancel2 := context.WithTimeout(sweepCtx, 5*time.Second)
	defer cancel2()

	errCh1 := make(chan error, 1)
	go func() {
		_, err := d.PromQuery(ctx1, "up")
		errCh1 <- err
	}()
	<-started

	type res2 struct {
		samples []promq.Sample
		err     error
	}
	resCh2 := make(chan res2, 1)
	go func() {
		s, err := d.PromQuery(ctx2, "up")
		resCh2 <- res2{s, err}
	}()
	time.Sleep(20 * time.Millisecond)

	// Cancel caller 1's PerCheck ctx while the shared flight is blocked on HTTP.
	cancel1()
	select {
	case err := <-errCh1:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller 1 err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("caller 1 did not unblock on its own ctx cancellation")
	}

	close(release)
	r2 := <-resCh2
	if r2.err != nil || len(r2.samples) != 1 || r2.samples[0].Metric["pod"] != "p1" {
		t.Fatalf("caller 2 = (%+v, %v), want 1 sample", r2.samples, r2.err)
	}
	if v := reqCtxErr.Load(); v != nil {
		t.Fatalf("HTTP request ctx was cancelled by caller 1: %v", v)
	}
	if reqCount.Load() != 1 {
		t.Fatalf("expected 1 coalesced HTTP request, got %d", reqCount.Load())
	}
}
