package watchdogs

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestObservabilityRingHealer(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("observes UNHEALTHY/LEAVING stale peer >15m when heal disabled, forgets via POST /ring when enabled", func(t *testing.T) {
		var forgotten []string
		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		freshTS := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
		ringSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				body, _ := io.ReadAll(r.Body)
				if err := r.ParseForm(); err == nil && r.FormValue("forget") != "" {
					forgotten = append(forgotten, r.FormValue("forget"))
				} else if strings.Contains(string(body), "forget=") {
					forgotten = append(forgotten, strings.TrimPrefix(string(body), "forget="))
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprintf(w, `{"shards":[
				{"id":"loki-stale-0","state":"UNHEALTHY","address":"10.0.0.10:9095","timestamp":%q},
				{"id":"loki-fresh-1","state":"LEAVING","address":"10.0.0.11:9095","timestamp":%q},
				{"id":"loki-live-2","state":"UNHEALTHY","address":"10.0.0.12:9095","timestamp":%q}
			]}`, staleTS, freshTS, staleTS)
		}))
		defer ringSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})

		// loki-live-2 has a Running pod so it must NOT be flagged or forgotten.
		livePod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "loki", Name: "loki-live-2"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.12"},
		}
		cs := fake.NewSimpleClientset(livePod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, mc := newObsPipelineTestPair(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = ringSrv.Client()
		probetest.FreezeNow(p, now)

		chk.ringEndpoints = []obsRingEndpoint{{
			component: "loki", namespace: "loki", svcName: "loki", url: ringSrv.URL,
		}}

		// Default observe mode (ringHealEnabled=false): flags stale peer without POST /ring.
		res := probetest.Drive(t, t.Context(), p, mc)
		if res.Pass {
			t.Fatal("stale ring peer must fail check")
		}
		if len(forgotten) != 0 {
			t.Fatalf("expected 0 POST /ring when heal disabled, got %v", forgotten)
		}
		if !obsRingStalePeersGauge.DeleteLabelValues("loki", "loki-stale-0", "UNHEALTHY") {
			t.Fatal("missing stale peer gauge for loki-stale-0")
		}
		if obsRingStalePeersGauge.DeleteLabelValues("loki", "loki-live-2", "UNHEALTHY") {
			t.Fatal("loki-live-2 with live pod must not be marked stale")
		}

		// Opt-in heal enabled -> sends POST /ring forget=loki-stale-0.
		chk.ringHealEnabled = true
		before := testutil.ToFloat64(obsRingPeersForgottenTotal.WithLabelValues("loki"))
		probetest.Drive(t, t.Context(), p, mc)
		if len(forgotten) != 1 || forgotten[0] != "loki-stale-0" {
			t.Fatalf("forgotten = %v, want [loki-stale-0]", forgotten)
		}
		if after := testutil.ToFloat64(obsRingPeersForgottenTotal.WithLabelValues("loki")); after != before+1 {
			t.Fatalf("obsRingPeersForgottenTotal = %v, want %v", after, before+1)
		}
		_ = obsRingStalePeersGauge.DeleteLabelValues("loki", "loki-stale-0", "UNHEALTHY")
	})

	t.Run("evicts vmagent pod on sustained vm_persistentqueue_bytes_pending when vmsingle/vmauth healthy", func(t *testing.T) {
		promq.InvalidateAutoDetectCache()
		t.Cleanup(promq.InvalidateAutoDetectCache)

		ctrlTrue := true
		vmAgentPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "victoria-metrics", Name: "vmagent-0", UID: types.UID("vmagent-uid-0"),
				Labels: map[string]string{"app.kubernetes.io/name": "vmagent"},
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "vmagent", UID: types.UID("sts-vmagent"), Controller: &ctrlTrue},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		vmSinglePod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "victoria-metrics", Name: "vmsingle-0",
				Labels: map[string]string{"app.kubernetes.io/name": "vmsingle"},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}

		cs := fake.NewSimpleClientset(vmAgentPod, vmSinglePod)
		// client-go EvictV1 invokes create on "pods" with Subresource == "eviction"
		var evicted atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			q := r.FormValue("query")
			body := `{"status":"success","data":{"resultType":"vector","result":[]}}`
			switch {
			case strings.Contains(q, "vm_app_version"):
				body = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`
			case strings.Contains(q, "Watchdog"):
				body = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`
			case strings.Contains(q, "vm_persistentqueue_bytes_pending"):
				body = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"victoria-metrics","pod":"vmagent-0"},"value":[1,"1048576"]}]}}`
			}
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, mc := newObsPipelineTestPair(p)
		p.Cfg.HTTPContent.URL = srv.URL + "/health"
		p.Cfg.HTTPContent.URLExplicit = true
		p.Cfg.ObsBackendMode = promq.ObsBackendVictoriaMetrics
		p.HTTPClient = srv.Client()

		chk.vmQueueEvictEnabled = true

		// Sweep 1 at t0: seeds first-seen, no eviction yet.
		probetest.FreezeNow(p, now)
		probetest.Drive(t, t.Context(), p, mc)
		if evicted.Load() != 0 {
			t.Fatalf("expected 0 evictions on first sight, got %d", evicted.Load())
		}

		// Sweep 2 at t0+16m: sustained >15m with healthy vmsingle -> evicts pod.
		probetest.FreezeNow(p, now.Add(16*time.Minute))
		before := testutil.ToFloat64(obsVMAgentQueueEvictionsTotal.WithLabelValues("victoria-metrics", "vmagent"))
		res := probetest.Drive(t, t.Context(), p, mc)
		if res.Pass {
			t.Fatal("sustained vm_persistentqueue_bytes_pending must fail check")
		}
		if evicted.Load() != 1 {
			t.Fatalf("expected 1 eviction after 16m, got %d", evicted.Load())
		}
		if after := testutil.ToFloat64(obsVMAgentQueueEvictionsTotal.WithLabelValues("victoria-metrics", "vmagent")); after != before+1 {
			t.Fatalf("obsVMAgentQueueEvictionsTotal = %v, want %v", after, before+1)
		}

		// Sweep 3 at t0+30m: inside 1h cooldown -> no second eviction.
		probetest.FreezeNow(p, now.Add(30*time.Minute))
		probetest.Drive(t, t.Context(), p, mc)
		if evicted.Load() != 1 {
			t.Fatalf("expected 1 total eviction inside 1h cooldown, got %d", evicted.Load())
		}
		_ = heal.ModuleFromContext(t.Context())
	})

	t.Run("self-heal=disabled on ring Service suppresses POST /ring and emits Service Event", func(t *testing.T) {
		var forgotten atomic.Int32
		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		ringSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				forgotten.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprintf(w, `{"shards":[{"id":"loki-stale-0","state":"UNHEALTHY","address":"10.0.0.10:9095","timestamp":%q}]}`, staleTS)
		}))
		defer ringSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})
		lokiSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "loki", Name: "loki", UID: types.UID("svc-loki"),
				Annotations: map[string]string{"passiontech.dev/self-heal": "disabled"},
			},
		}
		cs := fake.NewSimpleClientset(lokiSvc)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, mc := newObsPipelineTestPair(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = ringSrv.Client()
		probetest.FreezeNow(p, now)

		chk.ringHealEnabled = true
		chk.ringEndpoints = []obsRingEndpoint{{
			component: "loki", namespace: "loki", svcName: "loki", url: ringSrv.URL,
		}}

		probetest.Drive(t, t.Context(), p, mc)
		if forgotten.Load() != 0 {
			t.Fatalf("expected 0 POST /ring when Service has self-heal=disabled, got %d", forgotten.Load())
		}
		evs, err := cs.EventsV1().Events("loki").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) == 0 {
			t.Fatalf("expected SelfHealDryRun Event on loki Service, err=%v items=%d", err, len(evs.Items))
		}
		if evs.Items[0].Regarding.Kind != "Service" || evs.Items[0].Regarding.Name != "loki" {
			t.Fatalf("Event Regarding = %+v, want Service/loki", evs.Items[0].Regarding)
		}
		_ = obsRingStalePeersGauge.DeleteLabelValues("loki", "loki-stale-0", "UNHEALTHY")
	})

	t.Run("targetObj nil still honors CheckDryRunAt and emits dry-run signal", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{CheckNameObservabilityPipelineGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		var signals []heal.DryRunSignal
		heal.SetDryRunHook(func(s heal.DryRunSignal) { signals = append(signals, s) })
		t.Cleanup(func() { heal.SetDryRunHook(nil) })

		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		var forgotten atomic.Int32
		ringSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				forgotten.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprintf(w, `{"shards":[{"id":"loki-stale-nil-0","state":"UNHEALTHY","address":"10.0.0.11:9095","timestamp":%q}]}`, staleTS)
		}))
		defer ringSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})
		// No Service object in the clientset so targetObj resolves to nil.
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, mc := newObsPipelineTestPair(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = ringSrv.Client()
		probetest.FreezeNow(p, now)

		chk.ringHealEnabled = true
		chk.ringEndpoints = []obsRingEndpoint{{
			component: "loki", namespace: "loki", svcName: "loki", url: ringSrv.URL,
		}}

		probetest.Drive(t, t.Context(), p, mc)
		if forgotten.Load() != 0 {
			t.Fatalf("expected 0 POST /ring in module dry-run when targetObj == nil, got %d", forgotten.Load())
		}
		if len(signals) != 1 || signals[0].Module != CheckNameObservabilityPipelineGuard || signals[0].Action != "forget-ring-peer" {
			t.Fatalf("expected 1 dry-run signal for forget-ring-peer, got %+v", signals)
		}
		_ = obsRingStalePeersGauge.DeleteLabelValues("loki", "loki-stale-nil-0", "UNHEALTHY")
	})

	t.Run("H18 carries failing component ring entries across scrape error while pruning recovered component", func(t *testing.T) {
		obsRingStalePeersGauge.Reset()
		t.Cleanup(obsRingStalePeersGauge.Reset)

		var lokiDown atomic.Bool
		var cortexHealthy atomic.Bool
		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		freshTS := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)

		lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if lokiDown.Load() {
				http.Error(w, "loki ring down", http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprintf(w, `{"shards":[{"id":"loki-h18-0","state":"UNHEALTHY","address":"10.0.0.10:9095","timestamp":%q}]}`, staleTS)
		}))
		defer lokiSrv.Close()

		cortexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			ts := staleTS
			state := "LEAVING"
			if cortexHealthy.Load() {
				ts = freshTS
				state = "ACTIVE"
			}
			_, _ = fmt.Fprintf(w, `{"shards":[{"id":"cortex-h18-0","state":%q,"address":"10.0.0.20:9095","timestamp":%q}]}`, state, ts)
		}))
		defer cortexSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = lokiSrv.Client()
		probetest.FreezeNow(p, now)

		chk, mc := newObsPipelineTestPair(p)
		chk.ringEndpoints = []obsRingEndpoint{
			{component: "loki", namespace: "loki", svcName: "loki", url: lokiSrv.URL},
			{component: "cortex", namespace: "cortex", svcName: "cortex", url: cortexSrv.URL},
		}

		// Sweep 1: both components report stale peers.
		res1 := probetest.Drive(t, t.Context(), p, mc)
		if res1.Pass {
			t.Fatal("sweep 1 expected FAIL on both stale ring peers")
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("loki", "loki-h18-0", "UNHEALTHY")); v != 1 {
			t.Fatalf("sweep 1 loki gauge=%v, want 1", v)
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("cortex", "cortex-h18-0", "LEAVING")); v != 1 {
			t.Fatalf("sweep 1 cortex gauge=%v, want 1", v)
		}

		// Sweep 2: loki ring fetch errors (must carry loki-h18-0); cortex recovers (must be pruned).
		lokiDown.Store(true)
		cortexHealthy.Store(true)
		probetest.FreezeNow(p, now.Add(time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, mc)
		if res2.Pass {
			t.Fatal("sweep 2 expected carried failure for failing loki component")
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("loki", "loki-h18-0", "UNHEALTHY")); v != 1 {
			t.Fatalf("loki gauge must be carried at 1 on ring scrape failure, got %v", v)
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("cortex", "cortex-h18-0", "LEAVING")); v != 0 {
			t.Fatalf("recovered cortex gauge must be pruned to 0, got %v", v)
		}
	})

	t.Run("HTTP 404 on /ring logs V(1) only, skips failedComponents, while 5xx and network errors still warn", func(t *testing.T) {
		obsRingStalePeersGauge.Reset()
		t.Cleanup(obsRingStalePeersGauge.Reset)

		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		var tempoStatus atomic.Int32
		tempoStatus.Store(http.StatusNotFound)
		tempoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			st := int(tempoStatus.Load())
			if st == http.StatusOK {
				_, _ = fmt.Fprintf(w, `{"shards":[{"id":"tempo-stale-0","state":"UNHEALTHY","address":"10.0.0.30:9095","timestamp":%q}]}`, staleTS)
				return
			}
			http.Error(w, "status", st)
		}))
		defer tempoSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})

		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = tempoSrv.Client()
		probetest.FreezeNow(p, now)

		chk, mc := newObsPipelineTestPair(p)
		chk.ringEndpoints = []obsRingEndpoint{{
			component: "tempo", namespace: "tempo", svcName: "tempo", url: tempoSrv.URL,
		}}

		sink := &ringLogCaptureSink{}
		lctx := logf.IntoContext(t.Context(), logr.New(sink))

		// Monolithic Tempo returns 404: must pass, emit zero WARN logs, log at V(1), and NOT carry failedComponents.
		res404 := probetest.Drive(t, lctx, p, mc)
		if !res404.Pass {
			t.Fatalf("expected HTTP 404 monolithic Tempo /ring to pass, got %+v", res404)
		}
		if sink.hasWarn() {
			t.Fatalf("expected zero WARN logs on HTTP 404 /ring, got %+v", sink.entries)
		}
		if !sink.hasLevelMsg(1, "observability ring endpoint not configured") {
			t.Fatalf("expected V(1) debug log on HTTP 404 /ring, got %+v", sink.entries)
		}

		// Seed a stale peer on distributed Tempo, then switch to 404 -> must prune (not carry as failedComponents).
		tempoStatus.Store(http.StatusOK)
		resStale := probetest.Drive(t, lctx, p, mc)
		if resStale.Pass {
			t.Fatal("expected stale peer to fail before 404 switch")
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("tempo", "tempo-stale-0", "UNHEALTHY")); v != 1 {
			t.Fatalf("tempo gauge = %v, want 1", v)
		}
		sink.reset()
		tempoStatus.Store(http.StatusNotFound)
		probetest.FreezeNow(p, now.Add(time.Minute))
		resAfter404 := probetest.Drive(t, lctx, p, mc)
		if !resAfter404.Pass {
			t.Fatalf("expected HTTP 404 to clear stale ring state rather than carry failedComponents, got %+v", resAfter404)
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("tempo", "tempo-stale-0", "UNHEALTHY")); v != 0 {
			t.Fatalf("expected tempo stale gauge pruned to 0 on 404, got %v", v)
		}
		if sink.hasWarn() {
			t.Fatalf("expected zero WARN logs on HTTP 404 transition, got %+v", sink.entries)
		}

		// Re-seed stale peer, then return 503 -> must WARN at V(0) and carry failedComponents.
		tempoStatus.Store(http.StatusOK)
		probetest.FreezeNow(p, now.Add(2*time.Minute))
		_ = probetest.Drive(t, lctx, p, mc)
		sink.reset()
		tempoStatus.Store(http.StatusServiceUnavailable)
		probetest.FreezeNow(p, now.Add(3*time.Minute))
		res503 := probetest.Drive(t, lctx, p, mc)
		if res503.Pass {
			t.Fatal("expected 503 to carry failedComponents failure")
		}
		if !sink.hasWarn() {
			t.Fatalf("expected WARN log on HTTP 503 /ring, got %+v", sink.entries)
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("tempo", "tempo-stale-0", "UNHEALTHY")); v != 1 {
			t.Fatalf("expected tempo stale gauge carried on 503, got %v", v)
		}

		// Network error (closed server) -> must WARN at V(0) and carry failedComponents.
		sink.reset()
		tempoSrv.Close()
		probetest.FreezeNow(p, now.Add(4*time.Minute))
		resNetErr := probetest.Drive(t, lctx, p, mc)
		if resNetErr.Pass {
			t.Fatal("expected network error to carry failedComponents failure")
		}
		if !sink.hasWarn() {
			t.Fatalf("expected WARN log on network error /ring, got %+v", sink.entries)
		}
		if v := testutil.ToFloat64(obsRingStalePeersGauge.WithLabelValues("tempo", "tempo-stale-0", "UNHEALTHY")); v != 1 {
			t.Fatalf("expected tempo stale gauge carried on network error, got %v", v)
		}
	})

	t.Run("L7 enforces per-sweep forget cap and Policy TargetBreaker", func(t *testing.T) {
		obsRingStalePeersGauge.Reset()
		t.Cleanup(obsRingStalePeersGauge.Reset)

		staleTS := now.Add(-20 * time.Minute).UTC().Format(time.RFC3339)
		var ringMu sync.Mutex
		loki0State := "UNHEALTHY"
		var forgotten []string
		ringSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				ringMu.Lock()
				forgotten = append(forgotten, r.FormValue("forget"))
				ringMu.Unlock()
				w.WriteHeader(http.StatusOK)
				return
			}
			ringMu.Lock()
			s0 := loki0State
			ringMu.Unlock()
			_, _ = fmt.Fprintf(w, `{"shards":[`+
				`{"id":"loki-0","state":%q,"address":"10.0.0.1:9095","timestamp":%q},`+
				`{"id":"loki-1","state":"UNHEALTHY","address":"10.0.0.2:9095","timestamp":%q},`+
				`{"id":"loki-2","state":"UNHEALTHY","address":"10.0.0.3:9095","timestamp":%q},`+
				`{"id":"loki-3","state":"UNHEALTHY","address":"10.0.0.4:9095","timestamp":%q},`+
				`{"id":"loki-4","state":"UNHEALTHY","address":"10.0.0.5:9095","timestamp":%q},`+
				`{"id":"loki-5","state":"UNHEALTHY","address":"10.0.0.6:9095","timestamp":%q}`+
				`]}`, s0, staleTS, staleTS, staleTS, staleTS, staleTS, staleTS)
		}))
		defer ringSrv.Close()

		promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "Watchdog") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			return nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = ringSrv.Client()
		probetest.FreezeNow(p, now)

		chk, mc := newObsPipelineTestPair(p)
		chk.ringHealEnabled = true
		chk.ringEndpoints = []obsRingEndpoint{{
			component: "loki", namespace: "loki", svcName: "loki", url: ringSrv.URL,
		}}

		// Sweep 1: 6 stale peers -> capped at obsRingMaxForgetsPerSweep (5).
		_ = probetest.Drive(t, t.Context(), p, mc)
		if len(forgotten) != obsRingMaxForgetsPerSweep {
			t.Fatalf("L7 forget cap = %d, want %d (forgotten=%v)", len(forgotten), obsRingMaxForgetsPerSweep, forgotten)
		}

		// Sweep 2 (+20m, past 15m cooldown, inside 3h TargetBreaker limit=1):
		// loki-0..loki-4 are blocked by TargetBreaker, so only loki-5 is forgotten!
		forgotten = nil
		probetest.FreezeNow(p, now.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, mc)
		if len(forgotten) != 1 || forgotten[0] != "loki-5" {
			t.Fatalf("L7 expected only [loki-5] after TargetBreaker blocks loki-0..4, got %v", forgotten)
		}

		// Sweep 3 (+40m): loki-0 recovers to ACTIVE -> RecordTargetHealthy clears its TargetBreaker.
		forgotten = nil
		ringMu.Lock()
		loki0State = "ACTIVE"
		ringMu.Unlock()
		probetest.FreezeNow(p, now.Add(40*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, mc)
		if len(forgotten) != 0 {
			t.Fatalf("L7 expected 0 forgets on sweep 3 (loki-1..5 still blocked, loki-0 active), got %v", forgotten)
		}

		// Sweep 4 (+60m, still inside 3h TargetBreaker window): loki-0 goes stale again and MUST be forgotten!
		ringMu.Lock()
		loki0State = "UNHEALTHY"
		ringMu.Unlock()
		probetest.FreezeNow(p, now.Add(60*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, mc)
		if len(forgotten) != 1 || forgotten[0] != "loki-0" {
			t.Fatalf("L7 expected [loki-0] forgotten after RecordTargetHealthy reset on recovery, got %v", forgotten)
		}
	})
}

type ringLogEntry struct {
	level int
	msg   string
}

type ringLogCaptureSink struct {
	mu      sync.Mutex
	entries []ringLogEntry
}

func (s *ringLogCaptureSink) Init(logr.RuntimeInfo) {}
func (s *ringLogCaptureSink) Enabled(int) bool      { return true }
func (s *ringLogCaptureSink) Info(level int, msg string, _ ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, ringLogEntry{level: level, msg: msg})
}
func (s *ringLogCaptureSink) Error(_ error, msg string, _ ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, ringLogEntry{level: 0, msg: msg})
}
func (s *ringLogCaptureSink) WithValues(...any) logr.LogSink { return s }
func (s *ringLogCaptureSink) WithName(string) logr.LogSink   { return s }

func (s *ringLogCaptureSink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = nil
}

func (s *ringLogCaptureSink) hasWarn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.level == 0 && strings.Contains(e.msg, "WARN: observability ring fetch failed") {
			return true
		}
	}
	return false
}

func (s *ringLogCaptureSink) hasLevelMsg(level int, substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.level == level && strings.Contains(e.msg, substr) {
			return true
		}
	}
	return false
}

func TestObservabilityRingHealerRejectsCrossOriginRedirect(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer foreign.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL+"/ring", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{name: "nil HTTPClient uses httpx.NewSameOriginClient fallback", client: nil},
		{name: "injected plain http.Client gets SameOriginRedirectPolicy", client: &http.Client{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreignHits.Store(0)
			d := probetest.NewDeps(fake.NewSimpleClientset(), nil)
			d.HTTPClient = tc.client
			chk := &observabilityPipelineCheck{Deps: d}

			if err := chk.forgetRingPeer(t.Context(), redirector.URL+"/ring", "loki-stale"); err == nil {
				t.Fatal("expected cross-origin redirect on POST /ring forget to be rejected")
			}
			if _, err := chk.fetchRingPeers(t.Context(), redirector.URL+"/ring"); err == nil {
				t.Fatal("expected cross-origin redirect on GET /ring to be rejected")
			}
			if got := foreignHits.Load(); got != 0 {
				t.Fatalf("foreign origin received %d requests across blocked redirects, want 0", got)
			}
		})
	}
}
