// apiserver_relist_storm_watchlist_test.go — unit tests for Wave 20
// kube-apiserver WatchList / streaming reflector stall & watch-cache re-init
// storm guard (W20-9) inside apiserver-relist-storm-breaker.
package apiserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func watchStreamAnomalySeries(t *testing.T, resource, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_apiserver_watch_stream_anomaly",
		map[string]string{"resource": resource, "reason": reason})
}

func TestWatchStreamCacheReinitAndErrorRate(t *testing.T) {
	base := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	var active atomic.Bool
	active.Store(true)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "terminated_watchers"):
			return []probetest.PromTestSample{{Value: 0.2}}
		case strings.Contains(query, "histogram_quantile"):
			return []probetest.PromTestSample{{Value: 0.4}}
		case strings.Contains(query, "apiserver_watch_cache_initializations_total"):
			if active.Load() {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"resource": "pods", "scope": "cluster"},
					Value:  7,
				}}
			}
		case strings.Contains(query, `verb="WATCH",code=~"429|5..|504"`):
			if active.Load() {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"resource": "events"},
					Value:  2.5,
				}}
			}
		}
		return nil
	})

	// Include an opted-in CronJob to verify watch-stream anomalies are strictly
	// observe-only and NEVER suspend CronJobs.
	cj := stormCronJob("tools", "popeye", true, ptr.To(false), "")
	cs := fake.NewSimpleClientset(cj)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	ch := relistStormCheck(t, p)

	// Sweep 1 (t=0): watch_cache_reinit_storm fires immediately; watch_error_rate_sustained arms 5m window.
	probetest.FreezeNow(p, base)
	res1 := probetest.Drive(t, t.Context(), p, ch)
	if res1.Pass {
		t.Fatalf("expected FAIL for watch-cache re-init storm, got %+v", res1)
	}
	if v, ok := watchStreamAnomalySeries(t, "pods", watchStreamReasonCacheReinit); !ok || v != 1 {
		t.Fatalf("missing watch_cache_reinit_storm series: v=%v ok=%v", v, ok)
	}
	if _, ok := watchStreamAnomalySeries(t, "events", watchStreamReasonErrorRate); ok {
		t.Fatal("watch_error_rate_sustained must not fire before 5m window")
	}

	// Sweep 2 (t+6m): watch_error_rate_sustained now fires too.
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, ch)
	if res2.Pass {
		t.Fatalf("expected FAIL at t+6m, got %+v", res2)
	}
	if v, ok := watchStreamAnomalySeries(t, "events", watchStreamReasonErrorRate); !ok || v != 1 {
		t.Fatalf("missing watch_error_rate_sustained series: v=%v ok=%v", v, ok)
	}

	// Verify Warning Events landed in default namespace.
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 2 {
		t.Fatalf("APIServerWatchStreamAnomaly events = %d, want 2", len(evs.Items))
	}
	for _, ev := range evs.Items {
		if ev.Reason != watchStreamEventReason {
			t.Fatalf("unexpected event reason %q, want %q", ev.Reason, watchStreamEventReason)
		}
	}

	// Strictly observe-only: CronJob must remain unsuspended.
	gotCJ, err := cs.BatchV1().CronJobs("tools").Get(t.Context(), "popeye", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotCJ.Spec.Suspend != nil && *gotCJ.Spec.Suspend {
		t.Fatal("observe-only watch-stream anomaly must never suspend CronJobs")
	}

	// Recovery -> stale series pruned cleanly.
	active.Store(false)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, ch); !res.Pass {
		t.Fatalf("expected Pass after watch-stream recovery, got %+v", res)
	}
	if _, ok := watchStreamAnomalySeries(t, "pods", watchStreamReasonCacheReinit); ok {
		t.Fatal("stale watch_cache_reinit_storm series not pruned")
	}
	if _, ok := watchStreamAnomalySeries(t, "events", watchStreamReasonErrorRate); ok {
		t.Fatal("stale watch_error_rate_sustained series not pruned")
	}
}

func TestWatchStreamLongrunningJumpBaseline(t *testing.T) {
	base := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	var watchCount atomic.Int64
	watchCount.Store(100)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "terminated_watchers"):
			return []probetest.PromTestSample{{Value: 0.1}}
		case strings.Contains(query, "histogram_quantile"):
			return []probetest.PromTestSample{{Value: 0.3}}
		case strings.Contains(query, "apiserver_longrunning_requests"):
			return []probetest.PromTestSample{{Value: float64(watchCount.Load())}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	ch := relistStormCheck(t, p)

	// Sweeps 1 & 2 establish rolling baseline at ~100 WATCH streams.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, ch); !res.Pass {
		t.Fatalf("baseline sweep 1 must pass: %+v", res)
	}
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, ch); !res.Pass {
		t.Fatalf("baseline sweep 2 must pass: %+v", res)
	}

	// Sweep 3: sudden jump 100 -> 320 (>=2x and +50).
	watchCount.Store(320)
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, ch)
	if res3.Pass {
		t.Fatalf("expected FAIL on sudden WATCH stream jump, got %+v", res3)
	}
	if v, ok := watchStreamAnomalySeries(t, watchStreamAllResourceName, watchStreamReasonStreamJump); !ok || v != 1 {
		t.Fatalf("missing watch_stream_jump series: v=%v ok=%v", v, ok)
	}

	// Sweep 4: sustained at 320 must stay FAIL (baseline not poisoned by anomaly).
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	if res4 := probetest.Drive(t, t.Context(), p, ch); res4.Pass {
		t.Fatalf("sustained WATCH stream jump must stay FAIL, got %+v", res4)
	}

	// Sweep 5: drops back to 110 -> Pass + stale series pruned.
	watchCount.Store(110)
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	if res5 := probetest.Drive(t, t.Context(), p, ch); !res5.Pass {
		t.Fatalf("expected Pass once WATCH stream jump resolves, got %+v", res5)
	}
	if _, ok := watchStreamAnomalySeries(t, watchStreamAllResourceName, watchStreamReasonStreamJump); ok {
		t.Fatal("stale watch_stream_jump series not pruned")
	}
}

func TestWatchStreamSustainedScaleUpSlowEMAAdaptation(t *testing.T) {
	base := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	var watchCount atomic.Int64
	watchCount.Store(100)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "terminated_watchers"):
			return []probetest.PromTestSample{{Value: 0.1}}
		case strings.Contains(query, "histogram_quantile"):
			return []probetest.PromTestSample{{Value: 0.3}}
		case strings.Contains(query, "apiserver_longrunning_requests"):
			return []probetest.PromTestSample{{Value: float64(watchCount.Load())}}
		}
		return nil
	})

	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	ch := relistStormCheck(t, p)

	// Establish baseline at 100.
	for i := range 2 {
		probetest.FreezeNow(p, base.Add(time.Duration(i)*5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, ch); !res.Pass {
			t.Fatalf("baseline sweep %d must pass: %+v", i+1, res)
		}
	}

	// Permanent legitimate 3.2x scale-up (100 -> 320): initially alerts, then adapts via slow EMA.
	watchCount.Store(320)
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, ch); res.Pass {
		t.Fatal("expected initial FAIL on 100 -> 320 scale-up jump")
	}

	adapted := false
	for i := 3; i < 40; i++ {
		probetest.FreezeNow(p, base.Add(time.Duration(i)*5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, ch); res.Pass {
			adapted = true
			break
		}
	}
	if !adapted {
		t.Fatal("sustained scale-up permanently pinned watch_stream_jump=1 instead of slowly adapting EMA")
	}
	if _, ok := watchStreamAnomalySeries(t, watchStreamAllResourceName, watchStreamReasonStreamJump); ok {
		t.Fatal("watch_stream_jump gauge was not pruned after slow EMA adaptation")
	}
}

func TestWatchStreamErrorSeenPreservedAcrossTransientQueryError(t *testing.T) {
	base := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)
	var failErrQuery atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		if strings.Contains(q, `verb="WATCH",code=~"429|5..|504"`) && failErrQuery.Load() {
			http.Error(w, "transient prom error", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "terminated_watchers"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"0.1"]}]}}`))
		case strings.Contains(q, "histogram_quantile"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"0.2"]}]}}`))
		case strings.Contains(q, `verb="WATCH",code=~"429|5..|504"`):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"resource":"secrets"},"value":[1700000000,"2.0"]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer srv.Close()

	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	ch := relistStormCheck(t, p)

	// Sweep 1 (t=0): arms errorSeen for secrets (not yet 5m).
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, ch); !res.Pass {
		t.Fatalf("t=0 warmup should pass: %+v", res)
	}

	// Sweep 2 (t+2m): transient error on watch_error_rate query must NOT prune errorSeen.
	failErrQuery.Store(true)
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, ch)

	// Sweep 3 (t+6m): query recovers -> fires immediately because t=0 firstSeen was preserved!
	failErrQuery.Store(false)
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, ch)
	if res3.Pass {
		t.Fatalf("expected FAIL at t+6m (firstSeen preserved across t+2m query error), got %+v", res3)
	}
	if v, ok := watchStreamAnomalySeries(t, "secrets", watchStreamReasonErrorRate); !ok || v != 1 {
		t.Fatalf("expected watch_error_rate_sustained=1 for secrets, got (%v,%v)", v, ok)
	}
}
