// prom_stats_test.go — unit tests for cjPromMetrics querying
// node_host_agent_concourse_{baggageclaim,trash}_bytes via promq.
package concoursejanitor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestCJPromMetricsQuery(t *testing.T) {
	t.Run("returns max sample across rolling-update duplicates", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, cjMetricBaggageclaimBytes) && strings.Contains(q, `node="worker-1"`):
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"node":"worker-1","pod":"nha-old"},"value":[1700000000,"%d"]},`+
					`{"metric":{"node":"worker-1","pod":"nha-new"},"value":[1700000000,"%d"]}]}}`,
					12*gib, 30*gib)
			case strings.Contains(q, cjMetricSharedCacheBytes) && strings.Contains(q, `node="worker-1"`):
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"node":"worker-1"},"value":[1700000000,"%d"]}]}}`, 40*gib)
			case strings.Contains(q, cjMetricTrashBytes) && strings.Contains(q, `node="worker-1"`):
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"node":"worker-1"},"value":[1700000000,"%d"]}]}}`, 4*gib)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		defer srv.Close()

		pm := &cjPromMetrics{
			endpoint: srv.URL + "/api/v1/query",
			client:   promq.Client{HTTP: srv.Client()},
			ok:       true,
		}
		bc, ok, err := pm.BaggageclaimBytes(ctx, "worker-1")
		if err != nil || !ok || bc != 30*gib {
			t.Fatalf("BaggageclaimBytes = (%d, %v, %v), want (%d, true, nil)", bc, ok, err, 30*gib)
		}
		sc, ok, err := pm.SharedCacheBytes(ctx, "worker-1")
		if err != nil || !ok || sc != 40*gib {
			t.Fatalf("SharedCacheBytes = (%d, %v, %v), want (%d, true, nil)", sc, ok, err, 40*gib)
		}
		tr, ok, err := pm.TrashBytes(ctx, "worker-1")
		if err != nil || !ok || tr != 4*gib {
			t.Fatalf("TrashBytes = (%d, %v, %v), want (%d, true, nil)", tr, ok, err, 4*gib)
		}
		if _, ok, err := pm.BaggageclaimBytes(ctx, "worker-empty"); err != nil || ok {
			t.Fatalf("empty node = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("error propagates for clean caller fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()

		pm := &cjPromMetrics{
			endpoint: srv.URL + "/api/v1/query",
			client:   promq.Client{HTTP: srv.Client()},
			ok:       true,
		}
		if _, ok, err := pm.BaggageclaimBytes(ctx, "worker-1"); err == nil || ok {
			t.Fatalf("expected error on 502, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("newConcoursePromMetrics honors HEALTH_PROMETHEUS_QUERY_URL", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "http://prom-test:9090/api/v1/query")
		t.Setenv("NODE_AUTOMATION_OBS_BACKEND", "prometheus")
		pm := newConcoursePromMetrics()
		if !pm.ok || pm.autoDetect || pm.endpoint != "http://prom-test:9090/api/v1/query" {
			t.Fatalf("unexpected prom seam: %+v", pm)
		}
	})

	t.Run("autoDetect skips cleanly when no backend detected (B6)", func(t *testing.T) {
		var hits int
		pm := &cjPromMetrics{
			ok:         true,
			autoDetect: true,
			client: promq.Client{
				HTTP: &http.Client{},
			},
			resolver: &promq.EndpointResolver{
				AutoDetect: true,
				DetectFn: func(_ context.Context, _ *http.Client, _ promq.ObsBackendMode) (promq.ObsTarget, bool) {
					hits++
					return promq.DefaultPrometheusTarget(), false
				},
			},
		}
		v, ok, err := pm.BaggageclaimBytes(ctx, "worker-1")
		if err != nil || ok || v != 0 {
			t.Fatalf("BaggageclaimBytes = (%d, %v, %v), want (0, false, nil)", v, ok, err)
		}
		if hits != 1 {
			t.Fatalf("detect hits = %d, want 1", hits)
		}
		// Second call within negative-cache TTL reuses cached miss without re-probing.
		v, ok, err = pm.TrashBytes(ctx, "worker-1")
		if err != nil || ok || v != 0 || hits != 1 {
			t.Fatalf("TrashBytes = (%d, %v, %v, hits=%d), want (0, false, nil, hits=1)", v, ok, err, hits)
		}
	})
}
