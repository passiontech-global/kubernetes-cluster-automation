package apiserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func hostedChildPromDeps(t *testing.T, promHandler http.HandlerFunc, objs ...corev1.Pod) (*probefw.Deps, *httptest.Server) {
	t.Helper()
	t.Setenv(kube.TopologyEnvKey, kube.TopologyModeK0smotronChild)
	srv := httptest.NewServer(promHandler)
	t.Cleanup(srv.Close)

	cs := fake.NewSimpleClientset()
	for i := range objs {
		if _, err := cs.CoreV1().Pods(objs[i].Namespace).Create(t.Context(), &objs[i], metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	d.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/ready", URLExplicit: true}
	d.HTTPClient = srv.Client()
	d.Prom = promq.Client{HTTP: srv.Client(), Timeout: 5 * time.Second}
	return d, srv
}

func TestHostedChildEtcdGuardSkipsPromQLImmediately(t *testing.T) {
	var queries atomic.Int32
	d, _ := hostedChildPromDeps(t, func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	chk := NewEtcdClusterHealthGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("hosted child etcd guard = %+v, want Pass=true", res)
	}
	if queries.Load() != 0 {
		t.Fatalf("hosted child etcd guard issued %d PromQL queries, want 0", queries.Load())
	}
}

func TestSelfHostedKineEtcdGuardCachesAbsentMetricsFor30m(t *testing.T) {
	t.Setenv(kube.TopologyEnvKey, kube.TopologyModeStandalone)
	var queries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()

	d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
	d.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/ready", URLExplicit: true}
	d.HTTPClient = srv.Client()
	d.Prom = promq.Client{HTTP: srv.Client(), Timeout: 5 * time.Second}

	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	chk := NewEtcdClusterHealthGuardCheck(d)

	// Sweep 1 probes all 7 queries once and sees 0 etcd pods & 0 metrics.
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep 1 failed: %+v", res)
	}
	if got := queries.Load(); got != 7 {
		t.Fatalf("sweep 1 queries = %d, want 7", got)
	}

	// Sweep 2 (+10m) skips all 7 PromQL queries cleanly.
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep 2 failed: %+v", res)
	}
	if got := queries.Load(); got != 7 {
		t.Fatalf("sweep 2 queries = %d, want 7 (cached absent)", got)
	}
}

func TestHostedChildAPIServerPromQLGatingAndFailClosed(t *testing.T) {
	t.Run("empty_prom_caches_false_and_skips_apiserver_checks_cleanly", func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		d, _ := hostedChildPromDeps(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, r.FormValue("query"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		})

		checks := []probefw.Check{
			NewAPIServerRelistStormCheck(d),
			NewAPIServerWriteStormCheck(d),
			NewAPFQuarantineBreakerCheck(d),
			NewAPIServerAdmissionTokenGuardCheck(d),
			NewAPIServerAuditPipelineGuardCheck(d),
			NewAPIServerEventChurnGuard(d),
		}
		for _, chk := range checks {
			res := probetest.Drive(t, t.Context(), d, chk)
			if !res.Pass || res.Infra != nil {
				t.Fatalf("%T skipped with unexpected result %+v", chk, res)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 1 || seen[0] != "count(apiserver_request_total)" {
			t.Fatalf("hosted child with empty Prom issued queries=%v, want only single probe [count(apiserver_request_total)]", seen)
		}
	})

	t.Run("prom_500_error_is_not_cached_and_fails_closed", func(t *testing.T) {
		d, _ := hostedChildPromDeps(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "prom down", http.StatusInternalServerError)
		})
		for _, chk := range []probefw.Check{
			NewAPIServerRelistStormCheck(d),
			NewAPIServerWriteStormCheck(d),
			NewAPFQuarantineBreakerCheck(d),
			NewAPIServerAdmissionTokenGuardCheck(d),
			NewAPIServerAuditPipelineGuardCheck(d),
		} {
			res := probetest.Drive(t, t.Context(), d, chk)
			if res.Infra == nil {
				t.Fatalf("%T must fail closed with InfraErr on Prom 500, got %+v", chk, res)
			}
		}
	})

	t.Run("hosted_child_with_apiserver_metrics_skips_node_host_agent_audit_queries", func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		d, _ := hostedChildPromDeps(t, func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			mu.Lock()
			seen = append(seen, q)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if q == "count(apiserver_request_total)" {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"5"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		})
		chk := NewAPIServerAuditPipelineGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("audit guard = %+v, want Pass=true", res)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, q := range seen {
			if strings.Contains(q, "node_host_agent_apiserver_audit_") {
				t.Fatalf("hosted child must skip node_host_agent_apiserver_audit_* query, saw %q", q)
			}
		}
		if len(seen) != 3 {
			t.Fatalf("expected 1 probe + 2 apiserver audit queries = 3, got %d (%v)", len(seen), seen)
		}
	})
}
