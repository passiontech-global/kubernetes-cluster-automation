package probefw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestHasAPIServerMetricsCacheAndFailClosed(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	cur := now
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	var mode atomic.Int32 // 0 = empty, 1 = positive, 2 = 500 error
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch mode.Load() {
		case 2:
			http.Error(w, "boom", http.StatusInternalServerError)
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"42"]}]}}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer srv.Close()

	d := NewDeps("test", fake.NewSimpleClientset(), nil, nil, Config{
		Timeouts:    TimeoutsConfig{Check: 5 * time.Second, PerCheck: time.Minute},
		HTTPContent: HTTPContentConfig{URL: srv.URL + "/ready", URLExplicit: true},
	})
	d.Prom = promq.Client{HTTP: srv.Client(), Timeout: 5 * time.Second}
	d.HTTPClient = srv.Client()
	d.Now = nowFn

	ctx := t.Context()

	// Empty response caches false for 30m.
	mode.Store(0)
	has, err := d.HasAPIServerMetrics(ctx)
	if err != nil || has {
		t.Fatalf("first probe = (%v, %v), want (false, nil)", has, err)
	}
	mu.Lock()
	cur = cur.Add(20 * time.Minute)
	mu.Unlock()
	has, err = d.HasAPIServerMetrics(ctx)
	if err != nil || has {
		t.Fatalf("cached probe = (%v, %v), want (false, nil)", has, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("wire calls during 30m cache = %d, want 1", got)
	}

	// Past 30m TTL, switches to error -> does NOT cache false.
	mu.Lock()
	cur = cur.Add(15 * time.Minute)
	mu.Unlock()
	mode.Store(2)
	if _, err = d.HasAPIServerMetrics(ctx); err == nil {
		t.Fatal("expected error when Prom returns 500")
	}

	// Subsequent probe retries immediately (error was not cached) and sees positive series.
	mode.Store(1)
	has, err = d.HasAPIServerMetrics(ctx)
	if err != nil || !has {
		t.Fatalf("recovery probe = (%v, %v), want (true, nil)", has, err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("total wire calls = %d, want 3", got)
	}
}

func TestDepsClusterTopologyExportsMetricAndTransitionsCleanly(t *testing.T) {
	metrics.ClusterTopologyInfo.Reset()

	t.Setenv(kube.TopologyEnvKey, kube.TopologyModeK0smotronChild)
	d := NewDeps("test", fake.NewSimpleClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
	}), nil, nil, Config{})

	topo := d.ClusterTopology(t.Context())
	if !topo.IsHostedControlPlane() || topo.IsK0smotronManagement {
		t.Fatalf("got %+v, want hosted-k0smotron", topo)
	}

	// Transition to k0smotron-management removes stale label pair.
	d.topoMode = kube.TopologyModeK0smotronMgmt
	d.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: d.topoMode, OnObserve: ObserveTopologyMetric})
	topo = d.ClusterTopology(t.Context())
	if topo.IsHostedControlPlane() || !topo.IsK0smotronManagement {
		t.Fatalf("got %+v, want self-hosted + management", topo)
	}

	fams, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var gotPairs []string
	for _, f := range fams {
		if f.GetName() != "node_automation_cluster_topology_info" {
			continue
		}
		for _, m := range f.GetMetric() {
			var cp, mgmt string
			for _, lp := range m.GetLabel() {
				switch lp.GetName() {
				case "cp_hosting":
					cp = lp.GetValue()
				case "k0smotron_mgmt":
					mgmt = lp.GetValue()
				}
			}
			if m.GetGauge().GetValue() == 1 {
				gotPairs = append(gotPairs, cp+"/"+mgmt)
			}
		}
	}
	if len(gotPairs) != 1 || gotPairs[0] != "self-hosted/true" {
		t.Fatalf("active node_automation_cluster_topology_info pairs = %v, want [self-hosted/true]", gotPairs)
	}
	_ = dto.MetricFamily{}
}

func TestHasAPIServerMetricsRespectsWaiterContextCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"7"]}]}}`))
	}))
	defer srv.Close()

	d := NewDeps("test", fake.NewSimpleClientset(), nil, nil, Config{
		Timeouts:    TimeoutsConfig{Check: 5 * time.Second, PerCheck: time.Minute},
		HTTPContent: HTTPContentConfig{URL: srv.URL + "/ready", URLExplicit: true},
	})
	d.Prom = promq.Client{HTTP: srv.Client(), Timeout: 5 * time.Second}
	d.HTTPClient = srv.Client()

	type probeOut struct {
		has bool
		err error
	}
	leaderCh := make(chan probeOut, 1)
	go func() {
		has, err := d.HasAPIServerMetrics(t.Context())
		leaderCh <- probeOut{has: has, err: err}
	}()
	<-entered

	waiterCtx, waiterCancel := context.WithCancel(t.Context())
	waiterCh := make(chan probeOut, 1)
	go func() {
		has, err := d.HasAPIServerMetrics(waiterCtx)
		waiterCh <- probeOut{has: has, err: err}
	}()
	waiterCancel()

	select {
	case out := <-waiterCh:
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("cancelled waiter err = %v, want context.Canceled", out.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HasAPIServerMetrics waiter blocked despite context cancellation")
	}

	close(release)
	leaderOut := <-leaderCh
	if leaderOut.err != nil || !leaderOut.has {
		t.Fatalf("leader probe = (%v, %v), want (true, nil)", leaderOut.has, leaderOut.err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("wire calls = %d, want 1", got)
	}
}
