// cilium_bpf_map_pressure_test.go — coverage for the
// cilium-bpf-map-pressure check (cilium-bpf-map-pressure).
package cilium

import (
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

// ---------------------------------------------------------------------------
// cilium-bpf-map-pressure — cilium-bpf-map-pressure
// ---------------------------------------------------------------------------

func TestCiliumBPFMapPressureFailsAboveThreshold(t *testing.T) {
	srv, lastQuery := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		return []probetest.PromTestSample{{
			Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
			Value:  0.92,
		}}
	})
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL above threshold, got %+v", res)
	}
	if !strings.Contains(res.Why, "ct4_global") || !strings.Contains(res.Why, "w1") {
		t.Fatalf("why missing node/map diagnostics: %q", res.Why)
	}
	if !strings.Contains(*lastQuery, "cilium_bpf_map_pressure") ||
		!strings.Contains(*lastQuery, "0.85") {
		t.Fatalf("query = %q, want cilium_bpf_map_pressure > 0.85", *lastQuery)
	}
	if m := probetest.FindMetric(t, "node_automation_cilium_bpf_map_pressure",
		map[string]string{"node": "w1", "map_name": "ct4_global"}); m == nil ||
		m.GetGauge().GetValue() != 0.92 {
		t.Fatalf("gauge missing/wrong: %+v", m)
	}
}

func TestCiliumBPFMapPressureEmptyPasses(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	if res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p)); !res.Pass {
		t.Fatalf("empty result must pass: %+v", res)
	}
}

func TestCiliumBPFMapPressurePromDownInconclusive(t *testing.T) {
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn()) // httpURL is dead by default
	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	// A Prometheus outage is infra-inconclusive, never a clean pass:
	// the check must not claim health it could not verify.
	if res.Pass {
		t.Fatalf("prometheus outage must not pass, got %+v", res)
	}
	if res.Infra == nil {
		t.Fatalf("prometheus outage must report Infra, got %+v", res)
	}
}

func TestCiliumBPFMapPressurePresenceGateNonCiliumCluster(t *testing.T) {
	var promHits atomic.Int32
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		promHits.Add(1)
		return nil
	})
	// Non-Cilium cluster: kube-system has kube-proxy but no Cilium pods.
	nonCiliumPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-proxy-abc"},
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(nonCiliumPod), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass on non-Cilium cluster, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries on non-Cilium cluster, got %d", promHits.Load())
	}
}
