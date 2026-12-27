package cloudflared

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCloudflaredRejectsHostNetworkPodMetricsScrape(t *testing.T) {
	var hits atomic.Int32
	pod := cfPod("cf", "cf-hostnet", "10.0.0.5", types.UID("rs-cf"))
	pod.Spec.HostNetwork = true

	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.HTTPClient = &http.Client{
		Transport: &testutil.StubTransport{Fn: func(*http.Request) (*http.Response, error) {
			hits.Add(1)
			return testutil.ProbeResponse(200, "cloudflared_tunnel_ha_connections 4\n"), nil
		}},
	}
	chk := &cloudflaredTunnelHealthCheck{Deps: p}
	if _, ok := chk.cfTunnelHAConnections(t.Context(), pod); ok {
		t.Fatal("hostNetwork: true pod must be rejected before scraping pod IP")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for hostNetwork pod, got %d", hits.Load())
	}
}

func TestCloudflaredMetricsScrapeDisablesRedirects(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("cloudflared_tunnel_ha_connections 4\n"))
	}))
	defer targetSrv.Close()

	pod := cfPod("cf", "cf-redir", "10.0.0.9", types.UID("rs-cf"))
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.HTTPClient = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &testutil.StubTransport{Fn: func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "10.0.0.9:2000" {
				resp := testutil.ProbeResponse(http.StatusFound, "")
				resp.Header.Set("Location", targetSrv.URL)
				return resp, nil
			}
			return http.DefaultTransport.RoundTrip(r)
		}},
	}

	chk := &cloudflaredTunnelHealthCheck{Deps: p}
	if _, ok := chk.cfTunnelHAConnections(t.Context(), pod); ok {
		t.Fatal("302 redirect response must not be followed or treated as healthy")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target must never be dialed, got %d hits", targetHits.Load())
	}
}
