// oidc_discovery_jwks_probe_test.go — unit tests for W17-P2-4 opt-in OIDC
// discovery & jwks_uri probe inside sa-token-cert-lifecycle-guard.
package security

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type oidcRoundTripFunc func(*http.Request) (*http.Response, error)

func (f oidcRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func oidcHTTPResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func resetOIDCGauge(t *testing.T) {
	t.Helper()
	oidcIssuerProbeFailedGauge.Reset()
	t.Cleanup(oidcIssuerProbeFailedGauge.Reset)
}

func TestOIDCProbeEmptyAndSSRFGuards(t *testing.T) {
	resetOIDCGauge(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("empty env var has zero impact and zero HTTP calls", func(t *testing.T) {
		t.Setenv(envOIDCIssuerURLs, "")
		cs := fake.NewClientset()
		d := probetest.NewDeps(cs, nil)
		d.Cfg.HTTPContent.URL = ""
		probetest.FreezeNow(d, now)
		var httpCalls atomic.Int32
		d.HTTPClient = &http.Client{Transport: oidcRoundTripFunc(func(*http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			return oidcHTTPResp(200, `{}`), nil
		})}

		chk := NewSATokenCertLifecycleGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass || res.Infra != nil || httpCalls.Load() != 0 {
			t.Fatalf("empty OIDC config: res=%+v httpCalls=%d", res, httpCalls.Load())
		}
	})

	t.Run("SSRF and non-HTTPS issuer URLs rejected with zero HTTP calls", func(t *testing.T) {
		resetOIDCGauge(t)
		t.Setenv(envOIDCIssuerURLs, strings.Join([]string{
			"http://idp.example.com",
			"https://127.0.0.1/auth",
			"https://169.254.169.254/latest",
			"https://localhost/idp",
			"https://user:secret@idp.example.com",
		}, ","))
		cs := fake.NewClientset()
		d := probetest.NewDeps(cs, nil)
		d.Cfg.HTTPContent.URL = ""
		probetest.FreezeNow(d, now)
		var httpCalls atomic.Int32
		d.HTTPClient = &http.Client{Transport: oidcRoundTripFunc(func(*http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			return oidcHTTPResp(200, `{}`), nil
		})}

		chk := NewSATokenCertLifecycleGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		if res.Pass {
			t.Fatal("expected failure on invalid/SSRF issuer URLs")
		}
		if httpCalls.Load() != 0 {
			t.Fatalf("SSRF/invalid issuer URLs must make 0 HTTP calls, got %d", httpCalls.Load())
		}
		if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("http://idp.example.com", oidcProbeReasonInvalidURL)); got != 1 {
			t.Fatalf("invalid_issuer_url gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("https://user:xxxxx@idp.example.com", oidcProbeReasonInvalidURL)); got != 1 {
			t.Fatalf("expected redacted issuer label, got %v", got)
		}
		if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("https://user:secret@idp.example.com", oidcProbeReasonInvalidURL)); got != 0 {
			t.Fatalf("credential leaked into raw issuer metric label: %v", got)
		}
		evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		for _, ev := range evs.Items {
			if strings.Contains(ev.Note, "secret") {
				t.Fatalf("credential leaked into Warning Event Note: %q", ev.Note)
			}
		}
	})

	t.Run("SSRF jwks_uri inside discovery JSON rejected with zero JWKS calls", func(t *testing.T) {
		resetOIDCGauge(t)
		t.Setenv(envOIDCIssuerURLs, "https://idp.example.com/realms/main")
		cs := fake.NewClientset()
		d := probetest.NewDeps(cs, nil)
		d.Cfg.HTTPContent.URL = ""
		probetest.FreezeNow(d, now)
		var discCalls, jwksCalls atomic.Int32
		d.HTTPClient = &http.Client{Transport: oidcRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == "https://idp.example.com/realms/main/.well-known/openid-configuration" {
				discCalls.Add(1)
				return oidcHTTPResp(200, `{"issuer":"https://idp.example.com/realms/main","jwks_uri":"https://169.254.169.254/keys"}`), nil
			}
			jwksCalls.Add(1)
			return oidcHTTPResp(200, `{"keys":[]}`), nil
		})}

		chk := NewSATokenCertLifecycleGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		if res.Pass || discCalls.Load() != 1 || jwksCalls.Load() != 0 {
			t.Fatalf("expected invalid_jwks_uri fail with 0 JWKS calls: res=%+v disc=%d jwks=%d", res, discCalls.Load(), jwksCalls.Load())
		}
		if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("https://idp.example.com/realms/main", oidcProbeReasonInvalidJWKSURI)); got != 1 {
			t.Fatalf("invalid_jwks_uri gauge = %v, want 1", got)
		}
	})

	t.Run("dial-time NewSSRFSafeDialContext blocks loopback with real http.Transport", func(t *testing.T) {
		resetOIDCGauge(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// Use nip.io-style loopback host or custom transport: verify real Transport wraps DialContext.
		state := &oidcProbeState{}
		tr := state.ssrfTransportFor(srv.Client().Transport.(*http.Transport))
		client := &http.Client{Transport: tr}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected NewSSRFSafeDialContext to block loopback 127.0.0.1 dial")
		}
	})
}

func TestOIDCProbeLifecycleCadenceEventsAndRecovery(t *testing.T) {
	resetOIDCGauge(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Setenv(envOIDCIssuerURLs, "https://auth.example.com/,https://broken.example.com")
	cs := fake.NewClientset()
	d := probetest.NewDeps(cs, nil)
	d.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(d, now)

	var brokenHealthy atomic.Bool
	var authCalls atomic.Int32
	d.HTTPClient = &http.Client{Transport: oidcRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://auth.example.com/.well-known/openid-configuration":
			authCalls.Add(1)
			return oidcHTTPResp(200, `{"issuer":"https://auth.example.com","jwks_uri":"https://auth.example.com/jwks.json"}`), nil
		case "https://auth.example.com/jwks.json":
			return oidcHTTPResp(200, `{"keys":[{"kty":"RSA","kid":"k1"}]}`), nil
		case "https://broken.example.com/.well-known/openid-configuration":
			return oidcHTTPResp(200, `{"issuer":"https://broken.example.com","jwks_uri":"https://broken.example.com/jwks.json"}`), nil
		case "https://broken.example.com/jwks.json":
			if brokenHealthy.Load() {
				return oidcHTTPResp(200, `{"keys":[{"kty":"EC","kid":"k2"}]}`), nil
			}
			return oidcHTTPResp(200, `{"keys":[]}`), nil
		default:
			return oidcHTTPResp(404, "not found"), nil
		}
	})}

	chk := NewSATokenCertLifecycleGuardCheck(d)

	// Sweep 1: auth OK, broken fails with empty keys -> FAIL, gauge=1, 1 Warning Event.
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected fail on empty JWKS keys array")
	}
	if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("https://broken.example.com", oidcProbeReasonJWKSInvalid)); got != 1 {
		t.Fatalf("broken gauge = %v, want 1", got)
	}
	if authCalls.Load() != 1 {
		t.Fatalf("auth discovery calls = %d, want 1", authCalls.Load())
	}
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != oidcProbeEventReason {
		t.Fatalf("events = %+v, want 1 %s", evs.Items, oidcProbeEventReason)
	}

	// Sweep 2 (+5m, inside HeavyCadence): 0 extra HTTP calls, cached finding holds, event deduped.
	probetest.FreezeNow(d, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected cached failure inside HeavyCadence")
	}
	if authCalls.Load() != 1 {
		t.Fatalf("expected 0 extra HTTP calls inside HeavyCadence, got %d", authCalls.Load())
	}
	evs2, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if len(evs2.Items) != 1 {
		t.Fatalf("expected event cooldown dedupe to stay at 1, got %d", len(evs2.Items))
	}

	// Sweep 3 (+HeavyScanInterval+1m, issuer recovers): re-probes, clears gauge, returns Pass.
	brokenHealthy.Store(true)
	probetest.FreezeNow(d, now.Add(probefw.HeavyScanInterval+time.Minute))
	res3 := probetest.Drive(t, context.Background(), d, chk)
	if !res3.Pass {
		t.Fatalf("expected Pass after JWKS recovery, got %+v", res3)
	}
	if authCalls.Load() != 2 {
		t.Fatalf("expected second HTTP probe after HeavyCadence, got %d", authCalls.Load())
	}
	if got := testutil.ToFloat64(oidcIssuerProbeFailedGauge.WithLabelValues("https://broken.example.com", oidcProbeReasonJWKSInvalid)); got != 0 {
		t.Fatalf("recovered issuer gauge = %v, want 0", got)
	}
}
