// trusted_proxy_test.go — unit tests for optional TRUSTED_PROXY_CIDRS wiring
// into holmesgpt-bridge's pre-auth rate limiter and boot validation.
package bridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestTrustedProxyCIDRsConfigFromEnvAndRunValidation(t *testing.T) {
	t.Setenv("TRUSTED_PROXY_CIDRS", " 10.0.0.0/8, fd00::/8 ")
	cfg := ConfigFromEnv()
	if cfg.TrustedProxyCIDRs != "10.0.0.0/8, fd00::/8" {
		t.Fatalf("TrustedProxyCIDRs = %q, want %q", cfg.TrustedProxyCIDRs, "10.0.0.0/8, fd00::/8")
	}

	err := Run(context.Background(), Config{
		Host:              "127.0.0.1",
		Port:              0,
		TrustedProxyCIDRs: "10.0.0.0/8,not-a-cidr",
	})
	if err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXY_CIDRS") {
		t.Fatalf("Run with invalid TRUSTED_PROXY_CIDRS = %v, want error mentioning TRUSTED_PROXY_CIDRS", err)
	}
}

func TestPreAuthLimiterTrustedProxyClientIP(t *testing.T) {
	t.Parallel()

	t.Run("unset_uses_remote_addr_only", func(t *testing.T) {
		t.Parallel()
		b := New(Config{
			WebhookAuthToken: "secret",
		}, nil)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		req.RemoteAddr = "10.0.0.5:4321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("CF-Connecting-IP", "198.51.100.2")

		rel, ip, reason, ok := b.preAuth.acquire(httptest.NewRecorder(), req)
		if !ok || reason != "" {
			t.Fatalf("acquire failed: ok=%v reason=%q", ok, reason)
		}
		defer rel()
		if ip != "10.0.0.5" {
			t.Fatalf("ip = %q, want 10.0.0.5", ip)
		}
	})

	t.Run("untrusted_proxy_ignores_xff_and_cf", func(t *testing.T) {
		t.Parallel()
		b := New(Config{
			WebhookAuthToken:  "secret",
			TrustedProxyCIDRs: "10.0.0.0/8",
		}, nil)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		req.RemoteAddr = "198.51.100.77:5555"
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		req.Header.Set("CF-Connecting-IP", "203.0.113.10")

		rel, ip, reason, ok := b.preAuth.acquire(httptest.NewRecorder(), req)
		if !ok || reason != "" {
			t.Fatalf("acquire failed: ok=%v reason=%q", ok, reason)
		}
		defer rel()
		if ip != "198.51.100.77" {
			t.Fatalf("ip = %q, want 198.51.100.77 (spoofed headers ignored)", ip)
		}
	})

	t.Run("trusted_proxy_extracts_client_ip_and_isolates_buckets", func(t *testing.T) {
		t.Parallel()
		trusted, err := httpx.ParseTrustedProxyCIDRs("10.0.0.0/8, fd00::/8")
		if err != nil {
			t.Fatalf("ParseTrustedProxyCIDRs: %v", err)
		}
		lim := newPreAuthLimiterWithResolver(4, 1, 16<<20, 8<<20, 5*time.Second, httpx.NewClientIPResolver(trusted))

		req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		req1.RemoteAddr = "10.0.0.1:443"
		req1.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.5, 10.0.0.2")
		rel1, ip1, reason, ok := lim.acquire(httptest.NewRecorder(), req1)
		if !ok || reason != "" || ip1 != "203.0.113.5" {
			t.Fatalf("req1 acquire = (ip=%q, reason=%q, ok=%v), want (203.0.113.5, \"\", true)", ip1, reason, ok)
		}
		defer rel1()

		// Same forwarded client via a different trusted proxy hits the same per-IP cap.
		reqSame := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		reqSame.RemoteAddr = "10.0.0.9:8443"
		reqSame.Header.Set("X-Forwarded-For", "203.0.113.5")
		if _, ip, reason, ok := lim.acquire(httptest.NewRecorder(), reqSame); ok || reason != "preauth_ip" || ip != "203.0.113.5" {
			t.Fatalf("reqSame acquire = (ip=%q, reason=%q, ok=%v), want (203.0.113.5, preauth_ip, false)", ip, reason, ok)
		}

		// Distinct client behind the same trusted proxy succeeds.
		reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		reqOther.RemoteAddr = "10.0.0.1:443"
		reqOther.Header.Set("X-Forwarded-For", "203.0.113.6")
		relOther, ipOther, reason, ok := lim.acquire(httptest.NewRecorder(), reqOther)
		if !ok || reason != "" || ipOther != "203.0.113.6" {
			t.Fatalf("reqOther acquire = (ip=%q, reason=%q, ok=%v), want (203.0.113.6, \"\", true)", ipOther, reason, ok)
		}
		relOther()
	})
}
