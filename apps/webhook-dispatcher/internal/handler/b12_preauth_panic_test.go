// b12_preauth_panic_test.go — unit tests for B12: trusted-proxy client IP
// extraction (with spoofing rejection), configurable MaxPreAuthPerIP (default 128),
// and detached dispatch panic recovery.
package handler

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
)

func TestTrustedProxyClientIPExtraction(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}

	t.Run("empty_trusted_cidrs_ignores_forwarded_headers", func(t *testing.T) {
		h := New(testSecret, &fakeBackend{})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.5:4321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("CF-Connecting-IP", "198.51.100.2")
		if got := h.clientIP(req); got != "10.0.0.5" {
			t.Fatalf("clientIP = %q, want 10.0.0.5", got)
		}
	})

	t.Run("untrusted_peer_spoofing_rejected", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "198.51.100.77:5555"
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		req.Header.Set("CF-Connecting-IP", "203.0.113.10")
		if got := h.clientIP(req); got != "198.51.100.77" {
			t.Fatalf("clientIP = %q, want 198.51.100.77 (spoofed headers ignored)", got)
		}
	})

	t.Run("trusted_peer_walks_xff_right_to_left", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		// Leftmost 1.1.1.1 is attacker-spoofed; 203.0.113.5 is the real client; 10.0.0.2 is another trusted proxy.
		req.Header.Add("X-Forwarded-For", "1.1.1.1, 203.0.113.5")
		req.Header.Add("X-Forwarded-For", "10.0.0.2")
		if got := h.clientIP(req); got != "203.0.113.5" {
			t.Fatalf("clientIP = %q, want 203.0.113.5", got)
		}
	})

	t.Run("trusted_peer_rejects_malformed_xff_right_to_left", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, garbage")
		if got := h.clientIP(req); got != "10.0.0.1" {
			t.Fatalf("clientIP = %q, want 10.0.0.1 on malformed rightmost XFF", got)
		}
	})

	t.Run("trusted_peer_uses_cf_connecting_ip_when_no_xff", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("CF-Connecting-IP", "203.0.113.42")
		if got := h.clientIP(req); got != "203.0.113.42" {
			t.Fatalf("clientIP = %q, want 203.0.113.42", got)
		}
	})

	t.Run("trusted_ipv6_and_v4mapped_v6_peer", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req6 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req6.RemoteAddr = "[fd00::1]:1234"
		req6.Header.Set("X-Forwarded-For", "2001:db8::5, fd00::2")
		if got := h.clientIP(req6); got != "2001:db8::5" {
			t.Fatalf("ipv6 clientIP = %q, want 2001:db8::5", got)
		}

		reqMapped := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		reqMapped.RemoteAddr = "[::ffff:10.0.0.9]:1234"
		reqMapped.Header.Set("X-Forwarded-For", "198.51.100.8")
		if got := h.clientIP(reqMapped); got != "198.51.100.8" {
			t.Fatalf("v4-mapped clientIP = %q, want 198.51.100.8", got)
		}
	})
}

func TestMaxPreAuthPerIPDefault128AndCustomOverride(t *testing.T) {
	t.Run("default_is_128", func(t *testing.T) {
		h := New(testSecret, &fakeBackend{})
		if h.effectiveMaxPreAuthPerIP() != 128 {
			t.Fatalf("effectiveMaxPreAuthPerIP = %d, want 128", h.effectiveMaxPreAuthPerIP())
		}
	})

	t.Run("custom_cap_enforced_with_trusted_proxy_ip", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{
			TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			MaxPreAuthPerIP:   4,
		})
		validSig := "sha256=" + strings.Repeat("a", 64)
		releases := make([]func(), 0, 4)
		for i := range 4 {
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
			req.RemoteAddr = "10.0.0.1:1000"
			req.Header.Set("X-Forwarded-For", "203.0.113.50, 10.0.0.2")
			rel, ok := h.acquirePreAuth(rec, req, "del", "push")
			if !ok {
				t.Fatalf("slot %d rejected unexpectedly", i)
			}
			releases = append(releases, rel)
		}

		// 5th concurrent request for the same forwarded client IP fails 503.
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", strings.NewReader(`{}`))
		req.RemoteAddr = "10.0.0.9:2000"
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-Hub-Signature-256", validSig)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("5th same-client request status=%d want 503", rec.Code)
		}

		// Different forwarded client IP behind the same proxy succeeds.
		recOther := httptest.NewRecorder()
		reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		reqOther.RemoteAddr = "10.0.0.1:3000"
		reqOther.Header.Set("X-Forwarded-For", "203.0.113.51")
		relOther, ok := h.acquirePreAuth(recOther, reqOther, "del", "push")
		if !ok {
			t.Fatal("different client IP rejected unexpectedly")
		}
		relOther()
		for _, rel := range releases {
			rel()
		}
	})
}

func TestDispatchPanicRecoveryLogsCountsAndDrainsCleanly(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	t.Run("single_target_check_panic", func(t *testing.T) {
		logBuf.Reset()
		errBefore := testutil.ToFloat64(fanoutTotal.WithLabelValues("error"))
		be := &fakeBackend{
			resources: testIndex()[:1],
			checkFn: func(context.Context, concourse.Resource) (int, error) {
				panic("boom-single-check")
			},
		}
		h := New(testSecret, be)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, "push", pushBody))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d want 202", rec.Code)
		}
		if dropped := h.Wait(t.Context()); dropped != 0 {
			t.Fatalf("Wait dropped=%d want 0", dropped)
		}
		if got := testutil.ToFloat64(fanoutTotal.WithLabelValues("error")); got != errBefore+1 {
			t.Fatalf("fanoutTotal(error)=%v want %v", got, errBefore+1)
		}
		if !strings.Contains(logBuf.String(), "check webhook panicked") {
			t.Fatalf("expected panic log, got:\n%s", logBuf.String())
		}
	})

	t.Run("multi_target_worker_panic_does_not_abort_siblings", func(t *testing.T) {
		logBuf.Reset()
		errBefore := testutil.ToFloat64(fanoutTotal.WithLabelValues("error"))
		okBefore := testutil.ToFloat64(fanoutTotal.WithLabelValues("ok"))
		var calls atomic.Int32
		res := []concourse.Resource{
			{Pipeline: "p1", Name: "r1", Type: "git", Repo: "org/repo"},
			{Pipeline: "p2", Name: "r2", Type: "git", Repo: "org/repo"},
		}
		be := &fakeBackend{
			resources: res,
			checkFn: func(_ context.Context, r concourse.Resource) (int, error) {
				calls.Add(1)
				if r.Pipeline == "p1" {
					panic("boom-worker-p1")
				}
				return http.StatusCreated, nil
			},
		}
		h := New(testSecret, be)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, "push", pushBody))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d want 202", rec.Code)
		}
		if dropped := h.Wait(t.Context()); dropped != 0 {
			t.Fatalf("Wait dropped=%d want 0", dropped)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls=%d want 2", calls.Load())
		}
		if got := testutil.ToFloat64(fanoutTotal.WithLabelValues("error")); got != errBefore+1 {
			t.Fatalf("fanoutTotal(error)=%v want %v", got, errBefore+1)
		}
		if got := testutil.ToFloat64(fanoutTotal.WithLabelValues("ok")); got != okBefore+1 {
			t.Fatalf("fanoutTotal(ok)=%v want %v", got, okBefore+1)
		}
	})
}
