package handler

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestParseClientAddrBracketedIPv6(t *testing.T) {
	cases := []struct {
		raw    string
		wantOK bool
		want   string
	}{
		{"[2001:db8::1]", true, "2001:db8::1"},
		{" [2001:db8::1] ", true, "2001:db8::1"},
		{"[2001:db8::1]:44321", true, "2001:db8::1"},
		{"[::ffff:10.0.0.1]", true, "10.0.0.1"},
		{"[::ffff:10.0.0.1]:8080", true, "10.0.0.1"},
		{"[2001:db8::1%eth0]", false, ""},
		{"[]", false, ""},
		{"[not-an-ip]", false, ""},
		{"[10.0.0.1]", false, ""},
		{"[10.0.0.1]:8080", false, ""},
		{"10.0.0.1:8080", true, "10.0.0.1"},
	}
	for _, tc := range cases {
		got, ok := parseClientAddr(tc.raw)
		if ok != tc.wantOK {
			t.Errorf("parseClientAddr(%q) ok=%v, want %v (addr=%v)", tc.raw, ok, tc.wantOK, got)
			continue
		}
		if ok && got.String() != tc.want {
			t.Errorf("parseClientAddr(%q) = %q, want %q", tc.raw, got.String(), tc.want)
		}
	}
}

func TestClientIPXFFBracketedIPv6AndMappedProxyCIDR(t *testing.T) {
	h := NewWithOptions(testSecret, &fakeBackend{}, Options{
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("::ffff:10.0.0.0/104"),
			netip.MustParsePrefix("::ffff:127.0.0.1/128"),
			netip.MustParsePrefix("fd00::/8"),
		},
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req.RemoteAddr = "[::ffff:127.0.0.1]:54321"
	req.Header.Set("X-Forwarded-For", "[2001:db8::42], [::ffff:10.1.2.3], fd00::1")

	if got := h.ipResolver.ClientIP(req); got != "2001:db8::42" {
		t.Fatalf("clientIP = %q, want %q", got, "2001:db8::42")
	}

	// IPv4 peer also matches ::ffff:10.0.0.0/104.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req2.RemoteAddr = "10.20.30.40:1234"
	req2.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	if got := h.ipResolver.ClientIP(req2); got != "198.51.100.7" {
		t.Fatalf("clientIP (IPv4 peer) = %q, want %q", got, "198.51.100.7")
	}

	// Untrusted IPv6 peer must not match ::ffff:... prefixes.
	if h.ipResolver.IsTrustedProxy(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("expected 2001:db8::1 to not be trusted")
	}
}

func TestClientIPMalformedXFFAfterTrustedProxyFallsBack(t *testing.T) {
	h := NewWithOptions(testSecret, &fakeBackend{}, Options{
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
		},
	})

	// Malformed hop left of a trusted proxy must NOT return the trusted proxy IP;
	// without CF-Connecting-IP it falls back to peerAddr.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.5, garbage, 10.0.0.2")
	if got := h.ipResolver.ClientIP(req); got != "10.0.0.1" {
		t.Fatalf("clientIP without CF-Connecting-IP = %q, want 10.0.0.1 (peerAddr)", got)
	}

	// Malformed XFF must NOT fall back to CF-Connecting-IP; it falls back directly to peerAddr.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req2.RemoteAddr = "10.0.0.1:443"
	req2.Header.Set("X-Forwarded-For", "203.0.113.5, [10.0.0.9], 10.0.0.2")
	req2.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if got := h.ipResolver.ClientIP(req2); got != "10.0.0.1" {
		t.Fatalf("clientIP with malformed XFF and CF-Connecting-IP = %q, want 10.0.0.1 (peerAddr)", got)
	}

	// Whitespace-only XFF is treated as absent -> CF-Connecting-IP fallback applies.
	req3 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req3.RemoteAddr = "10.0.0.1:443"
	req3.Header.Set("X-Forwarded-For", "   ")
	req3.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if got := h.ipResolver.ClientIP(req3); got != "198.51.100.77" {
		t.Fatalf("clientIP with empty XFF and CF-Connecting-IP = %q, want 198.51.100.77", got)
	}
}

func TestClientIPFromXFFZeroAllocAndEdgeCases(t *testing.T) {
	h := NewWithOptions(testSecret, &fakeBackend{}, Options{
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
		},
	})

	xff := []string{"1.1.1.1, 203.0.113.5", "10.0.0.2, 10.0.0.3"}
	allocs := testing.AllocsPerRun(100, func() {
		ip, ok := h.ipResolver.clientIPFromXFF(xff)
		if !ok || ip != netip.MustParseAddr("203.0.113.5") {
			t.Fatalf("clientIPFromXFF = (%v, %v), want 203.0.113.5", ip, ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("clientIPFromXFF allocs = %v, want 0", allocs)
	}

	if ip, ok := h.ipResolver.clientIPFromXFF([]string{"", "   "}); ok || ip.IsValid() {
		t.Fatalf("whitespace-only XFF = (%v, %v), want (invalid, false)", ip, ok)
	}
	if ip, ok := h.ipResolver.clientIPFromXFF([]string{"203.0.113.5, ", "10.0.0.2"}); ok || ip.IsValid() {
		t.Fatalf("trailing empty hop XFF = (%v, %v), want (invalid, false)", ip, ok)
	}
}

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
		if got := h.ipResolver.ClientIP(req); got != "10.0.0.5" {
			t.Fatalf("clientIP = %q, want 10.0.0.5", got)
		}
	})

	t.Run("untrusted_peer_spoofing_rejected", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "198.51.100.77:5555"
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		req.Header.Set("CF-Connecting-IP", "203.0.113.10")
		if got := h.ipResolver.ClientIP(req); got != "198.51.100.77" {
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
		if got := h.ipResolver.ClientIP(req); got != "203.0.113.5" {
			t.Fatalf("clientIP = %q, want 203.0.113.5", got)
		}
	})

	t.Run("trusted_peer_rejects_malformed_xff_right_to_left", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, garbage")
		if got := h.ipResolver.ClientIP(req); got != "10.0.0.1" {
			t.Fatalf("clientIP = %q, want 10.0.0.1 on malformed rightmost XFF", got)
		}
	})

	t.Run("trusted_peer_uses_cf_connecting_ip_when_no_xff", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("CF-Connecting-IP", "203.0.113.42")
		if got := h.ipResolver.ClientIP(req); got != "203.0.113.42" {
			t.Fatalf("clientIP = %q, want 203.0.113.42", got)
		}
	})

	t.Run("trusted_ipv6_and_v4mapped_v6_peer", func(t *testing.T) {
		h := NewWithOptions(testSecret, &fakeBackend{}, Options{TrustedProxyCIDRs: trusted})
		req6 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req6.RemoteAddr = "[fd00::1]:1234"
		req6.Header.Set("X-Forwarded-For", "2001:db8::5, fd00::2")
		if got := h.ipResolver.ClientIP(req6); got != "2001:db8::5" {
			t.Fatalf("ipv6 clientIP = %q, want 2001:db8::5", got)
		}

		reqMapped := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		reqMapped.RemoteAddr = "[::ffff:10.0.0.9]:1234"
		reqMapped.Header.Set("X-Forwarded-For", "198.51.100.8")
		if got := h.ipResolver.ClientIP(reqMapped); got != "198.51.100.8" {
			t.Fatalf("v4-mapped clientIP = %q, want 198.51.100.8", got)
		}
	})
}

func TestMaxPreAuthPerIPDefault32AndCustomOverride(t *testing.T) {
	t.Run("default_is_32", func(t *testing.T) {
		h := New(testSecret, &fakeBackend{})
		if h.preAuth.effectiveMaxPerIP() != 32 {
			t.Fatalf("effectiveMaxPerIP = %d, want 32", h.preAuth.effectiveMaxPerIP())
		}
		if h.preAuth.effectiveMaxBytesPerIP() != DefaultMaxPreAuthBytesPerIP {
			t.Fatalf("effectiveMaxBytesPerIP = %d, want %d", h.preAuth.effectiveMaxBytesPerIP(), DefaultMaxPreAuthBytesPerIP)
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
