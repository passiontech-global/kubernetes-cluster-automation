package handler

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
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

	if got := h.clientIP(req); got != "2001:db8::42" {
		t.Fatalf("clientIP = %q, want %q", got, "2001:db8::42")
	}

	// IPv4 peer also matches ::ffff:10.0.0.0/104.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req2.RemoteAddr = "10.20.30.40:1234"
	req2.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	if got := h.clientIP(req2); got != "198.51.100.7" {
		t.Fatalf("clientIP (IPv4 peer) = %q, want %q", got, "198.51.100.7")
	}

	// Untrusted IPv6 peer must not match ::ffff:... prefixes.
	if h.isTrustedProxy(netip.MustParseAddr("2001:db8::1")) {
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
	if got := h.clientIP(req); got != "10.0.0.1" {
		t.Fatalf("clientIP without CF-Connecting-IP = %q, want 10.0.0.1 (peerAddr)", got)
	}

	// With valid CF-Connecting-IP, malformed XFF falls back to CF-Connecting-IP.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req2.RemoteAddr = "10.0.0.1:443"
	req2.Header.Set("X-Forwarded-For", "203.0.113.5, [10.0.0.9], 10.0.0.2")
	req2.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if got := h.clientIP(req2); got != "198.51.100.77" {
		t.Fatalf("clientIP with CF-Connecting-IP = %q, want 198.51.100.77", got)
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
		ip, ok := h.clientIPFromXFF(xff)
		if !ok || ip != netip.MustParseAddr("203.0.113.5") {
			t.Fatalf("clientIPFromXFF = (%v, %v), want 203.0.113.5", ip, ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("clientIPFromXFF allocs = %v, want 0", allocs)
	}

	if ip, ok := h.clientIPFromXFF([]string{"", "   "}); ok || ip.IsValid() {
		t.Fatalf("whitespace-only XFF = (%v, %v), want (invalid, false)", ip, ok)
	}
	if ip, ok := h.clientIPFromXFF([]string{"203.0.113.5, ", "10.0.0.2"}); ok || ip.IsValid() {
		t.Fatalf("trailing empty hop XFF = (%v, %v), want (invalid, false)", ip, ok)
	}
}
