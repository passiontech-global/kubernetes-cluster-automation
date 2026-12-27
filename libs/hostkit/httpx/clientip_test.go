package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
)

func TestParseTrustedProxyCIDRs(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "   ", " , , "} {
		got, err := ParseTrustedProxyCIDRs(raw)
		if err != nil || got != nil {
			t.Fatalf("ParseTrustedProxyCIDRs(%q) = (%v, %v), want (nil, nil)", raw, got, err)
		}
	}

	got, err := ParseTrustedProxyCIDRs(" 10.0.0.0/8 , , fd00::/8 ")
	if err != nil {
		t.Fatalf("ParseTrustedProxyCIDRs valid: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseTrustedProxyCIDRs = %v, want %v", got, want)
	}

	if _, err := ParseTrustedProxyCIDRs("10.0.0.0/8,not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid CIDR entry")
	}
}

func TestClientIPResolverXFFBracketedIPv6AndMappedProxyCIDR(t *testing.T) {
	t.Parallel()

	res := NewClientIPResolver([]netip.Prefix{
		netip.MustParsePrefix("::ffff:10.0.0.0/104"),
		netip.MustParsePrefix("::ffff:127.0.0.1/128"),
		netip.MustParsePrefix("fd00::/8"),
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req.RemoteAddr = "[::ffff:127.0.0.1]:54321"
	req.Header.Set("X-Forwarded-For", "[2001:db8::42], [::ffff:10.1.2.3], fd00::1")

	if got := res.ClientIP(req); got != "2001:db8::42" {
		t.Fatalf("ClientIP = %q, want 2001:db8::42", got)
	}

	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	req2.RemoteAddr = "10.20.30.40:1234"
	req2.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	if got := res.ClientIP(req2); got != "198.51.100.7" {
		t.Fatalf("ClientIP (IPv4 peer) = %q, want 198.51.100.7", got)
	}

	if res.IsTrustedProxy(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("expected 2001:db8::1 to not be trusted")
	}
	if res.ClientIP(nil) != "" {
		t.Fatal("expected empty string for nil request")
	}
}

func TestClientIPResolverExtractionAndFailClosed(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}
	res := NewClientIPResolver(trusted)

	t.Run("nil_or_empty_resolver_ignores_headers", func(t *testing.T) {
		var nilRes *ClientIPResolver
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.5:4321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("CF-Connecting-IP", "198.51.100.2")
		if got := nilRes.ClientIP(req); got != "10.0.0.5" {
			t.Fatalf("nil ClientIP = %q, want 10.0.0.5", got)
		}
		empty := NewClientIPResolver(nil)
		if got := empty.ClientIP(req); got != "10.0.0.5" {
			t.Fatalf("empty ClientIP = %q, want 10.0.0.5", got)
		}
	})

	t.Run("untrusted_peer_spoofing_rejected", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "198.51.100.77:5555"
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		req.Header.Set("CF-Connecting-IP", "203.0.113.10")
		if got := res.ClientIP(req); got != "198.51.100.77" {
			t.Fatalf("ClientIP = %q, want 198.51.100.77", got)
		}
	})

	t.Run("trusted_peer_walks_xff_right_to_left", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Add("X-Forwarded-For", "1.1.1.1, 203.0.113.5")
		req.Header.Add("X-Forwarded-For", "10.0.0.2")
		if got := res.ClientIP(req); got != "203.0.113.5" {
			t.Fatalf("ClientIP = %q, want 203.0.113.5", got)
		}
	})

	t.Run("malformed_xff_falls_back_to_peer_not_cf", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, garbage, 10.0.0.2")
		req.Header.Set("CF-Connecting-IP", "198.51.100.77")
		if got := res.ClientIP(req); got != "10.0.0.1" {
			t.Fatalf("ClientIP = %q, want 10.0.0.1", got)
		}
	})

	t.Run("whitespace_xff_falls_back_to_cf", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "   ")
		req.Header.Set("CF-Connecting-IP", "198.51.100.77")
		if got := res.ClientIP(req); got != "198.51.100.77" {
			t.Fatalf("ClientIP = %q, want 198.51.100.77", got)
		}
	})
}

func TestClientIPResolverXFFZeroAllocAndEdgeCases(t *testing.T) {
	res := NewClientIPResolver([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
	})
	xff := []string{"1.1.1.1, 203.0.113.5", "10.0.0.2, 10.0.0.3"}
	allocs := testing.AllocsPerRun(100, func() {
		ip, ok := res.clientIPFromXFF(xff)
		if !ok || ip != netip.MustParseAddr("203.0.113.5") {
			t.Fatalf("clientIPFromXFF = (%v, %v), want 203.0.113.5", ip, ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("clientIPFromXFF allocs = %v, want 0", allocs)
	}
	if ip, ok := res.clientIPFromXFF([]string{"", "   "}); ok || ip.IsValid() {
		t.Fatalf("whitespace XFF = (%v, %v)", ip, ok)
	}
	if ip, ok := res.clientIPFromXFF([]string{"203.0.113.5, ", "10.0.0.2"}); ok || ip.IsValid() {
		t.Fatalf("empty trailing hop XFF = (%v, %v)", ip, ok)
	}
}
