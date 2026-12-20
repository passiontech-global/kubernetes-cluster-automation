package httpx

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestIsPrivateOrLinkLocalIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"192.168.1.10", true},
		{"fc00::1", true},
		{"169.254.169.254", true},
		{"::ffff:169.254.169.254", true},
		{"fe80::1", true},
		{"0.0.0.0", true},
		{"0.0.0.1", true},
		{"0.255.255.254", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"192.0.0.1", true},
		{"198.18.0.1", true},
		{"198.19.255.254", true},
		{"240.0.0.1", true},
		{"250.1.2.3", true},
		{"255.255.255.255", true},
		{"::", true},
		{"::127.0.0.1", true},
		{"::127.0.0.1%eth0", true},
		{"::169.254.169.254", true},
		{"::100.64.0.1", true},
		{"::ffff:100.64.0.1", true},
		{"2002:7f00:0001::1", true},
		{"2002:a9fe:a9fe::", true},
		{"2002:0a00:0001::", true},
		{"2002:0101:0101::1", false},
		{"2001:0000:4136:e378:8000:63bf:80ff:fffe", true},  // Teredo -> ~80ff:fffe = 127.0.0.1
		{"2001:0000:4136:e378:8000:63bf:5601:5601", true},  // Teredo -> ~5601:5601 = 169.254.169.254
		{"2001:0000:4136:e378:8000:63bf:fefe:fefe", false}, // Teredo -> ~fefe:fefe = 1.1.1.1
		{"64:ff9b::127.0.0.1", true},
		{"64:ff9b::169.254.169.254", true},
		{"64:ff9b:1::10.0.0.1", true},
		{"64:ff9b:1::1.1.1.1", true},
		{"64:ff9b:1:7f00:0001::0101:0101", true},
		{"224.0.0.1", true},
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"::8.8.8.8", false},
		{"::ffff:8.8.8.8", false},
		{"64:ff9b::1.1.1.1", false},
		{"64:ff9b::8.8.8.8", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsPrivateOrLinkLocalIP(addr); got != tc.want {
			t.Errorf("IsPrivateOrLinkLocalIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if IsPrivateOrLinkLocalIP(netip.Addr{}) {
		t.Error("expected invalid netip.Addr to return false")
	}
}

func TestValidateHTTPURL(t *testing.T) {
	u, err := ValidateHTTPURL("  https://api.example.com:8443/v2/  ")
	if err != nil || u.Host != "api.example.com:8443" {
		t.Fatalf("unexpected result: u=%v err=%v", u, err)
	}
	if _, err := ValidateHTTPURL("http://[::1]:8080"); err != nil {
		t.Fatalf("expected loopback allowed without WithRejectPrivateIPs, got %v", err)
	}

	// SSRF option rejects private/loopback/link-local/localhost, allows public.
	for _, bad := range []string{
		"http://127.0.0.1/api",
		"http://[::1]:8080/api",
		"http://[::ffff:169.254.169.254]/latest/meta-data",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.5:8080",
		"http://localhost:8080",
		"http://localhost.:8080",
		"http://localhost../api",
		"http://sub.localhost/test",
		"http://sub.localhost./test",
		"http://0.0.0.1/api",
		"http://100.64.0.1/api",
		"http://192.0.0.1/api",
		"http://198.18.0.1/api",
		"http://255.255.255.255/api",
		"http://[::127.0.0.1]/api",
		"http://[64:ff9b::169.254.169.254]/latest/meta-data",
		"http://240.0.0.1/api",
		"http://[2002:a9fe:a9fe::]/latest/meta-data",
		"http://[2001:0000:4136:e378:8000:63bf:5601:5601]/latest/meta-data",
	} {
		if _, err := ValidateHTTPURL(bad, WithRejectPrivateIPs()); err == nil {
			t.Fatalf("expected WithRejectPrivateIPs to reject %q", bad)
		}
	}
	if _, err := ValidateHTTPURL("https://1.1.1.1/healthz", WithRejectPrivateIPs()); err != nil {
		t.Fatalf("expected public IP allowed with WithRejectPrivateIPs, got %v", err)
	}

	// Query/fragment, userinfo, and HTTPS-only options + error redaction.
	if _, err := ValidateHTTPURL("https://user:supersecret@example.com/path?q=1", WithRejectQueryOrFragment()); err == nil || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected redacted query rejection, got %v", err)
	}
	for _, frag := range []string{
		"http://concourse-web:8080#",
		"http://concourse-web:8080/?",
		"http://concourse-web:8080/#frag",
	} {
		if _, err := ValidateHTTPURL(frag, WithRejectQueryOrFragment()); err == nil {
			t.Fatalf("expected WithRejectQueryOrFragment to reject %q", frag)
		}
	}
	if _, err := ValidateHTTPURL("https://user:supersecret@example.com/path", WithRejectUserinfo()); err == nil || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected redacted userinfo rejection, got %v", err)
	}
	if _, err := ValidateHTTPURL("http://example.com", WithHTTPSOnly()); err == nil {
		t.Fatal("expected WithHTTPSOnly to reject http://")
	}

	// Invalid inputs.
	for _, bad := range []string{
		"",
		"://broken",
		"ftp://example.com",
		"http://",
		"http://:8080",
		"http://host:0",
		"http://host:99999",
		"http://host:abc",
	} {
		if _, err := ValidateHTTPURL(bad); err == nil {
			t.Fatalf("expected ValidateHTTPURL(%q) to fail", bad)
		}
	}
}

func TestParseHTTPBaseURL(t *testing.T) {
	u, err := ParseHTTPBaseURL("  https://api.example.com:8443/v2///  ")
	if err != nil || u.String() != "https://api.example.com:8443/v2" {
		t.Fatalf("ParseHTTPBaseURL = (%v, %v), want https://api.example.com:8443/v2", u, err)
	}
	if _, err := ParseHTTPBaseURL("https://user:supersecret@example.com/api"); err == nil || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected ParseHTTPBaseURL to reject userinfo by default without leaking secret, got %v", err)
	}
	uAuth, err := ParseHTTPBaseURL("https://user:pass@example.com/prefix/", AllowUserinfo())
	if err != nil || uAuth.String() != "https://user:pass@example.com/prefix" {
		t.Fatalf("ParseHTTPBaseURL(AllowUserinfo) = (%v, %v)", uAuth, err)
	}
	for _, bad := range []string{
		"https://example.com/api?q=1",
		"https://example.com/api#frag",
		"http://example.com:0",
	} {
		if _, err := ParseHTTPBaseURL(bad, AllowUserinfo()); err == nil {
			t.Fatalf("expected ParseHTTPBaseURL(%q) to fail", bad)
		}
	}
}

func TestVerifyHMACSHA256Header(t *testing.T) {
	secret := []byte("top-secret-key")
	body := []byte(`{"hello":"world"}`)
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	hexSig := hex.EncodeToString(mac.Sum(nil))
	sig := "sha256=" + hexSig
	upperHexSig := "  sha256=" + strings.ToUpper(hexSig) + "  "

	if !HasHMACSHA256HeaderFormat(sig) || !HasHMACSHA256HeaderFormat(upperHexSig) {
		t.Fatal("expected valid sha256 header format")
	}
	if HasHMACSHA256HeaderFormat("sha1=deadbeef") || HasHMACSHA256HeaderFormat("sha256=short") || HasHMACSHA256HeaderFormat("sha256="+strings.Repeat("z", 64)) {
		t.Fatal("expected invalid sha256 header format to be rejected")
	}

	if !VerifyHMACSHA256Header(secret, body, sig) {
		t.Fatal("expected valid HMAC signature to verify")
	}
	if !VerifyHMACSHA256Header(secret, body, upperHexSig) {
		t.Fatal("expected uppercase hex with whitespace to verify")
	}
	if VerifyHMACSHA256Header(nil, body, sig) || VerifyHMACSHA256Header([]byte{}, body, sig) {
		t.Fatal("empty secret must fail closed")
	}
	if VerifyHMACSHA256Header(secret, []byte(`{"hello":"tampered"}`), sig) {
		t.Fatal("tampered body must fail verification")
	}
	if VerifyHMACSHA256Header([]byte("wrong"), body, sig) {
		t.Fatal("wrong secret must fail verification")
	}

	rawSig, ok := ParseSHA256Signature(sig)
	if !ok || len(rawSig) != sha256.Size {
		t.Fatalf("ParseSHA256Signature(%q) = (%x, %v)", sig, rawSig, ok)
	}
	if _, ok := ParseSHA256Signature("sha1=deadbeef"); ok {
		t.Fatal("ParseSHA256Signature accepted non-sha256 header")
	}
	if !VerifyHMACSHA256(secret, body, sig) || VerifyHMACSHA256(nil, body, sig) {
		t.Fatal("VerifyHMACSHA256 unexpected result")
	}
}

func TestSplitHostPortIPv6Safe(t *testing.T) {
	good := []struct {
		addr, def, wantH, wantP string
	}{
		{"db.internal:6432", "5432", "db.internal", "6432"},
		{"db.internal", "5432", "db.internal", "5432"},
		{"db.internal:", "5432", "db.internal", "5432"},
		{"db.internal", "", "db.internal", ""},
		{"10.0.0.1:5432", "9999", "10.0.0.1", "5432"},
		{"10.0.0.1", "5432", "10.0.0.1", "5432"},
		{"::1", "5432", "::1", "5432"},
		{"[::1]", "5432", "::1", "5432"},
		{"[::1]:6432", "5432", "::1", "6432"},
		{"2001:db8::10", "5432", "2001:db8::10", "5432"},
		{"fe80::1%eth0", "5432", "fe80::1%eth0", "5432"},
		{"  [2001:db8::10]:443  ", "5432", "2001:db8::10", "443"},
	}
	for _, tc := range good {
		h, p, err := SplitHostPortIPv6Safe(tc.addr, tc.def)
		if err != nil {
			t.Fatalf("SplitHostPortIPv6Safe(%q, %q) unexpected error: %v", tc.addr, tc.def, err)
		}
		if h != tc.wantH || p != tc.wantP {
			t.Fatalf("SplitHostPortIPv6Safe(%q, %q) = (%q, %q), want (%q, %q)", tc.addr, tc.def, h, p, tc.wantH, tc.wantP)
		}
	}

	bad := []string{
		"",
		"   ",
		":5432",
		"[::1",
		"[not-an-ip]",
		"[not-an-ip]:5432",
		"[127.0.0.1]",
		"[127.0.0.1]:5432",
		"[]:5432",
		"a:b:c",
	}
	for _, in := range bad {
		if h, p, err := SplitHostPortIPv6Safe(in, "5432"); err == nil {
			t.Fatalf("SplitHostPortIPv6Safe(%q) succeeded with (%q, %q), want error", in, h, p)
		}
	}
}

// buildTestDNSReply builds a minimal DNS UDP response packet containing one
// A record for a single-question DNS query.
func buildTestDNSReply(query []byte, ip4 [4]byte) []byte {
	resp := make([]byte, 0, len(query)+16)
	resp = append(resp, query[0], query[1]) // Transaction ID
	resp = append(resp, 0x81, 0x80)         // Standard query response, NoError
	resp = append(resp, 0x00, 0x01)         // QDCOUNT = 1
	resp = append(resp, 0x00, 0x01)         // ANCOUNT = 1
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	// Echo Question section up through QTYPE+QCLASS.
	pos := 12
	for pos < len(query) && query[pos] != 0 {
		pos += 1 + int(query[pos])
	}
	if pos+5 <= len(query) {
		pos += 5
	}
	resp = append(resp, query[12:pos]...)
	// Answer: pointer to name at offset 12, Type A, Class IN, TTL 60, RDLENGTH 4, IP.
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	resp = append(resp, ip4[:]...)
	return resp
}

func startFakeDNS(t *testing.T, onQuery func(qname string, count int32) [4]byte) (*net.Resolver, *atomic.Int32) {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	var count atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			c := count.Add(1)
			pkt := append([]byte(nil), buf[:n]...)
			ip := onQuery("", c)
			_, _ = pc.WriteTo(buildTestDNSReply(pkt, ip), addr)
		}
	}()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}
	return resolver, &count
}

func TestNewSSRFSafeDialContext(t *testing.T) {
	ctx := t.Context()

	t.Run("rejects_literal_private_and_localhost", func(t *testing.T) {
		dialCtx := NewSSRFSafeDialContext(nil, nil)
		for _, target := range []string{
			"127.0.0.1:80",
			"[::1]:80",
			"169.254.169.254:80",
			"100.64.0.1:80",
			"0.0.0.1:80",
			"[64:ff9b::169.254.169.254]:80",
			"localhost:80",
			"localhost.:80",
			"sub.localhost.:80",
		} {
			if conn, err := dialCtx(ctx, "tcp", target); err == nil {
				_ = conn.Close()
				t.Fatalf("expected rejection for %q", target)
			}
		}
	})

	t.Run("allowPrivate_allows_loopback_server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: NewSSRFSafeDialContext(nil, func(host string) bool {
					return host == "127.0.0.1"
				}),
			},
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if rerr != nil {
			t.Fatalf("NewRequestWithContext: %v", rerr)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("expected allowPrivate loopback request to succeed, got %v", err)
		}
		_ = resp.Body.Close()
	})

	t.Run("rejects_dns_resolving_to_private_ip", func(t *testing.T) {
		resolver, _ := startFakeDNS(t, func(_ string, _ int32) [4]byte {
			return [4]byte{169, 254, 169, 254}
		})
		dialCtx := NewSSRFSafeDialContext(&net.Dialer{Resolver: resolver}, nil)
		if conn, err := dialCtx(ctx, "tcp4", "rebind.example.com:80"); err == nil {
			_ = conn.Close()
			t.Fatal("expected rejection when DNS resolves to 169.254.169.254")
		}
	})

	t.Run("resolves_once_and_dials_validated_ip_literal", func(t *testing.T) {
		// First DNS answer is public (93.184.216.34); any second lookup would
		// rebind to 127.0.0.1. Verify exactly 1 DNS query and Control receives
		// the validated IP literal directly.
		resolver, queries := startFakeDNS(t, func(_ string, c int32) [4]byte {
			if c == 1 {
				return [4]byte{93, 184, 216, 34}
			}
			return [4]byte{127, 0, 0, 1}
		})
		errSentinel := errors.New("intercepted-after-validation")
		var dialedAddr string
		dialer := &net.Dialer{
			Resolver: resolver,
			Control: func(_, address string, _ syscall.RawConn) error {
				dialedAddr = address
				return errSentinel
			},
		}
		dialCtx := NewSSRFSafeDialContext(dialer, nil)
		_, err := dialCtx(ctx, "tcp4", "public.example.com:443")
		if !errors.Is(err, errSentinel) {
			t.Fatalf("expected errSentinel from dialer.Control, got %v", err)
		}
		if dialedAddr != "93.184.216.34:443" {
			t.Fatalf("dialed address = %q, want 93.184.216.34:443", dialedAddr)
		}
		if got := queries.Load(); got != 1 {
			t.Fatalf("DNS query count = %d, want 1 (single-lookup TOCTOU elimination)", got)
		}
	})

	t.Run("with_ip_allow_permits_allowlisted_dns_and_literal_private_ip_and_localhost_host", func(t *testing.T) {
		cidr := netip.MustParsePrefix("10.96.0.0/12")
		allowIP := func(ip netip.Addr) bool {
			return cidr.Contains(ip.Unmap())
		}
		allowHost := func(host string) bool {
			return strings.TrimRight(strings.ToLower(host), ".") == "localhost"
		}

		// DNS hostname resolving to allowlisted CIDR succeeds; non-allowlisted private IP is rejected.
		resolver, _ := startFakeDNS(t, func(_ string, c int32) [4]byte {
			if c == 1 {
				return [4]byte{10, 96, 5, 10}
			}
			return [4]byte{192, 168, 1, 10}
		})
		errSentinel := errors.New("dial-intercepted")
		var dialedAddr string
		dialer := &net.Dialer{
			Resolver: resolver,
			Control: func(_, address string, _ syscall.RawConn) error {
				dialedAddr = address
				return errSentinel
			},
		}
		dialCtx := NewSSRFSafeDialContextWithIPAllow(dialer, allowHost, allowIP)

		_, err := dialCtx(ctx, "tcp4", "harbor.internal:443")
		if !errors.Is(err, errSentinel) {
			t.Fatalf("expected allowlisted DNS private IP to reach dialer.Control, got %v", err)
		}
		if dialedAddr != "10.96.5.10:443" {
			t.Fatalf("dialed address = %q, want 10.96.5.10:443", dialedAddr)
		}

		if conn, derr := dialCtx(ctx, "tcp4", "other.internal:443"); !errors.Is(derr, ErrSSRFBlocked) {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("expected ErrSSRFBlocked for non-allowlisted private IP, got %v", derr)
		}

		// Literal private IP inside allowlisted CIDR succeeds; outside is rejected.
		_, err = dialCtx(ctx, "tcp4", "10.96.5.11:443")
		if !errors.Is(err, errSentinel) {
			t.Fatalf("expected allowlisted literal IP to reach dialer.Control, got %v", err)
		}
		if conn, derr := dialCtx(ctx, "tcp4", "192.168.1.10:443"); !errors.Is(derr, ErrSSRFBlocked) {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("expected ErrSSRFBlocked for non-allowlisted literal IP, got %v", derr)
		}

		// Localhost is allowed when allowHost returns true.
		_, err = dialCtx(ctx, "tcp4", "localhost:8080")
		if !errors.Is(err, errSentinel) {
			t.Fatalf("expected localhost allowed when allowHost returns true, got %v", err)
		}
	})
}
