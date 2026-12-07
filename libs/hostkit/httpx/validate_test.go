package httpx

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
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
		{"::", true},
		{"224.0.0.1", true},
		{"1.1.1.1", false},
		{"8.8.8.8", false},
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
		"http://sub.localhost/test",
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
		"[127.0.0.1]",
		"a:b:c",
	}
	for _, in := range bad {
		if h, p, err := SplitHostPortIPv6Safe(in, "5432"); err == nil {
			t.Fatalf("SplitHostPortIPv6Safe(%q) succeeded with (%q, %q), want error", in, h, p)
		}
	}
}
