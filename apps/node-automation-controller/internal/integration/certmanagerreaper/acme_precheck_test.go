package certmanagerreaper

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makePrecheckFixtures(now time.Time, chType, dnsName, token, keyAuth string) (
	*unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured,
) {
	age := now.Add(-45 * time.Minute).UTC().Format(time.RFC3339)
	cert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": certificateGVR.GroupVersion().String(),
		"kind":       "Certificate",
		"metadata":   map[string]any{"namespace": "apps", "name": "app-tls", "uid": "cert-1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "False"}},
		},
	}}
	cr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": certificateRequestGVR.GroupVersion().String(),
		"kind":       "CertificateRequest",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-cr1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "Certificate", "name": "app-tls"}},
		},
	}}
	ord := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": orderGVR.GroupVersion().String(),
		"kind":       "Order",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-ord1",
			"uid":               "ord-1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "CertificateRequest", "name": "app-tls-cr1"}},
		},
		"status": map[string]any{"state": "pending"},
	}}
	ch := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": challengeGVR.GroupVersion().String(),
		"kind":       "Challenge",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-ch1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "Order", "name": "app-tls-ord1"}},
		},
		"spec": map[string]any{
			"type":    chType,
			"dnsName": dnsName,
			"token":   token,
			"key":     keyAuth,
		},
		"status": map[string]any{
			"presented":          true,
			"processing":         true,
			"lastTransitionTime": age,
		},
	}}
	return cert, cr, ord, ch
}

func TestACMEPreCheckHTTP01AndDNS01(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)

	t.Run("HTTP-01 NXDOMAIN vetoes Order reset and preserves budget", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "broken.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "broken.example.com", IsNotFound: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err != nil {
			t.Fatalf("broken DNS must veto Order delete, got err=%v", err)
		}
		if st := r.resets["apps/app-tls"]; st != nil && st.total > 0 {
			t.Fatalf("vetoed Order must not burn reset budget, got total=%d", st.total)
		}
	})

	t.Run("HTTP-01 unreachable DNS fails gracefully and allows Order reset", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "app.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "i/o timeout", Name: "app.example.com", IsTimeout: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("unreachable DNS should fail gracefully and allow Order delete")
		}
	})

	t.Run("DNS-01 TXT mismatch vetoes reset; valid TXT digest allows reset", func(t *testing.T) {
		keyAuth := "tok.thumb"
		sum := sha256.Sum256([]byte(keyAuth))
		goodTXT := base64.RawURLEncoding.EncodeToString(sum[:])

		cert, cr, ord, ch := makePrecheckFixtures(now, "DNS-01", "*.wild.example.com", "tok", keyAuth)
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupTXTFn: func(_ context.Context, fqdn string) ([]string, error) {
				if fqdn != "_acme-challenge.wild.example.com" {
					t.Fatalf("unexpected TXT lookup %q", fqdn)
				}
				return []string{"wrong-digest"}, nil
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err != nil {
			t.Fatal("DNS-01 TXT mismatch must veto Order delete")
		}

		r.lookupTXTFn = func(context.Context, string) ([]string, error) {
			return []string{goodTXT}, nil
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("valid DNS-01 TXT digest should allow Order delete")
		}
	})

	t.Run("opt-out precheckDisabled bypasses NXDOMAIN veto", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "broken.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:               fake.NewSimpleClientset(),
			dyn:              dyn,
			queue:            "certmanager-reaper",
			now:              func() time.Time { return now },
			precheckDisabled: true,
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "broken.example.com", IsNotFound: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("precheckDisabled should bypass pre-check veto")
		}
	})
}

type rewriteHostRT struct {
	targetAddr string
	rt         http.RoundTripper
}

func (w rewriteHostRT) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	u := *clone.URL
	u.Host = w.targetAddr
	clone.URL = &u
	return w.rt.RoundTrip(clone)
}

func TestACMEPreCheckSSRFHardeningAndMultiSAN(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)

	t.Run("rejects invalid dnsName and slash token without outbound HTTP", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		r := &certManagerReaper{
			httpClient: &http.Client{Transport: rewriteHostRT{targetAddr: srv.Listener.Addr().String(), rt: http.DefaultTransport}},
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return []string{"93.184.216.34"}, nil
			},
		}
		for _, badDNS := range []string{
			"169.254.169.254/latest/meta-data/#",
			"127.0.0.1",
			"[::1]",
			"internal.svc:8080",
			"user@example.com",
			"bad host.example.com",
			"example.com?foo=bar",
			"*.example.com",
		} {
			if !r.preCheckHTTP01(t.Context(), logr.Discard(), "apps/c", badDNS, "tok", "key") {
				t.Fatalf("expected graceful true for invalid dnsName %q", badDNS)
			}
		}
		if !r.preCheckHTTP01(t.Context(), logr.Discard(), "apps/c", "app.example.com", "../admin", "key") {
			t.Fatal("expected graceful true for slash token")
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 outbound HTTP calls for invalid dnsName/token, got %d", calls.Load())
		}
	})

	t.Run("shared production transport blocks loopback SSRF and disables redirects", func(t *testing.T) {
		var targetHits atomic.Int32
		var redirectHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect-target" {
				redirectHits.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			targetHits.Add(1)
			if r.URL.Path == "/.well-known/acme-challenge/redir" {
				http.Redirect(w, r, "/redirect-target", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("tok.thumb"))
		}))
		defer srv.Close()

		// Direct check of shared production transport's SSRF DialContext against loopback & localhost.
		if conn, err := acmePreCheckTransport.DialContext(t.Context(), "tcp", srv.Listener.Addr().String()); err == nil {
			_ = conn.Close()
			t.Fatal("expected acmePreCheckTransport to reject loopback IP")
		}
		if conn, err := acmePreCheckTransport.DialContext(t.Context(), "tcp", "localhost:80"); err == nil {
			_ = conn.Close()
			t.Fatal("expected acmePreCheckTransport to reject localhost")
		}
		// Production path (httpClient == nil) against localhost degrades gracefully with 0 hits.
		rProd := &certManagerReaper{
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return []string{"127.0.0.1"}, nil
			},
		}
		if !rProd.preCheckHTTP01(t.Context(), logr.Discard(), "apps/c", "localhost", "tok", "key") {
			t.Fatal("expected graceful true on SSRF dial block")
		}
		if targetHits.Load() != 0 {
			t.Fatalf("expected 0 hits on loopback server when SSRF blocks dial, got %d", targetHits.Load())
		}

		// Redirects disabled even when custom httpClient omits CheckRedirect; token escaped.
		rTest := &certManagerReaper{
			httpClient: &http.Client{Transport: rewriteHostRT{targetAddr: srv.Listener.Addr().String(), rt: http.DefaultTransport}},
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return []string{"93.184.216.34"}, nil
			},
		}
		if !rTest.preCheckHTTP01(t.Context(), logr.Discard(), "apps/c", "app.example.com", "redir", "tok.thumb") {
			t.Fatal("expected redirect response not to fail precheck")
		}
		if redirectHits.Load() != 0 {
			t.Fatalf("expected 0 redirect-follow hits, got %d", redirectHits.Load())
		}

		// Escapes special chars in token (e.g. space) via url.PathEscape.
		var seenRawPath string
		srvEsc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenRawPath = r.URL.RequestURI()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("tok.thumb"))
		}))
		defer srvEsc.Close()
		rEsc := &certManagerReaper{
			httpClient: &http.Client{Transport: rewriteHostRT{targetAddr: srvEsc.Listener.Addr().String(), rt: http.DefaultTransport}},
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return []string{"93.184.216.34"}, nil
			},
		}
		if !rEsc.preCheckHTTP01(t.Context(), logr.Discard(), "apps/c", "app.example.com", "tok a", "tok.thumb") {
			t.Fatal("expected escaped token probe to succeed")
		}
		wantPath := "/.well-known/acme-challenge/" + url.PathEscape("tok a")
		if seenRawPath != wantPath {
			t.Fatalf("request path = %q, want %q", seenRawPath, wantPath)
		}
	})

	t.Run("multi-SAN Order skips valid/non-presented/non-processing challenges", func(t *testing.T) {
		cert, cr, ord, wedgedCh := makePrecheckFixtures(now, "HTTP-01", "wedged-san2.example.com", "", "")
		wedgedCh.SetName("app-tls-ch2")
		age := now.Add(-45 * time.Minute).UTC().Format(time.RFC3339)
		validCh := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": challengeGVR.GroupVersion().String(),
			"kind":       "Challenge",
			"metadata": map[string]any{
				"namespace":         "apps",
				"name":              "app-tls-ch1",
				"creationTimestamp": age,
				"ownerReferences":   []any{map[string]any{"kind": "Order", "name": "app-tls-ord1"}},
			},
			"spec": map[string]any{
				"type":    "HTTP-01",
				"dnsName": "valid-san1.example.com",
				"token":   "cleaned-up",
			},
			"status": map[string]any{
				"state":      "valid",
				"presented":  false,
				"processing": false,
			},
		}}

		dyn := testutil.NewDynamicClient(cert, cr, ord, validCh, wedgedCh)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupHostFn: func(_ context.Context, host string) ([]string, error) {
				if host == "valid-san1.example.com" {
					// Simulate cleaned-up/NXDOMAIN on already-valid SAN1; must NOT be probed!
					return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
				}
				return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("expected multi-SAN Order reset when only valid/non-presented SAN1 has NXDOMAIN and wedged SAN2 is inconclusive")
		}
	})
}
