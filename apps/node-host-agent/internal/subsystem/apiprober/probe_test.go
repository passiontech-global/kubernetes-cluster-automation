// probe_test.go — apiserver probe path: TCP preflight, listRV
// responses/failure classes (failClass, classifyTransport), the
// body-drain read cap, and TLS-error classification.
package apiprober

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/jsontext"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestTCPPreflightRealDial(t *testing.T) {
	// No TCPCheck seam → the real TCP dial runs.
	p, err := New(Config{HTTPClient: newAPIStub(t).srv.Client()},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := p.tcpPreflight(context.Background(), addr); err != nil {
		t.Fatalf("tcpPreflight(%s) err=%v want nil", addr, err)
	}
	_ = ln.Close()
	// Nothing listens now — the dial must fail fast (conn refused).
	if err := p.tcpPreflight(context.Background(), addr); err == nil {
		t.Fatalf("tcpPreflight(%s) after close want error", addr)
	}
}

func TestListRV(t *testing.T) {
	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"metadata":{"resourceVersion":"42"}}`)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	tokenFile := filepath.Join(t.TempDir(), "token")
	testutil.WriteFile(t, tokenFile, "tok-abc\n")

	// HTTPClient==nil exercises the production path: TLS client built
	// from InsecureTLS + per-query bearer token read.
	p, err := New(Config{InsecureTLS: true, TokenFile: tokenFile},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	rv, fc, ferr := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1")
	if fc != failNone || rv != 42 {
		t.Fatalf("listRV = %d, %v, %v want 42, failNone, nil", rv, fc, ferr)
	}
	if gotAuth != "Bearer tok-abc" {
		t.Fatalf("Authorization=%q want %q", gotAuth, "Bearer tok-abc")
	}

	// Unreadable token file → query fails closed as failToken
	// (probe-side). Cycle refreshes p.eff from cfg every round —
	// refresh here to pick the change up.
	p.cfg.TokenFile = filepath.Join(t.TempDir(), "absent")
	p.refreshGuard()
	if rv, fc, _ := p.listRV(context.Background(), addr, "/x"); fc != failToken || rv != 0 {
		t.Fatalf("listRV(bad token) = %d, %v want 0, failToken", rv, fc)
	}
}

func TestListRVFailureModes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		wantFC failClass
	}{
		{"non-200", http.StatusServiceUnavailable, `{"metadata":{"resourceVersion":"1"}}`, failStatus},
		{"unauthorized", http.StatusUnauthorized, ``, failAuth},
		{"forbidden", http.StatusForbidden, ``, failAuth},
		{"not-json", http.StatusOK, `this is not json`, failParse},
		{"non-numeric-rv", http.StatusOK, `{"metadata":{"resourceVersion":"abc"}}`, failParse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			// HTTPClient==nil exercises the production path — a
			// readable token file is required or the query fails at
			// failToken before the request is even sent.
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			p, err := New(Config{InsecureTLS: true, TokenFile: tokenFile},
				prometheus.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			rv, fc, _ := p.listRV(context.Background(),
				strings.TrimPrefix(srv.URL, "https://"), "/x")
			if fc != tc.wantFC || rv != 0 {
				t.Fatalf("listRV = %d, %v want 0, %v", rv, fc, tc.wantFC)
			}
		})
	}
}

// rtFunc adapts a func to http.RoundTripper for transport error
// injection.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// errBody is a response body that fails on Read.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("body read boom") }
func (errBody) Close() error             { return nil }

func TestListRVTransportErrors(t *testing.T) {
	boom := errors.New("transport boom")

	t.Run("bad url", func(t *testing.T) {
		p, err := New(Config{
			HTTPClient: newAPIStub(t).srv.Client(),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		// A space in the host makes http.NewRequest fail before any
		// dial — covers the request-build error return.
		if rv, fc, _ := p.listRV(context.Background(), "bad addr", "/x"); fc != failRequest || rv != 0 {
			t.Fatalf("listRV(bad url) = %d, %v want 0, failRequest", rv, fc)
		}
	})

	t.Run("roundtrip error", func(t *testing.T) {
		p, err := New(Config{
			HTTPClient: &http.Client{Transport: rtFunc(
				func(*http.Request) (*http.Response, error) { return nil, boom })},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		if rv, fc, _ := p.listRV(context.Background(), "127.0.0.1:6443", "/x"); fc != failTransp || rv != 0 {
			t.Fatalf("listRV(transport err) = %d, %v want 0, failTransp", rv, fc)
		}
	})

	t.Run("body read error", func(t *testing.T) {
		p, err := New(Config{
			HTTPClient: &http.Client{Transport: rtFunc(
				func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       errBody{},
					}, nil
				})},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		if rv, fc, _ := p.listRV(context.Background(), "127.0.0.1:6443", "/x"); fc != failBody || rv != 0 {
			t.Fatalf("listRV(body err) = %d, %v want 0, failBody", rv, fc)
		}
	})
}

func TestListRVParseAndTimeout(t *testing.T) {
	// Inject each server client so the token-file branch is skipped —
	// the failures under test happen after the response arrives.
	mkProber := func(t *testing.T, body string) (*Prober, string) {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		return p, strings.TrimPrefix(srv.URL, "https://")
	}

	t.Run("unparseable json", func(t *testing.T) {
		p, addr := mkProber(t, `this is not json`)
		if rv, fc, _ := p.listRV(context.Background(), addr, "/x"); fc != failParse || rv != 0 {
			t.Fatalf("listRV(not json) = %d, %v want 0, failParse", rv, fc)
		}
	})

	t.Run("non numeric rv", func(t *testing.T) {
		p, addr := mkProber(t, `{"metadata":{"resourceVersion":"abc"}}`)
		if rv, fc, _ := p.listRV(context.Background(), addr, "/x"); fc != failParse || rv != 0 {
			t.Fatalf("listRV(non-numeric rv) = %d, %v want 0, failParse", rv, fc)
		}
	})

	for _, tc := range []struct {
		name   string
		body   string
		wantFC failClass
	}{
		{"empty body", ``, failParse},
		{"empty object", `{}`, failParse},
		{"array start", `[1,2]`, failParse},
		{"empty resourceVersion", `{"metadata":{"resourceVersion":""}}`, failParse},
		{"truncated metadata key", `{"metadata"`, failBody},
		{"truncated member key", `{"a"`, failBody},
		{"truncated mid resourceVersion", `{"metadata":{"resourceVersion":"1`, failBody},
		{"metadata not an object (SemanticError)", `{"metadata":5}`, failBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, addr := mkProber(t, tc.body)
			if rv, fc, _ := p.listRV(context.Background(), addr, "/x"); fc != tc.wantFC || rv != 0 {
				t.Fatalf("listRV(%s) = %d, %v want 0, %v", tc.name, rv, fc, tc.wantFC)
			}
		})
	}

	t.Run("non-200 with injected client", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		if rv, fc, _ := p.listRV(context.Background(),
			strings.TrimPrefix(srv.URL, "https://"), "/x"); fc != failStatus || rv != 0 {
			t.Fatalf("listRV(503) = %d, %v want 0, failStatus", rv, fc)
		}
	})

	t.Run("query timeout", func(t *testing.T) {
		// The handler must never respond on its own: watching
		// r.Context().Done() races the client deadline — the cancel
		// and the server's implicit 200-empty can land in the same
		// transport select window, and the response occasionally wins
		// under load (failParse instead of failTimeout).
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-release
		}))
		defer srv.Close()
		defer close(release) // LIFO: handlers drain before Close waits
		p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		p.cfg.QueryTimeout = 30 * time.Millisecond
		if rv, fc, _ := p.listRV(context.Background(),
			strings.TrimPrefix(srv.URL, "https://"), "/x"); fc != failTimeout || rv != 0 {
			t.Fatalf("listRV(timeout) = %d, %v want 0, failTimeout", rv, fc)
		}
	})
}

func TestListRVSendsPartialObjectMetadataAccept(t *testing.T) {
	var gotAccept string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		_, _ = io.WriteString(w, `{"metadata":{"resourceVersion":"42"}}`)
	}))
	defer srv.Close()
	p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	rv, fc, _ := p.listRV(context.Background(),
		strings.TrimPrefix(srv.URL, "https://"), "/api/v1/nodes?limit=1")
	if fc != failNone || rv != 42 {
		t.Fatalf("listRV = %d, %v want 42, failNone", rv, fc)
	}
	const want = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
	if gotAccept != want {
		t.Fatalf("Accept=%q want %q", gotAccept, want)
	}
}

// readTracker wraps a reader, recording total bytes consumed — proves
// listRV drains the response body to EOF past the 1 MiB decode cap so
// keep-alive can reuse the connection.
type readTracker struct {
	r     io.Reader
	total int64
}

func (t *readTracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.total += int64(n)
	return n, err
}

func (t *readTracker) Close() error { return nil }

func TestListRVDrainsBodyPastReadCap(t *testing.T) {
	// Valid JSON up front, then >1 MiB of trailing whitespace (legal
	// for json.Unmarshal): the capped read captures the document and
	// the drain must consume the rest to EOF.
	payload := `{"metadata":{"resourceVersion":"42"}}` +
		strings.Repeat(" ", 2<<20)
	body := &readTracker{r: strings.NewReader(payload)}
	p, err := New(Config{
		HTTPClient: &http.Client{Transport: rtFunc(
			func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        make(http.Header),
					Body:          body,
					ContentLength: int64(len(payload)),
				}, nil
			})},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	rv, fc, _ := p.listRV(context.Background(), "127.0.0.1:6443", "/x")
	if fc != failNone || rv != 42 {
		t.Fatalf("listRV = %d, %v want 42, failNone", rv, fc)
	}
	// The drain is bounded at 64 KiB — a multi-MiB items tail is
	// abandoned (Close drops keep-alive reuse) rather than read to
	// EOF unboundedly. Assert the cap held: well under the payload.
	if body.total >= int64(len(payload)) {
		t.Fatalf("body read %d/%d bytes — drain exceeded the 64KiB cap",
			body.total, len(payload))
	}
	if body.total > (64<<10)+4096 {
		t.Fatalf("body read %d bytes — drain cap (64KiB + decode head) exceeded",
			body.total)
	}
}

// A watch-cache rv=0 NodeList larger than the 1 MiB read cap (limit
// ignored) must still yield the rv: the streaming decode stops at
// metadata BEFORE the oversized items array instead of truncating
// into failParse → apiserver-side → DEAD drain of a healthy backend.
func TestListRVOversizedNodeList(t *testing.T) {
	bigItems := `{"metadata":{"resourceVersion":"77"},"items":[` +
		strings.Repeat(`{"metadata":{"name":"node-xxxxxxxx"},"s":{"f":`+
			strings.Repeat("x", 512)+`}},`, 2200) + `{}]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, bigItems)
	}))
	defer srv.Close()
	p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	rv, fc, ferr := p.listRV(context.Background(),
		strings.TrimPrefix(srv.URL, "https://"), "/api/v1/nodes?limit=1&resourceVersion=0")
	if fc != failNone || rv != 77 {
		t.Fatalf("listRV(oversized) = %d, %v, %v want 77, failNone", rv, fc, ferr)
	}
}

// --- probe-side vs apiserver-side failure classification ---
// The DEAD verdict must only fire on apiserver-side evidence —
// credential/TLS/request-build faults are probe-side (failClass.
// probeSide) and make the cycle inconclusive, like TCP-unreachable.
// Field incident this guards: an api-lb-vm guard credential problem
// failed every query for ~12.5h and logged DEAD the whole time
// while HAProxy marked the backend UP and kubectl over the VIP
// worked — "API queries failing" alone could not tell a broken
// probe from a dead apiserver.

func TestFailClassProbeSide(t *testing.T) {
	for _, c := range []failClass{failToken, failAuth, failTLS, failRequest} {
		if !c.probeSide() {
			t.Fatalf("%v.probeSide() = false want true", c)
		}
	}
	for _, c := range []failClass{failNone, failTimeout, failRefused,
		failConn, failTransp, failStatus, failBody, failParse} {
		if c.probeSide() {
			t.Fatalf("%v.probeSide() = true want false", c)
		}
	}
}

func TestClassifyTransport(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want failClass
	}{
		{"context canceled", context.Canceled, failCanceled},
		{"wrapped canceled",
			fmt.Errorf("Get: %w", context.Canceled), failCanceled},
		{"context deadline", context.DeadlineExceeded, failTimeout},
		{"wrapped deadline",
			fmt.Errorf("Get: %w", context.DeadlineExceeded), failTimeout},
		{"net.Error timeout",
			&net.DNSError{IsTimeout: true, Name: "x"}, failTimeout},
		{"conn refused",
			fmt.Errorf("dial: %w", syscall.ECONNREFUSED), failRefused},
		{"op error refused", &net.OpError{Op: "dial",
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}},
			failRefused},
		{"conn reset", fmt.Errorf("read: %w", syscall.ECONNRESET), failConn},
		{"conn aborted", fmt.Errorf("read: %w", syscall.ECONNABORTED), failConn},
		{"eof mid-request", fmt.Errorf("read: %w", io.EOF), failConn},
		{"unknown authority", x509.UnknownAuthorityError{}, failTLS},
		{"hostname mismatch", x509.HostnameError{}, failTLS},
		{"cert verification", &tls.CertificateVerificationError{}, failTLS},
		{"cert invalid", x509.CertificateInvalidError{}, failTLS},
		{"tls string",
			errors.New("remote error: tls: bad certificate"), failTLS},
		{"x509 string",
			errors.New("x509: certificate has expired"), failTLS},
		{"generic transport", errors.New("boom"), failTransp},
	}
	for _, tc := range cases {
		if got := classifyTransport(tc.err); got != tc.want {
			t.Fatalf("classifyTransport(%s) = %v want %v", tc.name, got, tc.want)
		}
	}

	// Pre-canceled context short-circuits listRV without sending HTTP requests.
	p, err := New(Config{HTTPClient: newAPIStub(t).srv.Client()}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, fc, lerr := p.listRV(cctx, "127.0.0.1:6443", "/api/v1/nodes?limit=1"); fc != failCanceled || !errors.Is(lerr, context.Canceled) {
		t.Fatalf("listRV(canceled) = (%v, %v), want (failCanceled, context.Canceled)", fc, lerr)
	}
}

// wrongCAPEM renders a self-signed CA cert that does NOT sign the
// httptest servers' certificates — a valid bundle that produces a
// real x509 unknown-authority failure when used as CAFile.
func wrongCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wrong-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl,
		&key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestListRVTLSErrorClass(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("x509 unknown authority", func(t *testing.T) {
		// Verify-TLS against a CA that did not sign the apiserver's
		// cert → failTLS (probe-side) — the cert-mismatch case.
		srv := httptest.NewTLSServer(http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) {}))
		defer srv.Close()
		caFile := filepath.Join(t.TempDir(), "ca.crt")
		if err := os.WriteFile(caFile, wrongCAPEM(t), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := New(Config{
			InsecureTLS: false, CAFile: caFile, TokenFile: tokenFile,
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		rv, fc, _ := p.listRV(context.Background(),
			strings.TrimPrefix(srv.URL, "https://"), "/x")
		if fc != failTLS || rv != 0 {
			t.Fatalf("listRV(wrong CA) = %d, %v want 0, failTLS", rv, fc)
		}
	})

	t.Run("endpoint not TLS", func(t *testing.T) {
		// A plain-HTTP endpoint under the HTTPS probe → the
		// transport's protocol-mismatch error → failTLS.
		srv := httptest.NewServer(http.HandlerFunc(
			func(w http.ResponseWriter, _ *http.Request) {}))
		defer srv.Close()
		p, err := New(Config{InsecureTLS: true, TokenFile: tokenFile},
			prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		rv, fc, _ := p.listRV(context.Background(),
			strings.TrimPrefix(srv.URL, "http://"), "/x")
		if fc != failTLS || rv != 0 {
			t.Fatalf("listRV(plain http) = %d, %v want 0, failTLS", rv, fc)
		}
	})
}

// failDetail renders the (class, error) structured-log field — "" on
// any success shape, "<class>: <err>" otherwise.
func TestFailDetail(t *testing.T) {
	for _, tc := range []struct {
		c    failClass
		err  error
		want string
	}{
		{failNone, errors.New("boom"), ""},
		{failAuth, nil, ""},
		{failNone, nil, ""},
		{failAuth, errors.New("HTTP 401 from apiserver"),
			"auth: HTTP 401 from apiserver"},
	} {
		if got := failDetail(tc.c, tc.err); got != tc.want {
			t.Fatalf("failDetail(%q, %v)=%q want %q", tc.c, tc.err, got, tc.want)
		}
	}
}

// decodeListRV token-walks just deep enough for metadata — every
// branch decides whether listRV classifies a fault as failParse
// (errBadPayload / syntax / EOF) or failBody (anything else in the
// walk), i.e. apiserver-side evidence vs a stream fault.
func TestDecodeListRVTokenWalk(t *testing.T) {
	t.Run("stops at metadata past nested values", func(t *testing.T) {
		// Nested objects and arrays before metadata force SkipValue to
		// advance past non-metadata members; the trailing items must stay
		// unread.
		var rv string
		dec := jsontext.NewDecoder(strings.NewReader(
			`{"apiVersion":"v1","spec":{"nested":{"deep":1}},"arr":[1,2],` +
				`"metadata":{"resourceVersion":"42"},"items":[]}`))
		if err := decodeListRV(dec, &rv); err != nil {
			t.Fatalf("decodeListRV: %v", err)
		}
		if rv != "42" {
			t.Fatalf("rv=%q want 42", rv)
		}
	})
	t.Run("unexpected start", func(t *testing.T) {
		err := decodeListRV(jsontext.NewDecoder(strings.NewReader(`[1,2]`)),
			new(string))
		if !errors.Is(err, errBadPayload) ||
			!strings.Contains(err.Error(), "unexpected JSON start") {
			t.Fatalf("decodeListRV(array)=%v want errBadPayload start", err)
		}
	})
	t.Run("empty payload", func(t *testing.T) {
		if err := decodeListRV(jsontext.NewDecoder(strings.NewReader(``)),
			new(string)); !errors.Is(err, io.EOF) {
			t.Fatalf("decodeListRV(empty)=%v want EOF", err)
		}
	})
	t.Run("truncated mid-walk", func(t *testing.T) {
		// EOF before metadata lands — *jsontext.SyntacticError wrapping io.ErrUnexpectedEOF.
		err := decodeListRV(
			jsontext.NewDecoder(strings.NewReader(`{"metadata"`)), new(string))
		var syn *jsontext.SyntacticError
		if !errors.As(err, &syn) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("decodeListRV(truncated)=%v want SyntacticError wrapping ErrUnexpectedEOF", err)
		}
	})
	t.Run("truncated before metadata key completes", func(t *testing.T) {
		// Dies inside SkipValue — *jsontext.SyntacticError wrapping io.ErrUnexpectedEOF.
		err := decodeListRV(
			jsontext.NewDecoder(strings.NewReader(`{"a"`)), new(string))
		var syn *jsontext.SyntacticError
		if !errors.As(err, &syn) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("decodeListRV(truncated key)=%v want SyntacticError wrapping ErrUnexpectedEOF", err)
		}
	})
	t.Run("metadata not an object", func(t *testing.T) {
		// A semantic decode fault (*json.SemanticError) is neither syntax nor
		// errBadPayload — listRV must NOT class it as failParse.
		err := decodeListRV(jsontext.NewDecoder(strings.NewReader(`{"metadata":5}`)),
			new(string))
		var syn *jsontext.SyntacticError
		if err == nil || errors.As(err, &syn) || errors.Is(err, errBadPayload) || errors.Is(err, io.EOF) {
			t.Fatalf("decodeListRV(metadata=5)=%v want body-read class", err)
		}
	})
	t.Run("empty resourceVersion", func(t *testing.T) {
		err := decodeListRV(
			jsontext.NewDecoder(strings.NewReader(`{"metadata":{"resourceVersion":""}}`)),
			new(string))
		if !errors.Is(err, errBadPayload) ||
			!strings.Contains(err.Error(), "empty metadata.resourceVersion") {
			t.Fatalf("decodeListRV(empty rv)=%v want errBadPayload", err)
		}
	})
}

func TestListRVNon200DrainsBodyBounded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		bodyLen  int
		wantRead int64
		wantFC   failClass
	}{
		{"503 small 256B", http.StatusServiceUnavailable, 256, 256, failStatus},
		{"401 small 256B", http.StatusUnauthorized, 256, 256, failAuth},
		{"503 capped 256KiB", http.StatusServiceUnavailable, 256 << 10, 64 << 10, failStatus},
		{"401 capped 256KiB", http.StatusUnauthorized, 256 << 10, 64 << 10, failAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := strings.Repeat("x", tc.bodyLen)
			tracker := &readTracker{r: strings.NewReader(payload)}
			p, err := New(Config{
				HTTPClient: &http.Client{Transport: rtFunc(
					func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode:    tc.status,
							Header:        make(http.Header),
							Body:          tracker,
							ContentLength: int64(len(payload)),
						}, nil
					})},
			}, prometheus.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			rv, fc, _ := p.listRV(context.Background(), "127.0.0.1:6443", "/x")
			if rv != 0 || fc != tc.wantFC {
				t.Fatalf("listRV = (%d, %v) want (0, %v)", rv, fc, tc.wantFC)
			}
			if tracker.total != tc.wantRead {
				t.Fatalf("drained %d bytes, want %d", tracker.total, tc.wantRead)
			}
		})
	}

	// Keep-alive connection reuse across consecutive 503 responses.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"message":"apiserver unavailable"}`)
	}))
	defer srv.Close()
	p, err := New(Config{HTTPClient: srv.Client()}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var reused []bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reused = append(reused, info.Reused)
		},
	}
	addr := strings.TrimPrefix(srv.URL, "https://")
	for range 2 {
		ctx := httptrace.WithClientTrace(context.Background(), trace)
		if rv, fc, _ := p.listRV(ctx, addr, "/x"); rv != 0 || fc != failStatus {
			t.Fatalf("listRV(503) = (%d, %v) want (0, failStatus)", rv, fc)
		}
	}
	if len(reused) != 2 || reused[0] || !reused[1] {
		t.Fatalf("expected keep-alive reuse on 2nd 503 request, GotConn reused=%v", reused)
	}
}

// TestListRVTLSServerName verifies TLS SNI (ServerName) delivery over raw IP
// targets for both InsecureTLS:true (production DaemonSet default) and CA-backed
// verification, as well as live updates from node-watchdog.conf reloads.
func TestListRVTLSServerName(t *testing.T) {
	const sniHost = "k8s-nonprod.passiontech.dev"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: sniHost},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{sniHost},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	testutil.WriteFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	tokenFile := filepath.Join(t.TempDir(), "token")
	testutil.WriteFile(t, tokenFile, "tok\n")

	var gotSNIs []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"metadata":{"resourceVersion":"77"}}`)
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotSNIs = append(gotSNIs, hello.ServerName)
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://") // raw 127.0.0.1:<port>

	t.Run("InsecureTLS sends ServerName", func(t *testing.T) {
		gotSNIs = nil
		p, err := New(Config{
			InsecureTLS:   true,
			TLSServerName: sniHost,
			TokenFile:     tokenFile,
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		rv, fc, err := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1")
		if err != nil || fc != failNone || rv != 77 {
			t.Fatalf("listRV = (%d, %v, %v) want (77, failNone, nil)", rv, fc, err)
		}
		if len(gotSNIs) != 1 || gotSNIs[0] != sniHost {
			t.Fatalf("ClientHello ServerName = %v want [%s]", gotSNIs, sniHost)
		}
	})

	t.Run("CA-verified TLS verifies SAN against ServerName on raw IP", func(t *testing.T) {
		gotSNIs = nil
		p, err := New(Config{
			InsecureTLS:   false,
			CAFile:        caFile,
			TLSServerName: sniHost,
			TokenFile:     tokenFile,
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		rv, fc, err := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1")
		if err != nil || fc != failNone || rv != 77 {
			t.Fatalf("listRV = (%d, %v, %v) want (77, failNone, nil)", rv, fc, err)
		}
		if len(gotSNIs) != 1 || gotSNIs[0] != sniHost {
			t.Fatalf("ClientHello ServerName = %v want [%s]", gotSNIs, sniHost)
		}
	})

	t.Run("WatchdogSrc reload updates InsecureTLS client SNI", func(t *testing.T) {
		gotSNIs = nil
		wdPath := filepath.Join(t.TempDir(), "node-watchdog.conf")
		testutil.WriteFile(t, wdPath, "")
		cfg := Config{
			InsecureTLS: true,
			TokenFile:   tokenFile,
		}
		cfg.WatchdogSrc = watchdogconf.NewReloader(wdPath, nil)
		p, err := New(cfg, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		if _, fc, err := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1"); err != nil || fc != failNone {
			t.Fatalf("initial listRV failed: fc=%v err=%v", fc, err)
		}
		testutil.WriteFile(t, wdPath, "API_PROBER_TLS_SERVER_NAME="+sniHost+"\n")
		p.refreshGuard()
		if _, fc, err := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1"); err != nil || fc != failNone {
			t.Fatalf("reloaded listRV failed: fc=%v err=%v", fc, err)
		}
		if len(gotSNIs) != 2 || gotSNIs[0] != "" || gotSNIs[1] != sniHost {
			t.Fatalf("ClientHello ServerNames = %q want [\"\", %q]", gotSNIs, sniHost)
		}
	})

	t.Run("WatchdogSrc reload updates CA-verified client SNI without CA rotation", func(t *testing.T) {
		gotSNIs = nil
		wdPath := filepath.Join(t.TempDir(), "node-watchdog.conf")
		testutil.WriteFile(t, wdPath, "")
		cfg := Config{
			InsecureTLS: false,
			CAFile:      caFile,
			TokenFile:   tokenFile,
		}
		cfg.WatchdogSrc = watchdogconf.NewReloader(wdPath, nil)
		p, err := New(cfg, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		// Without SNI against a DNS-only SAN cert on raw IP 127.0.0.1 -> x509 error (failTLS).
		if _, fc, _ := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1"); fc != failTLS {
			t.Fatalf("expected failTLS without SNI, got %v", fc)
		}
		// Writing API_PROBER_TLS_SERVER_NAME without touching caFile rebuilds client -> succeeds!
		testutil.WriteFile(t, wdPath, "API_PROBER_TLS_SERVER_NAME="+sniHost+"\n")
		p.refreshGuard()
		rv, fc, err := p.listRV(context.Background(), addr, "/api/v1/nodes?limit=1")
		if err != nil || fc != failNone || rv != 77 {
			t.Fatalf("reloaded CA-verified listRV = (%d, %v, %v) want (77, failNone, nil)", rv, fc, err)
		}
	})
}

// L-19: a qctx deadline expiring mid-body during decodeListRV must classify as
// failTimeout (not failBody).
func TestListRVDecodeTimeoutClassifiesAsTimeout(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })
	go func() {
		// Write partial JSON object so decodeListRV blocks waiting for the next token.
		_, _ = pw.Write([]byte(`{"metadata":{"resourceVersion":"`))
	}()

	p, err := New(Config{
		QueryTimeout: 40 * time.Millisecond,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				// Simulate body read unblocking with deadline exceeded when req.Context() cancels.
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body: &ctxCancelReadCloser{
						ctx: req.Context(),
						r:   pr,
						c:   pw,
					},
					Request: req,
				}, nil
			}),
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	_, fc, lerr := p.listRV(context.Background(), "127.0.0.1:6443", "/api/v1/nodes?limit=1")
	if lerr == nil || fc != failTimeout {
		t.Fatalf("listRV mid-body timeout = (%v, %v), want (failTimeout, non-nil err)", fc, lerr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type ctxCancelReadCloser struct {
	ctx context.Context
	r   *io.PipeReader
	c   *io.PipeWriter
}

func (cr *ctxCancelReadCloser) Read(p []byte) (int, error) {
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := cr.r.Read(p)
		ch <- res{n, err}
	}()
	select {
	case <-cr.ctx.Done():
		_ = cr.c.CloseWithError(cr.ctx.Err())
		return 0, cr.ctx.Err()
	case r := <-ch:
		return r.n, r.err
	}
}

func (cr *ctxCancelReadCloser) Close() error {
	_ = cr.c.Close()
	return cr.r.Close()
}
