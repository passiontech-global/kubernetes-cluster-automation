package probee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTP2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	if !HTTP2xx(context.Background(), srv.URL+"/ok", 5*time.Second) {
		t.Fatal("HTTP2xx: 200 endpoint reported false")
	}
	if HTTP2xx(context.Background(), srv.URL+"/wedged", 5*time.Second) {
		t.Fatal("HTTP2xx: 500 endpoint reported true")
	}
	if HTTP2xx(context.Background(), "://bogus", 5*time.Second) {
		t.Fatal("HTTP2xx: malformed URL reported true")
	}
}

func TestHTTP2xxTLSSelfSigned(t *testing.T) {
	// KCM/scheduler parity: a self-signed cert must not fail the probe.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if !HTTP2xx(context.Background(), srv.URL, 5*time.Second) {
		t.Fatal("HTTP2xx: self-signed TLS endpoint reported false")
	}
}

func TestHTTPAnyCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// A 500 still proves the event loop is alive — the
	// probeAnyCode contract.
	if !HTTPAnyCode(context.Background(), srv.URL, 5*time.Second) {
		t.Fatal("HTTPAnyCode: 500 endpoint reported false")
	}
	if HTTPAnyCode(context.Background(), "http://127.0.0.1:1/", 2*time.Second) {
		t.Fatal("HTTPAnyCode: unreachable endpoint reported true")
	}
}

func TestHTTPGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if err := HTTPGet(context.Background(), srv.URL+"/ok", 5*time.Second); err != nil {
		t.Fatalf("HTTPGet: 200 endpoint errored: %v", err)
	}
	if err := HTTPGet(context.Background(), srv.URL+"/wedged", 5*time.Second); err == nil {
		t.Fatal("HTTPGet: 503 endpoint reported nil error")
	}
	if err := HTTPGet(context.Background(), "http://127.0.0.1:1/", 2*time.Second); err == nil {
		t.Fatal("HTTPGet: unreachable endpoint reported nil error")
	}
}

func TestHTTPStatus(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	code, err := HTTPStatus(context.Background(), srv.URL, "", 5*time.Second)
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("HTTPStatus: got code=%d err=%v, want 503/nil", code, err)
	}
	if gotAuth != "" {
		t.Fatalf("HTTPStatus: Authorization sent with empty bearer: %q", gotAuth)
	}

	code, err = HTTPStatus(context.Background(), srv.URL, "tok123", 5*time.Second)
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("HTTPStatus: got code=%d err=%v, want 503/nil", code, err)
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("HTTPStatus: Authorization = %q, want %q", gotAuth, "Bearer tok123")
	}
}

func TestHTTPBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte("the body"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	b, err := HTTPBody(context.Background(), srv.URL+"/ok", 5*time.Second)
	if err != nil || string(b) != "the body" {
		t.Fatalf("HTTPBody: got %q err=%v", b, err)
	}
	if _, err := HTTPBody(context.Background(), srv.URL+"/missing", 5*time.Second); err == nil {
		t.Fatal("HTTPBody: 404 endpoint reported nil error")
	}
}

func TestHTTPBodyInsecure(t *testing.T) {
	// The KCM /metrics scrape keeps the body even on a 500 — no
	// status check — and accepts self-signed certs.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("partial metrics"))
	}))
	defer srv.Close()

	b, err := HTTPBodyInsecure(context.Background(), srv.URL, 5*time.Second)
	if err != nil || b != "partial metrics" {
		t.Fatalf("HTTPBodyInsecure: got %q err=%v, want body/nil", b, err)
	}
}

func TestBodyOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("ok"))
		case "/padded":
			_, _ = w.Write([]byte("  ok\n"))
		case "/wedged-body":
			// A wedged service answering 500 with body "ok" still
			// reads as ok — the status code is deliberately not
			// checked (probeBodyOK parity).
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("ok"))
		default:
			_, _ = w.Write([]byte("degraded"))
		}
	}))
	defer srv.Close()

	if !BodyOK(context.Background(), srv.URL+"/ok", 5*time.Second) {
		t.Fatal("BodyOK: \"ok\" body reported false")
	}
	if !BodyOK(context.Background(), srv.URL+"/padded", 5*time.Second) {
		t.Fatal("BodyOK: padded \"ok\" body reported false")
	}
	if BodyOK(context.Background(), srv.URL+"/bad", 5*time.Second) {
		t.Fatal("BodyOK: non-ok body reported true")
	}
	if !BodyOK(context.Background(), srv.URL+"/wedged-body", 5*time.Second) {
		t.Fatal("BodyOK: 500-with-ok-body reported false (status must not gate)")
	}
	if BodyOK(context.Background(), "http://127.0.0.1:1/", 2*time.Second) {
		t.Fatal("BodyOK: unreachable endpoint reported true")
	}
}

// unixServer starts an http.Server on a unix socket under t.TempDir.
func unixServer(t *testing.T, h http.Handler) (socket string) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "test.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socket
}

func TestUnixGet(t *testing.T) {
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/healthz" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))

	b, err := UnixGet(context.Background(), socket, "/v1/healthz")
	if err != nil || string(b) != `{"ok":true}` {
		t.Fatalf("UnixGet: got %q err=%v", b, err)
	}
	if _, err := UnixGet(context.Background(), socket, "/bad"); err == nil {
		t.Fatal("UnixGet: 500 endpoint reported nil error")
	}
	if _, err := UnixGet(context.Background(),
		filepath.Join(t.TempDir(), "missing.sock"), "/x"); err == nil {
		t.Fatal("UnixGet: missing socket reported nil error")
	}
}

func TestUnixDelete(t *testing.T) {
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/v1/endpoint/100":
			w.WriteHeader(http.StatusOK)
		case "/v1/endpoint/101":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/endpoint/102":
			w.WriteHeader(http.StatusPartialContent)
		case "/v1/endpoint/103":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))

	for _, path := range []string{
		"/v1/endpoint/100",
		"/v1/endpoint/101",
		"/v1/endpoint/102",
		"/v1/endpoint/103",
	} {
		if err := UnixDelete(context.Background(), socket, path); err != nil {
			t.Fatalf("UnixDelete(%s) unexpected error: %v", path, err)
		}
	}
	if err := UnixDelete(context.Background(), socket, "/v1/endpoint/500"); err == nil {
		t.Fatal("UnixDelete: 500 endpoint reported nil error")
	}
	if err := UnixDelete(context.Background(),
		filepath.Join(t.TempDir(), "missing.sock"), "/v1/endpoint/1"); err == nil {
		t.Fatal("UnixDelete: missing socket reported nil error")
	}
}

func TestUnixDial(t *testing.T) {
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	if err := UnixDial(context.Background(), socket, 5*time.Second); err != nil {
		t.Fatalf("UnixDial: live socket errored: %v", err)
	}
	if err := UnixDial(context.Background(),
		filepath.Join(t.TempDir(), "missing.sock"), 2*time.Second); err == nil {
		t.Fatal("UnixDial: missing socket reported nil error")
	}
}

func TestUnixKeepAliveReusesConnection(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "reuse.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	var newConns atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`ok`))
		}),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				newConns.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx := context.Background()
	for range 4 {
		b, gerr := UnixGet(ctx, socket, "/v1/healthz")
		if gerr != nil || string(b) != "ok" {
			t.Fatalf("UnixGet=(%q,%v)", b, gerr)
		}
		if derr := UnixDelete(ctx, socket, "/v1/endpoint/1"); derr != nil {
			t.Fatalf("UnixDelete=%v", derr)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused unix connection across 8 sequential requests, got %d new connections", got)
	}
}

func TestUnixPoolIsolatedBySocketPath(t *testing.T) {
	sockA := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("server-A"))
	}))
	sockB := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("server-B"))
	}))
	ctx := context.Background()
	for range 3 {
		a, err := UnixGet(ctx, sockA, "/id")
		if err != nil || string(a) != "server-A" {
			t.Fatalf("sockA=(%q,%v)", a, err)
		}
		b, err := UnixGet(ctx, sockB, "/id")
		if err != nil || string(b) != "server-B" {
			t.Fatalf("sockB=(%q,%v)", b, err)
		}
	}
}

func TestUnixPoolConcurrentAndServerRestart(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "restart.sock")
	start := func(tag string) *http.Server {
		_ = os.Remove(socket)
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
		if err != nil {
			t.Fatalf("unix listen: %v", err)
		}
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tag))
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		return srv
	}

	srv1 := start("gen1")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				b, err := UnixGet(context.Background(), socket, "/x")
				if err != nil || string(b) != "gen1" {
					t.Errorf("gen1 UnixGet=(%q,%v)", b, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	_ = srv1.Close()

	srv2 := start("gen2")
	t.Cleanup(func() { _ = srv2.Close() })
	var got string
	var err error
	for range 3 {
		var b []byte
		b, err = UnixGet(context.Background(), socket, "/x")
		if err == nil {
			got = string(b)
			break
		}
	}
	if err != nil || got != "gen2" {
		t.Fatalf("after server restart UnixGet=(%q,%v) want (\"gen2\",nil)", got, err)
	}
}

// udpDNSFake answers UDP datagrams with a minimal well-formed DNS
// response: same id, QR bit set. qr=false echoes the datagram back
// unchanged (a response WITHOUT the QR bit — must not pass).
func udpDNSFake(t *testing.T, qr bool) (addr string) {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			if qr && n >= 3 {
				resp[2] |= 0x80
			}
			_, _ = pc.WriteTo(resp, src)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSQuery(t *testing.T) {
	if !DNSQuery(context.Background(), udpDNSFake(t, true), "kubernetes.default.svc.cluster.local",
		2*time.Second) {
		t.Fatal("DNSQuery: responding listener reported false")
	}
	// A datagram echo without the QR bit is a query, not a response.
	if DNSQuery(context.Background(), udpDNSFake(t, false), "example.test", 2*time.Second) {
		t.Fatal("DNSQuery: QR-less echo reported true")
	}
	// Silence (nothing answering) must fail — the wedge verdict.
	if DNSQuery(context.Background(), "127.0.0.1:1", "example.test", 300*time.Millisecond) {
		t.Fatal("DNSQuery: dead listener reported true")
	}
}

// tcpDNSFake is the TCP twin of udpDNSFake: it accepts connections,
// reads the 2-byte length-prefixed query and answers with the same
// frame carrying the query back — QR bit set when qr=true, echoed
// unchanged otherwise. mode steers the broken-server cases:
// "" is the healthy echo, "badlen" sends an out-of-range length
// prefix, "shortheader" announces a sub-12-byte frame and stalls,
// "short" truncates the frame mid-message, "wrongid" rewrites the
// echoed id, "silent" never replies.
func tcpDNSFake(t *testing.T, qr bool, mode string) (addr string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if mode == "badlen" {
					// n=4097 — one past the probe's frame cap, so the
					// length check rejects before any body read.
					_, _ = c.Write([]byte{0x10, 0x01})
					return
				}
				if mode == "shortheader" {
					// n=4 — shorter than the 12-byte DNS header.
					// Send only half the announced body and stall:
					// the probe must reject from the length prefix
					// instead of waiting for bytes that never come.
					_, _ = c.Write([]byte{0x00, 0x04})
					_, _ = c.Write([]byte{0x12, 0x34})
					<-time.After(2 * time.Second)
					return
				}
				n := int(hdr[0])<<8 | int(hdr[1])
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				switch mode {
				case "silent":
					return
				case "short":
					// Declared length honest, body cut short — the
					// client's ReadFull must fail.
					_, _ = c.Write([]byte{hdr[0], byte(n >> 8 & 0xff)})
					return
				case "wrongid":
					if len(q) >= 2 {
						q[0] ^= 0xff
						q[1] ^= 0xff
					}
				}
				if qr && len(q) >= 3 {
					q[2] |= 0x80
				}
				resp := []byte{byte(len(q) >> 8), byte(len(q))}
				resp = append(resp, q...)
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// udpDNSCustom replies to each query with a caller-supplied transform
// of the first four header bytes — enough to pin the id/QR contract
// without a full resolver. mode "silent" reads and never answers.
func udpDNSCustom(t *testing.T, mode string) (addr string) {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if mode == "silent" || n < 4 {
				continue
			}
			resp := append([]byte(nil), buf[:4]...) // short reply
			if mode == "short" {
				resp[2] |= 0x80
			}
			_, _ = pc.WriteTo(resp, src)
		}
	}()
	return pc.LocalAddr().String()
}

// A short datagram (id + flags only, < DNS header size) must not be
// read as a live resolver: a truncated or stray packet has no full
// header to verify. The old >=4 check accepted it.
func TestDNSQueryShortReplyRejected(t *testing.T) {
	if DNSQuery(context.Background(), udpDNSCustom(t, "short"),
		"example.test", 2*time.Second) {
		t.Fatal("DNSQuery accepted a <12-byte reply")
	}
	if validDNSReply([]byte{1, 2, 0x80, 0}, []byte{1, 2, 0, 0}) {
		t.Fatal("validDNSReply accepted a 4-byte header")
	}
}

// The caller's ctx deadline must bound the whole exchange, not just
// the dial: a silent listener with timeout=5s and a 100ms ctx must
// fail on the ctx budget. Both transports share dnsDeadline.
func TestDNSQueryHonorsContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if DNSQuery(ctx, udpDNSCustom(t, "silent"), "example.test", 5*time.Second) {
		t.Fatal("silent listener reported true")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("DNSQuery took %v — ctx deadline not applied to the conn", elapsed)
	}
}

func TestDNSQueryTCP(t *testing.T) {
	name := "kubernetes.default.svc.cluster.local"
	if !DNSQueryTCP(context.Background(), tcpDNSFake(t, true, ""), name, 2*time.Second) {
		t.Fatal("DNSQueryTCP: responding listener reported false")
	}
	// A length-prefixed echo without the QR bit is a query, not a
	// response — same contract as the UDP probe.
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, false, ""), name, 2*time.Second) {
		t.Fatal("DNSQueryTCP: QR-less echo reported true")
	}
	// An echoed frame with a different id is a stray datagram.
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, true, "wrongid"), name, 2*time.Second) {
		t.Fatal("DNSQueryTCP: wrong-id reply reported true")
	}
	// An out-of-range length prefix is rejected before the body
	// read — a malformed peer must not wedge the probe.
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, true, "badlen"), name, 2*time.Second) {
		t.Fatal("DNSQueryTCP: oversized length prefix reported true")
	}
	// A truncated frame fails the exact-length read.
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, true, "short"), name, 2*time.Second) {
		t.Fatal("DNSQueryTCP: truncated frame reported true")
	}
	// A listener that accepts but never answers hits the deadline.
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, true, "silent"), name, 300*time.Millisecond) {
		t.Fatal("DNSQueryTCP: silent listener reported true")
	}
	// Nothing listening at all — the wedge verdict.
	if DNSQueryTCP(context.Background(), "127.0.0.1:1", name, 300*time.Millisecond) {
		t.Fatal("DNSQueryTCP: dead listener reported true")
	}
}

// DNSQueryTCP must apply the same 12-byte header floor as the UDP
// probe's validDNSReply. The old n<4 check let a short frame reach
// ReadFull, which stalls until the deadline on a malformed peer.
func TestDNSQueryTCPShortHeaderRejectedBeforeBodyRead(t *testing.T) {
	start := time.Now()
	if DNSQueryTCP(context.Background(), tcpDNSFake(t, true, "shortheader"),
		"example.test", 3*time.Second) {
		t.Fatal("DNSQueryTCP accepted a <12-byte header frame")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("short header waited %v for the body — length-prefix header check not applied", d)
	}
}

func TestProbesHonorDeadline(t *testing.T) {
	// A handler that never responds: the client-side deadline must
	// fire first. It must NOT watch r.Context().Done() — the cancel
	// and the server's implicit 200 can land in the same transport
	// select window and the response occasionally wins under load.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release) // LIFO: handlers drain before Close waits

	start := time.Now()
	if err := HTTPGet(context.Background(), srv.URL, 100*time.Millisecond); err == nil {
		t.Fatal("HTTPGet: hanging endpoint reported nil error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("HTTPGet: deadline ignored, took %v", d)
	}

	start = time.Now()
	if HTTP2xx(context.Background(), srv.URL, 100*time.Millisecond) {
		t.Fatal("HTTP2xx: hanging endpoint reported true")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("HTTP2xx: deadline ignored, took %v", d)
	}
}

// clientOrDefault: the variadic *http.Client seam — an injected
// client wins, nil/absent falls back to the probe's package default.
func TestClientOrDefault(t *testing.T) {
	injected := &http.Client{}
	if got := clientOrDefault([]*http.Client{injected}, insecureClient); got != injected {
		t.Fatal("injected client not preferred")
	}
	if got := clientOrDefault([]*http.Client{nil}, insecureClient); got != insecureClient {
		t.Fatal("nil injected client must fall back to the default")
	}
	if got := clientOrDefault(nil, plainClient); got != plainClient {
		t.Fatal("absent client must fall back to the default")
	}
}

// failReadBody is a response body that fails every Read — the
// HTTPBodyInsecure verdict propagates it instead of returning "".
type failReadBody struct{}

func (failReadBody) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (failReadBody) Close() error             { return nil }

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPBodyInsecureReadError(t *testing.T) {
	client := &http.Client{Transport: rtFunc(
		func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       failReadBody{},
				Request:    r,
			}, nil
		})}
	if _, err := HTTPBodyInsecure(context.Background(),
		"http://probe.invalid/", 5*time.Second, client); err == nil {
		t.Fatal("body read error must propagate")
	}
}

func TestHTTPBodyStreamInsecureKeepsFilteredLines(t *testing.T) {
	body := "# HELP workqueue_depth Depth.\n" +
		"workqueue_depth{name=\"a\"} 3\n" +
		"  konnectivity_network_proxy_server_ready_backend_connections 2\n" +
		"unrelated_metric 1\n" +
		"leader_election_master_status 1\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	// The kept-lines join preserves the raw padded konn line so the
	// trim-then-match parsers see exactly what the full body gave;
	// HELP and unrelated families never survive.
	kept := [][]byte{[]byte("workqueue_"), []byte("leader_election_master_status"),
		[]byte("konnectivity_network_proxy_server_ready_backend_connections")}
	out, err := HTTPBodyStreamInsecure(context.Background(), srv.URL,
		5*time.Second, func(ln []byte) bool {
			ln = bytes.TrimLeft(ln, " \t")
			for _, p := range kept {
				if bytes.HasPrefix(ln, p) {
					return true
				}
			}
			return false
		}, 4<<20)
	if err != nil {
		t.Fatalf("stream read: %v", err)
	}
	want := "workqueue_depth{name=\"a\"} 3\n" +
		"  konnectivity_network_proxy_server_ready_backend_connections 2\n" +
		"leader_election_master_status 1"
	if out != want {
		t.Fatalf("kept=%q want %q", out, want)
	}
}

func TestHTTPBodyStreamInsecureBudgetAndError(t *testing.T) {
	// The kept-lines budget stops the scan — no error, partial kept.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < 100; i++ {
			_, _ = io.WriteString(w, "keep_me 1\n")
		}
	}))
	defer srv.Close()
	out, err := HTTPBodyStreamInsecure(context.Background(), srv.URL,
		5*time.Second, func(ln []byte) bool { return true }, 10)
	if err != nil {
		t.Fatalf("budget hit must not error: %v", err)
	}
	// Each "keep_me 1" line counts len+1 = the whole 10-byte budget —
	// exactly one line lands before the scan stops.
	if out != "keep_me 1" {
		t.Fatalf("budget not honored: kept %q", out)
	}

	// A body read error propagates.
	client := &http.Client{Transport: rtFunc(
		func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       failReadBody{},
				Request:    r,
			}, nil
		})}
	if _, err := HTTPBodyStreamInsecure(context.Background(),
		"http://probe.invalid/", 5*time.Second,
		func([]byte) bool { return true }, 4<<20, client); err == nil {
		t.Fatal("body read error must propagate")
	}
}

func TestHTTPBodyStreamInsecureDrainsTruncatedKeepAlive(t *testing.T) {
	conns := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conns[r.RemoteAddr] = true
		for i := 0; i < 100; i++ {
			_, _ = io.WriteString(w, "keep_me 1\n")
		}
	}))
	defer srv.Close()

	c := srv.Client()
	for range 2 {
		out, err := HTTPBodyStreamInsecure(context.Background(), srv.URL,
			5*time.Second, func(ln []byte) bool { return true }, 10, c)
		if err != nil || out != "keep_me 1" {
			t.Fatalf("out=%q err=%v", out, err)
		}
	}
	if len(conns) != 1 {
		t.Fatalf("expected HTTP/1.1 connection reuse after truncated body drain, got %d conns", len(conns))
	}
}

func TestPGPingVerifyCARejectsUntrustedSelfSigned(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				var sslReq [8]byte
				if _, rerr := io.ReadFull(conn, sslReq[:]); rerr != nil {
					return
				}
				_, _ = conn.Write([]byte{'S'})
				sc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
				if sc.HandshakeContext(t.Context()) != nil {
					return
				}
				buf := make([]byte, 256)
				_, _ = sc.Read(buf)
				_, _ = sc.Write([]byte{'R'})
			}(c)
		}
	}()

	if !PGWireProbeWithTLS(t.Context(), ln.Addr().String(), 2*time.Second, "require") {
		t.Fatal("sslmode=require must accept self-signed cert")
	}
	if PGWireProbeWithTLS(t.Context(), ln.Addr().String(), 2*time.Second, "verify-ca") {
		t.Fatal("sslmode=verify-ca must reject untrusted self-signed cert")
	}
}
