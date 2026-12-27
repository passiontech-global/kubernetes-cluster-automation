package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// New must bind synchronously: Addr answers (even for ":0") and a
// request round-trips before and after a graceful Shutdown, whose
// serve channel folds http.ErrServerClosed into nil.
func TestBindsAndServes(t *testing.T) {
	var hits atomic.Int64
	srv, err := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}), Opts{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.Addr() == "" || !strings.Contains(srv.Addr(), ":") {
		t.Fatalf("Addr()=%q, want a bound host:port", srv.Addr())
	}

	served := srv.Serve()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+srv.Addr()+"/probe", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-served; err != nil {
		t.Fatalf("serve after graceful shutdown = %v, want nil", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d, want 1", hits.Load())
	}
}

// Shutdown must let in-flight requests finish instead of cutting them:
// the client started before Shutdown still gets its full response, and
// only then does the serve loop end.
func TestShutdownDrainsInFlightRequest(t *testing.T) {
	started := make(chan struct{})
	srv, err := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(150 * time.Millisecond) // Shutdown lands inside this window
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("drained"))
	}), Opts{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	served := srv.Serve()

	type result struct {
		status int
		body   string
		err    error
	}
	resCh := make(chan result, 1)
	go func() {
		cl := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+srv.Addr()+"/slow", nil)
		if err != nil {
			resCh <- result{err: err}
			return
		}
		resp, err := cl.Do(req)
		if err != nil {
			resCh <- result{err: err}
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		resCh <- result{status: resp.StatusCode, body: string(body)}
	}()

	<-started
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown during in-flight request: %v", err)
	}
	res := <-resCh
	if res.err != nil {
		t.Fatalf("in-flight request failed during drain: %v", res.err)
	}
	if res.status != http.StatusOK || res.body != "drained" {
		t.Fatalf("in-flight request got status=%d body=%q, want 200/drained", res.status, res.body)
	}
	if err := <-served; err != nil {
		t.Fatalf("serve = %v, want nil", err)
	}
}

// A ctx without a deadline gets the server's shutdown budget: with a
// handler parked past the budget, Shutdown must return
// context.DeadlineExceeded after roughly the budget, not hang forever.
func TestShutdownBudgetRespected(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv, err := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release // parked far beyond the budget
	}), Opts{ShutdownBudget: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.Serve()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		cl := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+srv.Addr()+"/stuck", nil)
		if err == nil {
			resp, _ := cl.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
		}
	}()
	<-started

	start := time.Now()
	err = srv.Shutdown(context.Background())
	elapsed := time.Since(start)
	close(release) // unstick the handler so the test can end
	<-clientDone

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown err=%v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Shutdown took %v; 100ms budget not respected", elapsed)
	}
}

// Timeout wraps a slow route so it answers 503 with the given message
// once the route budget expires, instead of holding the connection.
func TestTimeoutWrapsRoute(t *testing.T) {
	handler := Timeout(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(200 * time.Millisecond): // safety cap if timeout breaks
			}
		}),
		20*time.Millisecond, "probe timed out",
	)
	srv, err := New("127.0.0.1:0", handler, Opts{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	served := srv.Serve()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		<-served
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://%s/slow", srv.Addr()), nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", resp.StatusCode)
	}
	if string(body) != "probe timed out" {
		t.Fatalf("body=%q, want probe timed out", body)
	}
}

// A bound-but-never-Served Server still owns a socket: Shutdown must
// close the listener itself (http.Server.Shutdown cannot see a
// listener it was never handed), Addr must go empty, and a later
// Serve must resolve nil rather than hang or panic. Repeated
// teardown must be safe.
func TestShutdownBeforeServeClosesListener(t *testing.T) {
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr()
	if addr == "" {
		t.Fatal("Addr empty before Serve")
	}

	// Shutdown BEFORE the first Serve — the bound listener must be
	// released by teardown itself, and the later Serve must resolve
	// nil on the already-closed server rather than accepting.
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := srv.Addr(); got != "" {
		t.Fatalf("Addr after Shutdown = %q, want empty", got)
	}
	done := srv.Serve()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve result after pre-Serve Shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve channel never resolved")
	}
	// The port must actually be released.
	if conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(t.Context(), "tcp", addr); err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepting after Shutdown")
	}

	// Repeated teardown is a no-op, and Serve-after-teardown resolves
	// nil instead of accepting on the dead listener.
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close after Shutdown: %v", err)
	}
	done2 := srv.Serve()
	select {
	case err := <-done2:
		if err != nil {
			t.Fatalf("Serve after teardown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("post-teardown Serve hung")
	}
}

// Close must release the socket immediately — no drain — and be
// safe before Serve, during serving, and repeated.
func TestCloseImmediate(t *testing.T) {
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr()
	done := srv.Serve()

	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close blocked for %v", elapsed)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve channel never resolved after Close")
	}
	if conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(t.Context(), "tcp", addr); err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepting after Close")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// Opts.IdleTimeout must land on the http.Server — an unset value
// would inherit ReadHeaderTimeout (10s) via net/http's derivation
// and sever keep-alive connections every scrape interval.
func TestIdleTimeoutApplied(t *testing.T) {
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	if srv.srv.IdleTimeout != DefaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", srv.srv.IdleTimeout, DefaultIdleTimeout)
	}
	custom, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{IdleTimeout: 7 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = custom.Close() }()
	if custom.srv.IdleTimeout != 7*time.Second {
		t.Fatalf("custom IdleTimeout = %v", custom.srv.IdleTimeout)
	}
}

func TestOptsTimeoutsAndPooledTransport(t *testing.T) {
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{
		ReadTimeout:    3 * time.Second,
		WriteTimeout:   4 * time.Second,
		MaxHeaderBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	if srv.srv.ReadTimeout != 3*time.Second || srv.srv.WriteTimeout != 4*time.Second || srv.srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("server opts mismatch: read=%v write=%v maxhdr=%d", srv.srv.ReadTimeout, srv.srv.WriteTimeout, srv.srv.MaxHeaderBytes)
	}

	tr := PooledTransport(16, nil)
	if tr.MaxIdleConnsPerHost != 16 || tr.MaxIdleConns != 100 {
		t.Fatalf("PooledTransport idle counts: perHost=%d total=%d", tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
	}
	trDefault := PooledTransport(0, nil)
	if trDefault.MaxIdleConnsPerHost != 0 {
		t.Fatalf("PooledTransport(0) perHost=%d, want 0", trDefault.MaxIdleConnsPerHost)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	trTLS := PooledTransport(8, tlsCfg)
	if trTLS.TLSClientConfig != tlsCfg || trTLS.MaxIdleConnsPerHost != 8 {
		t.Fatalf("PooledTransport with tlsCfg mismatch: perHost=%d tls=%v", trTLS.MaxIdleConnsPerHost, trTLS.TLSClientConfig)
	}

	// Timeout with empty msg must fall back to "request timed out".
	h := Timeout(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(50 * time.Millisecond):
		}
	}), 5*time.Millisecond, "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "request timed out" {
		t.Fatalf("Timeout default msg: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

// Close racing Serve must resolve the serve channel cleanly —
// net/http's "use of closed network connection" is teardown, not a
// serve failure, and the closed flag must make a LATER Serve call
// resolve nil instead of accepting on the dead listener. Run under
// -race: the flag lives under s.mu.
func TestCloseRacesServe(t *testing.T) {
	for i := 0; i < 20; i++ {
		srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{})
		if err != nil {
			t.Fatal(err)
		}
		done := srv.Serve()
		// Hammer teardown from two goroutines while Serve may still
		// be binding/accepting — every interleaving must end with a
		// nil serve result and a released port.
		var wg sync.WaitGroup
		for _, fn := range []func(){
			func() { _ = srv.Close() },
			func() { _ = srv.Shutdown(t.Context()) },
		} {
			wg.Add(1)
			go func(f func()) {
				defer wg.Done()
				f()
			}(fn)
		}
		wg.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iter %d: serve result = %v, want nil", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: serve channel never resolved", i)
		}
	}
}

// Shutdown must tolerate a nil receiver, a zero-value Server and a
// nil ctx — a defensive teardown path must never itself panic. A
// nil ctx on a real Server still gets the drain budget (it behaves
// like Background), not an immediate return.
func TestShutdownNilReceiverContextAndZeroServer(t *testing.T) {
	// A typed nil keeps staticcheck's SA1012 quiet while still
	// exercising the exact nil-ctx path a defensive caller hits.
	var nilCtx context.Context
	var nilSrv *Server
	if err := nilSrv.Shutdown(nilCtx); err != nil {
		t.Fatalf("nil receiver Shutdown = %v, want nil", err)
	}
	zero := &Server{}
	if err := zero.Shutdown(nilCtx); err != nil {
		t.Fatalf("zero-value Server Shutdown = %v, want nil", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	srv, err := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	}), Opts{ShutdownBudget: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	served := srv.Serve()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		cl := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+srv.Addr()+"/slow", nil)
		if err == nil {
			resp, _ := cl.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
		}
	}()
	<-started
	start := time.Now()
	err = srv.Shutdown(nilCtx) // nil ctx must not panic, and still budget
	elapsed := time.Since(start)
	close(release)
	<-clientDone
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("nil-ctx Shutdown err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("nil-ctx Shutdown took %v — drain budget not applied", elapsed)
	}
	if serveErr := <-served; serveErr != nil {
		t.Fatalf("serve after nil-ctx Shutdown = %v, want nil", serveErr)
	}
}

func TestListenLoopback(t *testing.T) {
	ln, err := ListenLoopback(0)
	if err != nil {
		t.Fatalf("ListenLoopback(0): %v", err)
	}
	defer func() { _ = ln.Close() }()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", ln.Addr().String(), err)
	}
	if host != "127.0.0.1" || port == "0" {
		t.Fatalf("ListenLoopback(0) addr = %s, want 127.0.0.1:<ephemeral>", ln.Addr().String())
	}
	// Negative port should fail.
	if bad, err := ListenLoopback(-1); err == nil {
		_ = bad.Close()
		t.Fatal("ListenLoopback(-1) unexpectedly succeeded")
	}
}

// Close, Addr, and Serve must all tolerate a nil receiver and a
// zero-value Server without panicking or hanging.
func TestCloseNilReceiverAndZeroServer(t *testing.T) {
	var nilSrv *Server
	if err := nilSrv.Close(); err != nil {
		t.Fatalf("nil receiver Close = %v, want nil", err)
	}
	if addr := nilSrv.Addr(); addr != "" {
		t.Fatalf("nil receiver Addr = %q, want empty", addr)
	}
	select {
	case err := <-nilSrv.Serve():
		if err != nil {
			t.Fatalf("nil receiver Serve = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("nil receiver Serve hung")
	}

	zero := &Server{}
	if err := zero.Close(); err != nil {
		t.Fatalf("zero-value Server Close = %v, want nil", err)
	}
	if err := zero.Close(); err != nil {
		t.Fatalf("repeated zero-value Server Close = %v, want nil", err)
	}
	if addr := zero.Addr(); addr != "" {
		t.Fatalf("zero-value Server Addr = %q, want empty", addr)
	}
	select {
	case err := <-zero.Serve():
		if err != nil {
			t.Fatalf("zero-value Server Serve = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("zero-value Server Serve hung")
	}

	// Hand-assembled Server with done channel but nil srv must also
	// resolve Serve cleanly rather than panicking on srv.Serve(ln).
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	halfBuilt := &Server{ln: ln, done: make(chan error, 1)}
	select {
	case err := <-halfBuilt.Serve():
		if err != nil {
			t.Fatalf("half-built Server Serve = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("half-built Server Serve hung")
	}
	if err := halfBuilt.Close(); err != nil {
		t.Fatalf("half-built Server Close = %v, want nil", err)
	}
}

// A bound-but-never-Served Server closed via Close must release the
// socket immediately, clear Addr, resolve a later Serve with nil, and
// allow repeated Close/Shutdown calls.
func TestCloseBeforeServeClosesListener(t *testing.T) {
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), Opts{})
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr()
	if addr == "" {
		t.Fatal("Addr empty before Serve")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close before Serve: %v", err)
	}
	if got := srv.Addr(); got != "" {
		t.Fatalf("Addr after Close = %q, want empty", got)
	}
	if conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(t.Context(), "tcp", addr); err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepting after Close")
	}
	select {
	case err := <-srv.Serve():
		if err != nil {
			t.Fatalf("Serve after pre-Serve Close = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve after pre-Serve Close hung")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown after Close = %v, want nil", err)
	}
}

func TestTimeoutNonPositiveDisabled(t *testing.T) {
	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	for _, dt := range []time.Duration{0, -time.Second} {
		called = false
		rec := httptest.NewRecorder()
		Timeout(inner, dt, "boom").ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
		if !called || rec.Code != http.StatusOK {
			t.Fatalf("Timeout(%v) called=%v code=%d, want called=true code=200", dt, called, rec.Code)
		}
	}
}

type customURLErrorAsWrapper struct {
	msg   string
	inner error
	ue    *url.Error
}

func (e *customURLErrorAsWrapper) Error() string { return e.msg }
func (e *customURLErrorAsWrapper) Unwrap() error { return e.inner }
func (e *customURLErrorAsWrapper) As(target any) bool {
	if p, ok := target.(**url.Error); ok && e.ue != nil {
		*p = e.ue
		return true
	}
	return false
}

func TestStripURLError(t *testing.T) {
	if StripURLError(nil) != nil {
		t.Fatal("StripURLError(nil) != nil")
	}
	plain := errors.New("plain error")
	if got := StripURLError(plain); !errors.Is(got, plain) {
		t.Fatalf("StripURLError(plain) = %v, want %v", got, plain)
	}
	inner := errors.New("dial tcp: connection refused")
	uerr := &url.Error{Op: "Post", URL: "https://user:pass@atc.internal/hook?webhook_token=secret", Err: inner}
	got := StripURLError(fmt.Errorf("wrapped: %w", uerr))
	if !errors.Is(got, inner) {
		t.Fatalf("StripURLError = %v, want %v", got, inner)
	}
	if !strings.HasPrefix(got.Error(), "wrapped: ") {
		t.Fatalf("StripURLError dropped outer wrapper context: %q", got.Error())
	}
	if got.Error() != "wrapped: dial tcp: connection refused" {
		t.Fatalf("StripURLError = %q, want %q", got.Error(), "wrapped: dial tcp: connection refused")
	}
	var leakedUE *url.Error
	if errors.As(got, &leakedUE) {
		t.Fatalf("StripURLError retained *url.Error in unwrap chain: %v", leakedUE)
	}
	if strings.Contains(got.Error(), "secret") || strings.Contains(got.Error(), "pass") || strings.Contains(got.Error(), "atc.internal") {
		t.Fatalf("StripURLError leaked credentials/URL: %v", got)
	}

	multiWrapped := fmt.Errorf("sync failed: %w", fmt.Errorf("call webhook: %w", uerr))
	gotMulti := StripURLError(multiWrapped)
	if !errors.Is(gotMulti, inner) {
		t.Fatalf("StripURLError(multiWrapped) lost inner: %v", gotMulti)
	}
	if errors.As(gotMulti, &leakedUE) {
		t.Fatalf("StripURLError(multiWrapped) retained *url.Error: %v", leakedUE)
	}
	if gotMulti.Error() != "sync failed: call webhook: dial tcp: connection refused" {
		t.Fatalf("StripURLError(multiWrapped) = %q", gotMulti.Error())
	}

	otherErr := errors.New("secondary failure")
	joined := errors.Join(otherErr, fmt.Errorf("fetch token: %w", uerr))
	gotJoined := StripURLError(joined)
	if !errors.Is(gotJoined, otherErr) || !errors.Is(gotJoined, inner) {
		t.Fatalf("StripURLError(joined) lost causes: %v", gotJoined)
	}
	if errors.As(gotJoined, &leakedUE) {
		t.Fatalf("StripURLError(joined) retained *url.Error: %v", leakedUE)
	}
	if strings.Contains(gotJoined.Error(), "secret") || !strings.Contains(gotJoined.Error(), "fetch token: ") || !strings.Contains(gotJoined.Error(), "secondary failure") {
		t.Fatalf("StripURLError(joined) unexpected string: %q", gotJoined.Error())
	}
	nilInner := &url.Error{Op: "Get", URL: "https://user:pass@atc.internal/?token=secret"}
	if gotNil := StripURLError(nilInner); gotNil == nil || strings.Contains(gotNil.Error(), "secret") {
		t.Fatalf("StripURLError(nil inner) = %v", gotNil)
	}

	nested := &url.Error{
		Op:  "Post",
		URL: "https://outer:secret1@atc.internal/hook",
		Err: fmt.Errorf("proxy connect: %w", &url.Error{
			Op:  "CONNECT",
			URL: "https://proxy:secret2@proxy.internal:8080/?token=secret3",
			Err: inner,
		}),
	}
	gotNested := StripURLError(nested)
	if !errors.Is(gotNested, inner) {
		t.Fatalf("StripURLError(nested) = %v, want %v", gotNested, inner)
	}
	for _, leak := range []string{"secret1", "secret2", "secret3", "proxy.internal", "atc.internal"} {
		if strings.Contains(gotNested.Error(), leak) {
			t.Fatalf("StripURLError(nested) leaked %q: %v", leak, gotNested)
		}
	}

	nestedNil := &url.Error{
		Op:  "Get",
		URL: "https://user:secret@atc.internal/",
		Err: &url.Error{Op: "Get", URL: "https://user:secret2@evil.internal/"},
	}
	if gotNestedNil := StripURLError(nestedNil); gotNestedNil == nil || strings.Contains(gotNestedNil.Error(), "secret") {
		t.Fatalf("StripURLError(nestedNil) = %v", gotNestedNil)
	}

	// HK-3: custom Unwrap() + As(*url.Error) wrapper must not leak URL credentials.
	customAs := &customURLErrorAsWrapper{
		msg:   `outer Get "https://user:supersecret@atc.internal/bot123": dial failed`,
		inner: inner,
		ue:    &url.Error{Op: "Get", URL: "https://user:supersecret@atc.internal/bot123", Err: inner},
	}
	gotCustomAs := StripURLError(customAs)
	if !errors.Is(gotCustomAs, inner) {
		t.Fatalf("StripURLError(customAs) lost inner: %v", gotCustomAs)
	}
	if errors.As(gotCustomAs, &leakedUE) {
		t.Fatalf("StripURLError(customAs) retained *url.Error: %v", leakedUE)
	}
	if strings.Contains(gotCustomAs.Error(), "supersecret") || strings.Contains(gotCustomAs.Error(), "atc.internal") {
		t.Fatalf("StripURLError(customAs) leaked credentials: %v", gotCustomAs)
	}

	// Wrapper formatting inner *url.Error without embedding inner.Error() verbatim must fail closed.
	customFmt := &customURLErrorAsWrapper{
		msg:   `reformatted failure for https://user:supersecret@atc.internal/`,
		inner: uerr,
	}
	gotCustomFmt := StripURLError(customFmt)
	if strings.Contains(gotCustomFmt.Error(), "supersecret") || strings.Contains(gotCustomFmt.Error(), "atc.internal") {
		t.Fatalf("StripURLError(customFmt) leaked credentials: %v", gotCustomFmt)
	}
}

func TestWebhookOpts(t *testing.T) {
	opts := WebhookOpts()
	if opts.ReadHeaderTimeout != 5*time.Second ||
		opts.ReadTimeout != 15*time.Second ||
		opts.WriteTimeout != 15*time.Second ||
		opts.IdleTimeout != 60*time.Second {
		t.Fatalf("WebhookOpts() = %+v, want 5s/15s/15s/60s", opts)
	}
	srv, err := New("127.0.0.1:0", http.NotFoundHandler(), opts)
	if err != nil {
		t.Fatalf("New(..., WebhookOpts()): %v", err)
	}
	defer func() { _ = srv.Close() }()
	if srv.srv.ReadHeaderTimeout != 5*time.Second ||
		srv.srv.ReadTimeout != 15*time.Second ||
		srv.srv.WriteTimeout != 15*time.Second ||
		srv.srv.IdleTimeout != 60*time.Second {
		t.Fatalf("server timeouts = (%v, %v, %v, %v)", srv.srv.ReadHeaderTimeout, srv.srv.ReadTimeout, srv.srv.WriteTimeout, srv.srv.IdleTimeout)
	}
}

func TestSameOriginRedirectPolicy(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	via := []*http.Request{httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://atc.internal/a?token=secret", nil)}

	cases := []struct {
		name    string
		base    *url.URL
		target  string
		viaLen  int
		wantErr bool
	}{
		{"exact match", mustURL("https://atc.internal/base"), "https://atc.internal/next", 1, false},
		{"https default port equivalence base->443", mustURL("https://atc.internal"), "https://ATC.INTERNAL:443/next", 1, false},
		{"https default port equivalence 443->omitted", mustURL("https://atc.internal:443"), "https://atc.internal/next", 1, false},
		{"http default port equivalence", mustURL("http://atc.internal:80"), "http://atc.internal/next", 1, false},
		{"ipv6 default port equivalence", mustURL("http://[::1]"), "http://[::1]:80/next", 1, false},
		{"non-default port mismatch", mustURL("https://atc.internal:8443"), "https://atc.internal/next", 1, true},
		{"scheme mismatch", mustURL("https://atc.internal"), "http://atc.internal:443/next", 1, true},
		{"cross host", mustURL("https://atc.internal"), "https://evil.example/next?token=secret", 1, true},
		{"nil base", nil, "https://atc.internal/next", 1, true},
		{"too many redirects", mustURL("https://atc.internal"), "https://atc.internal/next", 10, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := SameOriginRedirectPolicy(tc.base)
			chain := make([]*http.Request, tc.viaLen)
			for i := range chain {
				chain[i] = via[0]
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)
			err := policy(req, chain)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr=%v", err, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatalf("redirect error leaked query token: %v", err)
			}
		})
	}
}

func TestNewSameOriginClientAndDefaultProbeClient(t *testing.T) {
	if defaultProbeClient.Timeout != 0 {
		t.Fatalf("defaultProbeClient.Timeout = %v, want 0 (unclamped)", defaultProbeClient.Timeout)
	}

	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, srvURL+"/ok", http.StatusTemporaryRedirect)
		case "/ok":
			w.WriteHeader(http.StatusOK)
		case "/cross":
			http.Redirect(w, r, evil.URL+"/steal", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewSameOriginClient(base, 5*time.Second, 8)
	if client.Timeout != 5*time.Second {
		t.Fatalf("Timeout = %v, want 5s", client.Timeout)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.MaxIdleConnsPerHost != 8 {
		t.Fatalf("Transport = %T (MaxIdleConnsPerHost), want 8", client.Transport)
	}

	reqSame, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/same", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(reqSame)
	if err != nil {
		t.Fatalf("same-origin redirect failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin status = %d, want 200", resp.StatusCode)
	}

	reqCross, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/cross", strings.NewReader("secret-body"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(reqCross)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("cross-origin 307 redirect succeeded, want error")
	}
	if evilHits.Load() != 0 {
		t.Fatalf("cross-origin target received %d hits, want 0", evilHits.Load())
	}
}

func TestEnsureSameOriginClient(t *testing.T) {
	base, err := url.Parse("https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("nil_creates_pooled_same_origin_client", func(t *testing.T) {
		c := EnsureSameOriginClient(nil, base, 7*time.Second, 6)
		if c == nil {
			t.Fatal("EnsureSameOriginClient(nil) returned nil")
		}
		if c.Timeout != 7*time.Second {
			t.Fatalf("Timeout = %v, want 7s", c.Timeout)
		}
		tr, ok := c.Transport.(*http.Transport)
		if !ok || tr.MaxIdleConnsPerHost != 6 {
			t.Fatalf("Transport = %T (MaxIdleConnsPerHost), want 6", c.Transport)
		}
		if c.CheckRedirect == nil {
			t.Fatal("CheckRedirect is nil, want SameOriginRedirectPolicy")
		}
		crossReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://evil.example/steal", nil)
		if err := c.CheckRedirect(crossReq, nil); err == nil {
			t.Fatal("CheckRedirect allowed cross-origin redirect")
		}
	})

	t.Run("non_nil_without_CheckRedirect_clones_and_preserves_fields", func(t *testing.T) {
		tr := &http.Transport{MaxIdleConnsPerHost: 12}
		orig := &http.Client{Timeout: 3 * time.Second, Transport: tr}
		got := EnsureSameOriginClient(orig, base, 99*time.Second, 4)
		if got == orig {
			t.Fatal("expected shallow clone when CheckRedirect is nil")
		}
		if orig.CheckRedirect != nil {
			t.Fatal("original client CheckRedirect mutated")
		}
		if got.Timeout != 3*time.Second || got.Transport != tr {
			t.Fatalf("cloned client lost Timeout/Transport: timeout=%v transport=%p", got.Timeout, got.Transport)
		}
		crossReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://evil.example/steal", nil)
		if err := got.CheckRedirect(crossReq, nil); err == nil {
			t.Fatal("cloned CheckRedirect allowed cross-origin redirect")
		}
	})

	t.Run("non_nil_with_CheckRedirect_returned_unchanged", func(t *testing.T) {
		sentinelErr := errors.New("custom redirect")
		orig := &http.Client{
			Timeout:       4 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return sentinelErr },
		}
		got := EnsureSameOriginClient(orig, base, 99*time.Second, 4)
		if got != orig {
			t.Fatal("expected original client unchanged when CheckRedirect already set")
		}
		if err := got.CheckRedirect(nil, nil); !errors.Is(err, sentinelErr) {
			t.Fatalf("CheckRedirect err = %v, want sentinel", err)
		}
	})
}

func TestSameOrigin(t *testing.T) {
	mustParse := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return u
	}
	cases := []struct {
		a, b *url.URL
		want bool
	}{
		{mustParse("https://BMC.Example"), mustParse("https://bmc.example:443/redfish/v1"), true},
		{mustParse("http://host.local"), mustParse("HTTP://HOST.LOCAL:80/api"), true},
		{mustParse("https://host.local:8443"), mustParse("https://host.local:443"), false},
		{mustParse("http://host.local"), mustParse("https://host.local"), false},
		{nil, mustParse("https://host.local"), false},
		{mustParse("https://host.local"), nil, false},
	}
	for _, tc := range cases {
		if got := SameOrigin(tc.a, tc.b); got != tc.want {
			t.Errorf("SameOrigin(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
