// Package httpx is the minimal bind-then-serve lifecycle for the
// probe/metrics endpoints the apps expose (healthz, /metrics). It is
// stdlib-only by contract (depguard: hostkit-is-leaf): the handler —
// including any promhttp mux — is injected by the caller, this package
// only owns listener/server wiring.
//
// The reason it exists: the naive http.ListenAndServe-in-a-goroutine
// pattern binds lazily, so a port collision or typo'd address surfaces
// asynchronously and whatever probes the endpoint races the bind.
// Here the listener is bound synchronously in New — the address (and
// any bind error) is known before a goroutine exists — and serving
// starts explicitly.
package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultReadHeaderTimeout guards the probe endpoints against
	// slowloris-style connection exhaustion; a metrics scrape and a
	// health probe both send headers immediately, so 10s is generous.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultIdleTimeout is the keep-alive window between requests on
	// a connection. It MUST be set explicitly: net/http derives an
	// unset IdleTimeout from ReadTimeout, and an unset ReadTimeout
	// from ReadHeaderTimeout — leaving it zero would sever every
	// keep-alive connection (Prometheus scrapes, webhook deliveries)
	// every 10 seconds.
	DefaultIdleTimeout = 60 * time.Second
	// DefaultShutdownBudget is the drain window Shutdown applies when
	// the caller's ctx carries no deadline.
	DefaultShutdownBudget = 5 * time.Second
	// DefaultMaxHeaderBytes caps request header size when Opts leaves
	// MaxHeaderBytes zero — 64 KiB. Probe/metrics/webhook peers send
	// a handful of modest headers; the tight cap keeps a hostile or
	// buggy peer from parking large header buffers per connection.
	DefaultMaxHeaderBytes = 64 << 10
)

// Opts tunes New; zero fields fall back to the package defaults.
type Opts struct {
	// ReadHeaderTimeout caps the time from connection accept to full
	// request headers (zero → DefaultReadHeaderTimeout).
	ReadHeaderTimeout time.Duration
	// ReadTimeout caps the whole request read — headers AND body
	// (zero → net/http default: unbounded, preserving the metrics/
	// stream behavior older callers relied on).
	ReadTimeout time.Duration
	// WriteTimeout caps the whole response write (zero → unbounded).
	WriteTimeout time.Duration
	// IdleTimeout caps keep-alive connections between requests
	// (zero → DefaultIdleTimeout). See DefaultIdleTimeout for why an
	// explicit value is required.
	IdleTimeout time.Duration
	// ShutdownBudget is the drain window Shutdown applies when the
	// caller's ctx carries no deadline (zero → DefaultShutdownBudget).
	ShutdownBudget time.Duration
	// MaxHeaderBytes caps request header size (zero →
	// DefaultMaxHeaderBytes).
	MaxHeaderBytes int
	// BaseContext optionally provides the base context for incoming
	// requests on this server (passed through to http.Server.BaseContext).
	BaseContext func(net.Listener) context.Context
}

// WebhookOpts returns an Opts preset for webhook HTTP listeners exposed to
// cluster or external callers, setting explicit header, read, write, and
// keep-alive idle timeouts to mitigate slow-drip request/response DoS.
func WebhookOpts() Opts {
	return Opts{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       DefaultIdleTimeout,
	}
}

// Server is a bound, not-yet-serving HTTP server.
type Server struct {
	// mu guards ln and closed: Close/Shutdown nil the listener out
	// and latch closed so a second teardown is a no-op, Serve-after-
	// teardown reports a clean close instead of accepting on a dead
	// listener, and a Serve accept-loop error caused BY the teardown
	// (net.ErrClosed on the listener we closed) folds to nil.
	mu        sync.Mutex
	ln        net.Listener
	closed    bool
	srv       *http.Server
	budget    time.Duration
	done      chan error
	serveOnce sync.Once
}

// New binds addr synchronously — the bind-then-serve ordering that
// lets callers learn the port (Addr works for ":0") and fail fast on a
// collision before anything listens. handler is injected by the caller
// (promhttp mux, plain http.ServeMux, …).
func New(addr string, handler http.Handler, opts Opts) (*Server, error) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	if opts.ReadHeaderTimeout <= 0 {
		opts.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = DefaultIdleTimeout
	}
	if opts.ShutdownBudget <= 0 {
		opts.ShutdownBudget = DefaultShutdownBudget
	}
	if opts.MaxHeaderBytes <= 0 {
		opts.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	return &Server{
		ln: ln,
		srv: &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: opts.ReadHeaderTimeout,
			ReadTimeout:       opts.ReadTimeout,
			WriteTimeout:      opts.WriteTimeout,
			IdleTimeout:       opts.IdleTimeout,
			MaxHeaderBytes:    opts.MaxHeaderBytes,
			BaseContext:       opts.BaseContext,
		},
		budget: opts.ShutdownBudget,
		done:   make(chan error, 1),
	}, nil
}

// ListenLoopback binds a TCP listener on 127.0.0.1:port — the
// loopback-only posture debug/diagnostic endpoints (pprof) carry,
// so they can never be reached off-node even if the configured bind
// address is widened by mistake. Port 0 resolves to an ephemeral
// port; the real address is available via ln.Addr().
func ListenLoopback(port int) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// ValidateLoopbackAddr checks that addr is a host:port whose host is
// explicitly loopback ("localhost", 127.0.0.0/8, or ::1) and whose
// port is a valid TCP port (0..65535). Wildcards (":9116",
// "0.0.0.0:9116", "[::]:9116"), IPv6 zone IDs, bracketed non-IPv6
// hosts, invalid ports, and non-loopback IPs or hostnames are rejected
// so debug endpoints like /debug/pprof cannot be accidentally exposed
// off-node.
func ValidateLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid loopback bind address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("loopback bind address %q must specify a port", addr)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("loopback bind address %q has invalid port %q: %w", addr, port, err)
	}
	if host == "" {
		return fmt.Errorf("loopback bind address %q must specify an explicit loopback host (wildcards rejected)", addr)
	}
	bracketed := strings.HasPrefix(addr, "[")
	if strings.EqualFold(host, "localhost") {
		if bracketed {
			return fmt.Errorf("loopback bind address %q must not bracket hostname %q", addr, host)
		}
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || (bracketed && !ip.Is6()) || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("bind address %q is not loopback (only localhost, 127.0.0.0/8, or ::1 allowed)", addr)
	}
	return nil
}

// Addr returns the bound listener's address — usable before Serve, so
// the endpoint URL can be published first. A nil receiver returns "".
func (s *Server) Addr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// closedDone is a pre-closed error channel returned by Serve on nil or
// zero-value Servers so receives resolve immediately with nil.
var closedDone = func() chan error {
	ch := make(chan error)
	close(ch)
	return ch
}()

// Serve starts accepting connections in the background. The returned
// channel yields nil after a graceful Shutdown (http.ErrServerClosed
// is folded away — shutting down is not a serve failure) or the
// accept-loop error otherwise; it is CLOSED after the result so
// repeated receives keep answering nil. Serve is idempotent — a
// second call returns the same channel without spawning a second
// accept loop (serveOnce) — and a call after Close/Shutdown resolves
// nil on the closed listener. A nil receiver or zero-value Server
// returns an already-closed channel.
func (s *Server) Serve() <-chan error {
	if s == nil || s.done == nil {
		return closedDone
	}
	s.serveOnce.Do(func() {
		s.mu.Lock()
		ln := s.ln
		srv := s.srv
		s.mu.Unlock()
		go func() {
			var err error
			switch {
			case ln == nil || srv == nil || s.isClosed():
				// Torn down before the accept loop started — a clean
				// close, not a serve failure.
				err = http.ErrServerClosed
			default:
				err = srv.Serve(ln)
			}
			if errors.Is(err, http.ErrServerClosed) ||
				(errors.Is(err, net.ErrClosed) && s.isClosed()) {
				// ErrServerClosed is the graceful path; net.ErrClosed
				// is the listener WE closed mid-accept (Shutdown/Close
				// race) — equally not a serve failure, but ONLY when the
				// closed flag proves the teardown caused it.
				err = nil
			}
			s.done <- err
			close(s.done)
		}()
	})
	return s.done
}

// isClosed reports whether Shutdown/Close has latched the server
// torn down — read under mu like every other lifecycle field.
func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Shutdown gracefully drains in-flight requests and closes the
// listener. A ctx without a deadline gets the server's shutdown
// budget; the returned error is that context's error when the budget
// expires with handlers still running (the caller decides whether to
// escalate to Close).
//
// The listener is closed HERE, not only via srv.Shutdown: a Server
// that was bound but never Served was never handed to the
// http.Server, so Shutdown cannot see it — without the explicit
// close the socket would leak. A nil receiver, a zero-value Server
// (no listener, no http.Server) and a nil ctx are all clean no-ops
// rather than panics; a nil ctx still gets the drain budget.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	// A nil ctx is a caller bug, not a reason to panic: context
	// constructors dereference it. Treat it like Background and let
	// the drain budget below bound the wait.
	if ctx == nil {
		ctx = context.Background()
	}
	// New normalizes a non-positive ShutdownBudget, but a zero-value
	// Server (or one assembled without New) can still reach here with
	// no budget. Fall back to the same default so the drain is always
	// bounded rather than waiting forever.
	budget := s.budget
	if budget <= 0 {
		budget = DefaultShutdownBudget
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	s.mu.Lock()
	s.closed = true
	srv := s.srv
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	if ln != nil {
		// A bound-but-never-Served listener is unknown to srv —
		// close it here so the socket never leaks (same contract
		// as before, now guarded for a zero-value Server). srv.Shutdown
		// already closed any listener it was Serving, so net.ErrClosed
		// here is the expected already-closed state; any other error
		// is real (the listener srv never saw) and must reach the caller.
		if closeErr := ln.Close(); err == nil && !errors.Is(closeErr, net.ErrClosed) {
			err = closeErr
		}
	}
	return err
}

// Close tears the server down immediately: in-flight requests are
// cut rather than drained, and the bound socket is released even on
// a Server that was never Served. It is the counterpart of Shutdown
// for callers that must not block — and safe to call repeatedly,
// before Serve, on a nil receiver, or on a zero-value Server.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	s.ln = nil
	s.closed = true
	s.mu.Unlock()
	var first error
	// srv.Close FIRST: it closes the listener internally and waits
	// for in-flight handlers; closing ln first made srv.Close's own
	// accept loop surface spurious net.ErrClosed errors.
	if srv != nil {
		if err := srv.Close(); err != nil {
			first = err
		}
	}
	if ln != nil {
		// srv.Close already closed a listener it was Serving — the
		// second close reports net.ErrClosed, the expected
		// already-closed state, not a failure. Only a never-Served
		// listener (unknown to srv) can return a real error here.
		if err := ln.Close(); first == nil && !errors.Is(err, net.ErrClosed) {
			first = err
		}
	}
	return first
}

// Timeout wraps a single route's handler with http.TimeoutHandler —
// the per-route budget for slow collectors so one hung probe route
// cannot hold the server's worker slots forever. On expiry the client
// gets 503 with msg as the body ("" → a generic message).
// When dt <= 0, h is returned unchanged (no timeout).
func Timeout(h http.Handler, dt time.Duration, msg string) http.Handler {
	if dt <= 0 {
		return h
	}
	if msg == "" {
		msg = "request timed out"
	}
	return http.TimeoutHandler(h, dt, msg)
}

// StripURLError removes *url.Error values from err's string and unwrap chain —
// *url.Error embeds the full request URL, which can leak basic-auth userinfo
// or credential-bearing query parameters into error logs — while preserving
// outer error wrapper context (such as fmt.Errorf("context: %w", urlErr)) and
// inner non-URL causes. Multi-layer wrapped and joined *url.Error values are
// stripped recursively. Errors containing no *url.Error pass through unchanged.
func StripURLError(err error) error {
	if err == nil {
		return nil
	}
	var probe *url.Error
	if !errors.As(err, &probe) {
		return err
	}
	return stripURLError(err, 0)
}

type strippedURLError struct {
	msg string
	err error
}

func (e *strippedURLError) Error() string { return e.msg }
func (e *strippedURLError) Unwrap() error { return e.err }

type joinedStrippedURLError struct {
	msg  string
	errs []error
}

func (e *joinedStrippedURLError) Error() string   { return e.msg }
func (e *joinedStrippedURLError) Unwrap() []error { return e.errs }

func stripURLError(err error, depth int) error {
	const maxStripDepth = 32
	if err == nil {
		return nil
	}
	if depth >= maxStripDepth {
		var ue *url.Error
		if errors.As(err, &ue) {
			return errors.New("http request failed")
		}
		return err
	}
	if ue, ok := err.(*url.Error); ok { //nolint:errorlint // Check this node directly so outer wrappers preserve context.
		if ue.Err == nil {
			return errors.New("http request failed")
		}
		return stripURLError(ue.Err, depth+1)
	}
	if u, ok := err.(interface{ Unwrap() error }); ok {
		inner := u.Unwrap()
		if inner != nil {
			var check *url.Error
			if !errors.As(err, &check) {
				return err
			}
			if errors.As(inner, &check) {
				stripped := stripURLError(inner, depth+1)
				if !errors.As(stripped, &check) {
					msg := err.Error()
					innerMsg := inner.Error()
					if innerMsg != stripped.Error() && (innerMsg == "" || !strings.Contains(msg, innerMsg)) {
						return stripped
					}
					if innerMsg != "" {
						msg = strings.ReplaceAll(msg, innerMsg, stripped.Error())
					}
					return &strippedURLError{msg: msg, err: stripped}
				}
			}
			// Fall through when err itself matched *url.Error via custom As()
			// or when stripped still matched *url.Error.
		}
	}
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		children := u.Unwrap()
		msg := err.Error()
		stripped := make([]error, 0, len(children))
		for _, c := range children {
			if c == nil {
				continue
			}
			sc := stripURLError(c, depth+1)
			stripped = append(stripped, sc)
			if cm := c.Error(); cm != "" {
				msg = strings.ReplaceAll(msg, cm, sc.Error())
			}
		}
		return &joinedStrippedURLError{msg: msg, errs: stripped}
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Err == nil {
			return errors.New("http request failed")
		}
		return stripURLError(ue.Err, depth+1)
	}
	return err
}

func canonicalOrigin(u *url.URL) (scheme, hostPort string, ok bool) {
	if u == nil {
		return "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme == "" || u.Host == "" {
		return "", "", false
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme, net.JoinHostPort(hostname, port), true
}

// SameOrigin reports whether a and b share the same canonical origin
// (case-insensitive scheme and host, treating default ports :80 for http
// and :443 for https as equivalent to an omitted port).
func SameOrigin(a, b *url.URL) bool {
	aScheme, aHostPort, aOK := canonicalOrigin(a)
	bScheme, bHostPort, bOK := canonicalOrigin(b)
	return aOK && bOK && aScheme == bScheme && aHostPort == bHostPort
}

// SameOriginRedirectPolicy builds an http.Client CheckRedirect hook that
// permits redirects only back to the same origin (scheme + host + port) as
// base, treating default ports (:80 for http, :443 for https) as equivalent
// to an omitted port and comparing hosts case-insensitively. Caps chains at
// 10 redirects. Error messages never embed the full URL (preventing query
// token or userinfo leaks).
func SameOriginRedirectPolicy(base *url.URL) func(*http.Request, []*http.Request) error {
	baseScheme, baseHostPort, baseOK := canonicalOrigin(base)
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if !baseOK || req == nil || req.URL == nil {
			return errors.New("refusing redirect: invalid origin")
		}
		reqScheme, reqHostPort, reqOK := canonicalOrigin(req.URL)
		if !reqOK || reqScheme != baseScheme || reqHostPort != baseHostPort {
			fromHost := ""
			if len(via) > 0 && via[len(via)-1] != nil && via[len(via)-1].URL != nil {
				fromHost = via[len(via)-1].URL.Host
			}
			return fmt.Errorf("refusing cross-origin redirect from %s to %s", fromHost, req.URL.Host)
		}
		return nil
	}
}

// NewSameOriginClient returns an *http.Client configured with a pooled
// transport (maxIdlePerHost connections per host), the given timeout, and
// SameOriginRedirectPolicy(base) so credentials or tokens are never
// replayed across origins on HTTP redirects.
func NewSameOriginClient(base *url.URL, timeout time.Duration, maxIdlePerHost int) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     PooledTransport(maxIdlePerHost, nil),
		CheckRedirect: SameOriginRedirectPolicy(base),
	}
}

// EnsureSameOriginClient returns an *http.Client enforcing
// SameOriginRedirectPolicy(base). When hc is nil it constructs one via
// NewSameOriginClient(base, timeout, maxIdlePerHost). When hc is non-nil
// and has a nil CheckRedirect it returns a shallow copy of hc with
// CheckRedirect set to SameOriginRedirectPolicy(base), leaving hc's
// Transport and Timeout untouched; otherwise hc is returned unchanged.
func EnsureSameOriginClient(hc *http.Client, base *url.URL, timeout time.Duration, maxIdlePerHost int) *http.Client {
	if hc == nil {
		return NewSameOriginClient(base, timeout, maxIdlePerHost)
	}
	if hc.CheckRedirect == nil {
		cloned := *hc
		cloned.CheckRedirect = SameOriginRedirectPolicy(base)
		return &cloned
	}
	return hc
}

// PooledTransport returns an *http.Transport cloned from
// http.DefaultTransport (keeping its dialer, HTTP/2 and 90s
// IdleConnTimeout defaults) with the per-host idle pool raised to
// maxIdlePerHost — http.DefaultTransport's MaxIdleConnsPerHost of 2
// makes every parallel probe sweep churn connections, and callers
// sharing one transport also share its TLS session cache.
// tlsCfg, when non-nil, replaces the clone's TLSClientConfig.
// maxIdlePerHost <= 0 keeps the stdlib default.
func PooledTransport(maxIdlePerHost int, tlsCfg *tls.Config) *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		// Defensive: DefaultTransport is *http.Transport by stdlib
		// contract; if that ever changes, start from a zero transport
		// rather than panic.
		base = &http.Transport{}
	}
	c := base.Clone()
	if maxIdlePerHost > 0 {
		c.MaxIdleConnsPerHost = maxIdlePerHost
	}
	if tlsCfg != nil {
		c.TLSClientConfig = tlsCfg
	}
	return c
}
