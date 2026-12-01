// webhook-dispatcher — receives GitHub org webhook deliveries and
// fans out instant resource checks to a Concourse ATC, replacing
// per-resource polling latency with push-driven checks.
//
// Flow: POST /webhook -> verify X-Hub-Signature-256 (HMAC-SHA256 over
// the raw request body) -> resolve repository.full_name against the
// cached Concourse pipeline/resource index (~60s TTL) -> answer 202
// and POST each matching resource's check webhook on a detached,
// bounded fan-out (16 workers, 15s per target):
//
//	push              -> git resources
//	pull_request      -> github-pr resources
//	release (publish) -> git resources
//	create (tag)      -> git resources
//
// Other events are acknowledged with 202 so GitHub does not retry.
// A single resource failure never fails the delivery — GitHub
// redelivery would re-trigger every resource, not just the failed one.
//
// Listeners, deliberately split: the public one (:8080, LISTEN_ADDR)
// serves only what GitHub needs — POST /webhook, GET /healthz (the
// liveness probe, manifest-compatible), GET /readyz (readiness). The
// internal one (:9115, METRICS_ADDR) serves GET /metrics (from a
// dedicated Prometheus registry). A third loopback-only listener
// (127.0.0.1:9116, PPROF_ADDR, empty disables) serves net/http/pprof
// under /debug/pprof/ so profiling endpoints are never reachable
// off-node. All listeners are BOUND before the process waits on
// signals, so a port collision or typo'd address aborts boot instead
// of surfacing asynchronously.
//
// Shutdown contract: on SIGINT/SIGTERM the listeners drain for at
// most 10s, then the in-flight fan-out wait gets at most 15s
// (Handler.Wait logs abandoned fan-outs) — ~25s worst case, under the
// pod's 30s SIGKILL grace period.
//
// Env contract:
//
//	GITHUB_WEBHOOK_SECRET  (required) HMAC key configured on the org webhook
//	CI_WEBHOOK_TOKEN       (required) Concourse check webhook token
//	LOCAL_USERS            (required) Concourse basic auth "user:password"
//	CONCOURSE_URL          (default http://concourse-web:8080)
//	CONCOURSE_TEAM         (default main)
//	LISTEN_ADDR            (default :8080)
//	METRICS_ADDR           (default :9115)
//	PPROF_ADDR             (default 127.0.0.1:9116; loopback-only, empty disables)
//
// See docs/env.md for the full catalog.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/handler"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx/pprofx"
)

var version = "dev"

// parseLocalUsers splits Concourse basic auth "user:password" on the
// first colon so passwords may contain colons.
func parseLocalUsers(s string) (user, password string, ok bool) {
	user, password, ok = strings.Cut(s, ":")
	return user, password, ok && user != "" && password != ""
}

// parseLocalUsersEnv resolves LOCAL_USERS, which the Concourse web
// node accepts as a comma-separated "user:pass" list. The dispatcher
// needs exactly one credential pair — it takes the FIRST entry that
// parses and warns about the rest (extra users would silently never
// authenticate, which is almost certainly a config mistake).
func parseLocalUsersEnv(s string) (user, password string, ok bool) {
	var parts []string
	for _, entry := range splitLocalUsers(strings.TrimSpace(s)) {
		// Trim each entry and drop empties — "u:p, ,v:q" or a
		// trailing comma must not produce a phantom second user.
		if entry = strings.TrimSpace(entry); entry != "" {
			parts = append(parts, entry)
		}
	}
	if len(parts) == 1 {
		return parseLocalUsers(parts[0])
	}
	for i, entry := range parts {
		if u, p, good := parseLocalUsers(entry); good {
			logger().Warn("LOCAL_USERS lists multiple users — only the first valid entry is used",
				"users_total", len(parts),
				"entry_index", i)
			return u, p, true
		}
	}
	return "", "", false
}

// splitLocalUsers cuts LOCAL_USERS on commas — but ONLY at commas
// that actually separate entries. A comma is a separator when the
// segment after it carries the "user:pass" shape (contains ':'), so
// a password containing a comma ("user:pa,ss") is not silently
// truncated to "pa".
func splitLocalUsers(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != ',' || !usersSeparatorAhead(s, i) {
			continue
		}
		parts = append(parts, s[start:i])
		start = i + 1
	}
	return append(parts, s[start:])
}

// usersSeparatorAhead reports whether the comma at s[i] separates
// entries: either the next non-empty comma-delimited segment carries
// the "user:pass" marker ':', or only empty/whitespace segments
// remain (trailing comma).
func usersSeparatorAhead(s string, i int) bool {
	rest := s[i+1:]
	for {
		seg, after, hasComma := strings.Cut(rest, ",")
		if strings.TrimSpace(seg) != "" {
			return strings.Contains(seg, ":")
		}
		if !hasComma {
			return true
		}
		rest = after
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			os.Exit(1)
		}
	}
}

func run(ctx context.Context, args []string) error {
	var showVersion bool
	fs := flag.NewFlagSet("webhook-dispatcher", flag.ContinueOnError)
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if showVersion {
		fmt.Printf("webhook-dispatcher %s\n", version)
		return nil
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	// Required env — fail fast instead of booting into guaranteed
	// 401s (missing webhook secret/token) or 502s (missing ATC creds).
	var missing []string
	for _, key := range []string{
		"GITHUB_WEBHOOK_SECRET", "CI_WEBHOOK_TOKEN", "LOCAL_USERS",
	} {
		if os.Getenv(key) == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		logger().Error("missing required environment variables", "vars", missing)
		return fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	// LOCAL_USERS carries Concourse basic auth as "user:password" —
	// the Concourse web node also accepts a comma-separated user list;
	// the first valid entry wins (see parseLocalUsersEnv).
	user, password, ok := parseLocalUsersEnv(os.Getenv("LOCAL_USERS"))
	if !ok {
		logger().Error("LOCAL_USERS must be in 'user:password' form")
		return errors.New("LOCAL_USERS must be in 'user:password' form")
	}

	// Connection pool tuned for the fan-out shape: 16 check-webhook
	// workers + 8 index workers all share this client, so idle conns
	// must cover the burst or every POST re-dials the ATC.
	// httpx.PooledTransport clones http.DefaultTransport (dialer,
	// HTTP/2, 90s IdleConnTimeout) with the per-host idle pool
	// raised; the global caps are set on top.
	transport := httpx.PooledTransport(32, nil)
	transport.MaxIdleConns = 64
	transport.MaxConnsPerHost = 32

	concourseURL, err := validateConcourseURL(envx.String("CONCOURSE_URL", "http://concourse-web:8080"))
	if err != nil {
		logger().Error("invalid CONCOURSE_URL", "error", err)
		return err
	}
	client := &concourse.Client{
		BaseURL:      concourseURL,
		Team:         envx.String("CONCOURSE_TEAM", "main"),
		User:         user,
		Password:     password,
		WebhookToken: os.Getenv("CI_WEBHOOK_TOKEN"),
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			// The check-webhook URL carries ?webhook_token= — a
			// 30x to another host would replay the credential
			// there. Follow same-origin redirects only.
			CheckRedirect: concourse.SameOriginRedirectPolicy(concourseURL),
			Transport:     transport,
		},
		IndexTTL: time.Minute,
	}

	wh := handler.New(os.Getenv("GITHUB_WEBHOOK_SECRET"), client)

	// All Prometheus metrics register on this dedicated registry,
	// served by the internal listener only — the public listener faces
	// GitHub and must not expose index/fan-out internals.
	reg := prometheus.NewRegistry()
	handler.RegisterMetrics(reg)
	concourse.RegisterMetrics(reg)

	// Internal listener: metrics scrape only. Trusted-network
	// surface — keep everything operational off LISTEN_ADDR.
	internalMux := http.NewServeMux()
	internalMux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	publicMux := http.NewServeMux()
	publicMux.Handle("POST /webhook", wh)
	publicMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// Readiness mirrors liveness for the split-listener contract: both
	// listeners are bound (and serving) before this flag is set, so a
	// request here implies the process is serving — the flag still
	// gates it honestly across the bind→serve window.
	var ready atomic.Bool
	publicMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	listenAddr := envx.String("LISTEN_ADDR", ":8080")
	metricsAddr := envx.String("METRICS_ADDR", ":9115")
	pprofAddr := envx.String("PPROF_ADDR", "127.0.0.1:9116")
	if pprofAddr != "" {
		if err := httpx.ValidateLoopbackAddr(pprofAddr); err != nil {
			logger().Error("invalid PPROF_ADDR", "addr", pprofAddr, "error", err)
			return fmt.Errorf("invalid PPROF_ADDR %q: %w", pprofAddr, err)
		}
	}

	// Bind BEFORE entering the wait-on-signal loop: a port collision
	// or typo'd address must abort boot (log + exit), not surface
	// asynchronously from a goroutine after readiness. httpx.New does
	// the bind synchronously for ALL listeners.
	//
	// Public-server timeouts (the hostile-peer posture):
	//   - ReadTimeout covers the whole request incl. the body (bounded
	//     by MaxBytesReader at 8 MiB) — without it a slow-drip client
	//     outlives ReadHeaderTimeout and holds the conn forever.
	//   - WriteTimeout must cover the handler's 7s request-path
	//     index-wait budget (and 30s detached fetch; fan-out itself is
	//     async — the response is a fast 202).
	//   - GitHub sends a handful of modest headers; the tight cap keeps
	//     a hostile peer from parking large header buffers per conn.
	publicSrv, err := httpx.New(listenAddr, publicMux, httpx.Opts{
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    httpx.DefaultMaxHeaderBytes,
	})
	if err != nil {
		logger().Error("binding public listener", "addr", listenAddr, "error", err)
		return fmt.Errorf("binding public listener %q: %w", listenAddr, err)
	}
	// Internal listener (metrics): trusted cluster network surface, so
	// still bound header read time and size (a stalled scrape conn
	// must not park a goroutine forever).
	internalSrv, err := httpx.New(metricsAddr, internalMux, httpx.Opts{
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		MaxHeaderBytes:    8 << 10,
	})
	if err != nil {
		logger().Error("binding metrics listener", "addr", metricsAddr, "error", err)
		_ = publicSrv.Close()
		return fmt.Errorf("binding metrics listener %q: %w", metricsAddr, err)
	}

	// Dedicated loopback-only pprof listener (PPROF_ADDR, empty disables):
	// handlers come from hostkit's pprofx (the only package allowed to
	// import net/http/pprof). WriteTimeout stays 0 because
	// /debug/pprof/profile streams until the client disconnects.
	var pprofSrv *httpx.Server
	var pprofBound string
	if pprofAddr != "" {
		pprofSrv, err = httpx.New(pprofAddr, pprofx.NewMux(), httpx.Opts{
			ReadHeaderTimeout: 5 * time.Second,
			MaxHeaderBytes:    8 << 10,
		})
		if err != nil {
			logger().Error("binding pprof listener", "addr", pprofAddr, "error", err)
			_ = internalSrv.Close()
			_ = publicSrv.Close()
			return fmt.Errorf("binding pprof listener %q: %w", pprofAddr, err)
		}
		pprofBound = pprofSrv.Addr()
	}

	logger().Info("starting webhook-dispatcher",
		"version", version, "addr", publicSrv.Addr(),
		"routes", "POST /webhook, GET /healthz, GET /readyz",
		"metrics_addr", internalSrv.Addr(),
		"internal_routes", "GET /metrics",
		"pprof_addr", pprofBound,
		"concourse_url", client.SafeBaseURL(), "concourse_team", client.Team)

	if pprofSrv == nil {
		return serveAndShutdownWithPprof(ctx, publicSrv, internalSrv, nil, wh, &ready, client)
	}
	return serveAndShutdownWithPprof(ctx, publicSrv, internalSrv, pprofSrv, wh, &ready, client)
}

type listenerServer interface {
	Serve() <-chan error
	Shutdown(context.Context) error
	Close() error
}

// serveAndShutdown starts both listeners and blocks until either a
// serve loop fails or ctx is cancelled, then flips readiness off,
// drains surviving listeners gracefully, waits for in-flight fan-outs,
// and closes idle client connections.
func serveAndShutdown(ctx context.Context, publicSrv, internalSrv listenerServer,
	wh *handler.Handler, ready *atomic.Bool, client *concourse.Client) error {
	return serveAndShutdownWithPprof(ctx, publicSrv, internalSrv, nil, wh, ready, client)
}

func serveAndShutdownWithPprof(ctx context.Context, publicSrv, internalSrv, pprofSrv listenerServer,
	wh *handler.Handler, ready *atomic.Bool, client *concourse.Client) error {
	// A serve-loop failure (accept error) is fatal: log and exit
	// non-zero. The httpx channels fold ErrServerClosed away (nil
	// result, channel then closed); a result can only arrive here on a
	// REAL failure — Shutdown has not run yet.
	publicErr := publicSrv.Serve()
	internalErr := internalSrv.Serve() // <-chan error; ErrServerClosed folded
	var pprofErr <-chan error
	if pprofSrv != nil {
		pprofErr = pprofSrv.Serve()
	}
	ready.Store(true)

	var exitErr error
	drainPublic := true
	drainInternal := true
	drainPprof := pprofSrv != nil
	select {
	case err := <-publicErr:
		logger().Error("public server exited", "error", err)
		drainPublic = false
		exitErr = fmt.Errorf("public server exited: %w", err)
	case err := <-internalErr:
		logger().Error("metrics server exited", "error", err)
		drainInternal = false
		exitErr = fmt.Errorf("metrics server exited: %w", err)
	case err := <-pprofErr:
		logger().Error("pprof server exited", "error", err)
		drainPprof = false
		exitErr = fmt.Errorf("pprof server exited: %w", err)
	case <-ctx.Done():
		logger().Info("shutdown signal received — draining connections")
	}

	// Shutdown: flip readiness OFF and start admission drain FIRST —
	// the pod leaves the load-balancer's targets and any keep-alive
	// request arriving during listener shutdown gets 503 instead of
	// spawning a fresh 7s index wait / 30s fan-out. Then drain surviving
	// listeners in PARALLEL (10s public, 5s internal/pprof), then wait
	// for in-flight fan-outs (Handler.WaitBudget, 15s). Total ~25s worst
	// case — under the pod's 30s SIGKILL grace period.
	ready.Store(false)
	wh.StartDrain()
	var wg sync.WaitGroup
	wg.Go(func() {
		shutdownListener(publicSrv, 10*time.Second, drainPublic,
			"graceful shutdown failed — closing public listener")
	})
	wg.Go(func() {
		shutdownListener(internalSrv, 5*time.Second, drainInternal,
			"metrics server shutdown failed")
	})
	if pprofSrv != nil {
		wg.Go(func() {
			shutdownListener(pprofSrv, 5*time.Second, drainPprof,
				"pprof server shutdown failed")
		})
	}
	wg.Wait()
	// srv.Shutdown only drains listeners and request handlers — the
	// detached fan-out goroutines outlive the requests that spawned
	// them. Wait (budgeted) for the last check POST to land before
	// exiting; Wait logs any fan-outs abandoned at budget expiry.
	logger().Info("connections drained — waiting for in-flight fan-outs")
	waitCtx, waitCancel := context.WithTimeout(context.Background(), handler.WaitBudget)
	wh.Wait(waitCtx)
	waitCancel()
	// Fan-outs are done (or abandoned) — drop the keep-alive
	// connections the ATC client pooled during dispatch so the process
	// exits without lingering sockets.
	if client != nil && client.HTTP != nil {
		client.HTTP.CloseIdleConnections()
	}
	return exitErr
}

func shutdownListener(srv listenerServer, budget time.Duration, drain bool, warnMsg string) {
	if !drain {
		_ = srv.Close()
		return
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger().Warn(warnMsg, "error", err)
		_ = srv.Close()
	}
}

// validateConcourseURL verifies CONCOURSE_URL at boot: must be an
// http/https URL with a non-empty hostname, valid port (if specified),
// and no query or fragment (endpoints append paths directly to BaseURL).
// Trailing slashes are trimmed. Embedded userinfo is tolerated for
// legacy/redaction configs (SafeBaseURL strips it from logs and from
// CheckWebhook requests).
func validateConcourseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("CONCOURSE_URL invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("CONCOURSE_URL must use http or https scheme, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", errors.New("CONCOURSE_URL must include a host")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", fmt.Errorf("CONCOURSE_URL has invalid port %q", p)
		}
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("CONCOURSE_URL must not include query parameters or a fragment")
	}
	return strings.TrimRight(trimmed, "/"), nil
}
