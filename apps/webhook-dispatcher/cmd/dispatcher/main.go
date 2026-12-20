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
// liveness probe, manifest-compatible), GET /readyz` (readiness). The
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
// See config.go and docs/env.md for the env contract.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/handler"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

var version = "dev"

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

	cfg, err := loadConfig()
	if err != nil {
		return err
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

	client, err := concourse.NewClient(concourse.Config{
		BaseURL:      cfg.ConcourseURL,
		Teams:        cfg.ConcourseTeams,
		User:         cfg.ConcourseUser,
		Password:     cfg.ConcoursePassword,
		WebhookToken: cfg.WebhookToken,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			// The check-webhook URL carries ?webhook_token= — a
			// 30x to another host would replay the credential
			// there. Follow same-origin redirects only.
			CheckRedirect: concourse.SameOriginRedirectPolicy(cfg.ConcourseURL),
			Transport:     transport,
		},
		IndexTTL: time.Minute,
	})
	if err != nil {
		logger().Error("initializing concourse client", "error", err)
		return err
	}

	wh := handler.NewWithOptions(cfg.WebhookSecret, client, handler.Options{
		TrustedProxyCIDRs: cfg.TrustedProxyCIDRs,
		MaxPreAuthPerIP:   cfg.MaxPreAuthPerIP,
		Deduper:           handler.NewDeliveryDeduper(cfg.DedupTTL),
	})

	// All Prometheus metrics register on this dedicated registry,
	// served by the internal listener only — the public listener faces
	// GitHub and must not expose index/fan-out internals.
	reg := prometheus.NewRegistry()
	handler.RegisterMetrics(reg)
	concourse.RegisterMetrics(reg)

	var ready atomic.Bool
	publicSrv, internalSrv, pprofSrv, pprofBound, err := bindServers(cfg, wh, reg, &ready)
	if err != nil {
		return err
	}

	logger().Info("starting webhook-dispatcher",
		"version", version, "addr", publicSrv.Addr(),
		"routes", "POST /webhook, GET /healthz, GET /readyz",
		"metrics_addr", internalSrv.Addr(),
		"internal_routes", "GET /metrics",
		"pprof_addr", pprofBound,
		"concourse_url", client.SafeBaseURL(), "concourse_teams", client.Teams())

	// Avoid wrapping a typed-nil *httpx.Server in the listenerServer interface.
	var pprofListener listenerServer
	if pprofSrv != nil {
		pprofListener = pprofSrv
	}
	return serveAndShutdownWithPprof(ctx, publicSrv, internalSrv, pprofListener, wh, &ready, client)
}
