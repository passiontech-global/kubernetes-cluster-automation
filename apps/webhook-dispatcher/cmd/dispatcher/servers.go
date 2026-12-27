// servers.go — HTTP listener wiring, mux construction, timeouts, and
// ordered graceful shutdown for public, metrics, and pprof listeners.
package main

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/handler"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx/pprofx"
)

type listenerServer interface {
	Serve() <-chan error
	Shutdown(context.Context) error
	Close() error
}

func publicServerOpts() httpx.Opts {
	return httpx.Opts{
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    httpx.DefaultMaxHeaderBytes,
	}
}

func internalServerOpts() httpx.Opts {
	return httpx.Opts{
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

func pprofServerOpts() httpx.Opts {
	return httpx.Opts{
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

func newPublicMux(wh http.Handler, ready *atomic.Bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("POST /webhook", wh)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// Readiness mirrors liveness for the split-listener contract: both
	// listeners are bound (and serving) before this flag is set, so a
	// request here implies the process is serving — the flag still
	// gates it honestly across the bind->serve window.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

func newInternalMux(reg prometheus.Gatherer) *http.ServeMux {
	// Internal listener: metrics scrape only. Trusted-network
	// surface — keep everything operational off LISTEN_ADDR.
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// bindServers binds public, internal metrics, and optional loopback
// pprof listeners synchronously before entering the signal loop so a
// port collision or bad address aborts boot rather than readiness.
func bindServers(cfg dispatcherConfig, wh http.Handler, reg prometheus.Gatherer, ready *atomic.Bool) (
	publicSrv, internalSrv, pprofSrv *httpx.Server, pprofBound string, err error) {
	// Public-server timeouts (the hostile-peer posture):
	//   - ReadTimeout covers the whole request incl. the body (bounded
	//     by MaxBytesReader at 8 MiB) — without it a slow-drip client
	//     outlives ReadHeaderTimeout and holds the conn forever.
	//   - WriteTimeout must cover the handler's 7s request-path
	//     index-wait budget (and 30s detached fetch; fan-out itself is
	//     async — the response is a fast 202).
	//   - GitHub sends a handful of modest headers; the tight cap keeps
	//     a hostile peer from parking large header buffers per conn.
	publicSrv, err = httpx.New(cfg.ListenAddr, newPublicMux(wh, ready), publicServerOpts())
	if err != nil {
		logger().Error("binding public listener", "addr", cfg.ListenAddr, "error", err)
		return nil, nil, nil, "", fmt.Errorf("binding public listener %q: %w", cfg.ListenAddr, err)
	}

	// Internal listener (metrics): trusted cluster network surface, so
	// still bound read/header time and size (a stalled scrape conn
	// must not park a goroutine forever).
	internalSrv, err = httpx.New(cfg.MetricsAddr, newInternalMux(reg), internalServerOpts())
	if err != nil {
		logger().Error("binding metrics listener", "addr", cfg.MetricsAddr, "error", err)
		_ = publicSrv.Close()
		return nil, nil, nil, "", fmt.Errorf("binding metrics listener %q: %w", cfg.MetricsAddr, err)
	}

	// Dedicated loopback-only pprof listener (PPROF_ADDR, empty disables):
	// handlers come from hostkit's pprofx (the only package allowed to
	// import net/http/pprof). WriteTimeout stays 0 because
	// /debug/pprof/profile streams until the client disconnects.
	if cfg.PprofAddr != "" {
		pprofSrv, err = httpx.New(cfg.PprofAddr, pprofx.NewMux(), pprofServerOpts())
		if err != nil {
			logger().Error("binding pprof listener", "addr", cfg.PprofAddr, "error", err)
			_ = internalSrv.Close()
			_ = publicSrv.Close()
			return nil, nil, nil, "", fmt.Errorf("binding pprof listener %q: %w", cfg.PprofAddr, err)
		}
		pprofBound = pprofSrv.Addr()
	}

	return publicSrv, internalSrv, pprofSrv, pprofBound, nil
}

// serveAndShutdownWithPprof starts all listeners and blocks until a
// serve loop fails or ctx is cancelled, then flips readiness off,
// drains surviving listeners gracefully, waits for in-flight fan-outs,
// and closes idle client connections.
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
	// Fan-outs are done (or abandoned) — cancel any detached background
	// index fetches and drop pooled keep-alive connections so the
	// process exits cleanly without lingering goroutines or sockets.
	if client != nil {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Second)
		_ = client.Close(closeCtx)
		closeCancel()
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
