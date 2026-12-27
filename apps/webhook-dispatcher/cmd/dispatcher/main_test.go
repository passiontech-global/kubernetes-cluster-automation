package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/handler"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestParseLocalUsersIntegration(t *testing.T) {
	u, p, multi, err := concourseauth.ParseLocalUsers("admin:pa,ss,ops:pw")
	if err != nil || u != "admin" || p != "pa,ss" || !multi {
		t.Fatalf("ParseLocalUsers = (%q, %q, multi=%v, err=%v)", u, p, multi, err)
	}
}

func TestParseTrustedProxyCIDRs(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		got, err := httpx.ParseTrustedProxyCIDRs("  ,  ")
		if err != nil || len(got) != 0 {
			t.Fatalf("ParseTrustedProxyCIDRs(empty) = (%v, %v)", got, err)
		}
	})
	t.Run("valid_v4_and_v6", func(t *testing.T) {
		got, err := httpx.ParseTrustedProxyCIDRs("10.0.0.0/8, fd00::/8")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("invalid_cidr_errors", func(t *testing.T) {
		if _, err := httpx.ParseTrustedProxyCIDRs("10.0.0.0/8,not-a-cidr"); err == nil {
			t.Fatal("expected error for invalid CIDR")
		}
	})
}

func TestRunRejectsInvalidTrustedProxyCIDRs(t *testing.T) {
	saveSlogDefault(t)
	setValidRunEnv(t)
	t.Setenv("TRUSTED_PROXY_CIDRS", "bad-cidr")
	if err := run(t.Context(), nil); err == nil {
		t.Fatal("expected run to fail on invalid TRUSTED_PROXY_CIDRS")
	}
}

func TestRunAcceptsTrustedProxyCIDRsAndMaxPreAuthPerIP(t *testing.T) {
	saveSlogDefault(t)
	setValidRunEnv(t)
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8,127.0.0.1/32")
	t.Setenv("WEBHOOK_MAX_PREAUTH_PER_IP", "64")
	t.Setenv("WEBHOOK_DEDUP_TTL", "5m")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, nil); err != nil {
		t.Fatalf("run failed: %v", err)
	}
}

func TestMainVersionFlag(t *testing.T) {
	origArgs := os.Args
	origCmd := flag.CommandLine
	t.Cleanup(func() {
		os.Args = origArgs
		flag.CommandLine = origCmd
	})
	os.Args = []string{"webhook-dispatcher", "-version"}
	flag.CommandLine = flag.NewFlagSet("webhook-dispatcher", flag.ContinueOnError)
	main()
}

func saveSlogDefault(t *testing.T) {
	t.Helper()
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })
}

func setValidRunEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GITHUB_WEBHOOK_SECRET", "test-secret")
	t.Setenv("CI_WEBHOOK_TOKEN", "test-token")
	t.Setenv("LOCAL_USERS", "admin:pw")
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("METRICS_ADDR", "127.0.0.1:0")
	t.Setenv("PPROF_ADDR", "127.0.0.1:0")
}

func TestRunFlags(t *testing.T) {
	saveSlogDefault(t)
	cases := []struct {
		name      string
		args      []string
		wantErr   bool
		wantIsErr error
	}{
		{name: "single_dash_version", args: []string{"-version"}},
		{name: "double_dash_version", args: []string{"--version"}},
		{name: "help_returns_err_help", args: []string{"-help"}, wantErr: true, wantIsErr: flag.ErrHelp},
		{name: "unknown_flag_errors", args: []string{"-bogus"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := run(t.Context(), tc.args)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("run(%v) unexpected err: %v", tc.args, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("run(%v) succeeded, want error", tc.args)
			}
			if tc.wantIsErr != nil && !errors.Is(err, tc.wantIsErr) {
				t.Fatalf("run(%v) err = %v, want %v", tc.args, err, tc.wantIsErr)
			}
		})
	}
}

func TestRunEnvValidation(t *testing.T) {
	saveSlogDefault(t)
	cases := []struct {
		name     string
		env      map[string]string
		wantText string
	}{
		{
			name: "missing_all_required",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "",
				"CI_WEBHOOK_TOKEN":      "",
				"LOCAL_USERS":           "",
			},
			wantText: "GITHUB_WEBHOOK_SECRET",
		},
		{
			name: "missing_github_secret",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "",
				"CI_WEBHOOK_TOKEN":      "tok",
				"LOCAL_USERS":           "u:p",
			},
			wantText: "GITHUB_WEBHOOK_SECRET",
		},
		{
			name: "missing_ci_token",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "sec",
				"CI_WEBHOOK_TOKEN":      "",
				"LOCAL_USERS":           "u:p",
			},
			wantText: "CI_WEBHOOK_TOKEN",
		},
		{
			name: "missing_local_users",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "sec",
				"CI_WEBHOOK_TOKEN":      "tok",
				"LOCAL_USERS":           "",
			},
			wantText: "LOCAL_USERS",
		},
		{
			name: "malformed_local_users_no_colon",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "sec",
				"CI_WEBHOOK_TOKEN":      "tok",
				"LOCAL_USERS":           "nocolon",
			},
			wantText: "LOCAL_USERS",
		},
		{
			name: "malformed_local_users_empty_pass",
			env: map[string]string{
				"GITHUB_WEBHOOK_SECRET": "sec",
				"CI_WEBHOOK_TOKEN":      "tok",
				"LOCAL_USERS":           "admin:",
			},
			wantText: "LOCAL_USERS",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setValidRunEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := run(t.Context(), nil)
			if err == nil {
				t.Fatal("expected env validation error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestRunBindErrors(t *testing.T) {
	saveSlogDefault(t)

	occupyPort := func(t *testing.T) string {
		t.Helper()
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln.Addr().String()
	}

	t.Run("invalid_listen_addr", func(t *testing.T) {
		setValidRunEnv(t)
		t.Setenv("LISTEN_ADDR", "127.0.0.1:999999")
		if err := run(t.Context(), nil); err == nil {
			t.Fatal("expected public bind error")
		}
	})

	t.Run("port_in_use_listen_addr", func(t *testing.T) {
		setValidRunEnv(t)
		t.Setenv("LISTEN_ADDR", occupyPort(t))
		if err := run(t.Context(), nil); err == nil {
			t.Fatal("expected public port-in-use error")
		}
	})

	t.Run("invalid_metrics_addr_closes_public_socket", func(t *testing.T) {
		setValidRunEnv(t)
		// Reserve a free port, close it, let run() bind publicSrv to it,
		// and verify run() releases it when internalSrv fails to bind.
		probe, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pubAddr := probe.Addr().String()
		_ = probe.Close()

		t.Setenv("LISTEN_ADDR", pubAddr)
		t.Setenv("METRICS_ADDR", "127.0.0.1:999999")
		if err := run(t.Context(), nil); err == nil {
			t.Fatal("expected metrics bind error")
		}
		rebind, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", pubAddr)
		if err != nil {
			t.Fatalf("public socket leaked after metrics bind failure: %v", err)
		}
		_ = rebind.Close()
	})

	t.Run("port_in_use_metrics_addr", func(t *testing.T) {
		setValidRunEnv(t)
		t.Setenv("METRICS_ADDR", occupyPort(t))
		if err := run(t.Context(), nil); err == nil {
			t.Fatal("expected metrics port-in-use error")
		}
	})

	t.Run("non_loopback_pprof_addr_rejected", func(t *testing.T) {
		for _, bad := range []string{":9116", "0.0.0.0:9116", "[::]:9116", "10.0.0.1:9116"} {
			setValidRunEnv(t)
			t.Setenv("PPROF_ADDR", bad)
			if err := run(t.Context(), nil); err == nil {
				t.Fatalf("expected non-loopback PPROF_ADDR=%q to be rejected", bad)
			}
		}
	})

	t.Run("port_in_use_pprof_addr_closes_listeners", func(t *testing.T) {
		setValidRunEnv(t)
		probePub, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pubAddr := probePub.Addr().String()
		_ = probePub.Close()

		probeMet, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		metAddr := probeMet.Addr().String()
		_ = probeMet.Close()

		t.Setenv("LISTEN_ADDR", pubAddr)
		t.Setenv("METRICS_ADDR", metAddr)
		t.Setenv("PPROF_ADDR", occupyPort(t))
		if err := run(t.Context(), nil); err == nil {
			t.Fatal("expected pprof port-in-use error")
		}
		for _, addr := range []string{pubAddr, metAddr} {
			rebind, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
			if err != nil {
				t.Fatalf("socket %s leaked after pprof bind failure: %v", addr, err)
			}
			_ = rebind.Close()
		}
	})
}

func TestRunGracefulShutdown(t *testing.T) {
	saveSlogDefault(t)

	t.Run("already_cancelled_context", func(t *testing.T) {
		setValidRunEnv(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := run(ctx, nil); err != nil {
			t.Fatalf("run(cancelledCtx) = %v, want nil", err)
		}
	})

	t.Run("serves_routes_isolated_and_shuts_down_on_cancel", func(t *testing.T) {
		setValidRunEnv(t)

		origStdout := os.Stdout
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = pw
		t.Cleanup(func() {
			os.Stdout = origStdout
			_ = pr.Close()
			_ = pw.Close()
		})

		type addrs struct {
			pub   string
			met   string
			pprof string
		}
		addrCh := make(chan addrs, 1)
		scanDone := make(chan struct{})
		go func() {
			defer close(scanDone)
			sc := bufio.NewScanner(pr)
			sent := false
			for sc.Scan() {
				if sent {
					continue
				}
				var rec struct {
					Msg         string `json:"msg"`
					Addr        string `json:"addr"`
					MetricsAddr string `json:"metrics_addr"`
					PprofAddr   string `json:"pprof_addr"`
				}
				if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Msg == "starting webhook-dispatcher" {
					addrCh <- addrs{pub: rec.Addr, met: rec.MetricsAddr, pprof: rec.PprofAddr}
					sent = true
				}
			}
		}()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		runDone := make(chan error, 1)
		go func() {
			runDone <- run(ctx, nil)
		}()

		var bound addrs
		select {
		case bound = <-addrCh:
		case err := <-runDone:
			t.Fatalf("run exited early before serving: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for starting log line")
		}

		client := &http.Client{Timeout: 2 * time.Second}
		getStatus := func(url string) (int, string) {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			if err != nil {
				t.Fatalf("NewRequestWithContext %s: %v", url, err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET %s: %v", url, err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}

		waitReadyz200 := func(url string) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			for {
				code, body := getStatus(url)
				if code == http.StatusOK && body == "ok" {
					return
				}
				if code != http.StatusServiceUnavailable || time.Now().After(deadline) {
					t.Fatalf("public /readyz = (%d, %q), want (200, ok)", code, body)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}

		if code, body := getStatus("http://" + bound.pub + "/healthz"); code != http.StatusOK || body != "ok" {
			t.Fatalf("public /healthz = (%d, %q), want (200, ok)", code, body)
		}
		waitReadyz200("http://" + bound.pub + "/readyz")
		if code, _ := getStatus("http://" + bound.pub + "/metrics"); code != http.StatusNotFound {
			t.Fatalf("public /metrics = %d, want 404", code)
		}
		if code, _ := getStatus("http://" + bound.pub + "/debug/pprof/"); code != http.StatusNotFound {
			t.Fatalf("public /debug/pprof/ = %d, want 404", code)
		}
		if code, _ := getStatus("http://" + bound.met + "/metrics"); code != http.StatusOK {
			t.Fatalf("internal /metrics = %d, want 200", code)
		}
		if code, _ := getStatus("http://" + bound.met + "/debug/pprof/"); code != http.StatusNotFound {
			t.Fatalf("internal /debug/pprof/ = %d, want 404 (pprof split to PPROF_ADDR)", code)
		}
		if code, _ := getStatus("http://" + bound.met + "/healthz"); code != http.StatusNotFound {
			t.Fatalf("internal /healthz = %d, want 404", code)
		}
		if code, _ := getStatus("http://" + bound.pprof + "/debug/pprof/"); code != http.StatusOK {
			t.Fatalf("pprof /debug/pprof/ = %d, want 200", code)
		}
		if code, _ := getStatus("http://" + bound.pprof + "/metrics"); code != http.StatusNotFound {
			t.Fatalf("pprof /metrics = %d, want 404", code)
		}

		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("run shutdown err = %v, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("run did not shut down within 5s after context cancel")
		}
		_ = pw.Close()
		<-scanDone
	})

	t.Run("pprof_disabled_when_empty", func(t *testing.T) {
		setValidRunEnv(t)
		t.Setenv("PPROF_ADDR", "")

		// Occupy the default pprof port if available: if PPROF_ADDR="" ever
		// regresses to falling back to 127.0.0.1:9116, run() will fail to bind.
		if ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:9116"); err == nil {
			defer func() { _ = ln.Close() }()
		}

		origStdout := os.Stdout
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = pw
		t.Cleanup(func() {
			os.Stdout = origStdout
			_ = pr.Close()
			_ = pw.Close()
		})

		type startInfo struct {
			pub   string
			pprof string
		}
		startCh := make(chan startInfo, 1)
		scanDone := make(chan struct{})
		go func() {
			defer close(scanDone)
			sc := bufio.NewScanner(pr)
			sent := false
			for sc.Scan() {
				if sent {
					continue
				}
				var rec struct {
					Msg       string `json:"msg"`
					Addr      string `json:"addr"`
					PprofAddr string `json:"pprof_addr"`
				}
				if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Msg == "starting webhook-dispatcher" {
					startCh <- startInfo{pub: rec.Addr, pprof: rec.PprofAddr}
					sent = true
				}
			}
		}()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		runDone := make(chan error, 1)
		go func() {
			runDone <- run(ctx, nil)
		}()

		var started startInfo
		select {
		case started = <-startCh:
		case err := <-runDone:
			t.Fatalf("run exited early before serving: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for starting log line")
		}
		if started.pprof != "" {
			t.Fatalf("pprof_addr = %q, want empty string when PPROF_ADDR=''", started.pprof)
		}

		client := &http.Client{Timeout: 2 * time.Second}
		// Poll /readyz briefly: "starting webhook-dispatcher" logs right after
		// bindServers and before serveAndShutdownWithPprof flips ready=true.
		readyzDeadline := time.Now().Add(5 * time.Second)
		for {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+started.pub+"/readyz", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET /readyz: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
			if resp.StatusCode != http.StatusServiceUnavailable || time.Now().After(readyzDeadline) {
				t.Fatalf("/readyz status = %d, want 200", resp.StatusCode)
			}
			time.Sleep(5 * time.Millisecond)
		}

		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("run(PPROF_ADDR='') = %v, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("run did not shut down within 5s after context cancel")
		}
		_ = pw.Close()
		<-scanDone
	})
}

type stubListenerServer struct {
	errCh         chan error
	shutdownCalls atomic.Int32
	closeCalls    atomic.Int32
	shutdownErr   error
	shutdownFn    func(context.Context) error
	lastBudget    atomic.Int64
}

func (s *stubListenerServer) Serve() <-chan error { return s.errCh }

func (s *stubListenerServer) Shutdown(ctx context.Context) error {
	s.shutdownCalls.Add(1)
	if dl, ok := ctx.Deadline(); ok {
		s.lastBudget.Store(int64(time.Until(dl)))
	}
	if s.shutdownFn != nil {
		return s.shutdownFn(ctx)
	}
	return s.shutdownErr
}

func (s *stubListenerServer) Close() error {
	s.closeCalls.Add(1)
	return nil
}

type noopBackend struct{}

func (noopBackend) EnsureIndex(context.Context) error           { return nil }
func (noopBackend) RefreshIndex(context.Context) error          { return nil }
func (noopBackend) Match(string, []string) []concourse.Resource { return nil }
func (noopBackend) CheckWebhook(context.Context, concourse.Resource) (int, error) {
	return http.StatusOK, nil
}

func TestServeAndShutdownListenerErrors(t *testing.T) {
	saveSlogDefault(t)

	t.Run("internal_err_gracefully_drains_public_listener", func(t *testing.T) {
		pub := &stubListenerServer{errCh: make(chan error, 1)}
		intSrv := &stubListenerServer{errCh: make(chan error, 1)}
		var ready atomic.Bool
		wh := handler.New("secret", noopBackend{})
		client, err := concourse.NewClient(concourse.Config{
			BaseURL: "http://concourse.test",
			HTTP:    &http.Client{},
		})
		if err != nil {
			t.Fatalf("concourse.NewClient: %v", err)
		}

		boom := errors.New("accept failed")
		intSrv.errCh <- boom

		err = serveAndShutdownWithPprof(t.Context(), pub, intSrv, nil, wh, &ready, client)
		if !errors.Is(err, boom) {
			t.Fatalf("serveAndShutdownWithPprof err = %v, want wrapped %v", err, boom)
		}
		if ready.Load() {
			t.Fatal("ready stayed true after internalErr shutdown")
		}
		if got := pub.shutdownCalls.Load(); got != 1 {
			t.Fatalf("publicSrv.Shutdown calls = %d, want 1", got)
		}
		if got := pub.closeCalls.Load(); got != 0 {
			t.Fatalf("publicSrv.Close calls = %d, want 0 when graceful Shutdown succeeds", got)
		}
		if budget := time.Duration(pub.lastBudget.Load()); budget < 8*time.Second || budget > 11*time.Second {
			t.Fatalf("publicSrv.Shutdown budget = %v, want ~10s", budget)
		}
		if got := intSrv.closeCalls.Load(); got != 1 {
			t.Fatalf("internalSrv.Close calls = %d, want 1", got)
		}
		if got := intSrv.shutdownCalls.Load(); got != 0 {
			t.Fatalf("internalSrv.Shutdown calls = %d, want 0", got)
		}
	})

	t.Run("public_err_closes_public_and_drains_internal", func(t *testing.T) {
		pub := &stubListenerServer{errCh: make(chan error, 1)}
		intSrv := &stubListenerServer{errCh: make(chan error, 1)}
		var ready atomic.Bool
		wh := handler.New("secret", noopBackend{})
		client, err := concourse.NewClient(concourse.Config{
			BaseURL: "http://concourse.test",
			HTTP:    &http.Client{},
		})
		if err != nil {
			t.Fatalf("concourse.NewClient: %v", err)
		}

		boom := errors.New("public accept failed")
		pub.errCh <- boom

		err = serveAndShutdownWithPprof(t.Context(), pub, intSrv, nil, wh, &ready, client)
		if !errors.Is(err, boom) {
			t.Fatalf("serveAndShutdownWithPprof err = %v, want wrapped %v", err, boom)
		}
		if ready.Load() {
			t.Fatal("ready stayed true after publicErr shutdown")
		}
		if got := pub.closeCalls.Load(); got != 1 {
			t.Fatalf("publicSrv.Close calls = %d, want 1", got)
		}
		if got := pub.shutdownCalls.Load(); got != 0 {
			t.Fatalf("publicSrv.Shutdown calls = %d, want 0", got)
		}
		if got := intSrv.shutdownCalls.Load(); got != 1 {
			t.Fatalf("internalSrv.Shutdown calls = %d, want 1", got)
		}
		if budget := time.Duration(intSrv.lastBudget.Load()); budget < 3*time.Second || budget > 6*time.Second {
			t.Fatalf("internalSrv.Shutdown budget = %v, want ~5s", budget)
		}
	})

	t.Run("internal_err_escalates_to_close_when_public_shutdown_fails", func(t *testing.T) {
		pub := &stubListenerServer{
			errCh:       make(chan error, 1),
			shutdownErr: context.DeadlineExceeded,
		}
		intSrv := &stubListenerServer{errCh: make(chan error, 1)}
		var ready atomic.Bool
		wh := handler.New("secret", noopBackend{})
		client, err := concourse.NewClient(concourse.Config{
			BaseURL: "http://concourse.test",
			HTTP:    &http.Client{},
		})
		if err != nil {
			t.Fatalf("concourse.NewClient: %v", err)
		}

		boom := errors.New("metrics failed")
		intSrv.errCh <- boom

		err = serveAndShutdownWithPprof(t.Context(), pub, intSrv, nil, wh, &ready, client)
		if !errors.Is(err, boom) {
			t.Fatalf("serveAndShutdownWithPprof err = %v, want wrapped %v", err, boom)
		}
		if got := pub.shutdownCalls.Load(); got != 1 {
			t.Fatalf("publicSrv.Shutdown calls = %d, want 1", got)
		}
		if got := pub.closeCalls.Load(); got != 1 {
			t.Fatalf("publicSrv.Close calls = %d, want 1 (escalation on Shutdown error)", got)
		}
	})
}

func TestInternalAndPprofServerReadTimeouts(t *testing.T) {
	intOpts := internalServerOpts()
	if intOpts.ReadTimeout != 10*time.Second {
		t.Fatalf("internalServerOpts().ReadTimeout = %v, want 10s", intOpts.ReadTimeout)
	}
	ppOpts := pprofServerOpts()
	if ppOpts.ReadTimeout != 10*time.Second {
		t.Fatalf("pprofServerOpts().ReadTimeout = %v, want 10s", ppOpts.ReadTimeout)
	}
	if ppOpts.WriteTimeout != 0 {
		t.Fatalf("pprofServerOpts().WriteTimeout = %v, want 0 (streaming profile)", ppOpts.WriteTimeout)
	}
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	if orig, ok := os.LookupEnv(key); ok {
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Setenv(key, orig) })
	}
}

func setRequiredConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GITHUB_WEBHOOK_SECRET", "wh-sec")
	t.Setenv("CI_WEBHOOK_TOKEN", "ci-tok")
	t.Setenv("LOCAL_USERS", "ops:pw")
	for _, k := range []string{
		"CONCOURSE_URL", "CONCOURSE_TEAM", "CONCOURSE_TEAMS", "LISTEN_ADDR", "METRICS_ADDR",
		"PPROF_ADDR", "TRUSTED_PROXY_CIDRS", "WEBHOOK_MAX_PREAUTH_PER_IP",
		"WEBHOOK_DEDUP_TTL",
	} {
		unsetEnvForTest(t, k)
	}
}

func TestLoadConfig(t *testing.T) {
	saveSlogDefault(t)

	t.Run("defaults_and_overrides", func(t *testing.T) {
		setRequiredConfigEnv(t)
		t.Setenv("LOCAL_USERS", "ops:pa:ss")
		t.Setenv("CONCOURSE_URL", "https://ci.example.com/")
		t.Setenv("CONCOURSE_TEAM", "platform")
		t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
		t.Setenv("WEBHOOK_MAX_PREAUTH_PER_IP", "32")
		t.Setenv("WEBHOOK_DEDUP_TTL", "5m")

		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig failed: %v", err)
		}
		if cfg.ConcourseURL != "https://ci.example.com" || !slices.Equal(cfg.ConcourseTeams, []string{"platform"}) ||
			cfg.ConcourseUser != "ops" || cfg.ConcoursePassword != "pa:ss" ||
			cfg.ListenAddr != ":8080" || cfg.MetricsAddr != ":9115" ||
			cfg.PprofAddr != "127.0.0.1:9116" || cfg.MaxPreAuthPerIP != 32 ||
			cfg.DedupTTL != 5*time.Minute ||
			len(cfg.TrustedProxyCIDRs) != 1 {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
	})

	t.Run("concourse_teams_parsing_and_fallback", func(t *testing.T) {
		cases := []struct {
			name  string
			teams string
			team  string
			want  []string
		}{
			{name: "both_unset_defaults_main", want: []string{"main"}},
			{name: "legacy_single_team", team: "platform", want: []string{"platform"}},
			{name: "legacy_comma_list_trimmed_deduped", team: " main , gsw , main , ", want: []string{"main", "gsw"}},
			{name: "legacy_whitespace_only_defaults_main", team: " ,  , ", want: []string{"main"}},
			{name: "teams_overrides_team", teams: "main,gsw", team: "other", want: []string{"main", "gsw"}},
			{name: "teams_trims_skips_empty_dedups_in_order", teams: " gsw , , main , gsw , platform , ", team: "ignored", want: []string{"gsw", "main", "platform"}},
			{name: "teams_empty_falls_back_to_team", teams: " ,  , ", team: "platform", want: []string{"platform"}},
			{name: "teams_empty_and_team_empty_defaults_main", teams: " , ", team: " ", want: []string{"main"}},
			{name: "preserves_internal_spaces_and_slashes", teams: "team one, team/alpha", want: []string{"team one", "team/alpha"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				setRequiredConfigEnv(t)
				if tc.teams != "" {
					t.Setenv("CONCOURSE_TEAMS", tc.teams)
				}
				if tc.team != "" {
					t.Setenv("CONCOURSE_TEAM", tc.team)
				}
				cfg, err := loadConfig()
				if err != nil {
					t.Fatalf("loadConfig failed: %v", err)
				}
				if !slices.Equal(cfg.ConcourseTeams, tc.want) {
					t.Fatalf("ConcourseTeams = %v, want %v", cfg.ConcourseTeams, tc.want)
				}
			})
		}
	})

	t.Run("pprof_addr_empty_disables_while_unset_defaults", func(t *testing.T) {
		setRequiredConfigEnv(t)
		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig(unset PPROF_ADDR) failed: %v", err)
		}
		if cfg.PprofAddr != "127.0.0.1:9116" {
			t.Fatalf("unset PPROF_ADDR = %q, want 127.0.0.1:9116", cfg.PprofAddr)
		}

		t.Setenv("PPROF_ADDR", "")
		cfg, err = loadConfig()
		if err != nil {
			t.Fatalf("loadConfig(empty PPROF_ADDR) failed: %v", err)
		}
		if cfg.PprofAddr != "" {
			t.Fatalf("empty PPROF_ADDR = %q, want empty string", cfg.PprofAddr)
		}
	})

	t.Run("dedup_ttl_defaults_and_invalid_fallback", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want time.Duration
		}{
			{raw: "", want: 0},
			{raw: "0", want: 0},
			{raw: "0s", want: 0},
			{raw: "-5s", want: 0},
			{raw: "not-a-duration", want: 0},
			{raw: "30", want: 30 * time.Second},
			{raw: "250ms", want: 250 * time.Millisecond},
		} {
			setRequiredConfigEnv(t)
			t.Setenv("WEBHOOK_DEDUP_TTL", tc.raw)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loadConfig(%q) failed: %v", tc.raw, err)
			}
			if cfg.DedupTTL != tc.want {
				t.Fatalf("loadConfig(%q).DedupTTL = %v, want %v", tc.raw, cfg.DedupTTL, tc.want)
			}
		}
	})

	t.Run("invalid_max_preauth_falls_back_to_default", func(t *testing.T) {
		setRequiredConfigEnv(t)
		t.Setenv("WEBHOOK_MAX_PREAUTH_PER_IP", "0")
		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig failed: %v", err)
		}
		if cfg.MaxPreAuthPerIP != handler.DefaultMaxPreAuthPerIP {
			t.Fatalf("MaxPreAuthPerIP = %d, want %d", cfg.MaxPreAuthPerIP, handler.DefaultMaxPreAuthPerIP)
		}
	})

	t.Run("invalid_concourse_url_errors", func(t *testing.T) {
		setRequiredConfigEnv(t)
		t.Setenv("CONCOURSE_URL", "ftp://bad")
		if _, err := loadConfig(); err == nil {
			t.Fatal("expected error for invalid CONCOURSE_URL")
		}
	})
}

func TestRunMultiTeamEndToEnd(t *testing.T) {
	saveSlogDefault(t)

	var mu sync.Mutex
	var checkURLs []string
	checkCh := make(chan string, 4)

	atc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sky/issuer/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"admin-jwt","expires_in":3600}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/check/webhook") {
			u := r.URL.Path + "?" + r.URL.RawQuery
			mu.Lock()
			checkURLs = append(checkURLs, u)
			mu.Unlock()
			checkCh <- u
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/teams/main/pipelines":
			_, _ = w.Write([]byte(`[{"name":"pt-app"}]`))
		case "/api/v1/teams/main/pipelines/pt-app/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:passiontech-global/pt-app.git"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines":
			_, _ = w.Write([]byte(`[{"name":"gsw-nx-monorepo"}]`))
		case "/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:gsw-org/gsw-nx-monorepo.git"}}
			]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer atc.Close()

	setValidRunEnv(t)
	t.Setenv("CONCOURSE_URL", atc.URL)
	t.Setenv("CONCOURSE_TEAM", "main")
	t.Setenv("CONCOURSE_TEAMS", "main, gsw")
	t.Setenv("PPROF_ADDR", "")

	origStdout := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = pw
	t.Cleanup(func() {
		os.Stdout = origStdout
		_ = pr.Close()
		_ = pw.Close()
	})

	type startRec struct {
		pub   string
		met   string
		teams []string
	}
	startCh := make(chan startRec, 1)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		sc := bufio.NewScanner(pr)
		sent := false
		for sc.Scan() {
			if sent {
				continue
			}
			var rec struct {
				Msg            string   `json:"msg"`
				Addr           string   `json:"addr"`
				MetricsAddr    string   `json:"metrics_addr"`
				ConcourseTeams []string `json:"concourse_teams"`
			}
			if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Msg == "starting webhook-dispatcher" {
				startCh <- startRec{pub: rec.Addr, met: rec.MetricsAddr, teams: rec.ConcourseTeams}
				sent = true
			}
		}
	}()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- run(ctx, nil)
	}()

	var started startRec
	select {
	case started = <-startCh:
	case err := <-runDone:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for starting log line")
	}
	if !slices.Equal(started.teams, []string{"main", "gsw"}) {
		t.Fatalf("startup concourse_teams = %v, want [main gsw]", started.teams)
	}

	httpClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer httpClient.CloseIdleConnections()
	// Wait for /readyz 200.
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+started.pub+"/readyz", nil)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET /readyz: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz stayed %d", resp.StatusCode)
		}
		time.Sleep(5 * time.Millisecond)
	}

	signHMAC := func(secret string, body []byte) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	postPush := func(repo, delivery string) {
		t.Helper()
		body := []byte(`{"repository":{"full_name":"` + repo + `"}}`)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+started.pub+"/webhook", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-GitHub-Delivery", delivery)
		req.Header.Set("X-Hub-Signature-256", signHMAC("test-secret", body))
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST /webhook (%s): %v", repo, err)
		}
		defer func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /webhook (%s) status = %d, want 202", repo, resp.StatusCode)
		}
	}

	postPush("passiontech-global/pt-app", "aaaaaaaa-1111-1111-1111-111111111111")
	postPush("gsw-org/gsw-nx-monorepo", "bbbbbbbb-2222-2222-2222-222222222222")

	for range 2 {
		select {
		case <-checkCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for multi-team check webhook POSTs")
		}
	}

	mu.Lock()
	gotURLs := slices.Clone(checkURLs)
	mu.Unlock()
	slices.Sort(gotURLs)
	wantURLs := []string{
		"/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/resources/repo/check/webhook?webhook_token=test-token",
		"/api/v1/teams/main/pipelines/pt-app/resources/repo/check/webhook?webhook_token=test-token",
	}
	if !slices.Equal(gotURLs, wantURLs) {
		t.Fatalf("check webhook URLs:\n got: %v\nwant: %v", gotURLs, wantURLs)
	}

	// Verify /metrics preserves existing Prometheus metric names and labels.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+started.met+"/metrics", nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	metricsBody := string(metricsBytes)
	for _, wantSub := range []string{
		`webhook_dispatcher_fanout_total{result="ok"}`,
		`webhook_dispatcher_concourse_index_last_refresh_timestamp_seconds`,
		`webhook_dispatcher_concourse_index_fetch_errors_total`,
	} {
		if !strings.Contains(metricsBody, wantSub) {
			t.Fatalf("/metrics missing %q", wantSub)
		}
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("run shutdown err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not shut down within 5s")
	}
	_ = pw.Close()
	<-scanDone
}
