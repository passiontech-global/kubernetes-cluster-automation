// agent_sdnotify_test.go — sd-watchdog sd_notify self-watchdog: the
// unixgram READY=1/WATCHDOG=1 feed, the probe-mux health gate and
// the no-NOTIFY_SOCKET no-op path.
package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sdnotify"
)

type warnSignalHandler struct {
	next slog.Handler
	ch   chan struct{}
}

func (h *warnSignalHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return h.next.Enabled(ctx, lvl)
}
func (h *warnSignalHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		select {
		case h.ch <- struct{}{}:
		default:
		}
	}
	return h.next.Handle(ctx, r)
}
func (h *warnSignalHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &warnSignalHandler{next: h.next.WithAttrs(attrs), ch: h.ch}
}
func (h *warnSignalHandler) WithGroup(name string) slog.Handler {
	return &warnSignalHandler{next: h.next.WithGroup(name), ch: h.ch}
}

// notifySinkClosable is a unixgram listener pretending to be PID 1's
// notify socket — messages are consumed into a channel the test drains,
// and closeSink closes the listener on demand.
func notifySinkClosable(t *testing.T) (string, chan string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "notify.sock")
	conn, err := net.ListenUnixgram("unixgram",
		&net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	msgs := make(chan string, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			msgs <- string(buf[:n])
		}
	}()
	return path, msgs, func() { _ = conn.Close() }
}

func notifySink(t *testing.T) (string, chan string) {
	path, msgs, _ := notifySinkClosable(t)
	return path, msgs
}

func waitMsg(t *testing.T, msgs chan string) string {
	t.Helper()
	select {
	case m := <-msgs:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no sd_notify datagram within 3s")
		return ""
	}
}

func TestSdNotifyLoopFeedsWhileProbeHealthy(t *testing.T) {
	path, msgs := notifySink(t)
	t.Setenv("NOTIFY_SOCKET", path)

	a := New(Config{NodeName: "node-a"})
	srv := httptest.NewServer(a.probeMux())
	defer srv.Close()
	// ProbeAddr "<host>:<port>" — probeSelfURL builds the loopback URL.
	a.cfg.ProbeAddr = strings.TrimPrefix(srv.URL, "http://")
	a.ready.Store(true)

	orig := sdWatchdogInterval
	sdWatchdogInterval = 20 * time.Millisecond
	defer func() { sdWatchdogInterval = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.sdNotifyLoop(ctx); close(done) }()

	if got := waitMsg(t, msgs); got != "READY=1\n" {
		t.Fatalf("first datagram=%q want READY=1", got)
	}
	if got := waitMsg(t, msgs); got != "WATCHDOG=1\n" {
		t.Fatalf("second datagram=%q want WATCHDOG=1", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sdNotifyLoop did not exit on ctx cancel")
	}
}

func TestSdNotifyLoopStopsFeedingWhenProbeDead(t *testing.T) {
	path, msgs := notifySink(t)
	t.Setenv("NOTIFY_SOCKET", path)

	a := New(Config{NodeName: "node-a"})
	srv := httptest.NewServer(a.probeMux())
	a.cfg.ProbeAddr = strings.TrimPrefix(srv.URL, "http://")
	a.ready.Store(true)

	orig := sdWatchdogInterval
	sdWatchdogInterval = 20 * time.Millisecond
	defer func() { sdWatchdogInterval = orig }()

	ctx := t.Context()
	go a.sdNotifyLoop(ctx)
	if got := waitMsg(t, msgs); got != "READY=1\n" {
		t.Fatalf("first datagram=%q want READY=1", got)
	}
	if got := waitMsg(t, msgs); got != "WATCHDOG=1\n" {
		t.Fatalf("second datagram=%q want WATCHDOG=1", got)
	}
	// Kill the mux — the feed must STOP (a deaf agent must not mask
	// its own hang; systemd sees the silence at WatchdogSec).
	srv.Close()
	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case m := <-msgs:
			t.Fatalf("WATCHDOG fed while probe dead: %q", m)
		case <-deadline:
			return
		}
	}
}

func TestSdNotifyLoopNoSocketNoop(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	a := New(Config{NodeName: "node-a"})
	a.ready.Store(true)
	done := make(chan struct{})
	go func() { a.sdNotifyLoop(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sdNotifyLoop blocked without NOTIFY_SOCKET")
	}
}

// probeSelfURL maps cfg.ProbeAddr onto the loopback /healthz — a
// wildcard bind self-dials 127.0.0.1 and an unparseable addr
// degrades to "" (ready-flag-only verdicts).
func TestProbeSelfURL(t *testing.T) {
	a := New(Config{NodeName: "node-a"})
	a.cfg.ProbeAddr = "127.0.0.1:8091"
	if got := a.probeSelfURL(); got != "http://127.0.0.1:8091/healthz" {
		t.Fatalf("probeSelfURL=%q", got)
	}
	a.cfg.ProbeAddr = ":8091" // wildcard bind → loopback self-dial
	if got := a.probeSelfURL(); got != "http://127.0.0.1:8091/healthz" {
		t.Fatalf("wildcard probeSelfURL=%q", got)
	}
	a.cfg.ProbeAddr = "[::]:8091" // IPv6 wildcard bind → IPv6 loopback self-dial
	if got := a.probeSelfURL(); got != "http://[::1]:8091/healthz" {
		t.Fatalf("ipv6 wildcard probeSelfURL=%q", got)
	}
	a.cfg.ProbeAddr = "not-an-addr"
	if got := a.probeSelfURL(); got != "" {
		t.Fatalf("unparseable probeSelfURL=%q want \"\"", got)
	}
}

// probeHealthy gates on BOTH the ready flag and a live probe mux —
// each failing input in isolation.
func TestProbeHealthy(t *testing.T) {
	a := New(Config{NodeName: "node-a"})
	if a.probeHealthy(context.Background(), http.DefaultClient, "") {
		t.Fatal("unready agent reported healthy")
	}
	a.ready.Store(true)
	// "" URL = unparseable ProbeAddr → the flag alone is the verdict.
	if !a.probeHealthy(context.Background(), http.DefaultClient, "") {
		t.Fatal("empty probeURL must fall back to the ready flag")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	if !a.probeHealthy(context.Background(), srv.Client(), srv.URL+"/healthz") {
		t.Fatal("200 healthz reported unhealthy")
	}
	if a.probeHealthy(context.Background(), srv.Client(), srv.URL+"/wedged") {
		t.Fatal("500 healthz reported healthy")
	}
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	if a.probeHealthy(context.Background(), dead.Client(), deadURL+"/healthz") {
		t.Fatal("dead probe mux reported healthy")
	}
}

// A NOTIFY_SOCKET the process cannot dial warns and disables the
// feed — the loop returns, never hangs.
func TestSdNotifyLoopDialFailure(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "gone", "notify.sock"))
	a := New(Config{NodeName: "node-a"})
	a.ready.Store(true)
	done := make(chan struct{})
	go func() { a.sdNotifyLoop(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sdNotifyLoop blocked on a bad NOTIFY_SOCKET")
	}
}

// A send that fails (the notify socket vanished) warns and keeps
// ticking — the watchdog feed is fail-open, ctx cancel still exits.
func TestSdNotifyLoopSendFailureWarns(t *testing.T) {
	path, msgs, closeSink := notifySinkClosable(t)
	t.Setenv("NOTIFY_SOCKET", path)

	a := New(Config{NodeName: "node-a"})
	srv := httptest.NewServer(a.probeMux())
	defer srv.Close()
	a.cfg.ProbeAddr = strings.TrimPrefix(srv.URL, "http://")
	a.ready.Store(true)

	orig := sdWatchdogInterval
	sdWatchdogInterval = 20 * time.Millisecond
	defer func() { sdWatchdogInterval = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.sdNotifyLoop(ctx); close(done) }()

	if got := waitMsg(t, msgs); got != "READY=1\n" {
		t.Fatalf("first datagram=%q want READY=1", got)
	}
	warnCh := make(chan struct{}, 8)
	prevLog := slog.Default()
	slog.SetDefault(slog.New(&warnSignalHandler{
		next: slog.NewTextHandler(io.Discard, nil),
		ch:   warnCh,
	}))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	closeSink()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Observe two failed WATCHDOG ticks via warning logs, then cancel cleanly.
	for i := range 2 {
		select {
		case <-warnCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("did not observe failed WATCHDOG tick #%d", i+1)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sdNotifyLoop did not exit after send failures")
	}
}

type claimCheckSubsystem struct {
	sock        string
	startOwned  chan bool
	afterCancel chan bool
}

func (s *claimCheckSubsystem) Name() string { return "claim-check" }
func (s *claimCheckSubsystem) Run(ctx context.Context) {
	s.startOwned <- sdnotify.IsProcessOwned(s.sock)
	<-ctx.Done()
	// Give sdNotifyLoop a moment to unwind; Agent.Run must still hold the
	// process socket claim until waitSubsystems(&wg) finishes.
	time.Sleep(30 * time.Millisecond)
	s.afterCancel <- sdnotify.IsProcessOwned(s.sock)
}

func TestAgentRunClaimsNotifySocketBeforeSuperviseAndReleasesAfterWait(t *testing.T) {
	path, _ := notifySink(t)
	t.Setenv("NOTIFY_SOCKET", path)

	sub := &claimCheckSubsystem{
		sock:        path,
		startOwned:  make(chan bool, 1),
		afterCancel: make(chan bool, 1),
	}
	a := New(Config{
		NodeName:    "node-a",
		MetricsAddr: "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		Subsystems:  []Subsystem{sub},
	})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()

	select {
	case owned := <-sub.startOwned:
		if !owned {
			t.Fatal("NOTIFY_SOCKET was NOT claimed before subsystem Run started")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("subsystem did not start")
	}

	cancel()
	select {
	case owned := <-sub.afterCancel:
		if !owned {
			t.Fatal("NOTIFY_SOCKET was released before subsystem exited")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("subsystem did not observe cancel")
	}

	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Agent.Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Agent.Run did not return")
	}

	if sdnotify.IsProcessOwned(path) {
		t.Fatal("NOTIFY_SOCKET still claimed after Agent.Run returned")
	}
}
