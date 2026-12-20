// selffence_test.go — exhaustive unit tests for the P15 peer-consensus self-fencing subsystem.
package selffence

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func startPeerServer(t *testing.T, node, token string, healthy *atomic.Bool) *httptest.Server {
	return startPeerServerWithClock(t, node, token, healthy, time.Now)
}

func startPeerServerWithClock(t *testing.T, node, token string, healthy *atomic.Bool, nowFn func() time.Time) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/api-health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		payload, _ := json.Marshal(APIHealthResponse{
			Node:       node,
			APIHealthy: healthy.Load(),
			CheckedAt:  nowFn().UTC().Format(time.RFC3339),
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestConfigFromEnvAndListenAddrValidation(t *testing.T) {
	d := hostctx.Deps{NodeName: "worker-1", HostRoot: "/host"}
	cfg := ConfigFromEnv(EnvDeps{Deps: d})
	if cfg.Enabled || !cfg.DryRun || cfg.Interval != defaultInterval ||
		cfg.LossThreshold != defaultLossThreshold || cfg.GracePeriod != defaultGracePeriod {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	t.Setenv(envnames.EnvSelfFenceEnabled, "true")
	t.Setenv(envnames.EnvSelfFenceListenAddr, "10.42.0.5:9118")
	t.Setenv(envnames.EnvSelfFenceToken, "mesh-secret")
	t.Setenv(envnames.EnvSelfFencePeers, "http://10.42.0.2:9118, http://10.42.0.3:9118")
	t.Setenv(envnames.EnvSelfFenceDryRun, "false")
	t.Setenv(envnames.EnvSelfFenceInterval, "10s")
	t.Setenv(envnames.EnvSelfFenceLossThreshold, "120s")
	t.Setenv(envnames.EnvSelfFenceGracePeriod, "45s")

	cfg = ConfigFromEnv(EnvDeps{Deps: d})
	if !cfg.Enabled || cfg.DryRun || cfg.ListenAddr != "10.42.0.5:9118" ||
		cfg.Token != "mesh-secret" || len(cfg.Peers) != 2 ||
		cfg.Interval != 10*time.Second || cfg.LossThreshold != 120*time.Second ||
		cfg.GracePeriod != 45*time.Second {
		t.Fatalf("unexpected env overrides: %+v", cfg)
	}

	for _, bad := range []string{":9118", "0.0.0.0:9118", "[::]:9118", "10.0.0.1", "bad-port:99999"} {
		if err := ValidateMeshListenAddr(bad); err == nil {
			t.Fatalf("ValidateMeshListenAddr(%q) = nil, want error", bad)
		}
		if _, err := New(Config{NodeName: "worker-1", ListenAddr: bad}, nil); err == nil {
			t.Fatalf("New with bad ListenAddr %q = nil error", bad)
		}
	}
	for _, good := range []string{"10.42.0.5:9118", "[fd00::1]:9118", "127.0.0.1:0"} {
		if err := ValidateMeshListenAddr(good); err != nil {
			t.Fatalf("ValidateMeshListenAddr(%q) = %v, want nil", good, err)
		}
	}
}

func TestHandlerAuthAndPayload(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	var apiUp atomic.Bool
	apiUp.Store(true)

	sf, err := New(Config{
		Base: subframe.Base{
			HostRoot: t.TempDir(),
			Clock:    timex.NewCell(func() time.Time { return now }),
		},
		NodeName: "worker-1",
		Enabled:  true,
		Token:    "top-secret",
		APIHealthProbe: func(context.Context) bool {
			return apiUp.Load()
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := sf.Handler()

	// POST rejected with 405.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/api-health", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}

	// Missing/wrong token rejected with 401.
	for _, hdr := range []string{"", "Bearer wrong", "Basic top-secret"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/api-health", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth=%q status = %d, want 401", hdr, rec.Code)
		}
	}

	// Authorized GET returns JSON {node, api_healthy, checked_at}.
	rec = httptest.NewRecorder()
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/api-health", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized GET status = %d, want 200", rec.Code)
	}
	var payload APIHealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if payload.Node != "worker-1" || !payload.APIHealthy || payload.CheckedAt != now.Format(time.RFC3339) {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestMinorityPartitionArmsGraceAndFences(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })

	var p1Up, p2Up, localAPIUp atomic.Bool
	p1Up.Store(true)
	p2Up.Store(true)
	localAPIUp.Store(false)

	p1 := startPeerServerWithClock(t, "worker-2", "tok", &p1Up, clk.Now)
	p2 := startPeerServerWithClock(t, "worker-3", "tok", &p2Up, clk.Now)

	var synced, fenced atomic.Int32
	sf, err := New(Config{
		Base: subframe.Base{
			HostRoot: t.TempDir(),
			Clock:    clk,
		},
		NodeName:       "worker-1",
		Enabled:        true,
		DryRun:         false,
		Token:          "tok",
		Peers:          []string{p1.URL, p2.URL},
		APIHealthProbe: func(context.Context) bool { return localAPIUp.Load() },
		SyncFn:         func() { synced.Add(1) },
		FenceFn: func(context.Context) error {
			fenced.Add(1)
			return nil
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	// t=0: partition starts -> not armed yet.
	sf.Cycle(ctx)
	if fenced.Load() != 0 {
		t.Fatal("fenced at t=0")
	}

	// t=89s: <90s loss threshold -> still not armed.
	clk.Set(func() time.Time { return now.Add(89 * time.Second) })
	sf.Cycle(ctx)
	if !sf.armedSince.IsZero() || fenced.Load() != 0 {
		t.Fatal("armed before 90s threshold")
	}

	// t=90s: >=90s loss + 2 healthy peers -> arms grace timer.
	clk.Set(func() time.Time { return now.Add(90 * time.Second) })
	sf.Cycle(ctx)
	if sf.armedSince.IsZero() || fenced.Load() != 0 {
		t.Fatal("expected armed at t=90s without immediate fence")
	}

	// t=119s: inside 30s grace -> not fenced yet.
	clk.Set(func() time.Time { return now.Add(119 * time.Second) })
	sf.Cycle(ctx)
	if fenced.Load() != 0 {
		t.Fatal("fenced before 30s grace elapsed")
	}

	// t=120s: grace elapsed + final API check still false -> sync + fence!
	clk.Set(func() time.Time { return now.Add(120 * time.Second) })
	sf.Cycle(ctx)
	if synced.Load() != 1 || fenced.Load() != 1 {
		t.Fatalf("synced=%d fenced=%d, want 1/1", synced.Load(), fenced.Load())
	}
}

func TestControlPlaneOutageAndTotalIsolationDoNothing(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	t.Run("control-plane outage (peers also report api_healthy=false) -> DO NOTHING", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		var p1Up, p2Up atomic.Bool
		p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, clk.Now)
		p2 := startPeerServerWithClock(t, "worker-3", "", &p2Up, clk.Now)

		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName:       "worker-1",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return false },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(10 * time.Minute) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected no arm/fence during CP outage (armed=%v fenced=%d)", sf.armedSince, fenced.Load())
		}
	})

	t.Run("total network isolation (<2 peers reachable) -> DO NOTHING", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		var p1Up atomic.Bool
		p1Up.Store(true)
		p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, clk.Now)
		p1Alias := startPeerServerWithClock(t, "worker-2", "", &p1Up, clk.Now)

		var fenced atomic.Int32
		sf, err := New(Config{
			Base:     subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName: "worker-1",
			Enabled:  true,
			DryRun:   false,
			// Two distinct URLs returning the same node ("worker-2") must count as only 1 distinct peer!
			Peers:          []string{p1.URL, p1Alias.URL, "http://127.0.0.1:1"},
			APIHealthProbe: func(context.Context) bool { return false },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(10 * time.Minute) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected no arm/fence with <2 distinct peers (armed=%v fenced=%d)", sf.armedSince, fenced.Load())
		}
	})
}

func TestControlPlaneRoleStrictlyForbidden(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	var activeClk atomic.Pointer[timex.Cell]
	nowFn := func() time.Time {
		if c := activeClk.Load(); c != nil {
			return c.Now()
		}
		return now
	}
	var p1Up, p2Up atomic.Bool
	p1Up.Store(true)
	p2Up.Store(true)
	p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, nowFn)
	p2 := startPeerServerWithClock(t, "worker-3", "", &p2Up, nowFn)

	t.Run("IsControlPlane flag refuses", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName:       "cp-1",
			Enabled:        true,
			DryRun:         false,
			IsControlPlane: true,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return false },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		if fenced.Load() != 0 {
			t.Fatal("control-plane node fenced!")
		}
	})

	t.Run("k0scontroller unit on HostRoot refuses", func(t *testing.T) {
		hostRoot := t.TempDir()
		unitDir := filepath.Join(hostRoot, "etc", "systemd", "system")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unitDir, "k0scontroller.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: hostRoot, Clock: clk},
			NodeName:       "cp-2",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return false },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		if fenced.Load() != 0 {
			t.Fatal("k0scontroller host fenced!")
		}
	})

	t.Run("Node label discovered pre-partition stays sticky during outage", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		fc := k8sfake.NewClientset(&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "cp-3",
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
			},
		})
		var apiUp, fenced atomic.Bool
		apiUp.Store(true)
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			Client:         fc,
			NodeName:       "cp-3",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return apiUp.Load() },
			FenceFn:        func(context.Context) error { fenced.Store(true); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		// Observed CP role while healthy.
		sf.Cycle(context.Background())
		// Now simulate partition; stickyCP must still block fencing.
		apiUp.Store(false)
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		if fenced.Load() {
			t.Fatal("sticky CP label failed to block self-fence")
		}
	})
}

func TestMaintenanceHoldAndRecoveryAndDryRun(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	var activeClk atomic.Pointer[timex.Cell]
	nowFn := func() time.Time {
		if c := activeClk.Load(); c != nil {
			return c.Now()
		}
		return now
	}
	var p1Up, p2Up atomic.Bool
	p1Up.Store(true)
	p2Up.Store(true)
	p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, nowFn)
	p2 := startPeerServerWithClock(t, "worker-3", "", &p2Up, nowFn)

	t.Run("maintenance hold active prior to partition prevents fencing", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		var apiUp atomic.Bool
		apiUp.Store(true)
		coord := &nodecoord.Coord{
			Now: func() time.Time { return clk.Now() },
			GetNode: func(context.Context) (map[string]string, []string, error) {
				if !apiUp.Load() {
					return nil, nil, errors.New("partitioned")
				}
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: now.Add(15 * time.Minute).Format(time.RFC3339),
				}, nil, nil
			},
		}
		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			Coord:          coord,
			NodeName:       "worker-1",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return apiUp.Load() },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		// Pre-partition healthy cycle caches maintenance hold.
		sf.Cycle(context.Background())

		// Partition occurs; even after 20m, maintActiveBeforePartition blocks fencing.
		apiUp.Store(false)
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(20 * time.Minute) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(22 * time.Minute) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected maintenance hold prior to partition to block fence (armed=%v fenced=%d)", sf.armedSince, fenced.Load())
		}
	})

	t.Run("API recovery during 30s grace cancels fence", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		var apiUp atomic.Bool
		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName:       "worker-1",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return apiUp.Load() },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(90 * time.Second) })
		sf.Cycle(context.Background())
		if sf.armedSince.IsZero() {
			t.Fatal("expected armed at t=90s")
		}

		// Recover during 30s grace at t=105s.
		apiUp.Store(true)
		clk.Set(func() time.Time { return now.Add(105 * time.Second) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || !sf.unhealthySince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected recovery to disarm and cancel fence: armed=%v fenced=%d", sf.armedSince, fenced.Load())
		}

		// Also verify final pre-fire API re-check at t=120s cancels if API just recovered.
		apiUp.Store(false)
		clk.Set(func() time.Time { return now.Add(200 * time.Second) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(290 * time.Second) })
		sf.Cycle(context.Background()) // arms
		var calls int
		sf.cfg.APIHealthProbe = func(context.Context) bool {
			calls++
			// First probe in Cycle sees false, pre-fire re-check sees true!
			return calls >= 2
		}
		clk.Set(func() time.Time { return now.Add(325 * time.Second) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected pre-fire API recovery to cancel fence: armed=%v fenced=%d", sf.armedSince, fenced.Load())
		}
	})

	t.Run("dry-run logs without calling SyncFn or FenceFn", func(t *testing.T) {
		logs := captureLogs(t)
		clk := timex.NewCell(func() time.Time { return now })
		activeClk.Store(clk)
		var synced, fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName:       "worker-1",
			Enabled:        true,
			DryRun:         true,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return false },
			SyncFn:         func() { synced.Add(1) },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(90 * time.Second) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(125 * time.Second) })
		sf.Cycle(context.Background())

		if synced.Load() != 0 || fenced.Load() != 0 {
			t.Fatalf("dry-run called SyncFn/FenceFn: synced=%d fenced=%d", synced.Load(), fenced.Load())
		}
		if !strings.Contains(logs.String(), "[dry-run] would trigger self-fence") {
			t.Fatalf("dry-run log missing expected message:\n%s", logs.String())
		}
	})
}

func TestRunServesMeshEndpointAndStopsCleanly(t *testing.T) {
	// Pick a free ephemeral port on 127.0.0.1 for Run() listener test.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	sf, err := New(Config{
		Base:           subframe.Base{HostRoot: t.TempDir(), Interval: 50 * time.Millisecond},
		NodeName:       "worker-run",
		Enabled:        true,
		DryRun:         true,
		ListenAddr:     addr,
		Token:          "run-tok",
		APIHealthProbe: func(context.Context) bool { return true },
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sf.Run(ctx)
	}()

	var resp *http.Response
	hc := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s/v1/api-health", addr), nil)
		req.Header.Set("Authorization", "Bearer run-tok")
		resp, err = hc.Do(req)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		cancel()
		<-done
		t.Fatalf("GET /v1/api-health failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200", resp.StatusCode)
	}
	var out APIHealthResponse
	if err := json.UnmarshalRead(resp.Body, &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Node != "worker-run" || !out.APIHealthy {
		t.Fatalf("unexpected response: %+v", out)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
}

func TestSelfFenceHardeningRegressions(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	t.Run("SUB-01: nil client and probe refuses to arm or fence", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		var p1Up, p2Up atomic.Bool
		p1Up.Store(true)
		p2Up.Store(true)
		p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, clk.Now)
		p2 := startPeerServerWithClock(t, "worker-3", "", &p2Up, clk.Now)

		var fenced atomic.Int32
		sf, err := New(Config{
			Base:     subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName: "worker-1",
			Enabled:  true,
			DryRun:   false,
			Peers:    []string{p1.URL, p2.URL},
			FenceFn:  func(context.Context) error { fenced.Add(1); return nil },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(3 * time.Minute) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(5 * time.Minute) })
		sf.Cycle(context.Background())
		if !sf.armedSince.IsZero() || fenced.Load() != 0 {
			t.Fatalf("expected no arm/fence with nil client+probe, armed=%v fenced=%d", sf.armedSince, fenced.Load())
		}
	})

	t.Run("SUB-01: 401/403/404 from apiserver count as reachable", func(t *testing.T) {
		for _, status := range []struct {
			name string
			err  error
		}{
			{"401", apierrors.NewUnauthorized("expired token")},
			{"403", apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "worker-1", errors.New("rbac"))},
			{"404", apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, "worker-1")},
		} {
			fc := k8sfake.NewClientset()
			fc.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, status.err
			})
			sf, err := New(Config{
				Base:     subframe.Base{HostRoot: t.TempDir()},
				Client:   fc,
				NodeName: "worker-1",
				Enabled:  true,
			}, prometheus.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			if !sf.probeLocalAPI(context.Background()) {
				t.Fatalf("expected %s response to count as API-reachable", status.name)
			}
		}
	})

	t.Run("SUB-02: syncHost timeout proceeds to fence", func(t *testing.T) {
		clk := timex.NewCell(func() time.Time { return now })
		var p1Up, p2Up atomic.Bool
		p1Up.Store(true)
		p2Up.Store(true)
		p1 := startPeerServerWithClock(t, "worker-2", "", &p1Up, clk.Now)
		p2 := startPeerServerWithClock(t, "worker-3", "", &p2Up, clk.Now)

		unblockSync := make(chan struct{})
		t.Cleanup(func() { close(unblockSync) })
		var fenced atomic.Int32
		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: clk},
			NodeName:       "worker-1",
			Enabled:        true,
			DryRun:         false,
			Peers:          []string{p1.URL, p2.URL},
			APIHealthProbe: func(context.Context) bool { return false },
			SyncFn:         func() { <-unblockSync },
			FenceFn:        func(context.Context) error { fenced.Add(1); return nil },
			syncTimeout:    20 * time.Millisecond,
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(90 * time.Second) })
		sf.Cycle(context.Background())
		clk.Set(func() time.Time { return now.Add(125 * time.Second) })
		sf.Cycle(context.Background())
		if fenced.Load() != 1 {
			t.Fatalf("expected fence even when syncHost hung, fenced=%d", fenced.Load())
		}
	})

	t.Run("SUB-03: peer URL normalization, empty node, stale CheckedAt, and redirect rejection", func(t *testing.T) {
		for _, bad := range []string{
			"http://user:pass@10.0.0.1:9118",
			"http://10.0.0.1:9118/extra",
			"http://10.0.0.1:9118?dup=1",
			"http://10.0.0.1:9118#frag",
		} {
			if _, err := normalizePeers([]string{bad}); err == nil {
				t.Fatalf("expected normalizePeers to reject %q", bad)
			}
		}
		norm, err := normalizePeers([]string{"HTTP://HOST-A.LOCAL:9118/", "http://host-a.local:9118"})
		if err != nil || len(norm) != 1 || norm[0] != "http://host-a.local:9118" {
			t.Fatalf("normalizePeers host lowercase/dedup = (%v, %v)", norm, err)
		}

		// Empty node, stale CheckedAt, and HTTP 302 redirect all rejected.
		emptyNodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"node":"","api_healthy":true,"checked_at":%q}`, now.Format(time.RFC3339))
		}))
		defer emptyNodeSrv.Close()
		staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"node":"worker-stale","api_healthy":true,"checked_at":%q}`, now.Add(-5*time.Minute).Format(time.RFC3339))
		}))
		defer staleSrv.Close()
		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
		}))
		defer redirSrv.Close()

		sf, err := New(Config{
			Base:           subframe.Base{HostRoot: t.TempDir(), Clock: timex.NewCell(func() time.Time { return now })},
			NodeName:       "worker-1",
			Enabled:        true,
			Peers:          []string{emptyNodeSrv.URL, staleSrv.URL, redirSrv.URL},
			APIHealthProbe: func(context.Context) bool { return false },
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		healthy, responded := sf.queryPeerQuorum(context.Background())
		if healthy != 0 || responded != 0 {
			t.Fatalf("expected 0/0 valid peers, got healthy=%d responded=%d", healthy, responded)
		}
	})
}

func TestCycleReusesSingleNodeGetPerCycle(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	worker := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1"}}
	cs := k8sfake.NewSimpleClientset(worker)
	sf, err := New(Config{
		Base:     subframe.Base{HostRoot: t.TempDir(), Clock: timex.NewCell(func() time.Time { return now })},
		NodeName: "worker-1",
		Enabled:  true,
		Client:   cs,
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	sf.Cycle(context.Background())
	getCount := 0
	for _, a := range cs.Actions() {
		if a.GetVerb() == "get" && a.GetResource().Resource == "nodes" {
			getCount++
		}
	}
	if getCount != 1 {
		t.Fatalf("expected 1 Nodes().Get per cycle, got %d (%v)", getCount, cs.Actions())
	}

	// Control-plane label must also be caught on that single GET without issuing a second GET.
	cpNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name:   "cp-1",
		Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
	}}
	csCP := k8sfake.NewSimpleClientset(cpNode)
	sfCP, err := New(Config{
		Base:     subframe.Base{HostRoot: t.TempDir(), Clock: timex.NewCell(func() time.Time { return now })},
		NodeName: "cp-1",
		Enabled:  true,
		Client:   csCP,
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	sfCP.Cycle(context.Background())
	cpGets := 0
	for _, a := range csCP.Actions() {
		if a.GetVerb() == "get" && a.GetResource().Resource == "nodes" {
			cpGets++
		}
	}
	if cpGets != 1 {
		t.Fatalf("expected 1 Nodes().Get on CP detection, got %d", cpGets)
	}
	if !sfCP.stickyCP.Load() {
		t.Fatal("expected stickyCP to be set from single Nodes().Get")
	}
}
