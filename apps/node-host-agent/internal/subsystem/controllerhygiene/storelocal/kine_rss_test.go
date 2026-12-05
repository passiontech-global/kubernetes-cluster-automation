// kine_rss_test.go — HA-gated kine RSS leak guard tests.
package storelocal_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

const kineLeak2850MiB uint64 = 2918 << 20 // ~2.85 GiB (> 1536 MiB default)

func TestKineRSSSingleControllerObserveOnlyNoKill(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(e *env)
	}{
		{
			name: "empty_peer_api",
			mut: func(e *env) {
				e.H.Cfg.Hub.PeerAPI = ""
				e.H.Cfg.TotalControllers = 0
			},
		},
		{
			name: "total_controllers_1",
			mut: func(e *env) {
				e.H.Cfg.TotalControllers = 1
				e.Alive["https://10.0.0.2:6443/readyz"] = true
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
			tc.mut(e)
			e.MkProc(t, 2001, "kine",
				[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
			e.SetProcRSS(t, 2001, kineLeak2850MiB)

			for range 4 {
				e.H.Cycle(context.Background())
			}
			if len(e.Kills) != 0 || e.RstN() != 0 {
				t.Fatalf("%s: single-controller killed/restarted kine: kills=%v rst=%d",
					tc.name, e.Kills, e.RstN())
			}
			if !strings.Contains(e.LogLines(), "WARN: kine pid=2001") ||
				!strings.Contains(e.LogLines(), "single-controller") {
				t.Fatalf("%s: expected single-controller WARN log:\n%s", tc.name, e.LogLines())
			}
		})
	}
}

func TestKineRSSHAHealthyPeerEmbeddedSIGTERM(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.KinePool.Mode = cdeps.ModeEnforce
	e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
	e.Alive["https://10.0.0.2:6443/readyz"] = true
	e.EPReady = map[string]int{"10.0.0.2:6443": 2}
	e.MkProc(t, 2001, "kine",
		[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
	e.SetProcRSS(t, 2001, kineLeak2850MiB)

	// Cycles 1 & 2: below 3-cycle streak -> no kill.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("kill fired before 3-cycle streak: %v", e.Kills)
	}
	// Cycle 3: 3 consecutive cycles + healthy peer -> SIGTERM.
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 2001 || e.Kills[0].Sig != syscall.SIGTERM {
		t.Fatalf("kills=%v want [{2001 SIGTERM}]", e.Kills)
	}
	log := e.LogLines()
	if !strings.Contains(log, "ACTION: terminated kine pid=2001 (SIGTERM)") ||
		!strings.Contains(log, "rss_mib=2918") {
		t.Fatalf("ACTION log missing expected details:\n%s", log)
	}
}

func TestKineRSSHAHealthyPeerStandaloneRestartsKineService(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.KinePool.Mode = cdeps.ModeEnforce
	e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
	e.Alive["https://10.0.0.2:6443/readyz"] = true
	e.EPReady = map[string]int{"10.0.0.2:6443": 2}
	e.MkProc(t, 2002, "kine",
		[]string{"/usr/local/bin/kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
	// Place process in standalone kine.service cgroup (Phase-3 split host).
	testutil.WriteFile(t, filepath.Join(e.Proc, "2002", "cgroup"),
		"0::/system.slice/kine.service\n")
	e.SetProcRSS(t, 2002, kineLeak2850MiB)

	for range 3 {
		e.H.Cycle(context.Background())
	}
	if len(e.Kills) != 0 {
		t.Fatalf("standalone kine.service should restart unit, not signal pid: %v", e.Kills)
	}
	if e.RstN() != 1 || e.RstAt(0) != "kine.service" {
		t.Fatalf("restarts=%v want [kine.service]", e.Rst)
	}
	if !strings.Contains(e.LogLines(), "ACTION: restarting kine.service") {
		t.Fatalf("standalone restart ACTION not logged:\n%s", e.LogLines())
	}
}

func TestKineRSSHADeadPeerBlocksKill(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(e *env)
	}{
		{
			name: "peer_readyz_false",
			mut: func(e *env) {
				e.Alive["https://10.0.0.2:6443/readyz"] = false
				e.EPReady = map[string]int{"10.0.0.2:6443": 2}
			},
		},
		{
			name: "quorum_endpoints_below_2",
			mut: func(e *env) {
				e.Alive["https://10.0.0.2:6443/readyz"] = true
				e.EPReady = map[string]int{"10.0.0.2:6443": 1}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.CPHealthFn = func(_ context.Context, u string) bool { return e.Alive[u] }
			tc.mut(e)
			e.MkProc(t, 2001, "kine",
				[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
			e.SetProcRSS(t, 2001, kineLeak2850MiB)

			for range 4 {
				e.H.Cycle(context.Background())
			}
			if len(e.Kills) != 0 || e.RstN() != 0 {
				t.Fatalf("%s: dead peer did not block kine heal: kills=%v rst=%d",
					tc.name, e.Kills, e.RstN())
			}
			if !strings.Contains(e.LogLines(), "WARN: kine pid=2001") ||
				!strings.Contains(e.LogLines(), "unhealthy") {
				t.Fatalf("%s: expected unhealthy-peer WARN log:\n%s", tc.name, e.LogLines())
			}
		})
	}
}

func TestKineRSSCooldownRespected(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.KinePool.Mode = cdeps.ModeEnforce
	e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
	e.Alive["https://10.0.0.2:6443/readyz"] = true
	e.EPReady = map[string]int{"10.0.0.2:6443": 2}
	e.MkProc(t, 2001, "kine",
		[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
	e.SetProcRSS(t, 2001, kineLeak2850MiB)

	// First 3 cycles -> first SIGTERM, spends last-kine-rss-heal (1h).
	for range 3 {
		e.H.Cycle(context.Background())
	}
	if len(e.Kills) != 1 || e.Kills[0].Sig != syscall.SIGTERM {
		t.Fatalf("first kill missing: %v", e.Kills)
	}
	// 30m later -> inside 1h cooldown, 3 more leak cycles must NOT double kill.
	e.Now = e.Now.Add(30 * time.Minute)
	for range 3 {
		e.H.Cycle(context.Background())
	}
	if len(e.Kills) != 1 {
		t.Fatalf("cooldown failed to suppress second kill: %v", e.Kills)
	}
	// 1h+ after first kill -> next cycle kills again.
	e.Now = e.Now.Add(31 * time.Minute)
	e.H.Cycle(context.Background())
	if len(e.Kills) != 2 || e.Kills[1].Sig != syscall.SIGTERM {
		t.Fatalf("expected second SIGTERM after cooldown, got %v", e.Kills)
	}
}

func TestKineRSSDisabledAndTransientSpike(t *testing.T) {
	t.Run("disabled_zero", func(t *testing.T) {
		e := fixture(t)
		e.Alive["https://10.0.0.2:6443/readyz"] = true
		e.H.Cfg.KineRSS.MaxRSSMiB = 0
		e.MkProc(t, 2001, "kine",
			[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
		e.SetProcRSS(t, 2001, kineLeak2850MiB)
		for range 4 {
			e.H.Cycle(context.Background())
		}
		if len(e.Kills) != 0 {
			t.Fatalf("disabled kine RSS guard killed kine: %v", e.Kills)
		}
	})

	t.Run("transient_spike_resets_streak", func(t *testing.T) {
		e := fixture(t)
		e.Alive["https://10.0.0.2:6443/readyz"] = true
		e.MkProc(t, 2001, "kine",
			[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)

		e.SetProcRSS(t, 2001, kineLeak2850MiB)
		e.H.Cycle(context.Background())
		e.H.Cycle(context.Background())
		// Drop below threshold -> streak resets.
		e.SetProcRSS(t, 2001, 512<<20)
		e.H.Cycle(context.Background())
		// 2 more high cycles -> still below 3 consecutive.
		e.SetProcRSS(t, 2001, kineLeak2850MiB)
		e.H.Cycle(context.Background())
		e.H.Cycle(context.Background())
		if len(e.Kills) != 0 {
			t.Fatalf("transient spike killed kine: %v", e.Kills)
		}
	})
}

// ModeOff tracks the streak and logs observe-only without killing,
// restarting, or spending the heal cooldown budget even when the HA peer
// gate is healthy.
func TestKineRSSModeOffObserveOnlyNoKill(t *testing.T) {
	for _, tc := range []struct {
		name       string
		standalone bool
	}{
		{name: "embedded"},
		{name: "standalone", standalone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.KinePool.Mode = cdeps.ModeOff
			e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
			e.Alive["https://10.0.0.2:6443/readyz"] = true
			e.EPReady = map[string]int{"10.0.0.2:6443": 2}
			e.MkProc(t, 2001, "kine",
				[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
			if tc.standalone {
				testutil.WriteFile(t, filepath.Join(e.Proc, "2001", "cgroup"),
					"0::/system.slice/kine.service\n")
			}
			e.SetProcRSS(t, 2001, kineLeak2850MiB)

			for range 4 {
				e.H.Cycle(context.Background())
			}
			if len(e.Kills) != 0 || e.RstN() != 0 {
				t.Fatalf("%s: ModeOff mutated kine: kills=%v rst=%d",
					tc.name, e.Kills, e.RstN())
			}
			if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateKineRSSHeal)); got != 0 {
				t.Fatalf("%s: ModeOff spent heal cooldown budget: %d", tc.name, got)
			}
			if got := e.H.State.Counter(cdeps.FileCtrKineRSS); got != 4 {
				t.Fatalf("%s: FileCtrKineRSS=%d want 4", tc.name, got)
			}
			if n := e.CountLogLines("observe-only (mode=off)"); n != 1 {
				t.Fatalf("%s: observe-only log count=%d want 1:\n%s",
					tc.name, n, e.LogLines())
			}

			// Dropping back under MaxRSSMiB clears the counter and suspect key.
			e.SetProcRSS(t, 2001, 512<<20)
			e.H.Cycle(context.Background())
			if got := e.H.State.Counter(cdeps.FileCtrKineRSS); got != 0 {
				t.Fatalf("%s: FileCtrKineRSS after recovery=%d want 0", tc.name, got)
			}
		})
	}
}

func TestKineRSSFailClosedHTTP503AndUnreadableEndpoints(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	peerHost := strings.TrimPrefix(srv.URL, "https://")

	t.Run("http_503_readyz_blocks_heal", func(t *testing.T) {
		e := fixture(t)
		// Default CPHealthFn (probee.HTTP2xx) must reject HTTP 503.
		e.H.Cfg.Hub.PeerAPI = peerHost
		e.EPReady = map[string]int{peerHost: 2}
		e.MkProc(t, 2001, "kine",
			[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
		e.SetProcRSS(t, 2001, kineLeak2850MiB)

		for range 4 {
			e.H.Cycle(context.Background())
		}
		if len(e.Kills) != 0 || e.RstN() != 0 {
			t.Fatalf("HTTP 503 /readyz allowed kine heal: kills=%v rst=%d", e.Kills, e.RstN())
		}
		if !strings.Contains(e.LogLines(), "unhealthy") {
			t.Fatalf("expected unhealthy-peer WARN log:\n%s", e.LogLines())
		}
	})

	t.Run("unreadable_endpoints_fail_closed", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
		e.EPReady = nil // APIServerReadyEndpoints returns (0, false)
		e.MkProc(t, 2001, "kine",
			[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
		e.SetProcRSS(t, 2001, kineLeak2850MiB)

		for range 4 {
			e.H.Cycle(context.Background())
		}
		if len(e.Kills) != 0 || e.RstN() != 0 {
			t.Fatalf("unreadable endpoints allowed kine heal: kills=%v rst=%d", e.Kills, e.RstN())
		}
	})
}

func TestKineRSSKillAndRestartFailureSuppressActionAndMetric(t *testing.T) {
	t.Run("embedded_kill_failure_suppresses_action_and_metric", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.KinePool.Mode = cdeps.ModeEnforce
		e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
		e.Alive["https://10.0.0.2:6443/readyz"] = true
		e.EPReady = map[string]int{"10.0.0.2:6443": 2}
		e.H.Cfg.KillFn = func(int, syscall.Signal) error { return errors.New("operation not permitted") }
		e.MkProc(t, 2001, "kine",
			[]string{"kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
		e.SetProcRSS(t, 2001, kineLeak2850MiB)

		for range 3 {
			e.H.Cycle(context.Background())
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKinePool, "kill_kine_rss")); v != 0 {
			t.Fatalf("kill_kine_rss=%v want 0 when KillPIDVerified fails", v)
		}
		log := e.LogLines()
		if strings.Contains(log, "ACTION:") {
			t.Fatalf("unexpected ACTION log when kill failed:\n%s", log)
		}
		if !strings.Contains(log, "kill kine pid=2001 failed:") {
			t.Fatalf("expected kill failure log:\n%s", log)
		}
	})

	t.Run("standalone_restart_failure_suppresses_action_and_metric", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.KinePool.Mode = cdeps.ModeEnforce
		e.H.Cfg.CPHealthFn = func(context.Context, string) bool { return true }
		e.Alive["https://10.0.0.2:6443/readyz"] = true
		e.EPReady = map[string]int{"10.0.0.2:6443": 2}
		origExec := e.H.Cfg.HostExecFn
		e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, timeout time.Duration, name string, args ...string) (string, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
				return "", errors.New("systemd dbus unavailable")
			}
			return origExec(ctx, combined, timeout, name, args...)
		}
		e.MkProc(t, 2002, "kine",
			[]string{"/usr/local/bin/kine", "--endpoint=postgres://10.0.0.9:6432/kine"}, 1000)
		testutil.WriteFile(t, filepath.Join(e.Proc, "2002", "cgroup"),
			"0::/system.slice/kine.service\n")
		e.SetProcRSS(t, 2002, kineLeak2850MiB)

		for range 3 {
			e.H.Cycle(context.Background())
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckKinePool, "restart_kine_rss")); v != 0 {
			t.Fatalf("restart_kine_rss=%v want 0 when Restart fails", v)
		}
		log := e.LogLines()
		if strings.Contains(log, "ACTION:") {
			t.Fatalf("unexpected ACTION log when restart failed:\n%s", log)
		}
		if !strings.Contains(log, "restart kine.service failed:") {
			t.Fatalf("expected restart failure log:\n%s", log)
		}
	})
}
