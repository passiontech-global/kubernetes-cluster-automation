// cilium_envoy_test.go — B1 cilium-envoy readiness kill +
// agent/envoy coupled restart.
package cilium_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// --- B1: cilium-envoy ---

// mkCiliumContainer registers a cilium container task dir named
// like the container (cilium-agent / cilium-envoy) with a live pid.
// The config.json carries the pod-uid annotation like a real CRI
// task — the shared task map only indexes uid-annotated dirs.
func mkCiliumContainer(t *testing.T, e *env, name string, pid int) {
	t.Helper()
	e.MkLiveTask(t, wdepstest.UIDF, name, pid)
}

func TestCiliumEnvoyUnreadyKillAfterConsec(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	mkCiliumContainer(t, e, "cilium-envoy", 555)
	e.Status["http://127.0.0.1:9964/ready"] = 503
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	if !e.H.State.Exists("cilium-envoy-down") {
		t.Fatal("state-cilium-envoy-down should latch after 2 unready cycles")
	}
	found := false
	for _, k := range e.Kills {
		if k.PID == 555 && k.Sig == syscall.SIGKILL {
			found = true
		}
	}
	if !found {
		t.Fatal("envoy pid should be SIGKILLed after ConsecNeeded unready cycles")
	}
}

func TestCiliumEnvoyKilledWithAgent(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	mkCiliumContainer(t, e, "cilium-agent", 444)
	mkCiliumContainer(t, e, "cilium-envoy", 555)
	e.Probes["http://127.0.0.1:9879/healthz"] = errors.New("down")
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	killed := map[int]bool{}
	for _, k := range e.Kills {
		if k.Sig == syscall.SIGKILL {
			killed[k.PID] = true
		}
	}
	if !killed[444] || !killed[555] {
		t.Fatalf("agent kill must restart envoy too; kills=%v", e.Kills)
	}
}

// TestCiliumEnvoyCooldownSkipsKill: the last-cilium-envoy-restart
// budget bounds the bounce — after one kill the next unready streak
// only logs the cooldown skip.
func TestCiliumEnvoyCooldownSkipsKill(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	mkCiliumContainer(t, e, "cilium-envoy", 556)
	e.Status["http://127.0.0.1:9964/ready"] = 503
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	kills := 0
	for _, k := range e.Kills {
		if k.PID == 556 && k.Sig == syscall.SIGKILL {
			kills++
		}
	}
	if kills != 1 {
		t.Fatalf("kills=%d want exactly 1 after the first confirmed streak", kills)
	}
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	if !strings.Contains(e.LogLines(t), "restart cooldown (<30m)") {
		t.Fatalf("missing cooldown skip line:\n%s", e.LogLines(t))
	}
	if got := len(e.Kills); got != 1 {
		t.Fatalf("a second kill fired inside the cooldown: kills=%v", e.Kills)
	}
}

// TestCiliumEnvoyNoLiveTaskKillSkipped: a task dir whose init is gone
// leaves the restart nothing to signal — the suspect line replaces it.
func TestCiliumEnvoyNoLiveTaskKillSkipped(t *testing.T) {
	e := fixture(t)
	e.MkTask(t, wdepstest.UIDE, "cilium-envoy", 557) // pid never live
	e.Status["http://127.0.0.1:9964/ready"] = 503
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v against a dead task", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "no running task to kill") {
		t.Fatalf("missing no-kill line:\n%s", e.LogLines(t))
	}
}

func TestW019CiliumEnvoyCtxCancelAbortsNoLatchNoKill(t *testing.T) {
	t.Run("probe_cancelled_ctx_aborts_before_latch", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Cilium.EnvoyAdminURL = ""
		mkCiliumContainer(t, e, "cilium-envoy", 558)
		ctx, cancel := context.WithCancel(context.Background())
		e.H.Cfg.Seams.Probe.ProbeHTTPStatus = func(context.Context, string, string, time.Duration) (int, error) {
			cancel()
			return 0, context.Canceled
		}

		chk := wdepstest.Check[*cilium.CiliumEnvoyCheck](e.H, wdeps.CheckCiliumEnvoy)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if e.H.State.Exists(latchdefs.LatchCiliumEnvoyDown) {
			t.Fatal("cancelled ctx must not latch cilium-envoy-down")
		}
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none on cancelled ctx", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumEnvoy, "abort")); got != 2 {
			t.Fatalf("abort cycles=%v want 2", got)
		}
	})

	t.Run("timeout_during_hold_aborts_before_sigkill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Cilium.EnvoyAdminURL = ""
		mkCiliumContainer(t, e, "cilium-envoy", 559)
		e.Status["http://127.0.0.1:9964/ready"] = 503
		chk := wdepstest.Check[*cilium.CiliumEnvoyCheck](e.H, wdeps.CheckCiliumEnvoy)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})

		ctx, cancel := context.WithCancel(context.Background())
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				cancel()
				return nil, context.Canceled
			},
		}
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none when ctx cancelled in HoldEmergencyHeal", e.Kills)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "last-cilium-envoy-restart")); !os.IsNotExist(err) {
			t.Fatal("last-cilium-envoy-restart budget must not be spent on aborted ctx")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumEnvoy, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
	})

	t.Run("agent_killed_cancelled_ctx_with_cached_hold_or_timeout_aborts", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Cilium.EnvoyAdminURL = ""
		mkCiliumContainer(t, e, "cilium-envoy", 560)
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
				}, nil
			},
		}
		// Warm the cached maintenance window.
		_ = e.H.Deps.HoldEmergencyHeal(context.Background())

		e.H.Deps.CiliumAgentKilled = true
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		chk := wdepstest.Check[*cilium.CiliumEnvoyCheck](e.H, wdeps.CheckCiliumEnvoy)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none on cancelled ctx", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumEnvoy, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 (must not return ok on cached maintenance with cancelled ctx)", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumEnvoy, "ok")); got != 0 {
			t.Fatalf("ok cycles=%v want 0", got)
		}
	})
}
