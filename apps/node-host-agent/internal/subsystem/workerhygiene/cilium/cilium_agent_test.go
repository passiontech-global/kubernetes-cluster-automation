// cilium_agent_test.go — check 32 cilium-agent healthz kill.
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
)

func TestCiliumDownKillsAgent(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9300)
	e.Probes[wdeps.DefaultCiliumHealthzURL] = errors.New("refused")
	latch := filepath.Join(e.StateDir, "state-cilium-agent-down")

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch missing on first healthz fail: %v", err)
	}
	if len(e.Kills) != 0 {
		t.Fatal("agent killed before ConsecNeeded")
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 9300 || e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("agent not SIGKILLed, kills=%v", e.Kills)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-cilium-restart")); err != nil {
		t.Fatal("cilium restart budget not spent")
	}
	if !strings.Contains(e.LogLines(t), "killed cilium-agent container") {
		t.Fatalf("missing kill log:\n%s", e.LogLines(t))
	}
}

func TestCiliumNoContainerClearsLatch(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "state-cilium-agent-down"), "1\n")
	// No cilium-agent task dirs → node runs no cilium → stale latch
	// from a false positive must clear.
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-cilium-agent-down")); !os.IsNotExist(err) {
		t.Fatal("latch kept on a node without cilium")
	}
}

func TestW019CiliumAgentCtxCancelAbortsNoLatchNoKill(t *testing.T) {
	t.Run("probe_cancelled_ctx_aborts_before_latch", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 9301)
		e.Probes[wdeps.DefaultCiliumHealthzURL] = errors.New("cancelled")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		chk := wdepstest.Check[*cilium.CiliumCheck](e.H, wdeps.CheckCilium)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if e.H.State.Exists(latchdefs.LatchCiliumAgentDown) {
			t.Fatal("cancelled ctx must not enter cilium-agent-down latch")
		}
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none on cancelled ctx", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCilium, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
	})

	t.Run("timeout_during_hold_aborts_before_sigkill", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 9302)
		e.Probes[wdeps.DefaultCiliumHealthzURL] = errors.New("refused")
		chk := wdepstest.Check[*cilium.CiliumCheck](e.H, wdeps.CheckCilium)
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
		if _, err := os.Stat(filepath.Join(e.StateDir, "last-cilium-restart")); !os.IsNotExist(err) {
			t.Fatal("last-cilium-restart budget must not be spent on aborted ctx")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCilium, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
	})
}
