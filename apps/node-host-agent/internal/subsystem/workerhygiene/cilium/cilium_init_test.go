// cilium_init_test.go — check 35 reserved:init endpoint-stuck kill.
package cilium_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestCiliumInitStuckKills(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9400)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	latch := filepath.Join(e.StateDir, "state-cilium-init-stuck")

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("init-stuck latch on first cycle")
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("init-stuck latch missing: %v", err)
	}
	if len(e.Kills) != 1 || e.Kills[0].PID != 9400 {
		t.Fatalf("cilium-agent not killed for init-stuck, kills=%v", e.Kills)
	}
}

func TestCiliumInitStuckTransientNoKill(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9401)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	e.H.Cycle(context.Background())
	// Endpoint resolves before the second cycle — transient, reset.
	e.UnixBody = []byte(`[]`)
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatal("transient init endpoint killed the agent")
	}
	if wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails != 0 {
		t.Fatalf("counter=%d want 0 after recovery", wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails)
	}
}

func TestCiliumInitStuckInconclusiveKeepsCounter(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9402)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	e.H.Cycle(context.Background())
	if wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails != 1 {
		t.Fatalf("counter=%d want 1", wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails)
	}
	// Endpoint list fails → inconclusive: counter kept, not reset.
	e.UnixErr = errors.New("socket dead")
	e.H.Cycle(context.Background())
	if wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails != 1 {
		t.Fatalf("counter=%d want 1 (inconclusive keeps)", wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).Fails)
	}
}

// --- Run gates and remedy tails (bare CycleEnv rounds) ---

func initCycle(apiok bool) *wdeps.CycleEnv {
	return &wdeps.CycleEnv{APIOK: apiok, WorkerActive: true}
}

// TestCiliumInitGatedAndUnreachable: the k0sworker gate stands the
// check down; an unreadable task root aborts with the streak kept.
func TestCiliumInitGatedAndUnreachable(t *testing.T) {
	// Worker gate down → no socket read at all.
	e := fixture(t)
	e.H.Cfg.Seams.Cilium.UnixGet = func(context.Context, string, string) ([]byte, error) {
		t.Error("endpoint query ran with the worker gate down")
		return nil, nil
	}
	wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit).
		Run(context.Background(), &wdeps.CycleEnv{})

	// ctr unreachable → inconclusive abort, evidence kept.
	e = fixture(t)
	e.MkCiliumTask(t, 9420)
	e.H.Cfg.CtrTaskRoot = filepath.Join(e.CtrDir, "gone")
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Fails = 1
	c.Run(context.Background(), initCycle(true))
	if c.Fails != 1 {
		t.Fatalf("Fails=%d want 1 after the unreachable-root abort", c.Fails)
	}
}

// TestCiliumInitNoTasksResets: no cilium-agent container → nothing to
// wedge, the streak and latch clear (L10).
func TestCiliumInitNoTasksResets(t *testing.T) {
	e := fixture(t)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	e.H.State.Enter(latchdefs.LatchCiliumInitStuck, "stale")
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Fails = 5
	c.Run(context.Background(), initCycle(true))
	if c.Fails != 0 {
		t.Fatalf("Fails=%d want 0 on zero-container clear", c.Fails)
	}
	if e.H.State.Exists(latchdefs.LatchCiliumInitStuck) {
		t.Fatal("LatchCiliumInitStuck not cleared on zero-container path")
	}
}

// TestCiliumInitRemedyGates: the SIGKILL tail is gated by the API,
// the node-overloaded latch and the shared restart budget — each
// skip is logged with its own reason, the latch still arms for NPD.
func TestCiliumInitRemedyGates(t *testing.T) {
	// API unreachable — the restarted agent could not resync.
	e := fixture(t)
	e.MkCiliumTask(t, 9421)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(false))
	c.Run(context.Background(), initCycle(false))
	if len(e.Kills) != 0 || c.Fails != 2 {
		t.Fatalf("kills=%v fails=%d want 0 kills and the streak kept", e.Kills, c.Fails)
	}
	if !strings.Contains(e.LogLines(t), "API unreachable — skip kill") {
		t.Fatalf("missing API-gate line:\n%s", e.LogLines(t))
	}

	// Node overloaded — the restart gate holds.
	e = fixture(t)
	e.MkCiliumTask(t, 9422)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	e.H.State.Enter(latchdefs.LatchNodeOverloaded, "")
	c = wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v under node-overloaded", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "node overloaded — skip kill") {
		t.Fatalf("missing overload line:\n%s", e.LogLines(t))
	}

	// Restart cooldown — the shared budget bounds the kill.
	e = fixture(t)
	e.MkCiliumTask(t, 9423)
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	e.H.State.RateSpend("last-cilium-restart")
	c = wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v inside the restart cooldown", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "restart cooldown — skip kill") {
		t.Fatalf("missing cooldown line:\n%s", e.LogLines(t))
	}
	if !e.H.State.Exists(latchdefs.LatchCiliumInitStuck) {
		t.Fatal("init-stuck latch must arm even when every kill gate skips")
	}
}

// TestCiliumInitDeadTaskNoKill: a task dir whose init is gone gives
// the remedy nothing to signal — the suspect line replaces the kill.
func TestCiliumInitDeadTaskNoKill(t *testing.T) {
	e := fixture(t)
	e.MkTask(t, wdepstest.UIDC, "cilium-agent", 9424) // pid never live
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v against a dead task", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "no running task to kill") {
		t.Fatalf("missing no-kill line:\n%s", e.LogLines(t))
	}
}

func TestCiliumH11RefusesRecycledPIDAndWrongCgroup(t *testing.T) {
	// Wrong cgroup (PID recycled onto non-container process) -> refuse SIGKILL.
	e := fixture(t)
	e.MkCiliumTask(t, 9430)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9430", "cgroup"), "0::/system.slice/unrelated.service\n")
	e.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if len(e.Kills) != 0 {
		t.Fatalf("SIGKILLed PID whose cgroup lacked task ID: %+v", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "not in container cgroup") {
		t.Fatalf("missing cgroup-refusal log:\n%s", e.LogLines(t))
	}

	// Starttime changed between BuildTaskMap and kill -> KillPIDVerified refuses SIGKILL.
	e2 := fixture(t)
	e2.MkCiliumTask(t, 9431)
	e2.UnixBody = []byte(`[{"id":1,"status":{"identity":{"labels":["reserved:init"]}}}]`)
	c2 := wdepstest.Check[*cilium.CiliumInitCheck](e2.H, wdeps.CheckCiliumInit)
	tasks, _ := e2.H.BuildTaskMap()
	wdepstest.WriteFile(t, filepath.Join(e2.ProcDir, "9431", "stat"),
		"9431 (fakeproc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0")
	c2.Run(context.Background(), &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return tasks, true },
	})
	c2.Run(context.Background(), &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return tasks, true },
	})
	if len(e2.Kills) != 0 {
		t.Fatalf("SIGKILLed PID whose starttime changed: %+v", e2.Kills)
	}
}

func TestCiliumInitIgnoresPolicyLogMentionsAndAbortsMalformedJSON(t *testing.T) {
	// "reserved:init" in status.policy / status.log must NOT count when
	// status.identity.labels is normal pod labels.
	e := fixture(t)
	e.MkCiliumTask(t, 9440)
	e.UnixBody = []byte(`[{
		"id": 10,
		"status": {
			"state": "ready",
			"identity": {"id": 500, "labels": ["k8s:app=web"]},
			"policy": {"realized": {"l4": {"ingress": [{"derived-from-rules": [["reserved:init"]]}]}}},
			"log": [{"state": "waiting-for-identity", "message": "transitioned from reserved:init"}]
		}
	}]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if c.Fails != 0 || len(e.Kills) != 0 {
		t.Fatalf("false positive on policy/log reserved:init mention: fails=%d kills=%v", c.Fails, e.Kills)
	}

	// Malformed JSON aborts without clearing prior Fails streak.
	c.Fails = 1
	e.UnixBody = []byte(`not-json`)
	c.Run(context.Background(), initCycle(true))
	if c.Fails != 1 {
		t.Fatalf("Fails=%d want 1 preserved on malformed /v1/endpoint JSON", c.Fails)
	}
}

func TestCiliumInitFiltersTeardownStatesAndCountsReadyReservedInit(t *testing.T) {
	// H-14: Teardown endpoints ("disconnecting", "disconnected") and "ready"
	// endpoints with resolved pod identity MUST NOT count even if status.log
	// mentions reserved:init. Conversely, "ready" endpoints still carrying
	// reserved:init (id==5 or label "reserved:init") — the real Cilium
	// informer-wedge signature — MUST be counted and trigger agent kill.
	e := fixture(t)
	e.MkCiliumTask(t, 9450)
	e.UnixBody = []byte(`[
		{
			"id": 10,
			"status": {
				"state": "disconnected",
				"identity": {"id": 5, "labels": ["reserved:init"]},
				"log": [{"state": "waiting-for-identity", "message": "Identity of endpoint changed from reserved:init"}]
			}
		},
		{
			"id": 11,
			"status": {
				"state": "disconnecting",
				"identity": {"id": 5, "labels": ["reserved:init"]}
			}
		},
		{
			"id": 12,
			"status": {
				"state": "Ready",
				"identity": {"id": 500, "labels": ["k8s:app=web"]},
				"log": [{"message": "reserved:init"}]
			}
		}
	]`)
	c := wdepstest.Check[*cilium.CiliumInitCheck](e.H, wdeps.CheckCiliumInit)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if c.Fails != 0 || len(e.Kills) != 0 {
		t.Fatalf("teardown/resolved endpoints triggered false positive: fails=%d kills=%v", c.Fails, e.Kills)
	}

	// Real Cilium informer wedge: endpoint transitioned to status.state="ready"
	// while still carrying numeric identity id==5 / label "reserved:init".
	e.UnixBody = []byte(`[{
		"id": 13,
		"status": {
			"state": "ready",
			"identity": {"id": 5, "labels": ["reserved:init"]}
		}
	}]`)
	c.Run(context.Background(), initCycle(true))
	c.Run(context.Background(), initCycle(true))
	if len(e.Kills) != 1 || e.Kills[0].PID != 9450 {
		t.Fatalf("ready reserved:init wedged endpoint did not kill agent: kills=%+v", e.Kills)
	}

	// Numeric identity id==5 (omitting labels) in waiting-for-identity also counts.
	e2 := fixture(t)
	e2.MkCiliumTask(t, 9451)
	e2.UnixBody = []byte(`[{
		"id": 14,
		"status": {
			"state": "waiting-for-identity",
			"identity": {"id": 5}
		}
	}]`)
	c2 := wdepstest.Check[*cilium.CiliumInitCheck](e2.H, wdeps.CheckCiliumInit)
	c2.Run(context.Background(), initCycle(true))
	c2.Run(context.Background(), initCycle(true))
	if len(e2.Kills) != 1 || e2.Kills[0].PID != 9451 {
		t.Fatalf("numeric id==5 stuck endpoint did not kill agent: kills=%+v", e2.Kills)
	}
}
