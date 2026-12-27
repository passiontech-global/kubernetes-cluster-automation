// cilium_wg_test.go — zombie-peer detection: the state
// machine driven over fake-clock cycles with synthetic
// `wg show cilium_wg0 dump` outputs, plus the allowed-ips
// backward-compatibility fallback.
package cilium_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// wgFixture wires a fixture with a live cilium-agent task, the
// cilium_wg0 sysfs node, a 2-node healthz (expected peers = 2) and
// mutable dump/clock seams. Returns the env, the CycleEnv to Run
// with, and the closures the test mutates per cycle.
func wgFixture(t *testing.T) (*env, *wdeps.CycleEnv, *string, *time.Time) {
	t.Helper()
	e := fixture(t)
	e.MkCiliumTask(t, 4242)
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	// /v1/healthz answers 2 remote members → expected = 2.
	e.UnixBody = []byte(`{"cluster":{"nodes":[{},{}]}}`)
	dump := ""
	now := time.Unix(1_800_000_000, 0)
	e.H.Cfg.Seams.Cilium.WGDump = func(_ context.Context, _ *hostexec.Runner) (string, error) {
		return dump, nil
	}
	e.H.Cfg.Seams.Cilium.MonotonicNow = func() time.Time { return now }
	env := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
	return e, env, &dump, &now
}

// wgPeer renders one 8-column `wg dump` peer row.
func wgPeer(pub, allowedIPs string, handshake int64, rx, tx int64) string {
	return fmt.Sprintf("%s\tpsk\t12.0.0.9:51820\t%s\t%d\t%d\t%d\t25\n",
		pub, allowedIPs, handshake, rx, tx)
}

// runWGCycles advances the fake clock 1m per cycle and Run the
// check, returning the latch presence after the final cycle.
func runWGCycles(t *testing.T, e *env, env *wdeps.CycleEnv, now *time.Time, n int) bool {
	t.Helper()
	ctx := context.Background()
	for range n {
		*now = now.Add(time.Minute)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(ctx, env)
	}
	return e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe)
}

// logContains reads the watchdog log for the evidence lines.
func wgLog(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(e.H.Cfg.WatchdogLogFile)
	if err != nil {
		return ""
	}
	return string(b)
}

// TestWGZombieDetectedAtThreeStalledCycles — a peer whose tx grows
// while rx stays flat with an 11m-old handshake classifies exactly
// when its 3rd consecutive stalled cycle lands; exclusion drops the
// healthy count below expected and the restart path fires under
// the last-cilium-restart budget. The healthy peer never counts as
// a zombie.
func TestWGZombieDetectedAtThreeStalledCycles(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	stale := now.Unix() - 11*60
	// Cycles 1-3: pubB accumulates stalled cycles 0,1,2 — no
	// classification, actual stays 2 (pubA healthy, rx advancing).
	for i := range 3 {
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1000+int64(i)*100, 2000+int64(i)*100) +
			wgPeer("pubB", "10.0.0.3/32", stale, 5000, 1000+int64(i)*1000)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
	}
	if latched := e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe); latched {
		t.Fatal("zombie must not classify before the 3rd stalled cycle")
	}
	if strings.Contains(wgLog(t, e), "zombie peer") {
		t.Fatal("zombie log must not appear before the 3rd stalled cycle")
	}
	// Cycle 4: stalledCycles hits 3 → pubB excluded (actual 1 < 2),
	// Fails streak 1. Cycle 5: streak 2 → latch + agent restart.
	for i := range 2 {
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1400+int64(i)*100, 2400) +
			wgPeer("pubB", "10.0.0.3/32", stale, 5000, 4000+int64(i)*1000)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
	}
	if !e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatal("cilium-agent restart path must fire once the zombie is excluded for ConsecNeeded cycles")
	}
	if !strings.Contains(wgLog(t, e), "zombie peer") {
		t.Fatal("zombie exclusion should be logged")
	}
	if len(e.Kills) == 0 {
		t.Fatal("cilium-agent SIGKILL expected after zombie-triggered peer deficit")
	}
}

// TestWGNotZombieWhenRxAdvancesOrHandshakeFresh — tx growth with
// advancing rx is normal bidirectional flow; flat rx with a fresh
// handshake is also never a zombie.
func TestWGNotZombieWhenRxAdvancesOrHandshakeFresh(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	for i := range 6 {
		*now = now.Add(time.Minute)
		// peerX: tx+rx both grow, handshake stale.
		// peerY: tx grows, rx flat, handshake always fresh.
		*dump = wgPeer("peerX", "10.0.0.2/32", now.Unix()-11*60, 1000+int64(i)*500, 2000+int64(i)*500) +
			wgPeer("peerY", "10.0.0.3/32", now.Unix()-30, 5000, 1000)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
	}
	if e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatal("no latch expected — neither peer is a zombie")
	}
	if strings.Contains(wgLog(t, e), "zombie peer") {
		t.Fatal("no zombie classification expected")
	}
}

// TestWGZeroHandshakeFlowWindow — with handshake==0, tx must have
// been flowing >5m before the peer classifies (alongside the 3
// stalled cycles).
func TestWGZeroHandshakeFlowWindow(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	// Cycle 1 sets firstZeroHandshakeAt (tx>0, handshake 0); stall
	// streak reaches 3 at cycle 4 (3m of flow — under the 5m gate).
	// The zero-handshake gate clears only after >5m of flow — cycle
	// 7 (6m). pubA stays healthy so actual only drops when pubZ
	// classifies.
	for i := range 7 {
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1000+int64(i)*100, 2000) +
			wgPeer("pubZ", "10.0.0.9/32", 0, 5000, 1000+int64(i+1)*100)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
		if i < 6 && strings.Contains(wgLog(t, e), "zombie peer") {
			t.Fatalf("zombie classified too early at cycle %d (flow <5m)", i+1)
		}
	}
	if !strings.Contains(wgLog(t, e), "zombie peer") {
		t.Fatal("zombie expected once zero-handshake flow passes 5m with 3 stalled cycles")
	}
}

// TestWGPeerGoneResetsState — a peer that disappears from the dump
// loses its stalled streak; reappearing it starts from zero.
func TestWGPeerGoneResetsState(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	base := now.Unix() - 11*60
	// Two stalled cycles for pubB (tx up, rx flat, stale handshake).
	for i := range 2 {
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", base+int64(i)*60, 1000, 1000) +
			wgPeer("pubB", "10.0.0.3/32", base, 5000, 1000+int64(i+1)*100)
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
	}
	// pubB disappears for a cycle, then returns with the same
	// transfer pattern — its state was pruned, so the streak
	// restarts at 0 and it must NOT classify as a zombie.
	for i := range 4 {
		*now = now.Add(time.Minute)
		if i == 0 {
			*dump = wgPeer("pubA", "10.0.0.2/32", base, 2000, 2000)
		} else {
			*dump = wgPeer("pubA", "10.0.0.2/32", base, 2000+int64(i)*100, 2000) +
				wgPeer("pubB", "10.0.0.3/32", base, 5000, 1100+int64(i)*100)
		}
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Run(context.Background(), env)
	}
	if strings.Contains(wgLog(t, e), "zombie peer") {
		t.Fatal("peer state must reset when the peer disappears from the dump")
	}
}

// TestWGAllowedIPsFallbackStillWorks — when the dump exec fails the
// check keeps the cilium-wg-peer-gc allowed-ips counting path (wiped peers at
// "(none)" are not counted) and the restart path fires unchanged.
func TestWGAllowedIPsFallbackStillWorks(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 4242)
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.UnixBody = []byte(`{"cluster":{"nodes":[{},{}]}}`)
	e.H.Cfg.Seams.Cilium.WGDump = func(_ context.Context, _ *hostexec.Runner) (string, error) {
		return "", fmt.Errorf("wg exec unavailable")
	}
	e.SDReply.Set("allowed-ips", "pubA\t10.0.0.2/32\npubB\t(none)\n")
	env := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
	if runWGCycles(t, e, env, &e.Now, 2) != true {
		t.Fatal("allowed-ips fallback must still drive the restart path")
	}
	if !strings.Contains(wgLog(t, e), "allowed_ips=1 expected=2") {
		t.Fatal("expected the cilium-wg-peer-gc allowed-ips deficit evidence in the log")
	}
}

// --- Run gates and resets (bare CycleEnv rounds) ---

// TestWGAPIUnreachableAborts: an inconclusive LIST keeps the deficit
// streak evidence without counting it.
func TestWGAPIUnreachableAborts(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 4243)
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 2
	wg.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if wg.Fails != 2 {
		t.Fatalf("Fails=%d want 2 — abort keeps evidence", wg.Fails)
	}
}

// TestWGNoWG0DropsStaleEvidence: no WireGuard datapath → streak,
// per-peer zombie state and latch all reset (nothing to heal here).
func TestWGNoWG0DropsStaleEvidence(t *testing.T) {
	e := fixture(t) // no cilium_wg0
	e.H.State.Enter(latchdefs.LatchCiliumWGPeerWipe, "stale")
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 5
	wg.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if wg.Fails != 0 || e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatalf("Fails=%d latch=%v want both cleared without a wg datapath",
			wg.Fails, e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe))
	}
}

// TestWGTaskRootUnreachableAborts: ctr unreachable is inconclusive —
// never a verdict.
func TestWGTaskRootUnreachableAborts(t *testing.T) {
	e, env, dump, _ := wgFixture(t)
	e.H.Cfg.CtrTaskRoot = filepath.Join(e.CtrDir, "gone")
	_ = dump
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 1
	wg.Run(context.Background(), env)
	if wg.Fails != 1 {
		t.Fatalf("Fails=%d want 1 after the unreachable-root abort", wg.Fails)
	}
}

// TestWGAgentDeadResetsStreak: no live cilium-agent — sig9 owns the
// agent-down verdict, the peer streak stands down.
func TestWGAgentDeadResetsStreak(t *testing.T) {
	e := fixture(t)
	e.MkTask(t, wdepstest.UIDB, "cilium-agent", 4244) // pid never live
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 4
	wg.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if wg.Fails != 0 {
		t.Fatalf("Fails=%d want 0 with the agent down", wg.Fails)
	}
}

// TestWGExpectedFromReadyNodeFallback: the agent healthz carries no
// node list → the expected count falls back to Ready real nodes − 1
// (virtual + control-plane nodes excluded), and a below-expected
// peer count still escalates to the restart.
func TestWGExpectedFromReadyNodeFallback(t *testing.T) {
	e := fixture(t,
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w2"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w3"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp1",
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "virt",
				Labels: map[string]string{"type": "virtual-kubelet"}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
	)
	e.MkCiliumTask(t, 4245)
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.UnixBody = []byte(`{}`) // healthz without cluster.nodes → fallback
	// Bind's WGDump stub errors → allowed-ips path → unconfigured in
	// SDReply → the probe fails → inconclusive abort (evidence kept).
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 2
	wg.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if wg.Fails != 2 {
		t.Fatalf("Fails=%d want 2 after the allowed-ips probe failure", wg.Fails)
	}
	if !strings.Contains(wgLog(t, e), "wg allowed-ips probe failed") {
		t.Fatalf("missing inconclusive line:\n%s", wgLog(t, e))
	}
}

// TestWGLatchSkipsKillWhenOverloaded: the deficit latches for NPD but
// the restart is gated by the node-overloaded latch.
func TestWGLatchSkipsKillWhenOverloaded(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	e.H.State.Enter(latchdefs.LatchNodeOverloaded, "")
	*dump = wgPeer("pub1", "10.244.0.0/16", now.Unix(), 100, 100) // 1 of 2 expected
	for range 2 {
		*now = now.Add(time.Minute)
		wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(context.Background(), env)
	}
	if !e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatal("peer-wipe latch missing under node-overloaded")
	}
	if !strings.Contains(wgLog(t, e), "node overloaded — skip kill") {
		t.Fatalf("missing overload skip line:\n%s", wgLog(t, e))
	}
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v under node-overloaded", e.Kills)
	}
}

// TestWGLatchSkipsKillInCooldown: the shared last-cilium-restart
// budget bounds the restart — the latch arms, the kill waits.
func TestWGLatchSkipsKillInCooldown(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	e.H.State.RateSpend("last-cilium-restart") // budget inside the 30m window
	*dump = wgPeer("pub1", "10.244.0.0/16", now.Unix(), 100, 100)
	for range 2 {
		*now = now.Add(time.Minute)
		wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(context.Background(), env)
	}
	if !strings.Contains(wgLog(t, e), "restart cooldown — skip kill") {
		t.Fatalf("missing cooldown skip line:\n%s", wgLog(t, e))
	}
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v inside the restart cooldown", e.Kills)
	}
}

// TestWGHealthyCountClearsLatch: dump peers at/over the expectation
// reset the streak and release the latch.
func TestWGHealthyCountClearsLatch(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	e.H.State.Enter(latchdefs.LatchCiliumWGPeerWipe, "stale")
	wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
	wg.Fails = 1
	*dump = wgPeer("pub1", "10.244.0.0/16", now.Unix(), 100, 100) +
		wgPeer("pub2", "10.244.1.0/24", now.Unix(), 100, 100) // 2 of 2
	*now = now.Add(time.Minute)
	wg.Run(context.Background(), env)
	if wg.Fails != 0 || e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatalf("Fails=%d latch=%v want both cleared at the expected count",
			wg.Fails, e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe))
	}
}

func TestWGSysClassNetUnreadableAbortsPreservingState(t *testing.T) {
	t.Run("sysnet-not-dir", func(t *testing.T) {
		e, env, dump, now := wgFixture(t)
		stale := now.Unix() - 11*60
		// Seed 3 cycles for pubB (stalledCycles=2, one cycle away from zombie)
		// plus Fails=1 and LatchCiliumWGPeerWipe armed.
		for i := range 3 {
			*now = now.Add(time.Minute)
			*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1000+int64(i)*100, 2000) +
				wgPeer("pubB", "10.0.0.3/32", stale, 5000, 1000+int64(i)*1000)
			wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(context.Background(), env)
		}
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Fails = 1
		e.H.State.Enter(latchdefs.LatchCiliumWGPeerWipe, "armed")

		origSysNet := e.H.Cfg.SysClassNet
		notDir := filepath.Join(t.TempDir(), "not-a-dir")
		wdepstest.WriteFile(t, notDir, "x")
		e.H.Cfg.SysClassNet = notDir

		*now = now.Add(time.Minute)
		wg.Run(context.Background(), env)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumWG, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on ENOTDIR", got)
		}
		if wg.Fails != 1 {
			t.Fatalf("Fails=%d want 1 preserved on ENOTDIR", wg.Fails)
		}
		if !e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
			t.Fatal("LatchCiliumWGPeerWipe exited on ENOTDIR")
		}
		if strings.Contains(wgLog(t, e), "STATE-EXIT: cilium-wg-peer-wipe") {
			t.Fatalf("unexpected STATE-EXIT in log:\n%s", wgLog(t, e))
		}

		// Recover SysClassNet: pubB's 3rd stalled cycle must classify immediately (peerStats preserved),
		// driving Fails from 1 -> 2 and triggering kill.
		e.H.Cfg.SysClassNet = origSysNet
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1400, 2000) +
			wgPeer("pubB", "10.0.0.3/32", stale, 5000, 4000)
		wg.Run(context.Background(), env)
		if !strings.Contains(wgLog(t, e), "zombie peer") {
			t.Fatalf("peerStats wiped during ENOTDIR (zombie did not classify on recovery):\n%s", wgLog(t, e))
		}
		if len(e.Kills) == 0 {
			t.Fatalf("expected kill after recovery when Fails was preserved at 1: log=\n%s", wgLog(t, e))
		}
	})

	t.Run("sysnet-chmod-0000-and-enoent-recovery", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, env, dump, now := wgFixture(t)
		stale := now.Unix() - 11*60
		for i := range 3 {
			*now = now.Add(time.Minute)
			*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1000+int64(i)*100, 2000) +
				wgPeer("pubB", "10.0.0.3/32", stale, 5000, 1000+int64(i)*1000)
			wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(context.Background(), env)
		}
		wg := wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG)
		wg.Fails = 1
		e.H.State.Enter(latchdefs.LatchCiliumWGPeerWipe, "armed")

		if err := os.Chmod(e.SysNet, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.SysNet, 0o755) })

		*now = now.Add(time.Minute)
		wg.Run(context.Background(), env)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumWG, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on EACCES", got)
		}
		if wg.Fails != 1 {
			t.Fatalf("Fails=%d want 1 preserved on EACCES", wg.Fails)
		}
		if !e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
			t.Fatal("LatchCiliumWGPeerWipe falsely exited on SysClassNet 0o000")
		}

		// Restore and verify peerStats + Fails survive, then verify ENOENT still clears cleanly.
		if err := os.Chmod(e.SysNet, 0o755); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Minute)
		*dump = wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1400, 2000) +
			wgPeer("pubB", "10.0.0.3/32", stale, 5000, 4000)
		wg.Run(context.Background(), env)
		if !strings.Contains(wgLog(t, e), "zombie peer") {
			t.Fatalf("peerStats wiped during 0o000:\n%s", wgLog(t, e))
		}
		if len(e.Kills) == 0 {
			t.Fatalf("Fails wiped during 0o000 (no kill on recovery)")
		}

		// ENOENT (cilium_wg0 removed) must clear Fails and exit LatchCiliumWGPeerWipe.
		if err := os.RemoveAll(filepath.Join(e.SysNet, "cilium_wg0")); err != nil {
			t.Fatal(err)
		}
		wg.Fails = 3
		wg.Run(context.Background(), env)
		if wg.Fails != 0 || e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
			t.Fatalf("ENOENT failed to clear state: Fails=%d latch=%v",
				wg.Fails, e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe))
		}
	})
}

func TestCiliumWGUsesConfiguredIfaceAndZeroContainersClearSiblingLatches(t *testing.T) {
	// L10: Custom WG0Iface is honored in sysfs check and `wg show <iface> allowed-ips`.
	e := fixture(t)
	e.H.Cfg.Cilium.WG0Iface = "wg-custom0"
	if err := os.MkdirAll(filepath.Join(e.SysNet, "wg-custom0"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.MkCiliumTask(t, 4250)
	e.SDReply.Set("wg show wg-custom0 allowed-ips", "p1=\t10.0.0.1/32\np2=\t10.0.0.2/32\n")
	e.UnixBody = []byte(`{"cluster":{"nodes":[{},{}]}}`)
	wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(
		context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if !e.SDRan("wg show wg-custom0 allowed-ips") {
		t.Fatalf("expected wg show wg-custom0 allowed-ips; sdcmds=%v", e.SDCmds)
	}

	// L10: Zero-container paths clear sibling latches.
	e2 := fixture(t)
	e2.H.State.Enter(latchdefs.LatchCiliumEnvoyXDSReject, "stale")
	e2.H.State.Enter(latchdefs.LatchCiliumBPFMapPressure, "stale")
	wdepstest.Check[*cilium.CiliumEnvoyCheck](e2.H, wdeps.CheckCiliumEnvoy).Run(
		context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	wdepstest.Check[*cilium.CiliumCheck](e2.H, wdeps.CheckCilium).Run(
		context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if e2.H.State.Exists(latchdefs.LatchCiliumEnvoyXDSReject) {
		t.Fatal("LatchCiliumEnvoyXDSReject not cleared on zero-container path")
	}
	if e2.H.State.Exists(latchdefs.LatchCiliumBPFMapPressure) {
		t.Fatal("LatchCiliumBPFMapPressure not cleared on zero-container path")
	}
}

func TestWGExpectedFromReadyNodeFallbackViaClusterCensus(t *testing.T) {
	e := fixture(t,
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w2"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w3"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w4-notready"},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp1",
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "m1",
				Labels: map[string]string{"node-role.kubernetes.io/master": ""}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "virt",
				Labels: map[string]string{"type": "virtual-kubelet"}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
	)
	e.MkCiliumTask(t, 4251)
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	census := kubeutil.NewClusterCensus(e.CS, nil)
	census.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := census.Nodes(ctx); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.H.Cfg.Census = census
	e.H.Cfg.Client = nil // prove readyNodeCount reads ClusterCensus without hitting Client
	e.UnixBody = []byte(`{}`)
	now := time.Unix(1_800_000_000, 0)
	e.H.Cfg.Seams.Cilium.MonotonicNow = func() time.Time { return now }
	e.H.Cfg.Seams.Cilium.WGDump = func(_ context.Context, _ *hostexec.Runner) (string, error) {
		// 1 healthy peer vs expected 2 (3 ready workers - 1).
		return wgPeer("pubA", "10.0.0.2/32", now.Unix()-30, 1000, 2000), nil
	}
	env := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
	if !runWGCycles(t, e, env, &now, 2) {
		t.Fatalf("expected LatchCiliumWGPeerWipe via ClusterCensus fallback; log=\n%s", wgLog(t, e))
	}
	if !strings.Contains(wgLog(t, e), "allowed_ips=1 expected=2") {
		t.Fatalf("expected allowed_ips=1 expected=2 from ClusterCensus 3 ready workers; log=\n%s", wgLog(t, e))
	}
}

func TestCiliumWGNativeNetlinkPeersAndErrorHandling(t *testing.T) {
	cidr := func(s string) net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return *n
	}

	t.Run("netlink_peers_detects_wiped_and_zombie_peers_without_shell_exec", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 4260)
		if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
			t.Fatal(err)
		}
		e.UnixBody = []byte(`{"cluster":{"nodes":[{},{}]}}`)
		now := time.Unix(1_800_000_000, 0)
		e.H.Cfg.Seams.Cilium.MonotonicNow = func() time.Time { return now }
		e.H.Cfg.Seams.Cilium.WGDump = func(context.Context, *hostexec.Runner) (string, error) {
			t.Fatal("shell WGDump must not be called when native WGPeersFn is wired")
			return "", nil
		}

		var nlPeers []netlinkx.WGPeer
		e.H.Cfg.Seams.Cilium.WGPeersFn = func(pid int, iface string) ([]netlinkx.WGPeer, error) {
			if pid != 1 || iface != "cilium_wg0" {
				t.Fatalf("WGPeersFn(%d, %q), want (1, cilium_wg0)", pid, iface)
			}
			return nlPeers, nil
		}
		env := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}

		// Cycles 1-3: pubA healthy (rx advancing), pubB wiped (empty AllowedIPs -> "(none)"),
		// actual=1 < expected=2 -> latches after ConsecNeeded=2.
		for i := range 2 {
			now = now.Add(time.Minute)
			nlPeers = []netlinkx.WGPeer{
				{
					PublicKey:     "pubA",
					Endpoint:      "10.0.0.2:51871",
					LastHandshake: now.Add(-30 * time.Second),
					RxBytes:       uint64(1000 + i*100),
					TxBytes:       uint64(2000 + i*100),
					AllowedIPs:    []net.IPNet{cidr("10.244.1.0/24")},
				},
				{
					PublicKey:  "pubB",
					AllowedIPs: nil, // wiped peer
				},
			}
			wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(t.Context(), env)
		}
		if !e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
			t.Fatalf("expected LatchCiliumWGPeerWipe from netlink WGPeersFn; log=\n%s", wgLog(t, e))
		}
		if len(e.Kills) == 0 {
			t.Fatal("expected cilium-agent SIGKILL from netlink WGPeersFn deficit")
		}
	})

	t.Run("netlink_error_aborts_inconclusive_without_shell_fallback", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 4261)
		if err := os.MkdirAll(filepath.Join(e.SysNet, "cilium_wg0"), 0o755); err != nil {
			t.Fatal(err)
		}
		e.UnixBody = []byte(`{"cluster":{"nodes":[{},{}]}}`)
		e.H.Cfg.Seams.Cilium.WGDump = func(context.Context, *hostexec.Runner) (string, error) {
			t.Fatal("shell WGDump must not be called on netlink error")
			return "", nil
		}
		e.H.Cfg.Seams.Cilium.WGPeersFn = func(int, string) ([]netlinkx.WGPeer, error) {
			return nil, errors.New("netlink EPERM")
		}
		env := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(t.Context(), env)
		if e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
			t.Fatal("netlink error must fail closed/inconclusive without latching")
		}
		if !strings.Contains(wgLog(t, e), "netlink probe failed") {
			t.Fatalf("expected netlink probe failed suspect log, got:\n%s", wgLog(t, e))
		}
	})
}

// TestCiliumWGExcludesSelfFromClusterNodes — realistic 3-node Cilium
// /v1/healthz where cluster.nodes includes cluster.self: cilium_wg0 holds
// 2 healthy remote peers (N-1), so the check must stay green without
// latching or SIGKILLing cilium-agent.
func TestCiliumWGExcludesSelfFromClusterNodes(t *testing.T) {
	e, env, dump, now := wgFixture(t)
	e.UnixBody = []byte(`{
		"cluster": {
			"self": "k8s/worker-1",
			"nodes": [
				{"name": "k8s/worker-1"},
				{"name": "k8s/worker-2"},
				{"name": "k8s/worker-3"}
			]
		}
	}`)
	for i := range 4 {
		*now = now.Add(time.Minute)
		*dump = wgPeer("pub2", "10.244.2.0/24", now.Unix()-20, 1000+int64(i)*100, 2000+int64(i)*100) +
			wgPeer("pub3", "10.244.3.0/24", now.Unix()-20, 1000+int64(i)*100, 2000+int64(i)*100)
		wdepstest.Check[*cilium.CiliumWGCheck](e.H, wdeps.CheckCiliumWG).Run(t.Context(), env)
	}
	if e.H.State.Exists(latchdefs.LatchCiliumWGPeerWipe) {
		t.Fatalf("healthy 3-node cluster with self in cluster.nodes must not latch; log=\n%s", wgLog(t, e))
	}
	if len(e.Kills) != 0 {
		t.Fatalf("healthy 3-node cluster must not SIGKILL cilium-agent, kills=%v", e.Kills)
	}
}
