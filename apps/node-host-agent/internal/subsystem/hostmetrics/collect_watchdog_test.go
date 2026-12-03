// collect_watchdog_test.go — watchdog state-latch series, the emit-0/seenStates contract, and the legacy node_watchdog_state alias.

package hostmetrics

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestWatchdogStates(t *testing.T) {
	cfg, dirs := fixture(t)
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-kubelet-runtime-stall"), "1730000000\n")
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-node-overloaded"), "1730000001\n")
	testutil.WriteFile(t, filepath.Join(dirs["state"], "consecutive-x"), "3\n") // not a latch
	c := New(cfg)

	for _, st := range []string{"kubelet-runtime-stall", "node-overloaded"} {
		v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st})
		if !ok || v != 1 {
			t.Fatalf("watchdog_state{%s}=%v ok=%v want 1", st, v, ok)
		}
	}
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "consecutive-x"}); ok {
		t.Fatal("non-latch file emitted a series")
	}
}

func TestWatchdogStateClearsToZero(t *testing.T) {
	cfg, dirs := fixture(t)
	latch := filepath.Join(dirs["state"], "state-dns-fallback")
	testutil.WriteFile(t, latch, "1730000000\n")
	c := New(cfg)
	_, _ = metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "dns-fallback"})

	if err := os.Remove(latch); err != nil {
		t.Fatal(err)
	}
	v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "dns-fallback"})
	if !ok || v != 0 {
		t.Fatalf("cleared state=%v ok=%v want emitted 0 (emit-0 semantics)", v, ok)
	}
}

// TestSeenStatesTTLExpiry: a cleared latch emits 0 while inside
// seenStateTTL, then the bookkeeping entry is dropped and the series
// disappears — the emit-0 window cannot grow seenStates forever.
func TestSeenStatesTTLExpiry(t *testing.T) {
	cfg, dirs := fixture(t)
	now := time.Now()
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	latch := filepath.Join(dirs["state"], "state-tmp-latch")
	testutil.WriteFile(t, latch, "1730000000\n")
	c := New(cfg)
	labels := map[string]string{"node": "node-a", "state": "tmp-latch"}

	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok || v != 1 {
		t.Fatalf("latched state=%v ok=%v want 1", v, ok)
	}
	if err := os.Remove(latch); err != nil {
		t.Fatal(err)
	}
	// First cleared scrape stamps the entry — still emits 0.
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok || v != 0 {
		t.Fatalf("cleared state=%v ok=%v want emitted 0", v, ok)
	}
	// Inside the TTL the emit-0 contract still holds.
	now = now.Add(seenStateTTL - time.Minute)
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok {
		t.Fatal("series dropped before seenStateTTL elapsed")
	}
	// Past the TTL the entry is evicted and the series disappears.
	now = now.Add(2 * time.Minute)
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); ok {
		t.Fatal("series kept after seenStateTTL elapsed")
	}
	if _, ok := c.seen.m["tmp-latch"]; ok {
		t.Fatal("expired cleared state kept in seenStates")
	}
}

// TestSeenStatesCapEvictsOldestCleared: beyond maxSeenStates the
// longest-cleared entries are evicted first; an active latch is
// never evicted.
func TestSeenStatesCapEvictsOldestCleared(t *testing.T) {
	cfg, dirs := fixture(t)
	now := time.Now()
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-real"), "1730000000\n")
	c := New(cfg)
	// Pre-seed over-cap cleared entries, oldest first.
	for i := 0; i < maxSeenStates+10; i++ {
		c.seen.m[fmt.Sprintf("old-%03d", i)] = seenStateEntry{
			active:    false,
			clearedAt: now.Add(-time.Duration(i+1) * time.Second),
		}
	}
	labels := map[string]string{"node": "node-a", "state": "real"}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok || v != 1 {
		t.Fatalf("latched state=%v ok=%v want 1", v, ok)
	}
	if got := len(c.seen.m); got > maxSeenStates {
		t.Fatalf("seenStates = %d, want <= %d", got, maxSeenStates)
	}
	if e, ok := c.seen.m["real"]; !ok || !e.active || !e.clearedAt.IsZero() {
		t.Fatal("active latch missing or got a cleared timestamp")
	}
	// The oldest-cleared entries must have been evicted.
	if _, ok := c.seen.m[fmt.Sprintf("old-%03d", maxSeenStates+9)]; ok {
		t.Fatal("oldest cleared entry was not evicted")
	}
	if _, ok := c.seen.m["old-000"]; !ok {
		t.Fatal("freshest cleared entry was evicted")
	}
}

func TestWatchdogTmpStateFileIgnored(t *testing.T) {
	cfg, dirs := fixture(t)
	// The atomic-write tmp name ".tmp-state-x" (apiprober's
	// writeFileAtomic, workerhygiene's stateEnter) must NOT register
	// a watchdog_state series — the old "state-x.tmp" shape would
	// have cut to a phantom "x.tmp" latch that then sits at 0 forever.
	testutil.WriteFile(t, filepath.Join(dirs["state"], ".tmp-state-atomic"), "1730000000\n")
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-real"), "1730000000\n")
	c := New(cfg)

	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "real"}); !ok || v != 1 {
		t.Fatalf("watchdog_state{real}=%v ok=%v want 1", v, ok)
	}
	for _, st := range []string{"atomic", ".tmp-state-atomic", "state-atomic"} {
		if _, ok := metricValue(t, c, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st}); ok {
			t.Fatalf("tmp file emitted watchdog_state{state=%s}", st)
		}
	}
}

func TestWatchdogSkipsNonRegularAndEmptyNames(t *testing.T) {
	cfg, dirs := fixture(t)
	// A directory named state-* is not a latch file — skipped by the
	// IsRegular guard.
	if err := os.MkdirAll(filepath.Join(dirs["state"], "state-dir-latch"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A file named exactly "state-" has an empty latch name — skipped.
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-"), "1730000000\n")
	// A real latch alongside — still collected.
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-real"), "1730000000\n")
	c := New(cfg)

	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "real"}); !ok || v != 1 {
		t.Fatalf("watchdog_state{real}=%v ok=%v want 1", v, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "dir-latch"}); ok {
		t.Fatal("directory named state-* emitted a series")
	}
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": ""}); ok {
		t.Fatal("file named 'state-' emitted a series")
	}
}

func TestWatchdogStateDirAbsentStillEmitsSeen(t *testing.T) {
	// If the state dir disappears (node-watchdog removed), a
	// previously-seen latch keeps exporting 0 — ReadDir error is
	// tolerated, not fatal.
	cfg, dirs := fixture(t)
	latch := filepath.Join(dirs["state"], "state-net-fail")
	testutil.WriteFile(t, latch, "1730000000\n")
	c := New(cfg)
	_, _ = metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "net-fail"})

	if err := os.RemoveAll(dirs["state"]); err != nil {
		t.Fatal(err)
	}
	v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "net-fail"})
	if !ok || v != 0 {
		t.Fatalf("watchdog_state after dir removal=%v ok=%v want 0", v, ok)
	}
}

// --- legacy prom_emit aliases (node_watchdog_state /
// node_watchdog_egress_relay — the fluxcd PrometheusRules contract) ---

func TestWatchdogLegacyAlias(t *testing.T) {
	cfg, dirs := fixture(t)
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-fail2ban-down"), "1730000000\n")
	c := New(cfg)

	// Alias mirrors the latch with signal=state (no node label).
	if v, ok := metricValue(t, c, "node_watchdog_state",
		map[string]string{"signal": "fail2ban-down"}); !ok || v != 1 {
		t.Fatalf("node_watchdog_state{fail2ban-down}=%v ok=%v want 1", v, ok)
	}
	// Same latch, both series live alongside each other.
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "fail2ban-down"}); !ok || v != 1 {
		t.Fatalf("node_host_agent_watchdog_state=%v ok=%v want 1", v, ok)
	}

	// Cleared latch → the alias keeps emitting an explicit 0, same
	// emit-0 contract as the primary series.
	if err := os.Remove(filepath.Join(dirs["state"], "state-fail2ban-down")); err != nil {
		t.Fatal(err)
	}
	if v, ok := metricValue(t, c, "node_watchdog_state",
		map[string]string{"signal": "fail2ban-down"}); !ok || v != 0 {
		t.Fatalf("node_watchdog_state{fail2ban-down}=%v ok=%v want 0 after clear", v, ok)
	}
}

// TestWatchdogUnreadableDirServesPrevious: a ReadDir failure that is
// NOT NotExist (the dir path placed under a regular file → ENOTDIR)
// must neither stamp latches cleared nor emit false 0s — the previous
// values are served unchanged and the bookkeeping is untouched (no
// manufactured TTL eviction).
func TestWatchdogUnreadableDirServesPrevious(t *testing.T) {
	cfg, dirs := fixture(t)
	now := time.Now()
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	blocker := filepath.Join(filepath.Dir(dirs["state"]), "not-a-dir")
	testutil.WriteFile(t, blocker, "x\n")

	live := filepath.Join(dirs["state"], "state-live")
	testutil.WriteFile(t, live, "1730000000\n")
	c := New(cfg)
	liveLabels := map[string]string{"node": "node-a", "state": "live"}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", liveLabels); !ok || v != 1 {
		t.Fatalf("live latch=%v ok=%v want 1", v, ok)
	}
	// Clear it: the book stamps the first cleared scrape.
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", liveLabels); !ok || v != 0 {
		t.Fatalf("cleared latch=%v ok=%v want 0", v, ok)
	}
	// A fresh live latch alongside the cleared one.
	testutil.WriteFile(t, filepath.Join(dirs["state"], "state-fresh"), "1730000001\n")
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "fresh"}); !ok || v != 1 {
		t.Fatalf("fresh latch=%v ok=%v want 1", v, ok)
	}
	before := make(map[string]seenStateEntry, len(c.seen.m))
	for k, e := range c.seen.m {
		before[k] = e
	}

	// ENOTDIR scrape: `fresh` keeps its 1, the cleared `live` keeps
	// its emit-0, and no bookkeeping entry is touched.
	c.cfg.WatchdogStateDir = filepath.Join(blocker, "state")
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", liveLabels); !ok || v != 0 {
		t.Fatalf("unreadable dir: cleared latch=%v ok=%v want previous 0", v, ok)
	}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": "fresh"}); !ok || v != 1 {
		t.Fatalf("unreadable dir: fresh latch=%v ok=%v want previous 1", v, ok)
	}
	if v, ok := metricValue(t, c, "node_watchdog_state",
		map[string]string{"signal": "fresh"}); !ok || v != 1 {
		t.Fatalf("unreadable dir: legacy alias=%v ok=%v want previous 1", v, ok)
	}
	if len(c.seen.m) != len(before) {
		t.Fatalf("seen book grew/shrank during the unreadable scrape: %d → %d",
			len(before), len(c.seen.m))
	}
	for k, e := range before {
		if got, ok := c.seen.m[k]; !ok || got.active != e.active || !got.clearedAt.Equal(e.clearedAt) {
			t.Fatalf("seen[%q] mutated by the unreadable scrape: %+v → %+v,%v",
				k, e, got, ok)
		}
	}
}

func TestWatchdogRAMEpochsVisibilityAndClear(t *testing.T) {
	cfg, dirs := fixture(t)
	// Seed a previously-seen dynamic parameterized latch on disk first so
	// c.seen tracks it, then delete the disk file while keeping it in RAM.
	dynLatch := latchdefs.LatchAPIServerBackendStalePrefix + "10-0-0-1"
	dynPath := filepath.Join(dirs["state"], latchdefs.LatchFilePrefix+dynLatch)
	testutil.WriteFile(t, dynPath, "1730000000\n")

	ram := map[string]bool{
		latchdefs.LatchFilesystemReadonly: true,
		dynLatch:                          true,
	}
	cfg.latchExistsFn = func(name string) bool { return ram[name] }
	c := New(cfg)

	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": dynLatch}); !ok || v != 1 {
		t.Fatalf("initial dynamic latch=%v ok=%v want 1", v, ok)
	}
	if err := os.Remove(dynPath); err != nil {
		t.Fatal(err)
	}

	// Fixed latch (absent from disk) + previously-seen dynamic latch (removed
	// from disk) must both emit 1 on primary and legacy series.
	for _, st := range []string{latchdefs.LatchFilesystemReadonly, dynLatch} {
		if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st}); !ok || v != 1 {
			t.Fatalf("RAM-held watchdog_state{%s}=%v ok=%v want 1", st, v, ok)
		}
		if v, ok := metricValue(t, c, "node_watchdog_state",
			map[string]string{"signal": st}); !ok || v != 1 {
			t.Fatalf("RAM-held node_watchdog_state{%s}=%v ok=%v want 1", st, v, ok)
		}
	}

	// Even if WatchdogStateDir does not exist on disk, RAM latches still emit 1.
	if err := os.RemoveAll(dirs["state"]); err != nil {
		t.Fatal(err)
	}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchFilesystemReadonly}); !ok || v != 1 {
		t.Fatalf("RAM-held latch with absent state dir=%v ok=%v want 1", v, ok)
	}

	// Once cleared from RAM, emit-0 semantics take over cleanly.
	ram[latchdefs.LatchFilesystemReadonly] = false
	ram[dynLatch] = false
	for _, st := range []string{latchdefs.LatchFilesystemReadonly, dynLatch} {
		if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st}); !ok || v != 0 {
			t.Fatalf("cleared RAM latch watchdog_state{%s}=%v ok=%v want 0", st, v, ok)
		}
		if v, ok := metricValue(t, c, "node_watchdog_state",
			map[string]string{"signal": st}); !ok || v != 0 {
			t.Fatalf("cleared RAM latch node_watchdog_state{%s}=%v ok=%v want 0", st, v, ok)
		}
	}
}

func TestWatchdogPrefixRAMEpochsNeverOnDisk(t *testing.T) {
	cfg, _ := fixture(t)
	prefixLatch := latchdefs.LatchCiliumIPAMPrefix + "10-0-0-9"
	ram := map[string]bool{
		prefixLatch: true,
	}
	cfg.ramLatchesFn = func() []string {
		var out []string
		for k, v := range ram {
			if v {
				out = append(out, k)
			}
		}
		return out
	}
	c := New(cfg)

	// Prefix: true RAM-only latch never seen on disk must still emit 1 on
	// both primary and legacy series.
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": prefixLatch}); !ok || v != 1 {
		t.Fatalf("unseen RAM prefix latch watchdog_state=%v ok=%v want 1", v, ok)
	}
	if v, ok := metricValue(t, c, "node_watchdog_state",
		map[string]string{"signal": prefixLatch}); !ok || v != 1 {
		t.Fatalf("unseen RAM prefix latch node_watchdog_state=%v ok=%v want 1", v, ok)
	}

	// Clearing from RAM transitions cleanly to emit-0.
	ram[prefixLatch] = false
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": prefixLatch}); !ok || v != 0 {
		t.Fatalf("cleared RAM prefix latch watchdog_state=%v ok=%v want 0", v, ok)
	}
	if v, ok := metricValue(t, c, "node_watchdog_state",
		map[string]string{"signal": prefixLatch}); !ok || v != 0 {
		t.Fatalf("cleared RAM prefix latch node_watchdog_state=%v ok=%v want 0", v, ok)
	}
}

func TestWatchdogSkipsRedundantExistsWithRealStore(t *testing.T) {
	cfg, _ := fixture(t)
	if cfg.latchExistsFn != nil || cfg.ramLatchesFn != nil {
		t.Fatal("fixture unexpectedly pre-populated latch test seams")
	}
	c := New(cfg)
	if c.state == nil {
		t.Fatal("expected New(cfg) to attach real hoststate.Store")
	}

	// Disk latch created via real hoststate.Store emits 1 and clears to 0
	// without needing the redundant Exists fallback loop.
	c.state.Enter(latchdefs.LatchFilesystemReadonly, "disk")
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchFilesystemReadonly}); !ok || v != 1 {
		t.Fatalf("disk latch watchdog_state=%v ok=%v want 1", v, ok)
	}
	c.state.Exit(latchdefs.LatchFilesystemReadonly, nil)
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchFilesystemReadonly}); !ok || v != 0 {
		t.Fatalf("cleared disk latch watchdog_state=%v ok=%v want 0", v, ok)
	}

	// Fixed + prefix RAM latches enumerated via ramLatchesFn work with latchExistsFn == nil.
	ramActive := true
	dynLatch := latchdefs.LatchCiliumIPAMPrefix + "10-0-0-2"
	cfg2, _ := fixture(t)
	cfg2.ramLatchesFn = func() []string {
		if !ramActive {
			return nil
		}
		return []string{latchdefs.LatchKubeletRuntimeStall, dynLatch}
	}
	c2 := New(cfg2)
	for _, st := range []string{latchdefs.LatchKubeletRuntimeStall, dynLatch} {
		if v, ok := metricValue(t, c2, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st}); !ok || v != 1 {
			t.Fatalf("RAM latch %s=%v ok=%v want 1", st, v, ok)
		}
	}
	ramActive = false
	for _, st := range []string{latchdefs.LatchKubeletRuntimeStall, dynLatch} {
		if v, ok := metricValue(t, c2, "node_host_agent_watchdog_state",
			map[string]string{"node": "node-a", "state": st}); !ok || v != 0 {
			t.Fatalf("cleared RAM latch %s=%v ok=%v want 0", st, v, ok)
		}
	}
}

func TestHealthyNebulaCertDoesNotFalseAlertOnReadDirError(t *testing.T) {
	// M27: a healthy cert sets nebula-cert-expiring to 0; a subsequent
	// ReadDir error on WatchdogStateDir must continue serving 0 (never
	// mapping zero-time to active=1).
	cfg, _ := fixture(t)
	now := time.Unix(1760000000, 0)
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	certPath := filepath.Join(t.TempDir(), "host.crt")
	testutil.WriteFile(t, certPath, string(nebulaCertPEM(now.Add(365*24*time.Hour).Unix())))
	cfg.NebulaCertFile = certPath
	c := New(cfg)

	labels := map[string]string{"node": "node-a", "state": latchdefs.LatchNebulaCertExpiring}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok || v != 0 {
		t.Fatalf("healthy cert watchdog_state=%v ok=%v want 0", v, ok)
	}

	blocker := filepath.Join(t.TempDir(), "file")
	testutil.WriteFile(t, blocker, "x")
	c.cfg.WatchdogStateDir = filepath.Join(blocker, "state")

	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state", labels); !ok || v != 0 {
		t.Fatalf("ReadDir error false-alerted nebula-cert-expiring=%v ok=%v want 0", v, ok)
	}
}
