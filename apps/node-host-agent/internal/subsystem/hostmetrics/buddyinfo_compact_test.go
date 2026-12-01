package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestProactiveMemoryCompactionGuard(t *testing.T) {
	setup := func(t *testing.T) (Config, string, *time.Time) {
		t.Helper()
		cfg, _ := fixture(t)
		now := time.Unix(1760000000, 0)
		cfg.Clock = timex.NewCell(func() time.Time { return now })
		cfg.ProactiveMemoryCompact = true
		cfg.BuddyinfoFile = filepath.Join(cfg.ProcRoot, "buddyinfo")
		cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
		cfg.CompactMemoryFile = filepath.Join(cfg.ProcRoot, "sys", "vm", "compact_memory")
		cfg.WatchdogLogFile = filepath.Join(t.TempDir(), "watchdog.log")
		// Apply defaults while HostRoot points into t.TempDir() so unrelated
		// sysfs/k0s defaults stay hermetic, then switch to standalone "/" for
		// direct os.WriteFile tests.
		cfg.applyDefaults()
		cfg.HostRoot = "/"

		testutil.WriteFile(t, cfg.MeminfoFile, "MemTotal:       1000000 kB\nMemAvailable:   300000 kB\n")
		testutil.WriteFile(t, cfg.BuddyinfoFile, "Node 0, zone   Normal  100 50 10 5 0 0 0 0 0 0 0\n")
		testutil.WriteFile(t, cfg.CompactMemoryFile, "0\n")
		return cfg, cfg.CompactMemoryFile, &now
	}

	t.Run("HoldLocalAction pauses compaction without burning 15m cooldown", func(t *testing.T) {
		cfg, compactPath, now := setup(t)
		held := true
		cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return *now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if held {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return map[string]string{}, nil
			},
		}
		c := New(cfg)
		l := c.Latches()
		l.refreshLatches(context.Background())

		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "0" {
			t.Fatalf("compact_memory=%q despite HoldLocalAction, want 0", got)
		}

		// Clear maintenance hold just past nodecoord CacheTTL (within 15m cooldown):
		// compaction must fire immediately because the cooldown was NOT burned.
		held = false
		*now = now.Add(nodecoord.CacheTTL + time.Second)
		l.refreshLatches(context.Background())
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "1" {
			t.Fatalf("compact_memory=%q after hold cleared, want 1", got)
		}
		if log := testutil.ReadFile(t, cfg.WatchdogLogFile); !strings.Contains(log, "ACTION: proactive-memory-compact") {
			t.Fatalf("missing ACTION log:\n%s", log)
		}

		// Reset compact_memory file to 0; inside 15m cooldown must NOT re-write.
		testutil.WriteFile(t, compactPath, "0\n")
		*now = now.Add(5 * time.Minute)
		l.refreshLatches(context.Background())
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "0" {
			t.Fatalf("compact_memory=%q inside 15m cooldown, want 0", got)
		}

		// Past 15m cooldown -> re-arms cleanly.
		*now = now.Add(11 * time.Minute)
		l.refreshLatches(context.Background())
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "1" {
			t.Fatalf("compact_memory=%q past 15m cooldown, want 1", got)
		}
	})

	t.Run("disabled or absent sysctl or unfragmented memory is a clean no-op", func(t *testing.T) {
		cfg, compactPath, _ := setup(t)
		cfg.ProactiveMemoryCompact = false
		New(cfg).Latches().refreshLatches(context.Background())
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "0" {
			t.Fatalf("wrote compact_memory when disabled")
		}

		cfg.ProactiveMemoryCompact = true
		testutil.WriteFile(t, cfg.BuddyinfoFile, "Node 0, zone   Normal  100 50 10 5 2 1 0 0 0 0 0\n")
		New(cfg).Latches().refreshLatches(context.Background())
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "0" {
			t.Fatalf("wrote compact_memory when Normal order>=4 has free blocks")
		}

		if err := os.Remove(compactPath); err != nil {
			t.Fatal(err)
		}
		New(cfg).Latches().refreshLatches(context.Background())
	})

	t.Run("pod mode (HostRoot != /) writes via PID-1 runHostCmd and skips HoldLocalAction when healthy or cooled down", func(t *testing.T) {
		cfg, compactPath, now := setup(t)
		cfg.HostRoot = filepath.Join(t.TempDir(), "host")
		coordCalls := 0
		cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return *now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				coordCalls++
				return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
			},
		}
		var hostCmds [][]string
		cfg.runHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if len(argv) > 0 && argv[0] == "sh" {
				hostCmds = append(hostCmds, append([]string(nil), argv...))
			}
			return "", nil
		}

		// 1. Healthy/unfragmented memory during maintenance: must NOT call Coord.GetAnnos or log hold.
		testutil.WriteFile(t, cfg.BuddyinfoFile, "Node 0, zone   Normal  100 50 10 5 2 1 0 0 0 0 0\n")
		c := New(cfg)
		c.Latches().refreshLatches(context.Background())
		if coordCalls != 0 {
			t.Fatalf("healthy node called HoldLocalAction %d times, want 0", coordCalls)
		}
		if _, err := os.Stat(cfg.WatchdogLogFile); err == nil {
			if log := testutil.ReadFile(t, cfg.WatchdogLogFile); strings.Contains(log, "proactive vm.compact_memory held") {
				t.Fatalf("spurious hold log on healthy node:\n%s", log)
			}
		}

		// 2. Fragmented memory without hold triggers runHostCmd (not direct os.WriteFile).
		testutil.WriteFile(t, cfg.BuddyinfoFile, "Node 0, zone   Normal  100 50 10 5 0 0 0 0 0 0 0\n")
		cfg.Coord = nil
		c2 := New(cfg)
		c2.Latches().refreshLatches(context.Background())
		if len(hostCmds) != 1 {
			t.Fatalf("runHostCmd calls = %d (%v), want 1", len(hostCmds), hostCmds)
		}
		want := []string{"sh", "-c", "printf '%s' \"$1\" > \"$2\"", "sh", "1", "/proc/sys/vm/compact_memory"}
		if strings.Join(hostCmds[0], "\x00") != strings.Join(want, "\x00") {
			t.Fatalf("runHostCmd argv = %q, want %q", hostCmds[0], want)
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, compactPath)); got != "0" {
			t.Fatalf("direct os.WriteFile mutated %s = %q in pod mode, want 0", compactPath, got)
		}

		// 3. Inside 15m cooldown: must NOT call Coord.GetAnnos even when fragmented.
		c2.cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return *now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				coordCalls++
				return map[string]string{}, nil
			},
		}
		*now = now.Add(5 * time.Minute)
		c2.Latches().refreshLatches(context.Background())
		if coordCalls != 0 {
			t.Fatalf("cooldown window called HoldLocalAction %d times, want 0", coordCalls)
		}
	})

	t.Run("pod mode direct proc 1 root write skips runHostCmd fork", func(t *testing.T) {
		cfg, _ := fixture(t)
		now := time.Unix(1760005000, 0)
		cfg.Clock = timex.NewCell(func() time.Time { return now })
		cfg.ProactiveMemoryCompact = true
		cfg.BuddyinfoFile = filepath.Join(cfg.ProcRoot, "buddyinfo")
		cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
		cfg.CompactMemoryFile = filepath.Join(cfg.ProcRoot, "sys", "vm", "compact_memory")
		cfg.WatchdogLogFile = filepath.Join(t.TempDir(), "watchdog.log")
		cfg.applyDefaults()
		testutil.WriteFile(t, cfg.MeminfoFile, "MemTotal:       1000000 kB\nMemAvailable:   300000 kB\n")
		testutil.WriteFile(t, cfg.BuddyinfoFile, "Node 0, zone   Normal  100 50 10 5 0 0 0 0 0 0 0\n")
		testutil.WriteFile(t, cfg.CompactMemoryFile, "0\n")
		directCompact := filepath.Join(cfg.ProcRoot, "1", "root", "proc", "sys", "vm", "compact_memory")
		testutil.WriteFile(t, directCompact, "0\n")

		var hostCmds [][]string
		cfg.runHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if len(argv) > 0 && argv[0] == "sh" {
				hostCmds = append(hostCmds, append([]string(nil), argv...))
			}
			return "", nil
		}
		New(cfg).Latches().refreshLatches(context.Background())
		if len(hostCmds) != 0 {
			t.Fatalf("runHostCmd sh calls = %d (%v), want 0 when /proc/1/root target is writable", len(hostCmds), hostCmds)
		}
		if got := testutil.ReadFile(t, directCompact); got != "1" {
			t.Fatalf("directCompact = %q, want \"1\"", got)
		}
	})

	t.Run("ConfigFromEnv knobs for proactive compaction and netstack surge", func(t *testing.T) {
		cfgDef := ConfigFromEnv(EnvDeps{})
		if !cfgDef.ProactiveMemoryCompact {
			t.Fatal("ProactiveMemoryCompact default = false, want true")
		}
		t.Setenv(envnames.EnvProactiveMemoryCompact, "false")
		t.Setenv(envnames.EnvNetstackListenDropsSurge, "25")
		t.Setenv(envnames.EnvNetstackSynRetransSurge, "250")
		cfg := ConfigFromEnv(EnvDeps{})
		if cfg.ProactiveMemoryCompact {
			t.Fatal("ProactiveMemoryCompact = true, want false")
		}
		if cfg.NetstackListenDropsSurge != 25 || cfg.NetstackSynRetransSurge != 250 {
			t.Fatalf("surge knobs = %d/%d, want 25/250", cfg.NetstackListenDropsSurge, cfg.NetstackSynRetransSurge)
		}
	})
}
