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
