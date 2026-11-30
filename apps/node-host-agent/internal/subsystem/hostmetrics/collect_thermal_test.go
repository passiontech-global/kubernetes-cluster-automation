package hostmetrics

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestCollectThermalMetricsAndEnvKnobs(t *testing.T) {
	t.Run("omits thermal series when sysfs cpu dirs absent", func(t *testing.T) {
		cfg, _ := fixture(t)
		c := New(cfg)
		for _, metric := range []string{
			"node_host_agent_cpu_freq_ratio",
			"node_host_agent_cpu_min_freq_ratio",
			"node_host_agent_cpu_thermal_throttle_events_total",
		} {
			if _, ok := metricValue(t, c, metric, map[string]string{"node": "node-a"}); ok {
				t.Fatalf("metric %s emitted on absent sysfs", metric)
			}
		}
	})

	t.Run("emits avg/min freq ratios and throttle total from sysfs and latch cache", func(t *testing.T) {
		cfg, _ := fixture(t)
		now := time.Unix(1760000000, 0)
		cfg.Clock = timex.NewCell(func() time.Time { return now })
		cfg.SysCPUDir = filepath.Join(cfg.HostRoot, "sys", "devices", "system", "cpu")

		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu0", "cpufreq", "scaling_cur_freq"), "1500000\n")
		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu0", "cpufreq", "cpuinfo_max_freq"), "3000000\n")
		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu1", "cpufreq", "scaling_cur_freq"), "2700000\n")
		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu1", "cpufreq", "cpuinfo_max_freq"), "3000000\n")
		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu0", "thermal_throttle", "core_throttle_count"), "7\n")
		testutil.WriteFile(t, filepath.Join(cfg.SysCPUDir, "cpu1", "thermal_throttle", "package_throttle_count"), "11\n")

		c := New(cfg)
		if v, ok := metricValue(t, c, "node_host_agent_cpu_freq_ratio", map[string]string{"node": "node-a"}); !ok || v != 0.7 {
			t.Fatalf("avg freq ratio = (%v, %v), want (0.7, true)", v, ok)
		}
		if v, ok := metricValue(t, c, "node_host_agent_cpu_min_freq_ratio", map[string]string{"node": "node-a"}); !ok || v != 0.5 {
			t.Fatalf("min freq ratio = (%v, %v), want (0.5, true)", v, ok)
		}
		if v, ok := metricValue(t, c, "node_host_agent_cpu_thermal_throttle_events_total", map[string]string{"node": "node-a"}); !ok || v != 18 {
			t.Fatalf("throttle events = (%v, %v), want (18, true)", v, ok)
		}

		// Also verify cached snapshot path via Latches().refreshLatches when collectCacheTTL >= 0.
		cfg.collectCacheTTL = 10 * time.Second
		c2 := New(cfg)
		c2.Latches().refreshLatches(context.Background())
		if v, ok := metricValue(t, c2, "node_host_agent_cpu_freq_ratio", map[string]string{"node": "node-a"}); !ok || v != 0.7 {
			t.Fatalf("cached avg freq ratio = (%v, %v), want (0.7, true)", v, ok)
		}
	})

	t.Run("ConfigFromEnv parses thermal window and ratio", func(t *testing.T) {
		t.Setenv(envnames.EnvCPUThermalThrottleWindow, "8m")
		t.Setenv(envnames.EnvCPUThermalFreqMinRatio, "0.55")
		cfg := ConfigFromEnv(EnvDeps{})
		if cfg.CPUThermalThrottleWindow != 8*time.Minute {
			t.Fatalf("CPUThermalThrottleWindow = %v, want 8m", cfg.CPUThermalThrottleWindow)
		}
		if cfg.CPUThermalFreqMinRatio != 0.55 {
			t.Fatalf("CPUThermalFreqMinRatio = %v, want 0.55", cfg.CPUThermalFreqMinRatio)
		}
	})
}
