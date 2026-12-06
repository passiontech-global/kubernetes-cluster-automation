package concoursecache

import (
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(envnames.EnvSweepBaseDir, "/data/openebs")
	t.Setenv(envnames.EnvConcourseCacheInterval, "45m")

	k := ConfigFromEnv()
	if k.CacheRoot != "/data/openebs" {
		t.Fatalf("CacheRoot=%q", k.CacheRoot)
	}
	if k.Interval != 45*time.Minute {
		t.Fatalf("Interval=%v", k.Interval)
	}
	if k.Config.GlobalHighMark != 45<<30 || k.Config.GlobalLowMark != 35<<30 {
		t.Fatalf("global marks = (%d, %d), want (%d, %d)",
			k.Config.GlobalHighMark, k.Config.GlobalLowMark, int64(45<<30), int64(35<<30))
	}
	if k.Config.GoBuildHighMark != 12<<30 || k.Config.GoBuildLowMark != 6<<30 {
		t.Fatalf("gobuild marks = (%d, %d), want (%d, %d)",
			k.Config.GoBuildHighMark, k.Config.GoBuildLowMark, int64(12<<30), int64(6<<30))
	}
	if k.Config.CasPkgsHighMark != 6<<30 || k.Config.CasPkgsLowMark != 4<<30 {
		t.Fatalf("caspkgs marks = (%d, %d), want (%d, %d)",
			k.Config.CasPkgsHighMark, k.Config.CasPkgsLowMark, int64(6<<30), int64(4<<30))
	}
}

func TestConfigFromEnvOverridesAndClamping(t *testing.T) {
	t.Setenv(envnames.EnvConcourseCacheGlobalCapGiB, "20")
	t.Setenv(envnames.EnvConcourseCacheGlobalLowGiB, "25") // >= high -> clamped < high
	t.Setenv(envnames.EnvConcourseGoBuildCapGiB, "16")
	t.Setenv(envnames.EnvConcourseCasPkgsCapGiB, "9")

	k := ConfigFromEnv()
	if k.Config.GlobalHighMark != 20<<30 {
		t.Fatalf("GlobalHighMark=%d, want 20GiB", k.Config.GlobalHighMark)
	}
	if k.Config.GlobalLowMark != 19<<30 || k.Config.GlobalLowMark >= k.Config.GlobalHighMark {
		t.Fatalf("GlobalLowMark=%d, want 19GiB (< GlobalHighMark)", k.Config.GlobalLowMark)
	}
	if k.Config.GoBuildHighMark != 16<<30 || k.Config.GoBuildLowMark != 8<<30 {
		t.Fatalf("gobuild marks = (%d, %d), want (16GiB, 8GiB)", k.Config.GoBuildHighMark, k.Config.GoBuildLowMark)
	}
	if k.Config.CasPkgsHighMark != 9<<30 || k.Config.CasPkgsLowMark != 6<<30 {
		t.Fatalf("caspkgs marks = (%d, %d), want (9GiB, 6GiB)", k.Config.CasPkgsHighMark, k.Config.CasPkgsLowMark)
	}

	// Unset low with overridden high=30 -> 20GiB.
	t.Setenv(envnames.EnvConcourseCacheGlobalCapGiB, "30")
	t.Setenv(envnames.EnvConcourseCacheGlobalLowGiB, "")
	k2 := ConfigFromEnv()
	if k2.Config.GlobalLowMark != 20<<30 {
		t.Fatalf("GlobalLowMark=%d, want 20GiB", k2.Config.GlobalLowMark)
	}
}
