package concoursecache

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
)

func TestPolicyFileYAMLAndJSONParsing(t *testing.T) {
	yamlData := []byte(`
global:
  high_gib: 50
  low_gib: 38
disk_pressure:
  high_pct: 70
  crit_pct: 88
  slow_scan_pressure_pct: 72
buckets:
  go_build:
    high_gib: 14
    low_gib: 7
    grace_age: "3h"
  cas_pkgs:
    high_gib: 8
    low_gib: 5
    max_age: "240h"
    crit_max_age: "2h"
  mise:
    high_gib: 11
    low_gib: 7
    pressure_high_gib: 5
    pressure_low_gib: 3
    max_age: "360h"
    crit_max_age: "48h"
  go_mod:
    high_gib: 12
    low_gib: 8
    pressure_high_gib: 7
    pressure_low_gib: 5
  build:
    high_gib: 8
    low_gib: 4
    max_age: "36h"
  turbo:
    high_gib: 5
    low_gib: 3
  node_deps:
    high_gib: 7
    low_gib: 4
    manifests_high_mib: 320
    manifests_low_mib: 160
    overlays_high_mib: 2048
    overlays_low_mib: 768
    max_age: "120h"
  go_path:
    high_gib: 3
    low_gib: 2
    max_age: "96h"
  bun:
    high_gib: 7
    low_gib: 4
    max_age: "240h"
  android:
    high_gib: 6
    low_gib: 3
    max_age: "480h"
  gradle:
    high_gib: 10
    low_gib: 5
    max_age: "168h"
  bundle:
    high_gib: 4
    low_gib: 2
    max_age: "192h"
  ci_tool:
    keep_count: 5
    min_age: "45m"
  ctrf_ledger_max_mib: 16
`)

	pf, err := parsePolicyYAML(yamlData)
	if err != nil {
		t.Fatalf("parsePolicyYAML failed: %v", err)
	}
	cfg := applyPolicy(Config{}, pf, envPolicyOverrides{})
	assertFullPolicy := func(t *testing.T, c Config) {
		t.Helper()
		if c.GlobalHighMark != 50<<30 || c.GlobalLowMark != 38<<30 {
			t.Fatalf("global = (%d, %d)", c.GlobalHighMark, c.GlobalLowMark)
		}
		if c.DiskHighPct != 70 || c.DiskCritPct != 88 || c.SlowScanPressurePct != 72 {
			t.Fatalf("disk_pressure = (%v, %v, %v)", c.DiskHighPct, c.DiskCritPct, c.SlowScanPressurePct)
		}
		if c.GoBuildHighMark != 14<<30 || c.GoBuildLowMark != 7<<30 || c.GoBuildGraceAge != 3*time.Hour {
			t.Fatalf("go_build = (%d, %d, %v)", c.GoBuildHighMark, c.GoBuildLowMark, c.GoBuildGraceAge)
		}
		if c.CasPkgsHighMark != 8<<30 || c.CasPkgsLowMark != 5<<30 ||
			c.CasPkgsMaxAge != 240*time.Hour || c.CasPkgsCritMaxAge != 2*time.Hour {
			t.Fatalf("cas_pkgs = (%d, %d, %v, %v)", c.CasPkgsHighMark, c.CasPkgsLowMark, c.CasPkgsMaxAge, c.CasPkgsCritMaxAge)
		}
		if c.MiseHighMark != 11<<30 || c.MiseLowMark != 7<<30 ||
			c.MisePressureHighMark != 5<<30 || c.MisePressureLowMark != 3<<30 ||
			c.MiseMaxAge != 360*time.Hour || c.MiseCritMaxAge != 48*time.Hour {
			t.Fatalf("mise = (%d, %d, %d, %d, %v, %v)",
				c.MiseHighMark, c.MiseLowMark, c.MisePressureHighMark, c.MisePressureLowMark, c.MiseMaxAge, c.MiseCritMaxAge)
		}
		if c.GoModHighMark != 12<<30 || c.GoModLowMark != 8<<30 ||
			c.GoModPressureHighMark != 7<<30 || c.GoModPressureLowMark != 5<<30 {
			t.Fatalf("go_mod = (%d, %d, %d, %d)", c.GoModHighMark, c.GoModLowMark, c.GoModPressureHighMark, c.GoModPressureLowMark)
		}
		if c.BuildHighMark != 8<<30 || c.BuildLowMark != 4<<30 || c.ArtifactMaxAge != 36*time.Hour {
			t.Fatalf("build = (%d, %d, %v)", c.BuildHighMark, c.BuildLowMark, c.ArtifactMaxAge)
		}
		if c.TurboHighMark != 5<<30 || c.TurboLowMark != 3<<30 {
			t.Fatalf("turbo = (%d, %d)", c.TurboHighMark, c.TurboLowMark)
		}
		if c.NodeDepsHighMark != 7<<30 || c.NodeDepsLowMark != 4<<30 ||
			c.NodeDepsManifestsHighMark != 320<<20 || c.NodeDepsManifestsLowMark != 160<<20 ||
			c.NodeDepsOverlaysHighMark != 2048<<20 || c.NodeDepsOverlaysLowMark != 768<<20 ||
			c.NodeDepsDirMaxAge != 120*time.Hour {
			t.Fatalf("node_deps = %+v", c)
		}
		if c.GoPathHighMark != 3<<30 || c.GoPathLowMark != 2<<30 || c.GoPathMaxAge != 96*time.Hour {
			t.Fatalf("go_path = (%d, %d, %v)", c.GoPathHighMark, c.GoPathLowMark, c.GoPathMaxAge)
		}
		if c.BunHighMark != 7<<30 || c.BunLowMark != 4<<30 || c.BunMaxAge != 240*time.Hour {
			t.Fatalf("bun = (%d, %d, %v)", c.BunHighMark, c.BunLowMark, c.BunMaxAge)
		}
		if c.AndroidHighMark != 6<<30 || c.AndroidLowMark != 3<<30 || c.AndroidMaxAge != 480*time.Hour {
			t.Fatalf("android = (%d, %d, %v)", c.AndroidHighMark, c.AndroidLowMark, c.AndroidMaxAge)
		}
		if c.GradleHighMark != 10<<30 || c.GradleLowMark != 5<<30 || c.GradleMaxAge != 168*time.Hour {
			t.Fatalf("gradle = (%d, %d, %v)", c.GradleHighMark, c.GradleLowMark, c.GradleMaxAge)
		}
		if c.BundleHighMark != 4<<30 || c.BundleLowMark != 2<<30 || c.BundleMaxAge != 192*time.Hour {
			t.Fatalf("bundle = (%d, %d, %v)", c.BundleHighMark, c.BundleLowMark, c.BundleMaxAge)
		}
		if c.CiToolKeepCount != 5 || c.CiToolMinAge != 45*time.Minute {
			t.Fatalf("ci_tool = (%d, %v)", c.CiToolKeepCount, c.CiToolMinAge)
		}
		if c.CtrfLedgerMaxBytes != 16<<20 {
			t.Fatalf("ctrf_ledger_max_bytes = %d, want 16MiB", c.CtrfLedgerMaxBytes)
		}
	}
	assertFullPolicy(t, cfg)

	jsonData := []byte(`{
		"global": {"high_gib": 50, "low_gib": 38},
		"disk_pressure": {"high_pct": 70, "crit_pct": 88, "slow_scan_pressure_pct": 72},
		"buckets": {
			"go_build": {"high_gib": 14, "low_gib": 7, "grace_age": "3h"},
			"cas_pkgs": {"high_gib": 8, "low_gib": 5, "max_age": "240h", "crit_max_age": "2h"},
			"mise": {"high_gib": 11, "low_gib": 7, "pressure_high_gib": 5, "pressure_low_gib": 3, "max_age": "360h", "crit_max_age": "48h"},
			"go_mod": {"high_gib": 12, "low_gib": 8, "pressure_high_gib": 7, "pressure_low_gib": 5},
			"build": {"high_gib": 8, "low_gib": 4, "max_age": "36h"},
			"turbo": {"high_gib": 5, "low_gib": 3},
			"node_deps": {"high_gib": 7, "low_gib": 4, "manifests_high_mib": 320, "manifests_low_mib": 160, "overlays_high_mib": 2048, "overlays_low_mib": 768, "max_age": "120h"},
			"go_path": {"high_gib": 3, "low_gib": 2, "max_age": "96h"},
			"bun": {"high_gib": 7, "low_gib": 4, "max_age": "240h"},
			"android": {"high_gib": 6, "low_gib": 3, "max_age": "480h"},
			"gradle": {"high_gib": 10, "low_gib": 5, "max_age": "168h"},
			"bundle": {"high_gib": 4, "low_gib": 2, "max_age": "192h"},
			"ci_tool": {"keep_count": 5, "min_age": "45m"},
			"ctrf_ledger_max_mib": 16
		}
	}`)
	jpf, err := parsePolicyYAML(jsonData)
	if err != nil {
		t.Fatalf("parsePolicyYAML(JSON) failed: %v", err)
	}
	assertFullPolicy(t, applyPolicy(Config{}, jpf, envPolicyOverrides{}))
}

func TestPolicyFilePartialDefaultsAndClamping(t *testing.T) {
	pf, err := parsePolicyYAML([]byte(`
global:
  high_gib: 30
buckets:
  go_build:
    high_gib: 4
  cas_pkgs:
    high_gib: 3
    low_gib: 5
`))
	if err != nil {
		t.Fatalf("parsePolicyYAML failed: %v", err)
	}
	cfg := applyPolicy(Config{}, pf, envPolicyOverrides{})
	if cfg.GlobalHighMark != 30<<30 || cfg.GlobalLowMark != 20<<30 {
		t.Fatalf("partial global = (%d, %d), want (30GiB, 20GiB)", cfg.GlobalHighMark, cfg.GlobalLowMark)
	}
	if cfg.GoBuildHighMark != 4<<30 || cfg.GoBuildLowMark >= cfg.GoBuildHighMark || cfg.GoBuildLowMark <= 0 {
		t.Fatalf("clamped go_build = (%d, %d)", cfg.GoBuildHighMark, cfg.GoBuildLowMark)
	}
	if cfg.CasPkgsHighMark != 3<<30 || cfg.CasPkgsLowMark >= cfg.CasPkgsHighMark || cfg.CasPkgsLowMark <= 0 {
		t.Fatalf("clamped cas_pkgs = (%d, %d)", cfg.CasPkgsHighMark, cfg.CasPkgsLowMark)
	}
	// Untouched fields keep defaults.
	if cfg.MiseHighMark != ccMiseHigh || cfg.CiToolKeepCount != ccCiToolKeepCount || cfg.CtrfLedgerMaxBytes != ccCtrfLedgerMaxBytes {
		t.Fatalf("untouched defaults altered: %+v", cfg)
	}
}

func TestPolicyFileValidationRejectsErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"unknown top key", "bogus_section:\n  x: 1\n"},
		{"unknown bucket key", "buckets:\n  go_build:\n    high_gb: 10\n"},
		{"unknown mobile bucket field", "buckets:\n  android:\n    bogus: 1\n"},
		{"negative gradle max_age", "buckets:\n  gradle:\n    max_age: \"-1h\"\n"},
		{"zero global high", "global:\n  high_gib: 0\n"},
		{"negative keep_count", "buckets:\n  ci_tool:\n    keep_count: -1\n"},
		{"invalid duration", "buckets:\n  build:\n    max_age: \"forever\"\n"},
		{"non-positive duration", "buckets:\n  cas_pkgs:\n    crit_max_age: \"0s\"\n"},
		{"high_pct >= crit_pct", "disk_pressure:\n  high_pct: 85\n  crit_pct: 85\n"},
		{"partial high_pct >= default crit_pct", "disk_pressure:\n  high_pct: 90\n"},
		{"crit_pct > 100", "disk_pressure:\n  high_pct: 70\n  crit_pct: 105\n"},
		{"slow_scan_pressure_pct <= 0", "disk_pressure:\n  slow_scan_pressure_pct: 0\n"},
		{"multiple yaml docs", "global:\n  high_gib: 40\n---\nglobal:\n  high_gib: 50\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePolicyYAML([]byte(tc.body)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestPolicyFilePrecedenceWithEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte(`
global:
  high_gib: 40
  low_gib: 30
buckets:
  go_build:
    high_gib: 15
  cas_pkgs:
    high_gib: 8
  mise:
    high_gib: 12
`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(envnames.EnvConcourseCacheConfigPath, path)
	t.Setenv(envnames.EnvConcourseCacheGlobalCapGiB, "28")
	t.Setenv(envnames.EnvConcourseGoBuildCapGiB, "18")

	k := ConfigFromEnv()
	if k.Config.GlobalHighMark != 28<<30 {
		t.Fatalf("env GlobalCapGiB did not override YAML: got %d, want 28GiB", k.Config.GlobalHighMark)
	}
	if k.Config.GlobalLowMark != 30<<30 && k.Config.GlobalLowMark >= k.Config.GlobalHighMark {
		t.Fatalf("clamped GlobalLowMark=%d should be < 28GiB", k.Config.GlobalLowMark)
	}
	if k.Config.GoBuildHighMark != 18<<30 {
		t.Fatalf("env GoBuildCapGiB did not override YAML: got %d, want 18GiB", k.Config.GoBuildHighMark)
	}
	// Env not set for cas_pkgs/mise -> YAML values apply.
	if k.Config.CasPkgsHighMark != 8<<30 {
		t.Fatalf("YAML cas_pkgs.high_gib ignored: got %d, want 8GiB", k.Config.CasPkgsHighMark)
	}
	if k.Config.MiseHighMark != 12<<30 {
		t.Fatalf("YAML mise.high_gib ignored: got %d, want 12GiB", k.Config.MiseHighMark)
	}
}

func TestPolicyFileLiveReloadAndFailSafeRetention(t *testing.T) {
	dir := t.TempDir()
	v1Dir := filepath.Join(dir, "..data_v1")
	v2Dir := filepath.Join(dir, "..data_v2")
	v3Dir := filepath.Join(dir, "..data_v3")
	for _, d := range []string{v1Dir, v2Dir, v3Dir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "policy.yaml"), []byte(`
buckets:
  mise:
    pressure_high_gib: 5
    pressure_low_gib: 3
    crit_max_age: 24h
  ctrf_ledger_max_mib: 12
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2Dir, "policy.yaml"), []byte("buckets:\n  unknown_typo: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v3Dir, "policy.yaml"), []byte(`
buckets:
  mise:
    pressure_high_gib: 7
    pressure_low_gib: 5
    crit_max_age: 48h
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate Kubernetes ConfigMap symlink layout: policy.yaml -> ..data/policy.yaml
	dataLink := filepath.Join(dir, "..data")
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.Symlink(v1Dir, dataLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "policy.yaml"), policyPath); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prevLog)

	t.Setenv(envnames.EnvConcourseCacheConfigPath, policyPath)
	t.Setenv(envnames.EnvConcourseGoBuildCapGiB, "22") // must survive live reload

	knobs := ConfigFromEnv()
	knobs.Config.OwnerUID = -1
	knobs.Config.OwnerGID = -1
	knobs.Config.statfsFn = ccStatfs(86, 10) // DiskCrit to test escalatedLimits
	knobs.Config.reclaimSlabFn = func() {}

	p, err := New(knobs.Config, nil)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	eff1 := p.escalatedLimits("/tmp", logger())
	if eff1.MisePressureHighMark != 5<<30 || eff1.MiseHighMark != 5<<30 ||
		eff1.MisePressureLowMark != 3<<30 || eff1.MiseLowMark != 3<<30 ||
		eff1.MiseMaxAge != 24*time.Hour || eff1.CtrfLedgerMaxBytes != 12<<20 ||
		p.currentConfig().GoBuildHighMark != 22<<30 || eff1.GoBuildLowMark != 11<<30 {
		t.Fatalf("v1 effective config mismatch: %+v", eff1)
	}

	// Swap ConfigMap ..data symlink to invalid YAML v2 -> must WARN and retain v1!
	tmpLink := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(v2Dir, tmpLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpLink, dataLink); err != nil {
		t.Fatal(err)
	}
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logBuf.String(), "policy reload failed") {
		t.Fatalf("expected loud WARN log on invalid policy reload, got:\n%s", logBuf.String())
	}
	eff2 := p.escalatedLimits("/tmp", logger())
	if eff2.MiseHighMark != 5<<30 || eff2.MiseLowMark != 3<<30 || eff2.MiseMaxAge != 24*time.Hour || eff2.CtrfLedgerMaxBytes != 12<<20 {
		t.Fatalf("v1 config was not retained on bad reload: %+v", eff2)
	}

	// Swap ConfigMap ..data symlink to valid YAML v3 -> must update live and keep env override!
	if err := os.Symlink(v3Dir, tmpLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpLink, dataLink); err != nil {
		t.Fatal(err)
	}
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	eff3 := p.escalatedLimits("/tmp", logger())
	if eff3.MiseHighMark != 7<<30 || eff3.MiseLowMark != 5<<30 ||
		eff3.MiseMaxAge != 48*time.Hour || eff3.CtrfLedgerMaxBytes != ccCtrfLedgerMaxBytes ||
		p.currentConfig().GoBuildHighMark != 22<<30 || eff3.GoBuildLowMark != 11<<30 {
		t.Fatalf("v3 reloaded effective config mismatch: %+v", eff3)
	}
}

func TestPolicyCustomGraceAgeAndCtrfWarnThreshold(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("policy-custom"))

	// Place a 25m old go-build entry and a 5m old go-build entry,
	// with GoBuildGraceAge=10m and GoBuildMaxAge=20m: 25m -> deleted, 5m -> kept!
	oldIdx := ccFile(t, filepath.Join(sc, "go-build", "old-plain"), 16, 25*time.Minute)
	freshIdx := ccFile(t, filepath.Join(sc, "go-build", "fresh-plain"), 16, 5*time.Minute)
	// Place a 2MiB ctrf flake-ledger.jsonl and set CtrfLedgerMaxMiB=1 -> expect WARN.
	ledger := ccFile(t, filepath.Join(sc, "ctrf", "flake-ledger.jsonl"), 2<<20, time.Hour)

	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(`
buckets:
  go_build:
    grace_age: "10m"
  ctrf_ledger_max_mib: 1
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prevLog)

	p := ccPruner(t, func(c *Config) {
		c.ConfigPath = policyPath
		c.GoBuildMaxAge = 20 * time.Minute
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, oldIdx)
	ccPresent(t, freshIdx)
	ccPresent(t, ledger)
	if !strings.Contains(logBuf.String(), "flake-ledger.jsonl exceeds size threshold") {
		t.Fatalf("expected ctrf ledger size warn for >1MiB custom limit, got:\n%s", logBuf.String())
	}
}
