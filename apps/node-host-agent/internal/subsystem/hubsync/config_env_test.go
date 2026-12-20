package hubsync

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(envnames.EnvConvergeSSHKey, "/keys/converge")
	t.Setenv(envnames.EnvNebulaCertsDir, "/certs")

	cs := testutil.FakeKube()
	cfg := ConfigFromEnv(EnvDeps{
		Client:      cs,
		Identity:    "pod-abc",
		VarsDir:     "/vars",
		LocalBinary: "/resolved/binary",
	})
	if cfg.Client != cs {
		t.Fatal("ConfigFromEnv did not pass the client through")
	}
	if cfg.Identity != "pod-abc" {
		t.Fatalf("Identity=%q", cfg.Identity)
	}
	if cfg.VarsDir != "/vars" {
		t.Fatalf("VarsDir=%q", cfg.VarsDir)
	}
	if cfg.LocalBinary != "/resolved/binary" {
		t.Fatalf("LocalBinary=%q", cfg.LocalBinary)
	}
	if cfg.SSHKeyPath != "/keys/converge" {
		t.Fatalf("SSHKeyPath=%q", cfg.SSHKeyPath)
	}
	if cfg.NebulaCertsDir != "/certs" {
		t.Fatalf("NebulaCertsDir=%q", cfg.NebulaCertsDir)
	}
}

func TestConfigFromEnvDefaults(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.SSHKeyPath != defaultSSHKeyPath {
		t.Fatalf("SSHKeyPath=%q want %q", cfg.SSHKeyPath, defaultSSHKeyPath)
	}
	if cfg.NebulaCertsDir != defaultNebulaCertsDir {
		t.Fatalf("NebulaCertsDir=%q want %q",
			cfg.NebulaCertsDir, defaultNebulaCertsDir)
	}
	// SyncInterval stays zero → applyDefaults' 10m; no env knob exists.
	if cfg.SyncInterval != 0 {
		t.Fatalf("SyncInterval=%v", cfg.SyncInterval)
	}
}

func TestBuildEpochWiringAndFallback(t *testing.T) {
	// ParseBuildEpoch handles seconds (promoted to nanos), nanos, RFC3339, and invalid values.
	if got := ParseBuildEpoch("1700000000"); got != 1700000000*int64(time.Second) {
		t.Fatalf("ParseBuildEpoch(sec) = %d, want %d", got, 1700000000*int64(time.Second))
	}
	if got := ParseBuildEpoch("1700000000123456789"); got != 1700000000123456789 {
		t.Fatalf("ParseBuildEpoch(ns) = %d", got)
	}
	ts := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	if got := ParseBuildEpoch(ts.Format(time.RFC3339)); got != ts.UnixNano() {
		t.Fatalf("ParseBuildEpoch(RFC3339) = %d, want %d", got, ts.UnixNano())
	}
	for _, bad := range []string{"", "0", "-5", "not-a-timestamp"} {
		if got := ParseBuildEpoch(bad); got != 0 {
			t.Fatalf("ParseBuildEpoch(%q) = %d, want 0", bad, got)
		}
	}

	// Ldflags BuildEpoch propagates via EnvDeps when env var is unset.
	cfgLD := ConfigFromEnv(EnvDeps{BuildEpoch: 1700000100 * int64(time.Second)})
	if cfgLD.BuildEpoch != 1700000100*int64(time.Second) {
		t.Fatalf("ldflags BuildEpoch = %d", cfgLD.BuildEpoch)
	}

	// EnvHubsyncBuildEpoch overrides ldflags BuildEpoch.
	t.Setenv(envnames.EnvHubsyncBuildEpoch, "1700000200")
	cfgEnv := ConfigFromEnv(EnvDeps{BuildEpoch: 1700000100 * int64(time.Second)})
	if cfgEnv.BuildEpoch != 1700000200*int64(time.Second) {
		t.Fatalf("env override BuildEpoch = %d, want %d", cfgEnv.BuildEpoch, 1700000200*int64(time.Second))
	}

	// Fallback to LocalBinary ModTime() when BuildEpoch == 0 (and non-zero mtime).
	bin := filepath.Join(t.TempDir(), "node-host-agent")
	if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantMtime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(bin, wantMtime, wantMtime); err != nil {
		t.Fatal(err)
	}
	s := &Syncer{cfg: Config{LocalBinary: bin}}
	if got := s.localBuildEpoch(); got != wantMtime.UnixNano() {
		t.Fatalf("localBuildEpoch fallback = %d, want %d", got, wantMtime.UnixNano())
	}
	// Explicit BuildEpoch wins even when binary mtime is Unix epoch 0 (reproducible build).
	epochZero := time.Unix(0, 0)
	if err := os.Chtimes(bin, epochZero, epochZero); err != nil {
		t.Fatal(err)
	}
	s.cfg.BuildEpoch = ts.UnixNano()
	if got := s.localBuildEpoch(); got != ts.UnixNano() {
		t.Fatalf("localBuildEpoch explicit = %d, want %d", got, ts.UnixNano())
	}
}
