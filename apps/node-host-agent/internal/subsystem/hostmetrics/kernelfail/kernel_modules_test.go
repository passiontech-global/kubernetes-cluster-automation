package kernelfail

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestKernelModulesMissingTwoTicksAndRecovery(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	f.deps.KernelReleaseFn = func() (string, error) { return "6.8.0-45-generic", nil }

	// Seed /lib/modules with only another kernel version -> running kernel modules.dep absent.
	otherDir := filepath.Join(f.deps.HostRoot, "lib", "modules", "6.8.0-44-generic")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}

	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchKernelModulesMissing)

	// Tick 1: missing once -> must not latch yet.
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("latched KernelModulesMissing after 1 tick, want 2")
	}

	// Tick 2: consecutive missing -> enters LatchKernelModulesMissing.
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected LatchKernelModulesMissing after 2 ticks: %v", err)
	}

	// Uname failure is inconclusive -> keeps latch intact.
	f.deps.KernelReleaseFn = func() (string, error) { return "", errors.New("uname fail") }
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("inconclusive uname cleared LatchKernelModulesMissing: %v", err)
	}

	// Restore modules.dep for running kernel -> exits cleanly.
	f.deps.KernelReleaseFn = func() (string, error) { return "6.8.0-45-generic", nil }
	writePrefailFile(t, filepath.Join(f.deps.HostRoot, "lib", "modules", "6.8.0-45-generic", "modules.dep"), "kernel/foo.ko:\n")
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected LatchKernelModulesMissing to exit after modules.dep restored")
	}
}

func TestKernelModulesAbsentRootDormant(t *testing.T) {
	f := kfixture(t)
	f.deps.KernelReleaseFn = func() (string, error) { return "6.8.0-45-generic", nil }
	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchKernelModulesMissing)

	r.updateKernelModules()
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("absent /lib/modules root falsely latched KernelModulesMissing")
	}
}

func TestNodeRebootRequiredAgeThresholdAndRecovery(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	f.deps.KernelReleaseFn = func() (string, error) { return "6.8.0-45-generic", nil }
	f.deps.RebootRequiredMaxAge = 48 * time.Hour // custom configured window

	marker := filepath.Join(f.deps.HostRoot, "var", "run", "reboot-required")
	writePrefailFile(t, marker, "*** System restart required ***\n")
	// Set mtime 24h old (< 48h) -> should not latch.
	mtimeFresh := now.Add(-24 * time.Hour)
	if err := os.Chtimes(marker, mtimeFresh, mtimeFresh); err != nil {
		t.Fatal(err)
	}

	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchNodeRebootRequired)
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("fresh reboot-required marker falsely latched")
	}

	// Age marker past 48h -> latches LatchNodeRebootRequired.
	mtimeOld := now.Add(-49 * time.Hour)
	if err := os.Chtimes(marker, mtimeOld, mtimeOld); err != nil {
		t.Fatal(err)
	}
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected LatchNodeRebootRequired once aged >= maxAge: %v", err)
	}

	// Marker removed after reboot -> exits cleanly.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	r.updateKernelModules()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected LatchNodeRebootRequired to exit once marker removed")
	}
}

func TestKernelModulesAllowlistAndBaselineDiffObserveOnly(t *testing.T) {
	t.Run("explicit allowlist flags unexpected (O)/(E) module and clears on unload", func(t *testing.T) {
		f := kfixture(t)
		f.deps.KernelModuleAllowlist = []string{"zfs"}
		r := New(f.deps)
		modFile := filepath.Join(f.deps.ProcRoot, "modules")
		writePrefailFile(t, modFile,
			"ext4 1048576 2 - Live 0xffffffffc0100000\n"+
				"zfs 5242880 1 - Live 0xffffffffc0200000 (PO)\n"+
				"evil_oot 65536 0 - Live 0xffffffffc0300000 (OE)\n")

		r.updateKernelModules()
		if !f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
			t.Fatal("expected LatchUnexpectedKernelModule for evil_oot(OE)")
		}
		logBytes, err := os.ReadFile(f.deps.Store.LogFile)
		if err != nil || !strings.Contains(string(logBytes), "evil_oot(OE)") || strings.Contains(string(logBytes), "zfs") {
			t.Fatalf("unexpected latch log %q (err=%v)", string(logBytes), err)
		}

		// Unloading evil_oot clears the latch cleanly.
		writePrefailFile(t, modFile,
			"ext4 1048576 2 - Live 0xffffffffc0100000\n"+
				"zfs 5242880 1 - Live 0xffffffffc0200000 (PO)\n")
		r.updateKernelModules()
		if f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
			t.Fatal("expected LatchUnexpectedKernelModule to clear once unexpected module removed")
		}
	})

	t.Run("empty allowlist learns boot baseline and flags subsequent (O)/(E) load", func(t *testing.T) {
		f := kfixture(t)
		r := New(f.deps)
		modFile := filepath.Join(f.deps.ProcRoot, "modules")
		writePrefailFile(t, modFile, "wireguard 262144 0 - Live 0xffffffffc0100000 (O)\n")

		r.updateKernelModules()
		if f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
			t.Fatal("baseline scan must not latch existing modules")
		}

		writePrefailFile(t, modFile,
			"wireguard 262144 0 - Live 0xffffffffc0100000 (O)\n"+
				"unsigned_driver 4096 0 - Live 0xffffffffc0400000 (E)\n")
		r.updateKernelModules()
		if !f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
			t.Fatal("expected LatchUnexpectedKernelModule on post-baseline (E) module load")
		}
	})

	t.Run("SUB-19: allowlist normalizes hyphens to underscores", func(t *testing.T) {
		f := kfixture(t)
		f.deps.KernelModuleAllowlist = []string{"nvidia-uvm", "drbd-transport-tcp"}
		r := New(f.deps)
		modFile := filepath.Join(f.deps.ProcRoot, "modules")
		writePrefailFile(t, modFile,
			"nvidia_uvm 1500000 0 - Live 0xffffffffc0100000 (PO)\n"+
				"drbd_transport_tcp 65536 0 - Live 0xffffffffc0200000 (O)\n")

		r.updateKernelModules()
		if f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
			t.Fatal("hyphenated allowlist entry failed to match underscored /proc/modules entry")
		}
	})
}
