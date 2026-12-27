// round2_fixes_test.go — Round 2 regression tests for kernelfail (Item 16):
//   - applyDefaults() assigns d.ProcRoot = "/proc" so kernelBootID reads
//     /proc/sys/kernel/random/boot_id instead of a relative path.
//   - When kernelBootID() == "", checkLoadedKernelModules keeps baseline in
//     memory only and never persists/loads a "no-boot-id" file across reboots.
package kernelfail

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestApplyDefaultsSetsProcRoot(t *testing.T) {
	d := Deps{}
	d.applyDefaults()
	if d.ProcRoot != "/proc" {
		t.Fatalf("applyDefaults() left d.ProcRoot = %q, want %q", d.ProcRoot, "/proc")
	}
}

func TestKernelModulesNoBootIDStaysInMemoryOnly(t *testing.T) {
	f := kfixture(t)
	// Do NOT create boot_id under f.deps.ProcRoot so kernelBootID() returns "".
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "modules"), "mod_a 16384 0 - Live 0x0 (O)\n")

	r1 := New(f.deps)
	r1.checkLoadedKernelModules()
	baselineFile := filepath.Join(f.deps.StateDir, kernelModulesBaselineFile)
	if _, err := os.Stat(baselineFile); !os.IsNotExist(err) {
		t.Fatalf("expected no persisted baseline file when boot_id is empty, got err=%v", err)
	}

	// Even if a legacy "no-boot-id" file exists on disk, a fresh Runner (post-reboot)
	// must NOT load it and falsely latch new boot modules.
	writePrefailFile(t, baselineFile, "boot=no-boot-id\nmod_a\n")
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "modules"), "mod_a 16384 0 - Live 0x0 (O)\nmod_b 16384 0 - Live 0x0 (OE)\n")
	r2 := New(f.deps)
	r2.checkLoadedKernelModules()

	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchUnexpectedKernelModule)
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("fresh runner loaded stale no-boot-id baseline across reboot and latched UnexpectedKernelModule")
	}
}
