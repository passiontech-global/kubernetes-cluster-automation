// pidfd_thp_netstack_test.go — targeted edge-case tests closing coverage
// gaps in pidfd.go, thp_vars.go, and netstack.go (stat-key reload,
// raw Jinja error/cycle handling, netstat parse guards, and textfile
// write errors).
package kernelfail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestTHPVarsCacheReloadAndRawErrors(t *testing.T) {
	f := kfixture(t)
	varsDir := t.TempDir()

	var cache thpVarsCache
	if en, df := cache.get("", "node-1", f.r.deps.Clock); en != "" || df != "" {
		t.Fatalf("empty varsDir = (%q, %q), want empty", en, df)
	}

	// Partial VarsDir layout (defaults.yaml + cluster.yaml only) uses loadRawTHPVars.
	testutil.WriteFile(t, filepath.Join(varsDir, "defaults.yaml"), "host_thp_enabled: madvise\nhost_thp_defrag: defer\n")
	testutil.WriteFile(t, filepath.Join(varsDir, "cluster.yaml"), "host_thp_enabled: never\n")

	en, df := cache.get(varsDir, "node-1", f.r.deps.Clock)
	if en != "never" || df != "defer" {
		t.Fatalf("initial thpVarsCache = (%q, %q), want (never, defer)", en, df)
	}
	// Cache hit on unchanged stat key returns identical values.
	if en2, df2 := cache.get(varsDir, "node-1", f.r.deps.Clock); en2 != "never" || df2 != "defer" {
		t.Fatalf("cached thpVarsCache = (%q, %q), want (never, defer)", en2, df2)
	}

	// Updating cluster.yaml changes FileStatKey -> reloads new value.
	testutil.WriteFile(t, filepath.Join(varsDir, "cluster.yaml"), "host_thp_enabled: always\nhost_thp_defrag: defer+madvise\n")
	if en3, df3 := cache.get(varsDir, "node-1", f.r.deps.Clock); en3 != "always" || df3 != "defer+madvise" {
		t.Fatalf("reloaded thpVarsCache = (%q, %q), want (always, defer+madvise)", en3, df3)
	}

	// Raw error paths: malformed YAML, non-mapping YAML, reference cycle.
	badDir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(badDir, "defaults.yaml"), ":\n  : [invalid\n")
	if _, _, err := loadRawTHPVars(badDir, f.r.deps.Clock); err == nil {
		t.Fatal("expected YAML parse error from loadRawTHPVars")
	}

	listDir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(listDir, "defaults.yaml"), "- just-a-list\n")
	if _, _, err := loadRawTHPVars(listDir, f.r.deps.Clock); err == nil || !strings.Contains(err.Error(), "not a mapping") {
		t.Fatalf("non-mapping err = %v, want not a mapping", err)
	}

	cycleDir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(cycleDir, "defaults.yaml"), "a: \"{{ b }}\"\nb: \"{{ a }}\"\nhost_thp_enabled: \"{{ a }}\"\n")
	if _, _, err := loadRawTHPVars(cycleDir, f.r.deps.Clock); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("cycle err = %v, want cycle error", err)
	}
}

func TestReadTCPExtDropCountersEdgeCases(t *testing.T) {
	if _, _, _, ok := readTCPExtDropCounters(""); ok {
		t.Fatal("empty path should return ok=false")
	}
	if _, _, _, ok := readTCPExtDropCounters(filepath.Join(t.TempDir(), "missing")); ok {
		t.Fatal("missing path should return ok=false")
	}

	dir := t.TempDir()
	badVal := filepath.Join(dir, "netstat-bad")
	testutil.WriteFile(t, badVal, "TcpExt: ListenDrops ListenOverflows TCPSynRetrans\nTcpExt: 1 not-a-number 3\n")
	if _, _, _, ok := readTCPExtDropCounters(badVal); ok {
		t.Fatal("non-numeric counter should return ok=false")
	}

	badSyn := filepath.Join(dir, "netstat-badsyn")
	testutil.WriteFile(t, badSyn, "TcpExt: ListenDrops ListenOverflows TCPSynRetrans\nTcpExt: 1 2 xyz\n")
	if _, _, _, ok := readTCPExtDropCounters(badSyn); ok {
		t.Fatal("non-numeric TCPSynRetrans should return ok=false")
	}

	noDrops := filepath.Join(dir, "netstat-other")
	testutil.WriteFile(t, noDrops, "IpExt: InOctets OutOctets\nIpExt: 10 20\n")
	if _, _, _, ok := readTCPExtDropCounters(noDrops); ok {
		t.Fatal("missing TcpExt section should return ok=false")
	}
}

func TestPidFDPressurePartialRatiosAndTextfileError(t *testing.T) {
	f := kfixture(t)
	procDir := f.r.deps.ProcRoot
	testutil.WriteFile(t, filepath.Join(procDir, "sys/kernel/pid_max"), "100\n")
	testutil.WriteFile(t, filepath.Join(procDir, "loadavg"), "0.10 0.10 0.10 1/50 999\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys/kernel/threads-max"), "200\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys/kernel/pty/nr"), "20\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys/kernel/pty/max"), "100\n")
	// Leave FileNRFile pointing at a missing file so fdOK=false while pids/threads/pty are true.
	f.r.deps.FileNRFile = filepath.Join(t.TempDir(), "missing-file-nr")
	f.r.deps.ProcCount = func() (int, bool) { return 95, true } // 0.95 > 0.90 threshold

	// Point TextfileDir at a regular file so promfile.WriteLogged hits its error callback.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.r.deps.TextfileDir = blocker

	// Needs 3 consecutive high-ratio ticks to raise the latch; must not panic on textfile write failure.
	for i := 0; i < kernelProcPressureNeeded; i++ {
		f.r.updatePidFDPressure()
	}
	if _, err := os.Stat(f.r.deps.Store.Path(latchdefs.LatchPIDFDPressure)); err != nil {
		t.Fatalf("expected pid-fd-pressure latch after 3 high-ratio ticks: %v", err)
	}
}
