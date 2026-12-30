package hostmetrics

import (
	"slices"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
)

// testHostPath mirrors cmd/agent's hostPath closure: identity on "/",
// root-join otherwise.
func testHostPath(root string) func(string) string {
	return func(p string) string {
		if root == "/" {
			return p
		}
		return root + p
	}
}

// TestConfigFromEnvDefaults covers the no-env path: deps pass through
// and every knob falls back to its compiled/hostPath default —
// including the FilesystemTargets envList→closure pattern, which must
// produce the hostPath-joined set, NOT defaultFilesystemTargets.
func TestConfigFromEnvDefaults(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{
		NodeName:            "node-1",
		WatchdogStateDir:    "/wd/state",
		Standalone:          true,
		OverlayEgressRelays: []string{"10.9.0.1", "10.9.0.2"},
		NebulaNet:           "mynet",
		HostPath:            testHostPath("/host"),
	})

	if cfg.NodeName != "node-1" || cfg.WatchdogStateDir != "/wd/state" ||
		!cfg.Standalone {
		t.Fatalf("deps not passed through: %+v", cfg)
	}
	if !slices.Equal(cfg.EgressRelays, []string{"10.9.0.1", "10.9.0.2"}) {
		t.Fatalf("EgressRelays = %v", cfg.EgressRelays)
	}
	// hostPath-joined defaults.
	if cfg.K0sUnitFile != "/host/etc/systemd/system/k0scontroller.service" {
		t.Fatalf("K0sUnitFile = %q", cfg.K0sUnitFile)
	}
	if cfg.NebulaCertFile != "/host/etc/nebula/mynet/host.crt" {
		t.Fatalf("NebulaCertFile = %q", cfg.NebulaCertFile)
	}
	wantFS := []string{"/host/etc", "/host/var/lib/k0s", "/var/openebs/local"}
	if !slices.Equal(cfg.FilesystemTargets, wantFS) {
		t.Fatalf("FilesystemTargets = %v, want %v", cfg.FilesystemTargets, wantFS)
	}
	// Compiled defaults via envx fallbacks.
	if cfg.KeyUsersFile != "/proc/key-users" {
		t.Fatalf("KeyUsersFile = %q", cfg.KeyUsersFile)
	}
	if cfg.MountinfoFile != "/proc/1/mountinfo" {
		t.Fatalf("MountinfoFile = %q", cfg.MountinfoFile)
	}
	if cfg.CgroupRoot != "/host/sys/fs/cgroup" {
		t.Fatalf("CgroupRoot = %q", cfg.CgroupRoot)
	}
	if cfg.LatchInterval != 30*time.Second {
		t.Fatalf("LatchInterval = %v", cfg.LatchInterval)
	}
	if cfg.CPUDeliveredInterval != 5*time.Minute {
		t.Fatalf("CPUDeliveredInterval = %v", cfg.CPUDeliveredInterval)
	}
	if cfg.LocalPVScanInterval != 15*time.Minute {
		t.Fatalf("LocalPVScanInterval = %v", cfg.LocalPVScanInterval)
	}
	// envList unset → nil → applyDefaults supplies the package set.
	if cfg.ExpectedKCMArgs != nil {
		t.Fatalf("ExpectedKCMArgs = %v, want nil", cfg.ExpectedKCMArgs)
	}
	if cfg.CgroupMemUnits != nil {
		t.Fatalf("CgroupMemUnits = %v, want nil", cfg.CgroupMemUnits)
	}
	// HostRoot stays unset — applyDefaults auto-detects.
	if cfg.HostRoot != "" {
		t.Fatalf("HostRoot = %q, want empty (auto-detect)", cfg.HostRoot)
	}
	if !cfg.KernelDriftHeal {
		t.Fatal("KernelDriftHeal = false, want true default")
	}
	if cfg.THPEnabled != "" || cfg.THPDefrag != "" {
		t.Fatalf("unset THP overrides = %q/%q, want empty (so VarsDir can apply)", cfg.THPEnabled, cfg.THPDefrag)
	}
	if en, df := New(cfg).THPTargets(); en != "madvise" || df != "defer+madvise" {
		t.Fatalf("resolved THP defaults = %q/%q, want madvise/defer+madvise", en, df)
	}
}

// TestConfigFromEnvOverrides sets every knob and verifies env wins —
// including the envList parsers' trim/drop-empty behaviour.
func TestConfigFromEnvOverrides(t *testing.T) {
	t.Setenv(envnames.EnvKeyUsersFile, "/x/key-users")
	t.Setenv(envnames.EnvLatchInterval, "45s")
	t.Setenv(envnames.EnvSysClassNet, "/sys2")
	t.Setenv(envnames.EnvNebulaIface, "neb9")
	t.Setenv(envnames.EnvHostRouteFile, "/route")
	t.Setenv(envnames.EnvK0sConfig, "/k0s.yaml")
	t.Setenv(envnames.EnvK0sUnit, "/unit.service")
	t.Setenv(envnames.EnvNebulaCert, "/cert.crt")
	t.Setenv(envnames.EnvK0sExpectedKcmArgs, "a, b ,,c")
	t.Setenv(envnames.EnvPsiFile, "/psi")
	t.Setenv(envnames.EnvCPUDeliveredInterval, "10m")
	t.Setenv(envnames.EnvLocalPVScanInterval, "30m")
	t.Setenv(envnames.EnvConntrackStatFile, "/ctstat")
	t.Setenv(envnames.EnvArpTableFile, "/arp")
	t.Setenv(envnames.EnvMountinfoFile, "/mi")
	t.Setenv(envnames.EnvCgroupRoot, "/cg2")
	t.Setenv(envnames.EnvCgroupMemUnits, "u1, u2")
	t.Setenv(envnames.EnvFilesystemTargets, "/f1, /f2")
	t.Setenv(envnames.EnvKernelDriftHeal, "false")
	t.Setenv(envnames.EnvTHPEnabled, "always")
	t.Setenv(envnames.EnvTHPDefrag, "madvise")

	cfg := ConfigFromEnv(EnvDeps{HostPath: testHostPath("/host")})

	if cfg.KeyUsersFile != "/x/key-users" ||
		cfg.SysClassNet != "/sys2" ||
		cfg.NebulaIface != "neb9" ||
		cfg.RouteFile != "/route" ||
		cfg.K0sConfigFile != "/k0s.yaml" ||
		cfg.K0sUnitFile != "/unit.service" ||
		cfg.NebulaCertFile != "/cert.crt" ||
		cfg.PSIFile != "/psi" ||
		cfg.ConntrackStatFile != "/ctstat" ||
		cfg.ARPTableFile != "/arp" ||
		cfg.MountinfoFile != "/mi" ||
		cfg.CgroupRoot != "/cg2" {
		t.Fatalf("env string/duration knobs not applied: %+v", cfg)
	}
	if cfg.LatchInterval != 45*time.Second {
		t.Fatalf("LatchInterval = %v", cfg.LatchInterval)
	}
	if cfg.CPUDeliveredInterval != 10*time.Minute {
		t.Fatalf("CPUDeliveredInterval = %v", cfg.CPUDeliveredInterval)
	}
	if cfg.LocalPVScanInterval != 30*time.Minute {
		t.Fatalf("LocalPVScanInterval = %v", cfg.LocalPVScanInterval)
	}
	if want := []string{"a", "b", "c"}; !slices.Equal(cfg.ExpectedKCMArgs, want) {
		t.Fatalf("ExpectedKCMArgs = %v, want %v", cfg.ExpectedKCMArgs, want)
	}
	if want := []string{"u1", "u2"}; !slices.Equal(cfg.CgroupMemUnits, want) {
		t.Fatalf("CgroupMemUnits = %v, want %v", cfg.CgroupMemUnits, want)
	}
	if want := []string{"/f1", "/f2"}; !slices.Equal(cfg.FilesystemTargets, want) {
		t.Fatalf("FilesystemTargets = %v, want %v", cfg.FilesystemTargets, want)
	}
	if cfg.KernelDriftHeal {
		t.Fatal("KernelDriftHeal = true, want false override")
	}
	if cfg.THPEnabled != "always" || cfg.THPDefrag != "madvise" {
		t.Fatalf("THP overrides = %q/%q, want always/madvise", cfg.THPEnabled, cfg.THPDefrag)
	}
}

// TestConfigFromEnvStandalonePaths exercises the identity hostPath
// (standalone host, hostRoot "/"): defaults must NOT gain a "/host"
// prefix.
func TestConfigFromEnvStandalonePaths(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{
		NebulaNet: "interdc",
		HostPath:  testHostPath("/"),
	})
	if cfg.K0sUnitFile != "/etc/systemd/system/k0scontroller.service" {
		t.Fatalf("K0sUnitFile = %q", cfg.K0sUnitFile)
	}
	if cfg.NebulaCertFile != "/etc/nebula/interdc/host.crt" {
		t.Fatalf("NebulaCertFile = %q", cfg.NebulaCertFile)
	}
	if cfg.CgroupRoot != "/sys/fs/cgroup" {
		t.Fatalf("CgroupRoot = %q", cfg.CgroupRoot)
	}
	wantFS := []string{"/etc", "/var/lib/k0s", "/var/openebs/local"}
	if !slices.Equal(cfg.FilesystemTargets, wantFS) {
		t.Fatalf("FilesystemTargets = %v, want %v", cfg.FilesystemTargets, wantFS)
	}

	// Nil HostPath → identity, same result.
	cfg2 := ConfigFromEnv(EnvDeps{NebulaNet: "interdc"})
	if cfg2.K0sUnitFile != cfg.K0sUnitFile ||
		cfg2.NebulaCertFile != cfg.NebulaCertFile {
		t.Fatalf("nil HostPath not identity: %+v", cfg2)
	}
}

func TestConfigFromEnvNeighFlushCeilingsPreserveThresh3(t *testing.T) {
	// H7: unset NODE_HOST_AGENT_NEIGH_FLUSH_{ARP,NDISC}_CEILING must leave
	// NeighFlush*Ceiling at 0 so NODE_HOST_AGENT_NEIGH_GC_THRESH3_CEILING
	// takes effect instead of being silently overwritten by 131072.
	t.Setenv(envnames.EnvNeighGCThresh3Ceiling, "8192")
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.NeighGCThresh3Ceiling != 8192 {
		t.Fatalf("NeighGCThresh3Ceiling=%d want 8192", cfg.NeighGCThresh3Ceiling)
	}
	if cfg.NeighFlushArpCeiling != 0 || cfg.NeighFlushNdiscCeiling != 0 {
		t.Fatalf("NeighFlush*Ceiling = (%d, %d), want (0, 0) when unset",
			cfg.NeighFlushArpCeiling, cfg.NeighFlushNdiscCeiling)
	}
}
