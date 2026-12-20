// collect_k8s135_wave19_test.go — Wave 19 (#7) observe-only containerd 2.x
// CRI config schema and Kubernetes 1.33+ hostUsers:false kernel >= 6.3 tests.
package hostmetrics

import (
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestK8s135ReadinessContainerdV2AndUserNSKernel(t *testing.T) {
	t.Run("deprecated containerd v2 schema and old kernel emit findings", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "containerd", "config.toml"),
			"version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\n")
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "k0s", "containerd.d", "custom.toml"),
			"# comment: version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".containerd]\n")
		testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "kernel", "osrelease"),
			"5.15.0-112-generic\n")

		c := New(cfg)
		if v, ok := k8s135DriftMetric(t, c, "containerd_v2_deprecated_schema", "config.toml"); !ok || v != 1 {
			t.Fatalf("expected containerd_v2_deprecated_schema for config.toml, got (%v,%v)", v, ok)
		}
		if v, ok := k8s135DriftMetric(t, c, "containerd_v2_deprecated_schema", "custom.toml"); !ok || v != 1 {
			t.Fatalf("expected containerd_v2_deprecated_schema for custom.toml, got (%v,%v)", v, ok)
		}
		if v, ok := k8s135DriftMetric(t, c, "userns_kernel_unsupported", "kernel-idmapped-mounts"); !ok || v != 1 {
			t.Fatalf("expected userns_kernel_unsupported on 5.15, got (%v,%v)", v, ok)
		}
	})

	t.Run("version = 2 inside TOML sub-table does not false-flag containerd v3 config", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "containerd", "config.toml"),
			"version = 3\n[plugins.'io.containerd.cri.v1.runtime']\nversion = 2\n[metrics]\nversion = 2\n")
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "k0s", "containerd.d", "dropin.toml"),
			"[plugins.\"io.containerd.cri.v1.images\".registry]\nversion = 2\n")
		testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "kernel", "osrelease"),
			"6.8.0-45-generic\n")

		c := New(cfg)
		if got := gatherK8s135DriftCount(t, c); got != 0 {
			t.Fatalf("sub-table version=2 falsely emitted %d findings, want 0", got)
		}
	})

	t.Run("old kernel alone emits advisory metric without latching state-k8s135-readiness-drift", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "kernel", "osrelease"),
			"5.15.0-112-generic\n")

		c := New(cfg)
		if v, ok := k8s135DriftMetric(t, c, "userns_kernel_unsupported", "kernel-idmapped-mounts"); !ok || v != 1 {
			t.Fatalf("expected advisory userns_kernel_unsupported metric on 5.15, got (%v,%v)", v, ok)
		}
		c.updateK8s135ReadinessLatch()
		if c.state.Exists(latchdefs.LatchK8s135ReadinessDrift) {
			t.Fatal("userns_kernel_unsupported alone must NOT latch state-k8s135-readiness-drift on <6.3 kernels")
		}

		// Adding a real blocker (root version = 2) DOES latch state-k8s135-readiness-drift.
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "containerd", "config.toml"), "version = 2\n")
		c.updateK8s135ReadinessLatch()
		if !c.state.Exists(latchdefs.LatchK8s135ReadinessDrift) {
			t.Fatal("expected root containerd version=2 to latch state-k8s135-readiness-drift")
		}
	})

	t.Run("containerd v3 schema and kernel 6.8 emit zero findings", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "etc", "containerd", "config.toml"),
			"version = 3\n[plugins.'io.containerd.cri.v1.runtime']\n")
		testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "kernel", "osrelease"),
			"6.8.0-45-generic\n")

		c := New(cfg)
		if got := gatherK8s135DriftCount(t, c); got != 0 {
			t.Fatalf("clean v3 + kernel 6.8 emitted %d readiness findings, want 0", got)
		}
	})

	t.Run("kernel 6.3 exact floor passes", func(t *testing.T) {
		cfg, _ := fixture(t)
		cfg.KernelReleaseFn = func() (string, error) { return "6.3.0-1-amd64", nil }
		c := New(cfg)
		if got := gatherK8s135DriftCount(t, c); got != 0 {
			t.Fatalf("kernel 6.3 emitted %d findings, want 0", got)
		}
	})
}
