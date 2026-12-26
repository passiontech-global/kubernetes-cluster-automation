// collect_kernel_reboot_test.go — unit tests for node_host_agent_kernel_reboot_pending.
package hostmetrics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKernelRebootPending(t *testing.T) {
	t.Run("clean_missing_boot_and_no_marker", func(t *testing.T) {
		root := t.TempDir()
		c := &Collector{cfg: Config{
			NodeName:        "n1",
			BootDir:         filepath.Join(root, "boot"),
			KernelReleaseFn: func() (string, error) { return "6.8.0-155-generic", nil },
		}}
		c.cfg.HostRoot = root
		if c.kernelRebootPending() {
			t.Fatal("expected false when /boot is missing and no reboot-required marker exists")
		}
	})

	t.Run("var_run_reboot_required_sets_1", func(t *testing.T) {
		root := t.TempDir()
		p := filepath.Join(root, "var", "run", "reboot-required")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("*** System restart required ***\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		c := &Collector{cfg: Config{NodeName: "n1", BootDir: filepath.Join(root, "boot")}}
		c.cfg.HostRoot = root
		if !c.kernelRebootPending() {
			t.Fatal("expected true when /var/run/reboot-required exists")
		}
	})

	t.Run("kernel_skew_sets_1_and_numeric_compare", func(t *testing.T) {
		root := t.TempDir()
		boot := filepath.Join(root, "boot")
		if err := os.MkdirAll(boot, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"vmlinuz-6.8.0-9-generic", "vmlinuz-6.8.0-10-generic", "vmlinuz-6.8.0-163-generic", "vmlinuz-6.8.0-999-generic.old"} {
			if err := os.WriteFile(filepath.Join(boot, f), []byte("k"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cOld := &Collector{cfg: Config{
			NodeName:        "n1",
			BootDir:         boot,
			KernelReleaseFn: func() (string, error) { return "6.8.0-155-generic", nil },
		}}
		cOld.cfg.HostRoot = root
		if !cOld.kernelRebootPending() {
			t.Fatal("expected true when running 6.8.0-155-generic < newest 6.8.0-163-generic")
		}

		cCur := &Collector{cfg: Config{
			NodeName:        "n1",
			BootDir:         boot,
			KernelReleaseFn: func() (string, error) { return "6.8.0-163-generic", nil },
		}}
		cCur.cfg.HostRoot = root
		if cCur.kernelRebootPending() {
			t.Fatal("expected false when running matches newest /boot/vmlinuz-* (ignoring .old)")
		}
	})
}
