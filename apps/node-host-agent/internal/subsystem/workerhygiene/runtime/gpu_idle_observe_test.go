// gpu_idle_observe_test.go — Wave 19 (#9) observe-only idle GPU orphan
// /dev/nvidia* device-holder detection test (verifying zero gpu-reset calls).
package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func TestGPUGuardObserveIdleOrphanHoldersNeverResets(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{
			Capacity:    corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("1")},
			Allocatable: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("1")},
		},
	}
	e := fixture(t, node)
	// Seed 1 NVIDIA display PCI device under SysClassNet/../../bus/pci/devices.
	pciDev := filepath.Join(e.H.Cfg.SysClassNet, "..", "..", "bus", "pci", "devices", "0000:01:00.0")
	if err := os.MkdirAll(pciDev, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pciDev, "vendor"), []byte("0x10de\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pciDev, "class"), []byte("0x030200\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed a zombie non-system process holding /dev/nvidia0 + a benign system daemon.
	procOrphan := filepath.Join(e.H.Cfg.ProcRoot, "4242", "fd")
	if err := os.MkdirAll(procOrphan, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.H.Cfg.ProcRoot, "4242", "comm"), []byte("python3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/nvidia0", filepath.Join(procOrphan, "7")); err != nil {
		t.Fatal(err)
	}
	procSys := filepath.Join(e.H.Cfg.ProcRoot, "100", "fd")
	if err := os.MkdirAll(procSys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.H.Cfg.ProcRoot, "100", "comm"), []byte("dcgm-exporter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/nvidia0", filepath.Join(procSys, "3")); err != nil {
		t.Fatal(err)
	}

	chk := wdepstest.Check[*runtime.GPUGuardCheck](e.H, wdeps.CheckGPUGuard)
	ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
	chk.Run(context.Background(), ce)

	if e.H.Series.GPUIdleOrphanHolders != 1 {
		t.Fatalf("GPUIdleOrphanHolders = %d, want 1", e.H.Series.GPUIdleOrphanHolders)
	}
	if !strings.Contains(e.LogLines(t), "idle GPU node (0 GPU pods, live=1) has 1 non-system process") {
		t.Fatalf("expected observe-only suspect log, got:\n%s", e.LogLines(t))
	}

	// With an active GPU workload pod scheduled, idle orphan check stays quiet.
	ce.Pods = []corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Name: "train-0", Namespace: "ml"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "trainer",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("1")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}}
	chk.Run(context.Background(), ce)
	if e.H.Series.GPUIdleOrphanHolders != 0 {
		t.Fatalf("with active GPU pod, GPUIdleOrphanHolders = %d, want 0", e.H.Series.GPUIdleOrphanHolders)
	}
}

func TestGPUGuardIdleOrphanRegressionFixes(t *testing.T) {
	seedNode := func(alloc string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Status: corev1.NodeStatus{
				Capacity:    corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("1")},
				Allocatable: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse(alloc)},
			},
		}
	}
	seedPCI := func(t *testing.T, sysClassNet string) {
		t.Helper()
		pciDev := filepath.Join(sysClassNet, "..", "..", "bus", "pci", "devices", "0000:01:00.0")
		if err := os.MkdirAll(pciDev, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pciDev, "vendor"), []byte("0x10de\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pciDev, "class"), []byte("0x030200\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("nv-fabricmanage whitelisted and high-FD process finds low FD 7", func(t *testing.T) {
		e := fixture(t, seedNode("1"))
		seedPCI(t, e.H.Cfg.SysClassNet)

		// nv-fabricmanager's 15-char /proc/<pid>/comm is "nv-fabricmanage" — must be whitelisted.
		fmDir := filepath.Join(e.H.Cfg.ProcRoot, "200", "fd")
		if err := os.MkdirAll(fmDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.H.Cfg.ProcRoot, "200", "comm"), []byte("nv-fabricmanage\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/nvidia0", filepath.Join(fmDir, "4")); err != nil {
			t.Fatal(err)
		}

		// Orphan worker with 300 open FDs: lexicographic ReadDir pushes "7" past index 256,
		// so numeric FD sorting must still find /dev/nvidia0 on FD "7".
		busyDir := filepath.Join(e.H.Cfg.ProcRoot, "5050", "fd")
		if err := os.MkdirAll(busyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.H.Cfg.ProcRoot, "5050", "comm"), []byte("ray-worker\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for fd := range 300 {
			target := "/dev/null"
			if fd == 7 {
				target = "/dev/nvidia0"
			}
			if err := os.Symlink(target, filepath.Join(busyDir, strconv.Itoa(fd))); err != nil {
				t.Fatal(err)
			}
		}

		chk := wdepstest.Check[*runtime.GPUGuardCheck](e.H, wdeps.CheckGPUGuard)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		if e.H.Series.GPUIdleOrphanHolders != 1 {
			t.Fatalf("GPUIdleOrphanHolders = %d, want 1 (nv-fabricmanage skipped, busy PID FD 7 found)", e.H.Series.GPUIdleOrphanHolders)
		}

		// Gracefully terminating GPU pod (DeletionTimestamp != nil) must suppress orphan alert.
		now := metav1.NewTime(time.Now())
		ce.Pods = []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{Name: "train-term", Namespace: "ml", DeletionTimestamp: &now},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name: "trainer",
					Resources: corev1.ResourceRequirements{
						Limits: corev1.ResourceList{"nvidia.com/gpu": resource.MustParse("1")},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}}
		chk.Run(context.Background(), ce)
		if e.H.Series.GPUIdleOrphanHolders != 0 {
			t.Fatalf("terminating GPU pod should suppress orphan holders, got %d", e.H.Series.GPUIdleOrphanHolders)
		}

		// ModeOff must zero previously set GPUIdleOrphanHolders.
		ce.Pods = nil
		chk.Run(context.Background(), ce)
		if e.H.Series.GPUIdleOrphanHolders != 1 {
			t.Fatalf("expected 1 before ModeOff, got %d", e.H.Series.GPUIdleOrphanHolders)
		}
		e.H.Cfg.Wave2.GPUGuardMode = envx.ModeOff
		chk.Run(context.Background(), ce)
		if e.H.Series.GPUIdleOrphanHolders != 0 {
			t.Fatalf("ModeOff must zero GPUIdleOrphanHolders, got %d", e.H.Series.GPUIdleOrphanHolders)
		}
	})

	t.Run("desynced GPU state zeroes GPUIdleOrphanHolders", func(t *testing.T) {
		e := fixture(t, seedNode("0")) // alloc=0 with 1 live PCI GPU -> desynced
		seedPCI(t, e.H.Cfg.SysClassNet)
		e.H.Series.GPUIdleOrphanHolders = 3

		chk := wdepstest.Check[*runtime.GPUGuardCheck](e.H, wdeps.CheckGPUGuard)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		if e.H.Series.GPUIdleOrphanHolders != 0 {
			t.Fatalf("desynced state must zero GPUIdleOrphanHolders, got %d", e.H.Series.GPUIdleOrphanHolders)
		}
	})
}
