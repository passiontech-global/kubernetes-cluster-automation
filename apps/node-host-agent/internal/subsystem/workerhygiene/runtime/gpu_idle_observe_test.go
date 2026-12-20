// gpu_idle_observe_test.go — Wave 19 (#9) observe-only idle GPU orphan
// /dev/nvidia* device-holder detection test (verifying zero gpu-reset calls).
package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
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
