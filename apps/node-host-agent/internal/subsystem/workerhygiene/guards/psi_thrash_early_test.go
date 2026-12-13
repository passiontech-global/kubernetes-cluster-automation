package guards_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func seedPSIMemoryFixture(t *testing.T, e *env, psiAvg60 float64, memTotalKB, memAvailKB int64, podUID string, rssKB int64) corev1.Pod {
	t.Helper()
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "memory"),
		fmt.Sprintf("some avg10=10.00 avg60=10.00 avg300=10.00 total=100\nfull avg10=%.2f avg60=%.2f avg300=5.00 total=100\n", psiAvg60, psiAvg60))
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"),
		fmt.Sprintf("MemTotal:       %d kB\nMemFree:        100000 kB\nMemAvailable:   %d kB\nSReclaimable:   100000 kB\nPageTables:     1024 kB\n", memTotalKB, memAvailKB))

	pidDir := filepath.Join(e.ProcDir, "5100")
	wdepstest.WriteFile(t, filepath.Join(pidDir, "stat"), "5100 (app) S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n")
	cgRel := fmt.Sprintf("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod%s.slice/cri-containerd-abc.scope",
		strings.ReplaceAll(podUID, "-", "_"))
	wdepstest.WriteFile(t, filepath.Join(pidDir, "cgroup"), "0::"+cgRel+"\n")
	wdepstest.WriteFile(t, filepath.Join(pidDir, "status"), fmt.Sprintf("VmRSS:\t%d kB\n", rssKB))
	podCgRel := fmt.Sprintf("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod%s.slice",
		strings.ReplaceAll(podUID, "-", "_"))
	wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.Runtime.CgroupRoot, podCgRel, "memory.current"),
		fmt.Sprintf("%d\n", int64(600)<<20))

	ctrl := true
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "mem-hog",
			Namespace: "default",
			UID:       "11111111-2222-3333-4444-555555555555",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "mem-hog-rs",
				Controller: &ctrl,
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestPSIThrashEarlyMemAvailableThreshold(t *testing.T) {
	t.Run("default_preserves_eviction_threshold_and_logs_early_warning", func(t *testing.T) {
		e := fixture(t)
		pod := seedPSIMemoryFixture(t, e, 40.0, 1000000, 110000, string("11111111-2222-3333-4444-555555555555"), 400000)

		chk := wdepstest.Check[*guards.PSIThrashCheck](e.H, wdeps.CheckPSIThrash)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{pod},
		}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)

		if _, err := os.Stat(filepath.Join(e.StateDir, "state-"+latchdefs.LatchPSIMemoryThrash)); err == nil {
			t.Fatal("default posture must not latch/evict at 11% MemAvailable (threshold remains <8%)")
		}
		logBytes, err := os.ReadFile(e.H.Cfg.WatchdogLogFile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logBytes), "suspect: psi-memory-thrash early warning") {
			t.Fatalf("expected early warning suspect log at <=12%% MemAvailable, got: %s", string(logBytes))
		}
	})

	t.Run("early_evict_enabled_latches_and_evicts_at_12_percent", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Pressure.PSIEarlyEvictEnabled = true
		pod := seedPSIMemoryFixture(t, e, 40.0, 1000000, 115000, "11111111-2222-3333-4444-555555555555", 400000)

		var evicted string
		e.CS.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetSubresource() == "eviction" {
				evicted = action.(k8stesting.CreateAction).GetNamespace()
				return true, nil, nil
			}
			return false, nil, nil
		})

		chk := wdepstest.Check[*guards.PSIThrashCheck](e.H, wdeps.CheckPSIThrash)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{pod},
		}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)

		if _, err := os.Stat(filepath.Join(e.StateDir, "state-"+latchdefs.LatchPSIMemoryThrash)); err != nil {
			t.Fatalf("expected LatchPSIMemoryThrash when PSIEarlyEvictEnabled=true and MemAvailable<=12%%: %v", err)
		}
		if evicted != "default" {
			t.Fatalf("expected eviction in default namespace, got %q", evicted)
		}
	})

	t.Run("env_knobs_configure_thresholds", func(t *testing.T) {
		t.Setenv(envnames.EnvPSIMemFreeMinRatio, "0.10")
		t.Setenv(envnames.EnvPSIEarlyMemAvailRatio, "0.15")
		t.Setenv(envnames.EnvPSIEarlyEvictEnabled, "true")

		cfg := workerhygiene.ConfigFromEnv(workerhygiene.EnvDeps{})
		if cfg.Pressure.MemFreeMinRatio != 0.10 {
			t.Fatalf("MemFreeMinRatio=%v want 0.10", cfg.Pressure.MemFreeMinRatio)
		}
		if cfg.Pressure.PSIEarlyMemAvailRatio != 0.15 {
			t.Fatalf("PSIEarlyMemAvailRatio=%v want 0.15", cfg.Pressure.PSIEarlyMemAvailRatio)
		}
		if !cfg.Pressure.PSIEarlyEvictEnabled {
			t.Fatal("expected PSIEarlyEvictEnabled=true")
		}
	})
}
