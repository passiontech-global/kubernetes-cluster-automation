// writable_layer_test.go — package-internal coverage for the
// writable-layer scan's disk-pressure gate: an unpressured snapshots
// disk skips the snapshot walk entirely (BUG nonprod-oom — the walk
// farm charged ~480MB of dentry/inode slab to the agent's own memcg
// and OOM-killed the pod), a pressured one runs it.
package runtime

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestWritableLayerScanGatedByDiskPressure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		diskUsed float64
		wantWalk int
	}{
		// 0.3: below the 0.80 DiskUsageAboveWatermark bar — the
		// snapshot farm walk is pure waste, kubelet eviction owns
		// the early warning.
		{"unpressured", 0.3, 0},
		// 0.9: above the bar — the scan runs its snapshot walk.
		{"pressured", 0.9, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := wdepstest.New(t)
			cfg := f.Cfg
			cfg.ApplyDefaults()
			f.DiskUsed = tc.diskUsed
			snaps := filepath.Join(cfg.K0sDataDir, "containerd",
				"io.containerd.snapshotter.v1.overlayfs", "snapshots")
			cfg.Disk.WLayerSnapshotsDir = snaps
			wdepstest.WriteFile(t,
				filepath.Join(snaps, "7", "fs", "big.bin"), strings.Repeat("x", 4096))
			wdepstest.WriteFile(t,
				filepath.Join(snaps, "committed-layer", "fs", "base.bin"), strings.Repeat("y", 8192))
			wdepstest.WriteFile(t, cfg.MountinfoFile,
				"10 1 0:50 / "+cfg.CtrTaskRoot+"/t-7/rootfs rw - overlay overlay rw,upperdir="+snaps+"/7/fs\n")
			d := &wdeps.Deps{Cfg: cfg, Proc: procfs.New(cfg.ProcRoot)}
			d.State = subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile,
				cfg.Seams.Host.Clock, func() *slog.Logger { return slog.Default() })
			f.Bind(d)
			w := &WritableLayerCheck{d: d}

			var walked []string
			e := &wdeps.CycleEnv{
				APIOK:        true,
				WorkerActive: true,
				WalkOnce: func(root string) (int64, bool) {
					walked = append(walked, root)
					return 100, false
				},
			}
			w.writableLayerScan(context.Background(), e)

			// Only snapshot fs/ roots are gated; the fixture has no
			// kubelet pods dir, so any walk recorded is the gated one.
			for _, root := range walked {
				if !strings.HasSuffix(root, "/fs") {
					t.Fatalf("unexpected walk root %q", root)
				}
			}
			if len(walked) != tc.wantWalk {
				t.Fatalf("snapshot walks=%d want %d (diskUsed=%.1f)",
					len(walked), tc.wantWalk, tc.diskUsed)
			}
		})
	}
}

func TestWritableLayerInitContainerLimitDoesNotExemptRegularContainer(t *testing.T) {
	f := wdepstest.New(t)
	cfg := f.Cfg
	cfg.ApplyDefaults()
	cfg.Disk.WLayerBloatThresholdBytes = 100
	d := &wdeps.Deps{Cfg: cfg, Proc: procfs.New(cfg.ProcRoot)}
	d.State = subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile,
		cfg.Seams.Host.Clock, func() *slog.Logger { return slog.Default() })
	f.Bind(d)
	d.Cycles, d.Actions = subframe.Counters("wl-test", "cycles", "actions")
	w := &WritableLayerCheck{d: d}

	uid := strings.Repeat("d", 36)
	vol := filepath.Join(cfg.PodsDir, uid, "volumes", "kubernetes.io~empty-dir", "scratch")
	wdepstest.WriteFile(t, filepath.Join(vol, "big"), strings.Repeat("x", 256))

	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "init-limited", UID: types.UID(uid)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			InitContainers: []corev1.Container{{
				Name: "init",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceEphemeralStorage: resource.MustParse("1Gi")},
				},
			}},
			Containers: []corev1.Container{{Name: "app"}}, // unbounded regular container
		},
	}

	w.writableLayerScan(context.Background(), &wdeps.CycleEnv{
		Pods: []corev1.Pod{pod}, APIOK: true, WorkerActive: true,
	})
	evs, err := f.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerWritableLayerBloat" {
		t.Fatalf("expected ContainerWritableLayerBloat event when only InitContainer has limit, got %+v", evs.Items)
	}
}

func TestWritableLayerSkipsCommittedImageLayers(t *testing.T) {
	f := wdepstest.New(t)
	cfg := f.Cfg
	cfg.ApplyDefaults()
	f.DiskUsed = 0.90
	cfg.Disk.WLayerBloatThresholdBytes = 100
	snaps := filepath.Join(cfg.K0sDataDir, "containerd", "io.containerd.snapshotter.v1.overlayfs", "snapshots")
	cfg.Disk.WLayerSnapshotsDir = snaps
	wdepstest.WriteFile(t, filepath.Join(snaps, "committed-only", "fs", "big.bin"), strings.Repeat("x", 500))
	wdepstest.WriteFile(t, cfg.MountinfoFile, "1 1 0:1 / / rw - ext4 /dev/vda1 rw\n")

	d := &wdeps.Deps{Cfg: cfg, Proc: procfs.New(cfg.ProcRoot)}
	d.State = subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile,
		cfg.Seams.Host.Clock, func() *slog.Logger { return slog.Default() })
	f.Bind(d)
	d.Cycles, d.Actions = subframe.Counters("wl-test", "cycles", "actions")
	w := &WritableLayerCheck{d: d}

	var walked []string
	w.writableLayerScan(context.Background(), &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		WalkOnce: func(root string) (int64, bool) {
			walked = append(walked, root)
			return 500, false
		},
	})
	if len(walked) != 0 {
		t.Fatalf("committed image layer without active upperdir mount must not be walked, got %v", walked)
	}
}
