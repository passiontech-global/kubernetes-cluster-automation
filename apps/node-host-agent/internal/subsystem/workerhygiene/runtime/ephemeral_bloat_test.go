package runtime_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestEphemeralBloatPressureGateAndAttribution(t *testing.T) {
	e := fixture(t)
	logsDir := filepath.Join(t.TempDir(), "pods-logs")
	snapsDir := filepath.Join(t.TempDir(), "snapshots")
	e.H.Cfg.Disk.PodLogsDir = logsDir
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapsDir
	e.H.Cfg.Disk.EphemeralBloatWatermark = 0.80
	e.H.Cfg.Disk.EphemeralBloatThresholdBytes = 1024

	podUID := types.UID("11111111-2222-3333-4444-555555555555")
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "chatty-api",
			UID:       podUID,
		},
	}

	// Create log bloat (>1024 bytes) and overlayfs upperdir bloat.
	wdepstest.WriteFile(t,
		filepath.Join(logsDir, "prod_chatty-api_"+string(podUID), "app", "0.log"),
		strings.Repeat("a", 2048))
	wdepstest.WriteFile(t,
		filepath.Join(snapsDir, "42", "fs", "tmp", "dump.bin"),
		strings.Repeat("b", 1536))
	wdepstest.WriteFile(t,
		filepath.Join(e.H.Cfg.CtrTaskRoot, "cid-42", "config.json"),
		`{"annotations":{"io.kubernetes.pod.uid":"`+string(podUID)+`","io.kubernetes.container.name":"worker"}}`)
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"100 1 259:1 / "+filepath.Join(e.H.Cfg.CtrTaskRoot, "cid-42", "rootfs")+" rw - overlay overlay rw,upperdir="+filepath.Join(snapsDir, "42", "fs")+"\n")

	walkCalls := 0
	diskRatio := 0.30
	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = uint64((1.0 - diskRatio) * 100)
		return nil
	}
	ce := &wdeps.CycleEnv{
		Pods:         []corev1.Pod{pod},
		APIOK:        true,
		WorkerActive: true,
		WalkOnce: func(root string) (int64, bool) {
			walkCalls++
			if strings.Contains(root, "app") {
				return 2048, false
			}
			if strings.Contains(root, filepath.Join("42", "fs")) {
				return 1536, false
			}
			return 0, false
		},
	}

	chk := e.H.Check(wdeps.CheckEphemeralBloat)

	// Healthy disk below watermark: MUST perform zero directory scans.
	chk.Run(context.Background(), ce)
	if walkCalls != 0 {
		t.Fatalf("healthy disk scanned %d paths, want 0", walkCalls)
	}
	if e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("unexpected latch on healthy disk")
	}

	// Pressured disk above watermark: attributes (ns, pod, container), exports gauges, latches.
	diskRatio = 0.90
	chk.Run(context.Background(), ce)
	if walkCalls == 0 {
		t.Fatal("expected directory scans when disk exceeds watermark")
	}
	if !e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("expected state-container-ephemeral-bloat latch")
	}
	if got := promtestutil.ToFloat64(e.H.ContainerEphemeralBloatOffenders); got != 2 {
		t.Fatalf("offenders gauge = %v, want 2", got)
	}
	if got := promtestutil.ToFloat64(e.H.ContainerEphemeralBloatBytes.WithLabelValues("prod", "chatty-api", "app")); got != 2048 {
		t.Fatalf("app bloat bytes = %v, want 2048", got)
	}
	if got := promtestutil.ToFloat64(e.H.ContainerEphemeralBloatBytes.WithLabelValues("prod", "chatty-api", "worker")); got != 1536 {
		t.Fatalf("worker bloat bytes = %v, want 1536", got)
	}

	// Recovery below watermark: resets gauges and clears latch.
	diskRatio = 0.40
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("expected latch to clear when disk drops below watermark")
	}
	if got := promtestutil.ToFloat64(e.H.ContainerEphemeralBloatOffenders); got != 0 {
		t.Fatalf("offenders gauge after recovery = %v, want 0", got)
	}
}

func TestEphemeralBloatSkipsImmutableCommittedImageLayers(t *testing.T) {
	e := fixture(t)
	logsDir := filepath.Join(t.TempDir(), "pods-logs")
	snapsDir := filepath.Join(t.TempDir(), "snapshots")
	e.H.Cfg.Disk.PodLogsDir = logsDir
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapsDir
	e.H.Cfg.Disk.EphemeralBloatWatermark = 0.78
	e.H.Cfg.Disk.EphemeralBloatThresholdBytes = 1024

	podUID := types.UID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml",
			Name:      "trainer",
			UID:       podUID,
		},
	}

	// Immutable committed image layer (snapshot 999) has NO mountinfo upperdir entry.
	wdepstest.WriteFile(t, filepath.Join(snapsDir, "999", "fs", "cuda.so"), "layer")
	// Active container upperdir (snapshot 42) IS mounted in mountinfo and small (< threshold).
	wdepstest.WriteFile(t, filepath.Join(snapsDir, "42", "fs", "tmp.txt"), "ok")
	wdepstest.WriteFile(t,
		filepath.Join(e.H.Cfg.CtrTaskRoot, "cid-42", "config.json"),
		`{"annotations":{"io.kubernetes.pod.uid":"`+string(podUID)+`","io.kubernetes.container.name":"train"}}`)
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"100 1 259:1 / "+filepath.Join(e.H.Cfg.CtrTaskRoot, "cid-42", "rootfs")+" rw - overlay overlay rw,upperdir="+filepath.Join(snapsDir, "42", "fs")+"\n")

	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 10 // 90% used > 78% watermark
		return nil
	}

	var walked []string
	ce := &wdeps.CycleEnv{
		Pods:         []corev1.Pod{pod},
		APIOK:        true,
		WorkerActive: true,
		WalkOnce: func(root string) (int64, bool) {
			walked = append(walked, root)
			if strings.Contains(root, filepath.Join("999", "fs")) {
				return 10 << 30, false
			}
			if strings.Contains(root, filepath.Join("42", "fs")) {
				return 512, false
			}
			return 0, false
		},
	}

	chk := e.H.Check(wdeps.CheckEphemeralBloat)
	chk.Run(context.Background(), ce)

	for _, p := range walked {
		if strings.Contains(p, filepath.Join("999", "fs")) {
			t.Fatalf("immutable image layer %q was walked by ephemeral bloat check", p)
		}
	}
	if e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("immutable image layer falsely latched ContainerEphemeralBloat")
	}
	if got := promtestutil.ToFloat64(e.H.ContainerEphemeralBloatOffenders); got != 0 {
		t.Fatalf("offenders gauge = %v, want 0", got)
	}

	// Unreadable mountinfo must also never fall back to walking immutable image layers.
	walked = nil
	e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "missing-mountinfo")
	chk.Run(context.Background(), ce)
	if len(walked) != 0 {
		t.Fatalf("expected 0 snapshot walks when mountinfo is unreadable, got %v", walked)
	}
	if e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("unreadable mountinfo falsely latched ContainerEphemeralBloat")
	}
}

func TestEphemeralBloatPartialStatfsAndTruncatedWalkKeepLatch(t *testing.T) {
	e := fixture(t)
	logsDir := filepath.Join(t.TempDir(), "pods-logs")
	snapsDir := filepath.Join(t.TempDir(), "snapshots")
	e.H.Cfg.Disk.PodLogsDir = logsDir
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapsDir
	e.H.Cfg.Disk.EphemeralBloatWatermark = 0.80
	e.H.Cfg.Disk.EphemeralBloatThresholdBytes = 1024

	podUID := types.UID("22222222-3333-4444-5555-666666666666")
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api", UID: podUID},
	}
	wdepstest.WriteFile(t,
		filepath.Join(logsDir, "prod_api_"+string(podUID), "app", "0.log"), "x")
	wdepstest.WriteFile(t,
		filepath.Join(snapsDir, "42", "fs", "tmp", "dump.bin"), "y")
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"100 1 259:1 / "+filepath.Join(e.H.Cfg.CtrTaskRoot, "cid-42", "rootfs")+" rw - overlay overlay rw,upperdir="+filepath.Join(snapsDir, "42", "fs")+"\n")

	// Pre-enter latch.
	e.H.State.Enter(latchdefs.LatchContainerEphemeralBloat, "prior")

	// Partial statfs failure (logs OK below watermark, snaps statfs errors) must NOT exit latch.
	e.H.Cfg.Seams.Host.StatfsFn = func(dir string, st *unix.Statfs_t) error {
		if dir == snapsDir {
			return errors.New("statfs failed")
		}
		st.Blocks = 100
		st.Bavail = 80 // 20% used < 80% watermark
		return nil
	}
	chk := e.H.Check(wdeps.CheckEphemeralBloat)
	chk.Run(context.Background(), &wdeps.CycleEnv{Pods: []corev1.Pod{pod}, APIOK: true, WorkerActive: true})
	if !e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("partial statfs failure prematurely cleared LatchContainerEphemeralBloat")
	}

	// Truncated WalkBudgeted in pod logs / snapshot upperdir must NOT exit latch.
	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 10 // 90% used > 80% watermark
		return nil
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{
		Pods:         []corev1.Pod{pod},
		APIOK:        true,
		WorkerActive: true,
		WalkOnce: func(string) (int64, bool) {
			return 0, true
		},
	})
	if !e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("truncated WalkBudgeted prematurely cleared LatchContainerEphemeralBloat")
	}

	// Both statfs OK and below watermark -> latch clears cleanly.
	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 80
		return nil
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{Pods: []corev1.Pod{pod}, APIOK: true, WorkerActive: true})
	if e.H.State.Exists(latchdefs.LatchContainerEphemeralBloat) {
		t.Fatal("expected latch to clear when both filesystems statfs OK below watermark")
	}
}
