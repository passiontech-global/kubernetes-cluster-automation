package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func shaHex(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func writeFakeShim(t *testing.T, procRoot string, pid int, taskID, ctrSock string, rssKB int64, age time.Duration, now time.Time) {
	t.Helper()
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	testutil.WriteFile(t, filepath.Join(pidDir, "stat"),
		fmt.Sprintf("%d (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 100 0 0", pid))
	cmdline := strings.Join([]string{
		"/usr/bin/containerd-shim-runc-v2",
		"-namespace", "k8s.io",
		"-id", taskID,
		"-address", ctrSock,
	}, "\x00") + "\x00"
	testutil.WriteFile(t, filepath.Join(pidDir, "cmdline"), cmdline)
	testutil.WriteFile(t, filepath.Join(pidDir, "status"),
		fmt.Sprintf("Name:\tcontainerd-shim\nVmRSS:\t%d kB\n", rssKB))
	mtime := now.Add(-age)
	if err := os.Chtimes(pidDir, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestCtrBloatObserveDetectsDetachedSnapshotsUnrefBlobsAndShimRSSGrowth(t *testing.T) {
	e := fixture(t)
	cs := fake.NewClientset()
	e.H.Cfg.Client = cs
	e.H.Cfg.NodeName = "wrk-01"
	e.H.Cfg.CtrSocket = "/run/k0s/containerd.sock"

	k0sData := t.TempDir()
	e.H.Cfg.K0sDataDir = k0sData
	e.H.Cfg.CtrTaskRoot = filepath.Join(k0sData, "containerd", "io.containerd.runtime.v2.task", "k8s.io")
	snapRoot := filepath.Join(k0sData, "containerd", "io.containerd.snapshotter.v1.overlayfs", "snapshots")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot

	blobsDir := filepath.Join(k0sData, "containerd", "io.containerd.content.v1.content", "blobs", "sha256")
	idxHex := shaHex('1')
	manHex := shaHex('2')
	cfgHex := shaHex('3')
	layerHex := shaHex('4')
	orphanBlobHex := shaHex('a')
	freshBlobHex := shaHex('b')

	idxJSON := fmt.Sprintf(`{"manifests":[{"digest":"sha256:%s"}]}`, manHex)
	manJSON := fmt.Sprintf(`{"config":{"digest":"sha256:%s"},"layers":[{"digest":"sha256:%s"}]}`, cfgHex, layerHex)
	testutil.WriteFile(t, filepath.Join(blobsDir, idxHex), idxJSON)
	testutil.WriteFile(t, filepath.Join(blobsDir, manHex), manJSON)
	testutil.WriteFile(t, filepath.Join(blobsDir, cfgHex), "config-bytes")
	testutil.WriteFile(t, filepath.Join(blobsDir, layerHex), "layer-bytes")

	orphanBlobPath := filepath.Join(blobsDir, orphanBlobHex)
	testutil.WriteFile(t, orphanBlobPath, strings.Repeat("Z", 1024))
	oldMtime := e.Now.Add(-3 * time.Hour)
	if err := os.Chtimes(orphanBlobPath, oldMtime, oldMtime); err != nil {
		t.Fatal(err)
	}

	// Fresh unreferenced blob (<1h grace) must not be counted.
	freshBlobPath := filepath.Join(blobsDir, freshBlobHex)
	testutil.WriteFile(t, freshBlobPath, "pulling-in-progress")
	freshMtime := e.Now.Add(-5 * time.Minute)
	if err := os.Chtimes(freshBlobPath, freshMtime, freshMtime); err != nil {
		t.Fatal(err)
	}

	liveTaskID := shaHex('c')
	detachedSnapID := shaHex('d')
	orphanShimID := shaHex('e')
	testutil.WriteFile(t, filepath.Join(e.H.Cfg.CtrTaskRoot, liveTaskID, "config.json"), "{}")
	testutil.WriteFile(t, filepath.Join(snapRoot, detachedSnapID, "fs", "big.bin"), strings.Repeat("S", 2048))

	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "snapshots ls"):
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n%s - Active\n", liveTaskID, detachedSnapID), nil
		case strings.Contains(line, "images ls"):
			return fmt.Sprintf("REF TYPE DIGEST SIZE PLATFORMS LABELS\nregistry.k8s.io/pause:3.9 application/vnd.oci.image.index.v1+json sha256:%s 1MiB linux/amd64 -\n", idxHex), nil
		default:
			return "", nil
		}
	}

	writeFakeShim(t, e.H.Cfg.ProcRoot, 4100, liveTaskID, "/run/k0s/containerd.sock", 64<<10, 10*time.Minute, e.Now)
	writeFakeShim(t, e.H.Cfg.ProcRoot, 4101, orphanShimID, "/run/k0s/containerd.sock", 64<<10, 5*time.Minute, e.Now)

	chk := wdepstest.Check[*ctr.CtrBloatObserveCheck](e.H, wdeps.CheckCtrBloatObserve)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{
				"k8s.io": {{ID: liveTaskID, PID: 4100}},
			}, true
		},
	}

	// Cycle 1: baseline shim RSS sample (slope 0), detached snapshot + unref blob + orphan shim already observed.
	chk.Run(context.Background(), ce)

	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsCount); got != 1 {
		t.Fatalf("CtrDetachedSnapshotsCount=%v want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsBytes); got != 2048 {
		t.Fatalf("CtrDetachedSnapshotsBytes=%v want 2048", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrUnreferencedBlobsCount); got != 1 {
		t.Fatalf("CtrUnreferencedBlobsCount=%v want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrUnreferencedBlobsBytes); got != 1024 {
		t.Fatalf("CtrUnreferencedBlobsBytes=%v want 1024", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrOrphanShimsCount); got != 1 {
		t.Fatalf("CtrOrphanShimsCount=%v want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrShimRSSGrowthRateBytesPerSec); got != 0 {
		t.Fatalf("initial CtrShimRSSGrowthRateBytesPerSec=%v want 0", got)
	}

	// Cycle 2: advance clock by 100s and raise live shim RSS from 64MiB to 140MiB (pre-200MiB cliff).
	e.Now = e.Now.Add(100 * time.Second)
	writeFakeShim(t, e.H.Cfg.ProcRoot, 4100, liveTaskID, "/run/k0s/containerd.sock", 140<<10, 11*time.Minute, e.Now)
	chk.Run(context.Background(), ce)

	expectedSlope := float64((76 << 20)) / 100.0
	if got := promtest.ToFloat64(e.H.Deps.CtrShimRSSGrowthRateBytesPerSec); got < expectedSlope*0.99 || got > expectedSlope*1.01 {
		t.Fatalf("CtrShimRSSGrowthRateBytesPerSec=%v want ~%v", got, expectedSlope)
	}

	// Observe-only contract: orphan blob and detached snapshot dirs must still exist.
	if _, err := os.Stat(orphanBlobPath); err != nil {
		t.Fatalf("observe-only check modified/deleted orphan blob: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapRoot, detachedSnapID, "fs", "big.bin")); err != nil {
		t.Fatalf("observe-only check modified/deleted snapshot dir: %v", err)
	}

	// Rate-limited Warning event emitted once across the two cycles inside 30m cooldown.
	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("Warning events=%d want 1", len(evs.Items))
	}
	if evs.Items[0].Reason != "ContainerdResourceGrowth" {
		t.Fatalf("event Reason=%q want ContainerdResourceGrowth", evs.Items[0].Reason)
	}
}

func TestCtrBloatObserveFailsClosedAndRespectsGated(t *testing.T) {
	e := fixture(t)
	k0sData := t.TempDir()
	e.H.Cfg.K0sDataDir = k0sData
	blobsDir := filepath.Join(k0sData, "containerd", "io.containerd.content.v1.content", "blobs", "sha256")
	testutil.WriteFile(t, filepath.Join(blobsDir, shaHex('f')), "blob")
	old := e.Now.Add(-3 * time.Hour)
	_ = os.Chtimes(filepath.Join(blobsDir, shaHex('f')), old, old)

	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
		return "", errors.New("containerd unreachable")
	}

	chk := wdepstest.Check[*ctr.CtrBloatObserveCheck](e.H, wdeps.CheckCtrBloatObserve)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtest.ToFloat64(e.H.Deps.CtrUnreferencedBlobsCount); got != 0 {
		t.Fatalf("expected fail-closed 0 blobs when ctr images errors, got %v", got)
	}

	// Gated when WorkerActive == false -> does not invoke Ctr seam.
	called := false
	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
		called = true
		return "", nil
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: false})
	if called {
		t.Fatal("expected check to be gated when WorkerActive is false")
	}

	// Inconclusive TasksOnce -> fail-closed on detached snapshots and orphan shims.
	snapRoot := filepath.Join(k0sData, "containerd", "io.containerd.snapshotter.v1.overlayfs", "snapshots")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	e.H.Cfg.CtrSocket = "/run/k0s/containerd.sock"
	snapID := shaHex('d')
	writeFakeShim(t, e.H.Cfg.ProcRoot, 4199, snapID, "/run/k0s/containerd.sock", 64<<10, 5*time.Minute, e.Now)
	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "snapshots ls") {
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", snapID), nil
		}
		return "", nil
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
	})
	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsCount); got != 0 {
		t.Fatalf("expected fail-closed 0 detached snapshots when TasksOnce incomplete, got %v", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrOrphanShimsCount); got != 0 {
		t.Fatalf("expected fail-closed 0 orphan shims when TasksOnce incomplete, got %v", got)
	}
}

func TestCtrBloatObserveIgnoresActiveSandboxDirs(t *testing.T) {
	e := fixture(t)
	k0sData := t.TempDir()
	e.H.Cfg.K0sDataDir = k0sData
	e.H.Cfg.CtrSocket = "/run/k0s/containerd.sock"
	e.H.Cfg.CtrTaskRoot = filepath.Join(k0sData, "containerd", "io.containerd.runtime.v2.task", "k8s.io")
	e.H.Cfg.SandboxCtlRoot = filepath.Join(k0sData, "containerd", "io.containerd.sandbox.controller.v1.shim")

	sandboxID := shaHex('7')
	testutil.WriteFile(t, filepath.Join(e.H.Cfg.SandboxCtlRoot, sandboxID, "config.json"), "{}")
	writeFakeShim(t, e.H.Cfg.ProcRoot, 4200, sandboxID, "/run/k0s/containerd.sock", 32<<10, 10*time.Minute, e.Now)

	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "snapshots ls") {
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", sandboxID), nil
		}
		return "", nil
	}

	chk := wdepstest.Check[*ctr.CtrBloatObserveCheck](e.H, wdeps.CheckCtrBloatObserve)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
	})

	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsCount); got != 0 {
		t.Fatalf("active sandbox snapshot falsely counted as detached: %v", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrOrphanShimsCount); got != 0 {
		t.Fatalf("active sandbox shim falsely counted as orphan: %v", got)
	}
}

func TestCtrBloatObservePreservesMetricOnTransientCRIError(t *testing.T) {
	e := fixture(t)
	k0sData := t.TempDir()
	e.H.Cfg.K0sDataDir = k0sData
	e.H.Cfg.CtrSocket = "/run/k0s/containerd.sock"
	e.H.Cfg.CtrTaskRoot = filepath.Join(k0sData, "containerd", "io.containerd.runtime.v2.task", "k8s.io")

	orphanID := shaHex('9')
	writeFakeShim(t, e.H.Cfg.ProcRoot, 4300, orphanID, "/run/k0s/containerd.sock", 32<<10, 10*time.Minute, e.Now)
	e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) { return "", nil }

	chk := wdepstest.Check[*ctr.CtrBloatObserveCheck](e.H, wdeps.CheckCtrBloatObserve)
	// Cycle 1: healthy TasksOnce -> observes 1 orphan shim.
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
	})
	if got := promtest.ToFloat64(e.H.Deps.CtrOrphanShimsCount); got != 1 {
		t.Fatalf("cycle 1 orphan_shims = %v, want 1", got)
	}

	// Cycle 2: transient CRI TasksOnce error -> must preserve metric (=1), NOT zero to 0.
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
	})
	if got := promtest.ToFloat64(e.H.Deps.CtrOrphanShimsCount); got != 1 {
		t.Fatalf("transient CRI error zeroed orphan_shims metric: got %v, want preserved 1", got)
	}
}

func TestCtrBloatObserveNumericSnapshotDirAndOCISubjectCache(t *testing.T) {
	e := fixture(t)
	k0sData := t.TempDir()
	e.H.Cfg.K0sDataDir = k0sData
	e.H.Cfg.CtrSocket = "/run/k0s/containerd.sock"
	e.H.Cfg.CtrTaskRoot = filepath.Join(k0sData, "containerd", "io.containerd.runtime.v2.task", "k8s.io")
	snapRoot := filepath.Join(k0sData, "containerd", "io.containerd.snapshotter.v1.overlayfs", "snapshots")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot

	// Realistic containerd layout: 64-hex snapshot metadata key maps to numeric dir "42/fs".
	detachedKey := shaHex('8')
	testutil.WriteFile(t, filepath.Join(snapRoot, "42", "fs", "layer.bin"), strings.Repeat("X", 4096))

	// OCI 1.1 referrer manifest with "subject" digest referencing subjectHex.
	blobsDir := filepath.Join(k0sData, "containerd", "io.containerd.content.v1.content", "blobs", "sha256")
	refManHex := shaHex('5')
	subjectHex := shaHex('6')
	refManPath := filepath.Join(blobsDir, refManHex)
	subjectPath := filepath.Join(blobsDir, subjectHex)
	testutil.WriteFile(t, refManPath, fmt.Sprintf(`{"subject":{"digest":"sha256:%s"}}`, subjectHex))
	testutil.WriteFile(t, subjectPath, "subject-manifest-bytes")
	old := e.Now.Add(-3 * time.Hour)
	_ = os.Chtimes(refManPath, old, old)
	_ = os.Chtimes(subjectPath, old, old)

	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "snapshots ls"):
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", detachedKey), nil
		case strings.Contains(line, "snapshots mounts"):
			return fmt.Sprintf("mount -t overlay overlay -o workdir=%s/42/work,upperdir=%s/42/fs /dev/null\n", snapRoot, snapRoot), nil
		case strings.Contains(line, "images ls"):
			return fmt.Sprintf("REF TYPE DIGEST SIZE PLATFORMS LABELS\nreg/att:v1 application/vnd.oci.image.manifest.v1+json sha256:%s 1KiB linux/amd64 -\n", refManHex), nil
		default:
			return "", nil
		}
	}

	chk := wdepstest.Check[*ctr.CtrBloatObserveCheck](e.H, wdeps.CheckCtrBloatObserve)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
	}
	chk.Run(context.Background(), ce)

	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsCount); got != 1 {
		t.Fatalf("CtrDetachedSnapshotsCount = %v, want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsBytes); got != 4096 {
		t.Fatalf("CtrDetachedSnapshotsBytes = %v, want 4096 from numeric dir 42/fs", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrUnreferencedBlobsCount); got != 0 {
		t.Fatalf("OCI subject blob falsely counted as unreferenced: count=%v", got)
	}

	// Cycle 2: corrupting the manifest file on disk (still same sha256 hex) proves
	// the immutable content-addressed cache avoids re-reading/reparsing it.
	testutil.WriteFile(t, refManPath, "not-json")
	_ = os.Chtimes(refManPath, old, old)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.CtrUnreferencedBlobsCount); got != 0 {
		t.Fatalf("expected cached OCI manifest refs to preserve subject without re-parse, got unref=%v", got)
	}
}
