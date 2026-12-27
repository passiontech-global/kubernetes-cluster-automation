// disk_bloat_test.go — the disk side-guards on
// DiskBloatCheck: the watermark-gated stale coredump sweep and the
// interval-budgeted writable-layer runaway scan with its
// ContainerWritableLayerBloat event.
package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// --- Coredump-storm guard ---

func TestCoredumpGCSweepsStaleCoresAboveWatermark(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.Disk.CoredumpDir = dir
	staleCore := filepath.Join(dir, "core.node-ops.1000.1234")
	wdepstest.WriteFile(t, staleCore, "ELF...")
	freshCore := filepath.Join(dir, "core.node-ops.1000.5678")
	wdepstest.WriteFile(t, freshCore, "ELF...") // mtime ≈ now — inside the min-age window
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(staleCore, old, old); err != nil {
		t.Fatal(err)
	}
	e.DiskUsed = 0.90 // > the 0.85 bloat watermark

	e.H.Cycle(context.Background())
	if _, err := os.Stat(staleCore); !os.IsNotExist(err) {
		t.Fatal("stale core not removed above the watermark")
	}
	// The fresh core survives one cycle (in-progress core write).
	if _, err := os.Stat(freshCore); err != nil {
		t.Fatal("fresh core removed inside the min-age window")
	}
	if !strings.Contains(e.LogLines(t), "coredump sweep") {
		t.Fatalf("missing coredump ACTION line:\n%s", e.LogLines(t))
	}

	// Below the watermark nothing is swept.
	e2 := fixture(t)
	dir2 := t.TempDir()
	e2.H.Cfg.Disk.CoredumpDir = dir2
	keep := filepath.Join(dir2, "core.node-ops.1000.9999")
	wdepstest.WriteFile(t, keep, "ELF...")
	if err := os.Chtimes(keep, old, old); err != nil {
		t.Fatal(err)
	}
	e2.DiskUsed = 0.50
	e2.H.Cycle(context.Background())
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("core removed below the watermark")
	}
}

// TestCoredumpGCSweepCappedOldestFirst — a storm drains at the
// sweep cap per cycle, oldest mtime first, remainder next cycle.
func TestCoredumpGCSweepCappedOldestFirst(t *testing.T) {
	e := fixture(t)
	dir := t.TempDir()
	e.H.Cfg.Disk.CoredumpDir = dir
	const total = 74 // > the 64-per-cycle sweep cap
	for i := range total {
		p := filepath.Join(dir, fmt.Sprintf("core.node.1000.%04d", i))
		wdepstest.WriteFile(t, p, "ELF...")
		old := e.Now.Add(-2 * time.Hour).Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	e.DiskUsed = 0.90
	e.H.Cycle(context.Background())

	removed, remaining := 0, 0
	oldestGone := true
	newestKept := true
	for i := range total {
		p := filepath.Join(dir, fmt.Sprintf("core.node.1000.%04d", i))
		_, err := os.Stat(p)
		gone := os.IsNotExist(err)
		if gone {
			removed++
		} else {
			remaining++
		}
		if i < 64 && !gone {
			oldestGone = false
		}
		if i >= 64 && gone {
			newestKept = false
		}
	}
	if removed != 64 || remaining != 10 {
		t.Fatalf("removed=%d remaining=%d, want 64/10", removed, remaining)
	}
	if !oldestGone || !newestKept {
		t.Fatalf("cap not drained oldest-first: oldestGone=%v newestKept=%v",
			oldestGone, newestKept)
	}
	if !strings.Contains(e.LogLines(t), "cap 64 reached, 10 remaining drain next cycle") {
		t.Fatalf("missing drain-next-cycle note:\n%s", e.LogLines(t))
	}

	// Next cycle drains the remainder.
	e.DiskUsed = 0.90
	e.H.Cycle(context.Background())
	for i := 64; i < total; i++ {
		p := filepath.Join(dir, fmt.Sprintf("core.node.1000.%04d", i))
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("core %d not drained the next cycle", i)
		}
	}
}

// --- Writable-layer runaway scan ---

// wlayerPod builds a Running pod on node-a; lim=true adds a
// limits.ephemeral-storage entry on its only container.
func wlayerPod(name, uid string, lim bool) corev1.Pod {
	p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: "default", UID: types.UID(uid),
	}}
	p.Spec.NodeName = "node-a"
	c := corev1.Container{Name: "main"}
	if lim {
		c.Resources.Limits = corev1.ResourceList{
			corev1.ResourceEphemeralStorage: *resource.NewQuantity(1<<30, resource.BinarySI),
		}
	}
	p.Spec.Containers = []corev1.Container{c}
	return p
}

func TestWLayerSnapshotBloatEmitsEvent(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90                            // > the 0.80 pressure gate — the scan walks
	e.H.Cfg.Disk.WLayerBloatThresholdBytes = 100 // tiny threshold for the test
	snapRoot := t.TempDir()
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	// Orphan snapshot (no task dir resolves) over threshold →
	// node-scoped event.
	big := filepath.Join(snapRoot, "42", "fs", "var", "log")
	wdepstest.WriteFile(t, filepath.Join(big, "huge.log"), strings.Repeat("x", 200))
	small := filepath.Join(snapRoot, "43", "fs")
	wdepstest.WriteFile(t, filepath.Join(small, "tiny"), "x")
	wdepstest.WriteFile(t, filepath.Join(snapRoot, "committed-base", "fs", "huge"), strings.Repeat("y", 500))
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"10 1 0:50 / "+e.CtrDir+"/t-42/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/42/fs\n"+
			"11 1 0:51 / "+e.CtrDir+"/t-43/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/43/fs\n")

	chk := e.H.Check(wdeps.CheckWritableLayer)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		Pods:  []corev1.Pod{wlayerPod("nolimit", "uid-aaaa", false)},
		APIOK: true, WorkerActive: true,
	})
	evs, err := e.CS.EventsV1().Events("default").List(context.Background(),
		metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerWritableLayerBloat" {
		t.Fatalf("ContainerWritableLayerBloat event missing: %+v", evs.Items)
	}
	if !strings.Contains(evs.Items[0].Regarding.Name, "node-a") {
		t.Fatalf("orphan snapshot not node-scoped: %+v", evs.Items[0].Regarding)
	}
	if !strings.Contains(e.LogLines(t), "ContainerWritableLayerBloat") {
		t.Fatalf("missing ACTION line:\n%s", e.LogLines(t))
	}
}

func TestWLayerPodScopedEventAndLimitExempt(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90 // > the 0.80 pressure gate — the scan walks
	e.H.Cfg.Disk.WLayerBloatThresholdBytes = 100
	snapRoot := t.TempDir()
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	// A snapshot resolvable to a pod WITHOUT the limit → pod event.
	uid := strings.Repeat("a", 36)
	id := "task-main-" + uid[:8]
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, id, "config.json"),
		`{"annotations":{"io.kubernetes.pod.uid":"`+uid+`"}}`)
	wdepstest.WriteFile(t, filepath.Join(snapRoot, id, "fs", "big"),
		strings.Repeat("x", 200))
	// A snapshot resolvable to a pod WITH the limit → exempt (its
	// writable layer is bounded by the kubelet eviction chain).
	limUID := strings.Repeat("b", 36)
	limID := "task-main-" + limUID[:8]
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, limID, "config.json"),
		`{"annotations":{"io.kubernetes.pod.uid":"`+limUID+`"}}`)
	wdepstest.WriteFile(t, filepath.Join(snapRoot, limID, "fs", "big"),
		strings.Repeat("x", 200))
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"10 1 0:50 / "+e.CtrDir+"/"+id+"/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/"+id+"/fs\n"+
			"11 1 0:51 / "+e.CtrDir+"/"+limID+"/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/"+limID+"/fs\n")

	pod := wlayerPod("nolimit", uid, false)
	limPod := wlayerPod("limit", limUID, true)
	e.H.Check(wdeps.CheckWritableLayer).Run(context.Background(), &wdeps.CycleEnv{
		Pods:  []corev1.Pod{pod, limPod},
		APIOK: true, WorkerActive: true,
	})
	evs, _ := e.CS.EventsV1().Events("default").List(context.Background(),
		metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerWritableLayerBloat" {
		t.Fatalf("want exactly one pod-scoped event: %+v", evs.Items)
	}
	if evs.Items[0].Regarding.Name != "nolimit" {
		t.Fatalf("event not on the nolimit pod: %+v", evs.Items[0].Regarding)
	}
}

func TestWLayerPodVolumeBloatEmitsEvent(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Disk.WLayerBloatThresholdBytes = 100
	uid := strings.Repeat("c", 36)
	vol := filepath.Join(e.KubepodsDir, uid, "volumes",
		"kubernetes.io~empty-dir", "cache")
	wdepstest.WriteFile(t, filepath.Join(vol, "big"), strings.Repeat("x", 200))

	e.H.Check(wdeps.CheckWritableLayer).Run(context.Background(), &wdeps.CycleEnv{
		Pods:  []corev1.Pod{wlayerPod("volpod", uid, false)},
		APIOK: true, WorkerActive: true,
	})
	evs, _ := e.CS.EventsV1().Events("default").List(context.Background(),
		metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerWritableLayerBloat" {
		t.Fatalf("pod-volume event missing: %+v", evs.Items)
	}
	if !strings.Contains(evs.Items[0].Note, "volumes") {
		t.Fatalf("event note missing the volume dir:\n%s", evs.Items[0].Note)
	}
}

func TestWLayerScanIntervalBudgeted(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90 // > the 0.80 pressure gate — the scan walks
	e.H.Cfg.Disk.WLayerBloatThresholdBytes = 100
	snapRoot := t.TempDir()
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	wdepstest.WriteFile(t, filepath.Join(snapRoot, "42", "fs", "big"),
		strings.Repeat("x", 200))
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"10 1 0:50 / "+e.CtrDir+"/t-42/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/42/fs\n")
	ce := &wdeps.CycleEnv{
		Pods:  []corev1.Pod{wlayerPod("nolimit", "uid-zzzz", false)},
		APIOK: true, WorkerActive: true,
	}
	e.H.Check(wdeps.CheckWritableLayer).Run(context.Background(), ce)
	e.H.Check(wdeps.CheckWritableLayer).Run(context.Background(), ce)
	evs, _ := e.CS.EventsV1().Events("default").List(context.Background(),
		metav1.ListOptions{})
	if len(evs.Items) != 1 {
		t.Fatalf("scan not interval-budgeted: %d events", len(evs.Items))
	}
	// Past the budget a fresh event is allowed again.
	e.Now = e.Now.Add(16 * time.Minute)
	e.H.Check(wdeps.CheckWritableLayer).Run(context.Background(), ce)
	evs, _ = e.CS.EventsV1().Events("default").List(context.Background(),
		metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("no re-scan after the budget: %d events", len(evs.Items))
	}
}

func TestR12WritableLayerSnapshots0000DoesNotBurnCooldown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.DiskUsed = 0.90
	e.H.Cfg.Disk.BloatScanInterval = 15 * time.Minute
	e.H.Cfg.Disk.WLayerBloatThresholdBytes = 100
	snaps := filepath.Join(e.H.Cfg.K0sDataDir, "containerd", "io.containerd.snapshotter.v1.overlayfs", "snapshots")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snaps
	wdepstest.WriteFile(t, filepath.Join(snaps, "99", "fs", "blob"), strings.Repeat("x", 500))
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"10 1 0:50 / "+e.CtrDir+"/t-99/rootfs rw - overlay overlay rw,upperdir="+snaps+"/99/fs\n")

	if err := os.Chmod(snaps, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(snaps, 0o755) })

	chk := e.H.Check(wdeps.CheckWritableLayer)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckWritableLayer, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-wlayer-scan")); !os.IsNotExist(err) {
		t.Fatalf("last-wlayer-scan cooldown burned on unreadable WLayerSnapshotsDir: err=%v", err)
	}

	// Recover < BloatScanInterval (+1m < 15m) -> detects bloated snapshot immediately!
	if err := os.Chmod(snaps, 0o755); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerWritableLayerBloat" {
		t.Fatalf("expected ContainerWritableLayerBloat after recovery <15m, events=%+v err=%v", evs.Items, err)
	}
}

func TestDiskBloatNilClientDoesNotPanic(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Client = nil
	e.DiskUsed = e.H.Cfg.Disk.BloatCriticalWatermark + 0.05
	e.H.Cfg.Disk.BloatPodThresholdBytes = 1024
	uid := wdepstest.UIDA
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "hog", Namespace: "default", UID: types.UID(uid),
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	vol := filepath.Join(e.KubepodsDir, uid, "volumes", "kubernetes.io~empty-dir", "data", "blob")
	wdepstest.WriteFile(t, vol, strings.Repeat("x", 4096))
	chk := wdepstest.Check[*runtime.DiskBloatCheck](e.H, wdeps.CheckDiskBloat)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{pod},
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckDiskBloat, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-disk-bloat-evict")); !os.IsNotExist(err) {
		t.Fatal("last-disk-bloat-evict spent while Client==nil")
	}
}

func TestClockStepBackwardDoesNotFreezeBloatOrUnlinkedScan(t *testing.T) {
	t.Run("disk_bloat_resumes_after_backward_clock_step", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = e.H.Cfg.Disk.BloatWatermark + 0.01
		e.H.Cfg.Disk.BloatPodThresholdBytes = 100
		uid := wdepstest.UIDA
		pod := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "hog", Namespace: "default", UID: types.UID(uid),
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		vol := filepath.Join(e.KubepodsDir, uid, "volumes", "kubernetes.io~empty-dir", "data", "blob")
		wdepstest.WriteFile(t, vol, strings.Repeat("x", 200))

		chk := wdepstest.Check[*runtime.DiskBloatCheck](e.H, wdeps.CheckDiskBloat)
		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{pod}}
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckDiskBloat, "detect")); got != 1 {
			t.Fatalf("initial detect=%v want 1", got)
		}

		// Step clock backward by 1 hour: negative age must NOT freeze lastScan!
		e.Now = e.Now.Add(-time.Hour)
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckDiskBloat, "detect")); got != 2 {
			t.Fatalf("detect=%v want 2 after backward clock step (negative age must not freeze scan)", got)
		}
	})

	t.Run("unlinked_open_files_resumes_after_backward_clock_step", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.90
		dataDev := k0sDataDev(t, e.H.Cfg.K0sDataDir)
		e.MkStatProc(t, 4242, "app", "S", "")
		e.mkDeletedFD(t, 4242, 3, "/var/log/a.log")
		e.stubDeletedFDStats(map[string]deletedStat{
			"4242:3": {dev: dataDev, ino: 11, size: 64 << 20},
		})
		chk := wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](e.H, wdeps.CheckUnlinkedOpenFiles)
		ce := &wdeps.CycleEnv{WorkerActive: true}
		chk.Run(context.Background(), ce)
		if e.H.UnlinkedOpenFileCount != 1 {
			t.Fatalf("initial count=%d want 1", e.H.UnlinkedOpenFileCount)
		}

		// Add a second deleted FD and step clock backward 1 hour -> must rescan immediately.
		e.mkDeletedFD(t, 4242, 4, "/var/log/b.log")
		e.stubDeletedFDStats(map[string]deletedStat{
			"4242:3": {dev: dataDev, ino: 11, size: 64 << 20},
			"4242:4": {dev: dataDev, ino: 12, size: 64 << 20},
		})
		e.Now = e.Now.Add(-time.Hour)
		chk.Run(context.Background(), ce)
		if e.H.UnlinkedOpenFileCount != 2 {
			t.Fatalf("count after backward clock step=%d want 2", e.H.UnlinkedOpenFileCount)
		}
	})
}

func TestDiskBloat429FallbackToSecondCandidateAndCooldownOnSuccess(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.95 // above critical watermark (0.92)
	e.H.Cfg.Disk.BloatPodThresholdBytes = 100

	mkPod := func(name, uid string, bytes int) corev1.Pod {
		p := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: "default", UID: types.UID(uid),
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs-" + name}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), &p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		vol := filepath.Join(e.KubepodsDir, uid, "volumes", "kubernetes.io~empty-dir", "data", "blob")
		wdepstest.WriteFile(t, vol, strings.Repeat("x", bytes))
		return p
	}
	pod1 := mkPod("disk-pdb-1", wdepstest.UIDA, 500)
	pod2 := mkPod("disk-fallback-2", wdepstest.UIDB, 300)

	var attempted []string
	e.CS.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ca := action.(k8stesting.CreateAction)
		obj := ca.GetObject().(metav1.Object)
		attempted = append(attempted, obj.GetName())
		if obj.GetName() == "disk-pdb-1" {
			return true, nil, apierrors.NewTooManyRequests("PDB blocked", 0)
		}
		return true, ca.GetObject(), nil
	})

	chk := wdepstest.Check[*runtime.DiskBloatCheck](e.H, wdeps.CheckDiskBloat)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{pod1, pod2},
	})
	if len(attempted) != 2 || attempted[0] != "disk-pdb-1" || attempted[1] != "disk-fallback-2" {
		t.Fatalf("eviction attempts = %v, want [disk-pdb-1 disk-fallback-2]", attempted)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-disk-bloat-evict")); err != nil {
		t.Fatalf("expected last-disk-bloat-evict cooldown spent after #2 succeeded: %v", err)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckDiskBloat, "pod_evict")); got != 1 {
		t.Fatalf("pod_evict = %v, want 1", got)
	}
}
