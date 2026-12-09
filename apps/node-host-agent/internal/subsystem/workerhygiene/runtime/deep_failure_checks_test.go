package runtime_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// --- meta-db-corruption: containerd meta.db corruption latch ---

func TestContainerdMetaJournalLatch(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	var journal string
	h.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return journal, nil
	}
	pids := func() []int { return nil }
	// Clean journal clears/keeps clear.
	wdepstest.Check[*ctr.CtrMetaCheck](h, wdeps.CheckCtrMeta).Run(ctx, &wdeps.CycleEnv{PidsOnce: pids, WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-containerd-corrupt")); !os.IsNotExist(err) {
		t.Fatal("latch set on clean journal")
	}
	journal = "containerd[123]: failed to loadmeta \"/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db\": timeout"
	wdepstest.Check[*ctr.CtrMetaCheck](h, wdeps.CheckCtrMeta).Run(ctx, &wdeps.CycleEnv{PidsOnce: pids, WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-containerd-corrupt")); !os.IsNotExist(err) {
		t.Fatal("latch set before ConsecNeeded")
	}
	wdepstest.Check[*ctr.CtrMetaCheck](h, wdeps.CheckCtrMeta).Run(ctx, &wdeps.CycleEnv{PidsOnce: pids, WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-containerd-corrupt")); err != nil {
		t.Fatal("containerd-corrupt latch missing after 2 evidence cycles")
	}
	// Clean cycle releases.
	journal = "containerd[123]: healthy heartbeat"
	wdepstest.Check[*ctr.CtrMetaCheck](h, wdeps.CheckCtrMeta).Run(ctx, &wdeps.CycleEnv{PidsOnce: pids, WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-containerd-corrupt")); !os.IsNotExist(err) {
		t.Fatal("latch not cleared on clean journal")
	}
	// Worker gate off → no evaluation.
	wdepstest.Check[*ctr.CtrMetaCheck](h, wdeps.CheckCtrMeta).Run(ctx, &wdeps.CycleEnv{PidsOnce: pids, WorkerActive: false})
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-containerd-corrupt")); !os.IsNotExist(err) {
		t.Fatal("latch touched while worker inactive")
	}
}

// --- kernel-dmesg consumer: SystemOOMVictim event ---

func TestHostOOMVictimEvent(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	// No markers → no event.
	wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	evs, err := e.CS.EventsV1().Events("default").List(ctx,
		metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("unexpected events: %d", len(evs.Items))
	}
	// Marker pair → one Warning event on the Node.
	now := time.Now().Unix()
	wdepstest.WriteFile(t, h.Cfg.Host.OOMVictimFile,
		strconv.FormatInt(now, 10)+" containerd-shim\n")
	wdepstest.WriteFile(t, h.Cfg.Host.OOMCountFile, "3\n")
	// Gated when worker inactive / SystemdProbeErr: must not emit events.
	wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM).Run(ctx, &wdeps.CycleEnv{WorkerActive: false, SystemdProbeErr: true})
	evs, _ = e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 0 {
		t.Fatalf("HostOOMCheck emitted event while gated: %d", len(evs.Items))
	}
	wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM).Run(ctx, &wdeps.CycleEnv{WorkerActive: true}) // dedup — same count, no second event
	evs, err = e.CS.EventsV1().Events("default").List(ctx,
		metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("events=%d want 1 (deduped)", len(evs.Items))
	}
	ev := evs.Items[0]
	if ev.Reason != "SystemOOMVictim" || ev.Type != "Warning" ||
		ev.Regarding.Name != "node-a" {
		t.Fatalf("bad event: reason=%s type=%s regarding=%s",
			ev.Reason, ev.Type, ev.Regarding.Name)
	}
	// Count advances → second event.
	wdepstest.WriteFile(t, h.Cfg.Host.OOMCountFile, "4\n")
	wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	evs, _ = e.CS.EventsV1().Events("default").List(ctx,
		metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("events=%d want 2 after count advance", len(evs.Items))
	}
}

// --- orphan-hostpath: orphan hostPath dirs ---

func TestOrphanHostPathVolumes(t *testing.T) {
	unrelatedPV := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-other"},
	}
	e := fixture(t, unrelatedPV)
	h := e.H
	ctx := context.Background()
	root := t.TempDir()
	h.Cfg.Disk.OrphanHostPathDirs = []string{filepath.Join(root, "prov")}
	wdepstest.WriteFile(t, h.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
	prov := h.Cfg.Disk.OrphanHostPathDirs[0]
	if err := os.MkdirAll(filepath.Join(prov, "pvc-orphan1"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Old enough (>24h) + empty → removable under disk pressure.
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(prov, "pvc-orphan1"), old, old)
	e.DiskUsed = 0.90
	wdepstest.Check[*runtime.OrphanHPCheck](h, wdeps.CheckOrphanHP).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(filepath.Join(prov, "pvc-orphan1")); !os.IsNotExist(err) {
		t.Fatal("empty orphan dir not removed under disk pressure")
	}
	if h.OrphanHostPathDirs != 1 {
		t.Fatalf("orphanHostPathDirs=%d want 1", h.OrphanHostPathDirs)
	}
	// Dir holding data is reported but NEVER removed.
	dataDir := filepath.Join(prov, "pvc-data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(dataDir, "important.bin"), "x")
	_ = os.Chtimes(dataDir, old, old)
	wdepstest.Check[*runtime.OrphanHPCheck](h, wdeps.CheckOrphanHP).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(filepath.Join(dataDir, "important.bin")); err != nil {
		t.Fatal("data-bearing orphan dir was removed")
	}
	// A live PV matching the dir name → not an orphan.
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-livepv"},
	}
	if _, err := e.CS.CoreV1().PersistentVolumes().Create(ctx, pv,
		metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	liveDir := filepath.Join(prov, "pvc-livepv")
	if err := os.MkdirAll(liveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(liveDir, old, old)
	wdepstest.Check[*runtime.OrphanHPCheck](h, wdeps.CheckOrphanHP).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(liveDir); err != nil {
		t.Fatal("PV-backed dir treated as orphan")
	}
}

func TestOrphanHostPathFailClosedRails(t *testing.T) {
	setup := func(t *testing.T, objs ...k8sruntime.Object) (*env, string) {
		t.Helper()
		e := fixture(t, objs...)
		e.DiskUsed = 0.90
		prov := filepath.Join(t.TempDir(), "prov")
		orphanDir := filepath.Join(prov, "pvc-orphan-rail")
		if err := os.MkdirAll(orphanDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old := e.Now.Add(-48 * time.Hour)
		if err := os.Chtimes(orphanDir, old, old); err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Disk.OrphanHostPathDirs = []string{prov}
		return e, orphanDir
	}

	t.Run("empty_pv_list_aborts_fail_closed", func(t *testing.T) {
		e, orphanDir := setup(t) // 0 PVs in cluster
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("empty PV list deleted orphan dir instead of failing closed: %v", err)
		}
	})

	t.Run("quorum_get_error_skips_delete", func(t *testing.T) {
		e, orphanDir := setup(t, &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pvc-other"}})
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		e.CS.PrependReactor("get", "persistentvolumes", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("quorum PV.Get error deleted orphan dir: %v", err)
		}
	})

	t.Run("active_mount_or_missing_mountinfo_skips_delete", func(t *testing.T) {
		e, orphanDir := setup(t, &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pvc-other"}})
		// Missing mountinfo fails closed.
		_ = os.Remove(e.H.Cfg.MountinfoFile)
		wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("missing mountinfo deleted orphan dir: %v", err)
		}

		// Active mount inside orphanDir fails closed.
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"20 1 0:99 / "+filepath.ToSlash(orphanDir)+" rw - ext4 /dev/sdb rw\n")
		wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("mounted orphan dir was deleted: %v", err)
		}
	})
}

func TestNodeAgentPromTextfileWrite(t *testing.T) {
	e := fixture(t)
	h := e.H
	dir := t.TempDir()
	h.Cfg.TextfileDir = dir
	h.OrphanHostPathBytes = 4096
	h.OrphanHostPathDirs = 2
	h.WriteNodeAgentPromTextfile()
	b, err := os.ReadFile(filepath.Join(dir, "node-agent-hygiene.prom"))
	if err != nil {
		t.Fatalf("prom file missing: %v", err)
	}
	s := string(b)
	for _, want := range []string{
		"node_agent_host_oom_kills_total",
		"node_agent_conntrack_drops_detected_total",
		"node_agent_orphan_hostpath_bytes 4096",
		"node_agent_orphan_hostpath_dirs 2",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("prom missing %q:\n%s", want, s)
		}
	}
}

func TestW09OrphanHostPathDeletedMarkerSafeRemoval(t *testing.T) {
	unrelatedPV := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-other"},
	}
	e := fixture(t, unrelatedPV)
	e.DiskUsed = 0.90
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
	prov := filepath.Join(t.TempDir(), "prov")
	orphanDir := filepath.Join(prov, "pvc-marker-only")
	wdepstest.WriteFile(t, filepath.Join(orphanDir, ".deleted"), "")
	old := e.Now.Add(-48 * time.Hour)
	_ = os.Chtimes(orphanDir, old, old)
	e.H.Cfg.Disk.OrphanHostPathDirs = []string{prov}

	wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf(".deleted-only orphan dir still exists: %v", err)
	}
}
