// orphan_pod_volumes_test.go — the orphan-pod-volumes check: the
// five fail-closed gates (API verdict, ctr task map, mountinfo,
// two-phase age confirm, volumes residue) and the per-cycle reap
// cap.
package ctr_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// opvUIDs are distinct, well-formed pod UIDs (the check validates
// the 36-char dashed-hex dir name shape).
var opvUIDs = []string{
	"123e4567-e89b-12d3-a456-426614174000",
	"123e4567-e89b-12d3-a456-426614174001",
	"123e4567-e89b-12d3-a456-426614174002",
	"123e4567-e89b-12d3-a456-426614174003",
	"123e4567-e89b-12d3-a456-426614174004",
	"123e4567-e89b-12d3-a456-426614174005",
	"123e4567-e89b-12d3-a456-426614174006",
}

// mkOrphanPodDir plants <PodsDir>/<uid> with a CSI-skeleton volumes
// tree (empty dirs + vol_data.json metadata — the allowed residue)
// aged minAge+ε by mtime.
func mkOrphanPodDir(t *testing.T, e *env, uid string, age time.Duration) string {
	t.Helper()
	podDir := filepath.Join(e.KubepodsDir, uid)
	mnt := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-abc", "mount")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(podDir, "volumes",
		"kubernetes.io~csi", "pvc-abc", "vol_data.json"), "{}")
	wdepstest.WriteFile(t, filepath.Join(podDir, "volumes",
		"kubernetes.io~csi", "pvc-abc", "etc-hosts"), "127.0.0.1 localhost\n")
	stale := e.Now.Add(-age)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	return podDir
}

// opvEnv builds the CycleEnv the check consumes: conclusive API,
// worker active, a complete empty task map and the given pods.
func opvEnv(e *env, apiOK bool, pods ...corev1.Pod) *wdeps.CycleEnv {
	return &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        apiOK,
		Pods:         pods,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{}, true
		},
	}
}

func opvRun(e *env, ce *wdeps.CycleEnv) {
	e.H.Check(wdeps.CheckOrphanPodVols).Run(context.Background(), ce)
}

// opvConfirm runs the two-phase confirm: first sight stamps the
// marker, then the clock advances past the min age and the second
// run reaches the reap gates.
func opvConfirm(e *env, ce *wdeps.CycleEnv) {
	opvRun(e, ce)                       // first sight — marker only
	e.Now = e.Now.Add(61 * time.Minute) // past the 60m confirm age
	opvRun(e, ce)                       // confirmed
}

func TestOrphanPodVolsReapsConfirmedOrphan(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); !os.IsNotExist(err) {
		t.Fatal("confirmed orphan pod dir was not reaped")
	}
	if !strings.Contains(e.LogLines(t),
		"ACTION: orphan-pod-volumes removed orphan pod dir") {
		t.Fatalf("missing reap ACTION line:\n%s", e.LogLines(t))
	}
	// The confirm marker clears with the dir.
	if _, err := os.Stat(filepath.Join(e.StateDir, "opv-seen-"+uid)); !os.IsNotExist(err) {
		t.Fatal("opv-seen marker survived the reap")
	}
}

func TestOrphanPodVolsLivePodKept(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "live", Namespace: "app", UID: types.UID(uid)}}
	pod.Spec.NodeName = "node-a"
	opvConfirm(e, opvEnv(e, true, pod))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("live pod's dir was reaped")
	}
}

func TestOrphanPodVolsAPIUnreachableKeepsAll(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	opvConfirm(e, opvEnv(e, false))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped while the apiserver verdict was unreadable")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "opv-seen-"+uid)); !os.IsNotExist(err) {
		t.Fatal("marker stamped on an inconclusive API verdict")
	}
}

func TestOrphanPodVolsTaskReferencedKept(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	ce := opvEnv(e, true)
	ce.TasksOnce = func() (map[string][]wdeps.CtrTask, bool) {
		return map[string][]wdeps.CtrTask{
			uid: {{ID: "task-1", UID: uid}},
		}, true
	}
	opvConfirm(e, ce)
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped while a containerd task still references the uid")
	}
}

func TestOrphanPodVolsIncompleteTaskMapKeepsAll(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	ce := opvEnv(e, true)
	ce.TasksOnce = func() (map[string][]wdeps.CtrTask, bool) {
		return nil, false // a task root unlistable — unverifiable
	}
	opvConfirm(e, ce)
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped while the task map was incomplete")
	}
}

func TestOrphanPodVolsMountedKept(t *testing.T) {
	e := fixture(t)
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	// A mount still sits under the pod dir — mountinfo-hygiene
	// owns the unmount; this check must defer.
	mount := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-abc", "mount")
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary"), miLine(mount)})
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("mounted pod dir was reaped — mount gate failed")
	}
}

func TestOrphanPodVolsYoungDirKept(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	// Fresh mtime — inside the 60m age gate; the marker must not
	// even be stamped yet.
	podDir := mkOrphanPodDir(t, e, uid, time.Minute)
	opvRun(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("young pod dir was reaped")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "opv-seen-"+uid)); !os.IsNotExist(err) {
		t.Fatal("confirm marker stamped for a too-young dir")
	}
}

func TestOrphanPodVolsConfirmWindow(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	opvRun(e, opvEnv(e, true)) // first sight — marker only
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped on first sight — no confirm window")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "opv-seen-"+uid)); err != nil {
		t.Fatal("confirm marker not stamped on first sight")
	}
	// Inside the window the marker exists but is not yet 60m old.
	opvRun(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped inside the confirm window")
	}
}

func TestOrphanPodVolsUserDataKept(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	// A real user file inside volumes/ — fail closed, report only.
	wdepstest.WriteFile(t, filepath.Join(podDir, "volumes",
		"kubernetes.io~csi", "pvc-abc", "mount", "user-data.bin"), "payload")
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir holding user volume data was reaped")
	}
	if !strings.Contains(e.LogLines(t), "holds volume data") {
		t.Fatalf("missing data-hold suspect line:\n%s", e.LogLines(t))
	}
}

// Gate 6 — a clean volumes/ tree does not license RemoveAll when the
// pod dir root carries an entry we did not inspect. Both a loose file
// and a foreign directory keep the whole pod dir.
func TestOrphanPodVolsForeignRootEntryKept(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, podDir string)
	}{
		{"file", func(t *testing.T, podDir string) {
			wdepstest.WriteFile(t, filepath.Join(podDir, "notes.txt"), "user data")
		}},
		{"directory", func(t *testing.T, podDir string) {
			if err := os.MkdirAll(filepath.Join(podDir, "scratch"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
			uid := opvUIDs[0]
			podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
			tc.plant(t, podDir)
			// Re-age after planting: gate 4 must not be what keeps it.
			stale := e.Now.Add(-61 * time.Minute)
			if err := os.Chtimes(podDir, stale, stale); err != nil {
				t.Fatal(err)
			}
			opvConfirm(e, opvEnv(e, true))
			if _, err := os.Stat(podDir); err != nil {
				t.Fatal("pod dir with a foreign root entry was reaped")
			}
			if !strings.Contains(e.LogLines(t), "holds unexpected entries") {
				t.Fatalf("missing root-entry hold line:\n%s", e.LogLines(t))
			}
		})
	}
}

// A real kubelet pod dir always carries etc-hosts at the root plus the
// plugins/ and containers/ skeletons (the latter holds container subdirs
// with log symlinks). These are NOT foreign data — the dir must still
// be reaped once every volume tree passed gates 3–5.
func TestOrphanPodVolsKubeletStandardRootReaped(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	wdepstest.WriteFile(t, filepath.Join(podDir, "etc-hosts"), "127.0.0.1 localhost\n")
	if err := os.MkdirAll(filepath.Join(podDir, "plugins", "kubernetes.io~csi", "pvc-abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	contDir := filepath.Join(podDir, "containers", "app", "2024_01_01_00_00_00.1")
	if err := os.MkdirAll(contDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/log/pods/ns/pod/app/1.log",
		filepath.Join(contDir, "app.log")); err != nil {
		t.Fatal(err)
	}
	stale := e.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); !os.IsNotExist(err) {
		t.Fatalf("kubelet-standard orphan pod dir was not reaped: %v", err)
	}
}

func TestOrphanPodVolsSymlinkKept(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	// A projected-volume ..data symlink is residue the allow-list
	// does not cover — fail closed.
	projDir := filepath.Join(podDir, "volumes", "kubernetes.io~projected", "cfg")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(projDir, "..data")
	if err := os.Symlink("..2024_01_01_00_00_00.1", link); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir with symlink residue was reaped")
	}
}

func TestOrphanPodVolsReapCap(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	var dirs []string
	for i := 0; i < 6; i++ {
		dirs = append(dirs, mkOrphanPodDir(t, e, opvUIDs[i], 61*time.Minute))
	}
	opvConfirm(e, opvEnv(e, true))
	reaped := 0
	for _, d := range dirs {
		if _, err := os.Stat(d); os.IsNotExist(err) {
			reaped++
		}
	}
	if reaped != 5 {
		t.Fatalf("reaped %d dirs, want the 5-per-cycle cap", reaped)
	}
	if !strings.Contains(e.LogLines(t), "reap cap 5 reached") {
		t.Fatalf("missing reap-cap suspect line:\n%s", e.LogLines(t))
	}
	// Next cycle drains the remainder.
	opvRun(e, opvEnv(e, true))
	remaining := 0
	for _, d := range dirs {
		if _, err := os.Stat(d); err == nil {
			remaining++
		}
	}
	if remaining != 0 {
		t.Fatalf("%d orphan dirs left after the follow-up cycle", remaining)
	}
}

func TestOrphanPodVolsMarkerPrunedWhenLive(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	marker := filepath.Join(e.StateDir, "opv-seen-"+uid)
	opvRun(e, opvEnv(e, true)) // stamps the marker
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("marker not stamped")
	}
	// The pod reappears on the node — the orphan candidate is gone,
	// so its marker must be swept.
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "back", Namespace: "app", UID: types.UID(uid)}}
	pod.Spec.NodeName = "node-a"
	opvRun(e, opvEnv(e, true, pod))
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("stale opv-seen marker survived the pod's return")
	}
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("live pod's dir touched")
	}
}

func TestOrphanPodVolsNonUUIDDirsIgnored(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	// Non-UUID entries are not pod dirs — never candidates.
	stray := filepath.Join(e.KubepodsDir, "not-a-pod-uid")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(stray); err != nil {
		t.Fatal("non-UUID dir was touched")
	}
}

// The transient-failure regression: a confirm marker stamped on a
// conclusive cycle must SURVIVE an inconclusive one — the old
// break-then-prune path wiped every opv-seen-<uid> stamp on a single
// ctr timeout, resetting the whole 60m confirm window.
func TestOrphanPodVolsIncompleteTasksKeepsMarkers(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	marker := filepath.Join(e.StateDir, "opv-seen-"+uid)

	opvRun(e, opvEnv(e, true)) // conclusive — stamps the marker
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("marker not stamped on the conclusive cycle")
	}
	// Next cycle the task census is inconclusive — abort must leave
	// the marker (and the dir) untouched.
	ce := opvEnv(e, true)
	ce.TasksOnce = func() (map[string][]wdeps.CtrTask, bool) {
		return nil, false
	}
	opvRun(e, ce)
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("confirm marker pruned by an inconclusive task census")
	}
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir touched during the inconclusive cycle")
	}
}

// A pod dir whose volumes/ tree is already gone (pod had no volumes,
// or an earlier pass cleaned it) holds EMPTY residue — ENOENT is not
// a read failure and must not pin the dir forever.
func TestOrphanPodVolsMissingVolumesReaped(t *testing.T) {
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := filepath.Join(e.KubepodsDir, uid)
	if err := os.MkdirAll(podDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := e.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); !os.IsNotExist(err) {
		t.Fatal("dir without volumes/ was not reaped — ENOENT treated as residue failure")
	}
}

func TestOrphanPodVolsMountinfoUnreadableKeepsAll(t *testing.T) {
	e := fixture(t)
	// No mountinfo file at all — gate 3 unverifiable → fail closed.
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped while mountinfo was unreadable")
	}
}

// TestOrphanPodVolsSubPathAndDeviceTrees is the P1-#6 regression:
// the residue gate must inspect volume-subpaths/ and volumeDevices/
// too — a subPath mirror can hold user data (never reaped) while
// kubelet's own device symlinks are residue (reaped).
func TestOrphanPodVolsSubPathAndDeviceTrees(t *testing.T) {
	// volume-subpaths user data → kept.
	e := fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	sub := filepath.Join(podDir, "volume-subpaths", "pvc-abc", "pod",
		"hash-1", "app", "conf.d")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(sub, "extra.conf"), "user\n")
	// Re-age the pod dir — planting the subPath tree refreshed its
	// mtime; without this gate 4 (not gate 5) is what keeps it.
	stale := e.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir with volume-subpaths user data was reaped")
	}

	// volumeDevices kubelet symlinks → residue, dir reaped.
	e = fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid = opvUIDs[0]
	podDir = mkOrphanPodDir(t, e, uid, 61*time.Minute)
	vd := filepath.Join(podDir, "volumeDevices")
	if err := os.MkdirAll(vd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/disk/by-id/ata-SSD_X",
		filepath.Join(vd, "kubernetes.io~csi~pvc-abc")); err != nil {
		t.Fatal(err)
	}
	// Planting volumeDevices refreshed the pod dir mtime — re-age
	// it or gate 4 (min-age) stands the reap down.
	stale = e.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); !os.IsNotExist(err) {
		t.Fatal("dir with only kubelet device symlinks was not reaped")
	}

	// volumeDevices regular file → fail closed, kept.
	e = fixture(t)
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	uid = opvUIDs[0]
	podDir = mkOrphanPodDir(t, e, uid, 61*time.Minute)
	vd = filepath.Join(podDir, "volumeDevices")
	if err := os.MkdirAll(vd, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(vd, "stray"), "data")
	stale = e.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir with volumeDevices regular file was reaped")
	}
}

// An empty (or all-garbage) mountinfo is inconclusive, not "nothing
// is mounted": reaping on it would detach a dir that may still hold
// a live mount.
func TestOrphanPodVolsEmptyMountinfoKeepsAll(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"empty", ""},
		{"garbage only", "not-a-mount-line\nanother\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			uid := opvUIDs[0]
			podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
			wdepstest.WriteFile(t, mountinfoPath(e), tc.body)
			opvConfirm(e, opvEnv(e, true))
			if _, err := os.Stat(podDir); err != nil {
				t.Fatal("dir reaped while mountinfo had no parseable mountpoints")
			}
		})
	}
}

// mountinfo paths are not guaranteed normalized: a trailing slash
// or a ".." segment must not hide a still-mounted deep volume from
// the subtree check and let the reaper detach it.
func TestOrphanPodVolsUncleanMountPathKeepsAll(t *testing.T) {
	e := fixture(t)
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	deep := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-abc", "mount")
	writeMountinfo(t, e, []string{
		miLine("/mnt/ordinary"),
		miLine(deep + "/../mount/"), // same dir, unnormalized
	})
	opvConfirm(e, opvEnv(e, true))
	if _, err := os.Stat(podDir); err != nil {
		t.Fatal("dir reaped although an unnormalized mountpoint sat in its subtree")
	}
}

func TestMountinfoPodVolSeenPreservedOnPodsDirErrors(t *testing.T) {
	t.Run("EACCES_0000", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		uid := strings.Repeat("a", 36)
		podDir := filepath.Join(e.KubepodsDir, uid)
		volMount := filepath.Join(podDir, "volumes", "kubernetes.io~empty-dir", "cache")
		wdepstest.WriteFile(t, filepath.Join(volMount, "junk"), "x")
		stale := e.Now.Add(-time.Hour)
		if err := os.Chtimes(podDir, stale, stale); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(e.StateDir, "mi-vol-seen-"+uid)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-31*time.Minute).Unix()))
		writeMountinfo(t, e, []string{miLine(volMount)})

		if err := os.Chmod(e.KubepodsDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.KubepodsDir, 0o755) })

		miCycle(e)
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("mi-vol-seen marker pruned under PodsDir 0o000: %v", err)
		}
	})

	t.Run("ENOTDIR", func(t *testing.T) {
		e := fixture(t)
		uid := strings.Repeat("b", 36)
		marker := filepath.Join(e.StateDir, "mi-vol-seen-"+uid)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-31*time.Minute).Unix()))
		volMount := filepath.Join(e.KubepodsDir, uid, "volumes", "kubernetes.io~empty-dir", "cache")
		writeMountinfo(t, e, []string{miLine(volMount)})

		if err := os.RemoveAll(e.KubepodsDir); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, e.KubepodsDir, "not a directory\n")

		miCycle(e)
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("mi-vol-seen marker pruned under PodsDir ENOTDIR: %v", err)
		}
	})
}

func TestOrphanPodVolsUncachedMountinfoRereadBlocksRemoveAll(t *testing.T) {
	e := fixture(t)
	uid := opvUIDs[0]
	podDir := mkOrphanPodDir(t, e, uid, 61*time.Minute)
	// First cycle stamps marker while mountinfo is clear.
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary")})
	opvRun(e, opvEnv(e, true))
	e.Now = e.Now.Add(61 * time.Minute)

	// On the confirm cycle, MountinfoOnce returns a stale cached snapshot (no pod mount),
	// while the real MountinfoFile now has a newly-mounted volume under podDir!
	ce := opvEnv(e, true)
	ce.MountinfoOnce = func() ([]byte, error) {
		return []byte(miLine("/mnt/ordinary") + "\n"), nil
	}
	volMount := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-abc", "mount")
	writeMountinfo(t, e, []string{miLine("/mnt/ordinary"), miLine(volMount)})

	opvRun(e, ce)
	if _, err := os.Stat(podDir); err != nil {
		t.Fatalf("RemoveAll ran despite fresh mountinfo entry under podDir: %v", err)
	}
	if !strings.Contains(e.LogLines(t), "mount appeared under") {
		t.Fatalf("expected uncached mountinfo refusal log:\n%s", e.LogLines(t))
	}
}
