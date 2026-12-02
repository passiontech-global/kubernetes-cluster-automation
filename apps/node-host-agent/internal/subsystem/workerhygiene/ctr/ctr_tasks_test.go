package ctr_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func seedHostRootShim(t *testing.T, e *env, pid int) {
	t.Helper()
	p := fmt.Sprintf("%d", pid)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, p, "cgroup"),
		"0::/system.slice/containerd.service\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, p, "status"),
		"Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n")
}

// --- check 6: ctr-tasks (31) ---

// TestCtrTasksUmountsRootfsBeforeRemove: a wedged task
// bundle whose rootfs is still a mount must be lazily unmounted in
// the HOST mount namespace BEFORE the dir removal — RemoveAll would
// hit EBUSY and leak the mountpoint into the mountinfo table.
func TestCtrTasksUmountsRootfsBeforeRemove(t *testing.T) {
	e := fixture(t)
	dir := filepath.Join(e.CtrDir, "ef0ce17"+strings.Repeat("f", 57))
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "77777")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(dir, "log.json"), "{}\n")
	// The still-mounted rootfs — contents on the leaked mount.
	wdepstest.WriteFile(t, filepath.Join(dir, "rootfs", "bin", "sh"), "#!/bin/sh\n")
	e.SDReply["umount"] = ""

	e.H.Cycle(context.Background()) // marker only
	if e.SDRan("umount") {
		t.Fatal("umount ran before the wedged-dir confirmation window")
	}
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background()) // confirm + clean
	if !e.SDRan("umount -l " + filepath.Join(dir, "rootfs")) {
		t.Fatalf("no lazy umount of the task rootfs; sdcmds=%v", e.SDCmds)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("wedged dir not removed after umount")
	}
	if !strings.Contains(e.LogLines(t), "umount -l rootfs of task") {
		t.Fatalf("missing umount ACTION line:\n%s", e.LogLines(t))
	}

	// A task dir WITHOUT a rootfs subtree (already unmounted) must
	// not fire a umount.
	dir2 := filepath.Join(e.CtrDir, "deadc0d"+strings.Repeat("0", 57))
	wdepstest.WriteFile(t, filepath.Join(dir2, "init.pid"), "77778")
	wdepstest.WriteFile(t, filepath.Join(dir2, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(dir2, "log.json"), "{}\n")
	e.H.Cycle(context.Background())
	e.Now = e.Now.Add(6 * time.Minute)
	n := 0
	for _, c := range e.SDCmds {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "umount") && strings.Contains(joined, dir2) {
			n++
		}
	}
	if n != 0 {
		t.Fatalf("umount fired for a dir without rootfs: %d", n)
	}
}

func TestCtrTasksWedgedDirTwoPhase(t *testing.T) {
	e := fixture(t)
	// Dead-init task dir (init.pid points at nothing live).
	dir := filepath.Join(e.CtrDir, "deadbeef"+strings.Repeat("a", 56))
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "77777")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(dir, "log.json"), "{}\n")

	e.H.Cycle(context.Background())
	// First sighting: marker only — no cleanup yet.
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("dir removed before marker confirmation")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+filepath.Base(dir))); err != nil {
		t.Fatalf("marker not written: %v", err)
	}
	// Advance past the 5m confirm window → cleanup.
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background())
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("wedged dir not removed after 5m marker")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"wedged-seen-"+filepath.Base(dir))); !os.IsNotExist(err) {
		t.Fatal("marker not consumed by cleanup")
	}
	if !strings.Contains(e.LogLines(t), "rm wedged task dir") {
		t.Fatalf("missing rm-dir log:\n%s", e.LogLines(t))
	}
}

func TestCtrTasksLiveAndSandboxSkipped(t *testing.T) {
	e := fixture(t)
	// Live init, log.json present → healthy task, marker cleared.
	liveDir := filepath.Join(e.CtrDir, "livetask"+strings.Repeat("b", 57))
	wdepstest.WriteFile(t, filepath.Join(liveDir, "init.pid"), "9100")
	wdepstest.WriteFile(t, filepath.Join(liveDir, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(liveDir, "log.json"), "{}\n")
	e.MkProc(t, 9100, "S", "", "")
	// Sandbox (pause) missing log.json → legitimately skipped.
	sbDir := filepath.Join(e.CtrDir, "sandboxx"+strings.Repeat("c", 57))
	wdepstest.WriteFile(t, filepath.Join(sbDir, "init.pid"), "9101")
	wdepstest.WriteFile(t, filepath.Join(sbDir, "config.json"),
		`{"annotations":{"cri.container-type":"sandbox"}}`)
	e.MkProc(t, 9101, "S", "", "")
	for i := 0; i < 3; i++ {
		e.H.Cycle(context.Background())
		e.Now = e.Now.Add(6 * time.Minute)
	}
	if _, err := os.Stat(liveDir); err != nil {
		t.Fatal("live task dir removed")
	}
	if _, err := os.Stat(sbDir); err != nil {
		t.Fatal("sandbox dir removed (log.json missing is normal)")
	}
}

func TestCtrTasksMissingLogJSONKillsInit(t *testing.T) {
	e := fixture(t)
	id := "0fa11ce" + strings.Repeat("d", 57)
	dir := filepath.Join(e.CtrDir, id)
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9102")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	// No log.json + LIVE init on a container task → dead wedge.
	e.MkProc(t, 9102, "S", "", "")
	// The init-kill identity check requires a pod cgroup matching the container ID.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9102", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/pod.slice/cri-containerd-"+id+".scope\n")
	e.H.Cycle(context.Background()) // marker
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background()) // confirm + clean
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("dir with missing log.json not removed")
	}
	if len(e.Kills) == 0 || e.Kills[0].PID != 9102 {
		t.Fatalf("init not SIGKILLed, kills=%v", e.Kills)
	}
}

func TestCtrTasksInitKillRefusesRecycledPIDInAnotherPod(t *testing.T) {
	e := fixture(t)
	id := "0fa11ce" + strings.Repeat("e", 57)
	otherID := "deadbeef" + strings.Repeat("f", 56)
	dir := filepath.Join(e.CtrDir, id)
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9104")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	// PID 9104 is live under kubepods, but belongs to ANOTHER pod/container!
	e.MkProc(t, 9104, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9104", "stat"),
		"9104 (pause) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9104", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/pod-other.slice/cri-containerd-"+otherID+".scope\n")

	e.H.Cycle(context.Background()) // marker
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background()) // confirm + clean

	for _, k := range e.Kills {
		if k.PID == 9104 {
			t.Fatalf("recycled PID belonging to another pod under kubepods was killed: %v", e.Kills)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("wedged dir kept after recycled-pid kill refusal")
	}
}

func TestCtrTasksInitKillRefusesStarttimeMismatch(t *testing.T) {
	e := fixture(t)
	id := "0fa11ce" + strings.Repeat("a", 57)
	dir := filepath.Join(e.CtrDir, id)
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9105")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	e.MkProc(t, 9105, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9105", "stat"),
		"9105 (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9105", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/pod.slice/cri-containerd-"+id+".scope\n")

	e.H.Cycle(context.Background()) // marker records pid=9105 starttime=11111
	e.Now = e.Now.Add(6 * time.Minute)
	// Simulate PID reuse across the 5m confirm window with a new starttime.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9105", "stat"),
		"9105 (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0\n")
	e.H.Cycle(context.Background())

	for _, k := range e.Kills {
		if k.PID == 9105 {
			t.Fatalf("PID with mismatched starttime across 5m window was killed: %v", e.Kills)
		}
	}
	if !strings.Contains(e.LogLines(t), "kill refused (recycled pid?)") {
		t.Fatalf("expected kill refused log:\n%s", e.LogLines(t))
	}
}

func TestCtrTasksOrphanShim(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("e", 64)
	// Orphan shim: cmdline holds -id <sid> but no task dir anywhere.
	// -address pins it to the k0s containerd socket (host-side path —
	// ContainerdSocket's /host mount prefix is stripped for the
	// comparison).
	e.MkProc(t, 9200, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9200)
	// Fresh proc mtime — must survive the 5m orphan window.
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatal("fresh shim killed before 5m window")
	}
	// Age the /proc entry past 5m.
	old := e.Now.Add(-6 * time.Minute)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9200"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 9200 || e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("orphan shim not killed, kills=%v", e.Kills)
	}
}

func TestCtrTasksHealthyShimKept(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("f", 64)
	e.MkProc(t, 9201, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9201)
	// The task dir exists → shim is not an orphan.
	if err := os.MkdirAll(filepath.Join(e.CtrDir, sid), 0o755); err != nil {
		t.Fatal(err)
	}
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9201"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("healthy shim killed, kills=%v", e.Kills)
	}
}

// TestCtrTasksForeignShimNotKilled is the NodeOverloaded-incident
// regression: a host dockerd shim (namespace moby, socket
// /run/containerd/containerd.sock — a DIFFERENT containerd root) has
// no task dir under the k0s k8s.io root, so the pre-fix reaper
// SIGKILLed every docker shim each sweep. It must now read as
// out-of-scope and survive even past the 5m age window.
func TestCtrTasksForeignShimNotKilled(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("a", 64)
	e.MkProc(t, 9300, "S",
		"containerd-shim-runc-v2\x00-namespace\x00moby\x00-id\x00"+sid+
			"\x00-address\x00/run/containerd/containerd.sock\x00", "")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9300"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("docker/moby shim killed by orphan reaper, kills=%v", e.Kills)
	}
}

// TestCtrTasksK8sNsForeignAddressNotKilled: namespace alone is not
// scope — a foreign containerd can also serve a k8s.io-looking
// namespace (a second CRI daemon, a concourse worker's containerd).
// The -address flag is the instance identity.
func TestCtrTasksK8sNsForeignAddressNotKilled(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("b", 64)
	e.MkProc(t, 9301, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
			"\x00-address\x00/run/containerd/containerd.sock\x00", "")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9301"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("k8s.io shim of foreign containerd killed, kills=%v", e.Kills)
	}
}

// TestCtrTasksShimMissingFlagsNotKilled: a shim that can't be tied to
// our containerd (no -address at all) is skipped — fail closed, the
// instance is unverifiable.
func TestCtrTasksShimMissingFlagsNotKilled(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("c", 64)
	e.MkProc(t, 9302, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+"\x00", "")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9302"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("unverifiable shim (no -address) killed, kills=%v", e.Kills)
	}
}

// TestCtrTasksForeignNsSameSocketKept: a non-k8s.io namespace on OUR
// containerd resolves its task dir under the sibling namespace root —
// a live task must not read as orphan.
func TestCtrTasksForeignNsSameSocketKept(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("d", 64)
	e.MkProc(t, 9303, "S",
		"containerd-shim-runc-v2\x00-namespace\x00buildkit\x00-id\x00"+sid+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9303)
	// Task dir exists under the buildkit namespace root: sibling of
	// the k8s.io root (filepath.Dir(e.CtrDir)/<ns>/<id>).
	if err := os.MkdirAll(
		filepath.Join(filepath.Dir(e.CtrDir), "buildkit", sid), 0o755); err != nil {
		t.Fatal(err)
	}
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9303"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("live foreign-namespace shim on k0s containerd killed, kills=%v", e.Kills)
	}
}

// TestCtrTasksForeignNsSameSocketOrphanKilled: same socket + a
// foreign namespace whose task dir is genuinely gone IS our
// containerd's orphan — reap it like a k8s.io orphan.
func TestCtrTasksForeignNsSameSocketOrphanKilled(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("9", 64)
	e.MkProc(t, 9304, "S",
		"containerd-shim-runc-v2\x00-namespace\x00buildkit\x00-id\x00"+sid+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9304)
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9304"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 9304 || e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("orphan same-socket foreign-ns shim not killed, kills=%v", e.Kills)
	}
}

// TestCtrTasksOverCapKeepsMarker: dirs dropped by the per-cycle cap
// must KEEP their confirmed wedged-seen marker — removing it on the
// capped pass forced over-cap dirs to re-confirm for 5m forever.
func TestCtrTasksOverCapKeepsMarker(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Ctr.MaxTaskClean = 2
	// 4 confirmed-wedged dirs (dead init: no init.pid at all), each
	// with a marker already past the 5m confirm window. Hex64 ids —
	// the wedge scan gates on CRI id shape before pid-scanning.
	for i := range 4 {
		id := fmt.Sprintf("%02x%s", i, strings.Repeat("d", 62))
		if err := os.MkdirAll(filepath.Join(e.CtrDir, id), 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.StateDir, "wedged-seen-"+id),
			fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))
	}
	e.H.Cycle(context.Background())
	// First two (ReadDir order) cleaned, markers consumed.
	for i := range 2 {
		id := fmt.Sprintf("%02x%s", i, strings.Repeat("d", 62))
		if _, err := os.Stat(filepath.Join(e.CtrDir, id)); !os.IsNotExist(err) {
			t.Fatalf("in-cap wedged dir %s not removed", id)
		}
	}
	// The capped two keep BOTH dir and marker — confirmed state
	// survives so next cycle cleans them without a new 5m wait.
	for i := 2; i < 4; i++ {
		id := fmt.Sprintf("%02x%s", i, strings.Repeat("d", 62))
		if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+id)); err != nil {
			t.Fatalf("over-cap marker %s dropped — dir would re-confirm forever", id)
		}
	}
}

func TestCtrTasksHoldLocalActionPreservesMarkersAndSkipsKills(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	// 1. Orphan shim aged >5m.
	sid := strings.Repeat("1", 64)
	e.MkProc(t, 9210, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9210)
	oldShim := e.Now.Add(-10 * time.Minute)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9210"), oldShim, oldShim); err != nil {
		t.Fatal(err)
	}

	// 2. Confirmed wedged task dir (>5m marker).
	wid := "deadc0de" + strings.Repeat("2", 56)
	wDir := filepath.Join(e.CtrDir, wid)
	wdepstest.WriteFile(t, filepath.Join(wDir, "init.pid"), "77777")
	wdepstest.WriteFile(t, filepath.Join(wDir, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(wDir, "log.json"), "{}\n")
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "wedged-seen-"+wid),
		fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

	// 3. Confirmed orphan sandbox dir (>30m mtime + >30m marker).
	sbid := strings.Repeat("3", 64)
	sbDir := filepath.Join(e.H.Cfg.SandboxCtlRoot, sbid)
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldSB := e.Now.Add(-35 * time.Minute)
	if err := os.Chtimes(sbDir, oldSB, oldSB); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sbid),
		fmt.Sprintf("%d\n", e.Now.Add(-35*time.Minute).Unix()))

	e.H.Cycle(context.Background())

	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v want none while held", e.Kills)
	}
	if _, err := os.Stat(wDir); err != nil {
		t.Fatalf("wedged task dir removed while held: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+wid)); err != nil {
		t.Fatalf("wedged-seen marker dropped while held: %v", err)
	}
	if _, err := os.Stat(sbDir); err != nil {
		t.Fatalf("orphan sandbox dir removed while held: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sbid)); err != nil {
		t.Fatalf("sandbox-orphan-seen marker dropped while held: %v", err)
	}
}

func TestCtrTasksSandboxCtlRootUnreadableAbortsWithoutKillingShims(t *testing.T) {
	t.Run("sandboxctlroot-not-dir", func(t *testing.T) {
		e := fixture(t)
		sid := strings.Repeat("7", 64)
		e.MkProc(t, 9701, "S",
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
				"\x00-address\x00/run/k0s/containerd.sock\x00", "")
		seedHostRootShim(t, e, 9701)
		old := e.Now.Add(-10 * time.Minute)
		if err := os.Chtimes(filepath.Join(e.ProcDir, "9701"), old, old); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sid)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

		// Replace SandboxCtlRoot with a regular file -> non-ENOENT ENOTDIR on ReadDir.
		if err := os.RemoveAll(e.SbDir); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, e.SbDir, "not-a-dir\n")

		e.H.Cycle(context.Background())

		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("killed live shims despite unreadable SandboxCtlRoot: %v", e.Kills)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("sandbox-orphan-seen marker pruned despite unreadable SandboxCtlRoot: %v", err)
		}
	})

	t.Run("sandboxctlroot-chmod-0111", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0111 does not block root")
		}
		e := fixture(t)
		sid := strings.Repeat("8", 64)
		if err := os.MkdirAll(filepath.Join(e.SbDir, sid), 0o755); err != nil {
			t.Fatal(err)
		}
		e.MkProc(t, 9702, "S",
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
				"\x00-address\x00/run/k0s/containerd.sock\x00", "")
		seedHostRootShim(t, e, 9702)
		old := e.Now.Add(-10 * time.Minute)
		if err := os.Chtimes(filepath.Join(e.ProcDir, "9702"), old, old); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sid)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

		if err := os.Chmod(e.SbDir, 0o111); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.SbDir, 0o755) })

		e.H.Cycle(context.Background())

		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("killed sandbox shim despite SandboxCtlRoot EACCES: %v", e.Kills)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("sandbox-orphan-seen marker pruned despite SandboxCtlRoot EACCES: %v", err)
		}

		if err := os.Chmod(e.SbDir, 0o755); err != nil {
			t.Fatal(err)
		}
		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "ok")); got != 1 {
			t.Fatalf("ok cycles=%v want 1 after SandboxCtlRoot recovery", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("healthy sandbox shim killed after recovery: %v", e.Kills)
		}
	})
}

func TestCtrTasksLeftoverPIDUsesVerifiedKill(t *testing.T) {
	e := fixture(t)
	wid := "deadbeef" + strings.Repeat("3", 56)
	wDir := filepath.Join(e.CtrDir, wid)
	if err := os.MkdirAll(wDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "wedged-seen-"+wid),
		fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

	// PID 9805: runtime process (runc) with full stat (valid Identity) -> verified SIGKILL.
	e.MkProc(t, 9805, "S", "runc\x00--id\x00"+wid+"\x00", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9805", "stat"),
		"9805 (runc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0 0\n")
	e.Live[9805] = true

	// Test direct KillPIDVerified rejection when stat starttime changed (PID reuse).
	if err := e.H.KillPIDVerified(9805, syscall.SIGKILL, "runc", "99999"); err == nil {
		t.Fatal("expected KillPIDVerified to refuse kill when starttime mismatched")
	}

	var killed []int
	origKill := e.H.Cfg.Seams.Host.KillFn
	e.H.Cfg.Seams.Host.KillFn = func(pid int, sig syscall.Signal) error {
		if sig == syscall.SIGKILL {
			killed = append(killed, pid)
		}
		return origKill(pid, sig)
	}

	e.H.Cycle(context.Background())
	if len(killed) != 1 || killed[0] != 9805 {
		t.Fatalf("expected verified kill for pid 9805, got %v", killed)
	}
}
