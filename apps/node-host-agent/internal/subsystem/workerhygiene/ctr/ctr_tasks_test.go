package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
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

// installRealisticUmountStub replaces HostExec with a realistic umount handler:
// `umount -l <target>` succeeds (and drops the line from MountinfoFile) ONLY when
// <target> is currently mounted in MountinfoFile; otherwise it returns exit status 32
// ("not mounted") matching real util-linux umount.
func installRealisticUmountStub(t *testing.T, e *env) {
	t.Helper()
	runCmd := func(_ context.Context, argv []string) (string, error) {
		e.SDCmds = append(e.SDCmds, argv)
		if len(argv) >= 3 && argv[0] == "umount" && argv[1] == "-l" {
			argIdx := 2
			if len(argv) >= 4 && argv[2] == "--" {
				argIdx = 3
			}
			target := filepath.Clean(argv[argIdx])
			data, err := os.ReadFile(e.H.Cfg.MountinfoFile)
			if err != nil {
				return "", err
			}
			var kept []string
			found := false
			for _, ln := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
				if ln == "" {
					continue
				}
				fields := strings.Fields(ln)
				if len(fields) >= 5 && filepath.Clean(fields[4]) == target {
					found = true
					continue
				}
				kept = append(kept, ln)
			}
			if !found {
				return fmt.Sprintf("umount: %s: not mounted\n", target), errors.New("exit status 32")
			}
			body := ""
			if len(kept) > 0 {
				body = strings.Join(kept, "\n") + "\n"
			}
			if werr := os.WriteFile(e.H.Cfg.MountinfoFile, []byte(body), 0o644); werr != nil {
				return "", werr
			}
			return "", nil
		}
		joined := strings.Join(argv, " ")
		if reply, ok := e.SDReply.Lookup(joined); ok {
			return reply, nil
		}
		return "", syscall.ENOENT
	}
	e.H.Cfg.HostExec = hostexec.New(hostexec.Config{
		HostRoot:       "/",
		RunCmd:         runCmd,
		RunCmdCombined: runCmd,
	})
}

// TestCtrTasksUmountsRootfsBeforeRemove: a wedged task
// bundle whose rootfs is still a mount must be lazily unmounted in
// the HOST mount namespace BEFORE the dir removal — RemoveAll would
// hit EBUSY and leak the mountpoint into the mountinfo table. Conversely,
// an already-unmounted rootfs dir (absent from mountinfo) must skip
// LazyUmount so real umount's exit-32 does not wedge cleanup forever.
func TestCtrTasksUmountsRootfsBeforeRemove(t *testing.T) {
	e := fixture(t)
	dir := filepath.Join(e.CtrDir, "ef0ce17"+strings.Repeat("f", 57))
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "77777")
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(dir, "log.json"), "{}\n")
	// The still-mounted rootfs — contents on the leaked mount.
	wdepstest.WriteFile(t, filepath.Join(dir, "rootfs", "bin", "sh"), "#!/bin/sh\n")
	writeMountinfo(t, e, []string{
		"1 1 0:1 / / rw - ext4 /dev/vda1 rw\n",
		miLine(filepath.Join(dir, "rootfs")),
	})
	installRealisticUmountStub(t, e)

	e.H.Cycle(context.Background()) // marker only
	if e.SDRan("umount") {
		t.Fatal("umount ran before the wedged-dir confirmation window")
	}
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background()) // confirm + clean
	if !e.SDRan("umount -l -- " + filepath.Join(dir, "rootfs")) {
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
	// Already-unmounted dir3 WITH an empty rootfs dir on disk (absent from mountinfo):
	// calling umount -l here would return exit 32; hasMountOrSubmount must skip umount
	// so RemoveAll cleans dir3 cleanly instead of wedging forever.
	dir3 := filepath.Join(e.CtrDir, "deadbeef"+strings.Repeat("1", 56))
	wdepstest.WriteFile(t, filepath.Join(dir3, "init.pid"), "77779")
	wdepstest.WriteFile(t, filepath.Join(dir3, "config.json"), `{"annotations":{}}`)
	wdepstest.WriteFile(t, filepath.Join(dir3, "log.json"), "{}\n")
	if err := os.MkdirAll(filepath.Join(dir3, "rootfs"), 0o755); err != nil {
		t.Fatal(err)
	}

	e.H.Cycle(context.Background())
	e.Now = e.Now.Add(6 * time.Minute)
	e.H.Cycle(context.Background())
	for _, targetDir := range []string{dir2, dir3} {
		if _, err := os.Stat(targetDir); !os.IsNotExist(err) {
			t.Fatalf("already-unmounted wedged dir %s was not removed (exit-32 wedge?): %v", targetDir, err)
		}
		for _, c := range e.SDCmds {
			joined := strings.Join(c, " ")
			if strings.Contains(joined, "umount") && strings.Contains(joined, targetDir) {
				t.Fatalf("umount fired for unmounted dir %s: %s", targetDir, joined)
			}
		}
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
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("task dir removed despite init kill refusal on starttime mismatch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+id)); err != nil {
		t.Fatalf("confirmation marker missing after init kill refusal: %v", err)
	}
}

func TestCtrTasksInitKillRefusesWhenWantPIDZeroAndLiveProcInCgroup(t *testing.T) {
	e := fixture(t)
	id := "0fa11ce" + strings.Repeat("b", 57)
	dir := filepath.Join(e.CtrDir, id)
	// Missing init.pid initially, but aged wedged-seen marker exists (wantPID == 0).
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
	oldMarker := e.Now.Add(-10 * time.Minute)
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "wedged-seen-"+id),
		fmt.Sprintf("%d\n", oldMarker.Unix()))

	// Live process exists inside id's cgroup while wantPID == 0.
	e.MkProc(t, 9109, "S", "app", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9109", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/pod.slice/cri-containerd-"+id+".scope\n")

	e.H.Cycle(context.Background())

	if len(e.Kills) != 0 {
		t.Fatalf("killed process when wantPID==0: %+v", e.Kills)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("removed task dir while live proc existed in cgroup with wantPID==0: %v", err)
	}
	markerData, err := os.ReadFile(filepath.Join(e.StateDir, "wedged-seen-"+id))
	if err != nil {
		t.Fatalf("confirmation marker missing after wantPID==0 refusal: %v", err)
	}
	if strings.TrimSpace(string(markerData)) == fmt.Sprintf("%d", oldMarker.Unix()) {
		t.Fatalf("expected wedged-seen marker to be refreshed from %d, still %q", oldMarker.Unix(), string(markerData))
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

func TestR11CtrTasksUnreadableFilesPreserveLiveTasksAndMarkers(t *testing.T) {
	t.Run("sandbox_config_json_0000_no_kill_or_rm", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		id := "0a0d0b00" + strings.Repeat("c", 56)
		taskDir := filepath.Join(e.CtrDir, id)
		e.MkProc(t, 9101, "S", "pause", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9101", "cgroup"),
			"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod123.slice/pause.scope\n")
		e.Live[9101] = true
		wdepstest.WriteFile(t, filepath.Join(taskDir, "init.pid"), "9101\n")
		cfgPath := filepath.Join(taskDir, "config.json")
		wdepstest.WriteFile(t, cfgPath, `{"annotations":{"io.kubernetes.cri.container-type":"sandbox"}}`)
		// Pre-seed aged wedged marker (>5m) to test worst-case kill path.
		marker := filepath.Join(e.StateDir, "wedged-seen-"+id)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

		if err := os.Chmod(cfgPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o644) })

		e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9101} },
			PidsOK:       func() bool { return true },
		})
		if len(e.Kills) != 0 {
			t.Fatalf("falsely killed pause init on config.json EACCES: %+v", e.Kills)
		}
		if _, err := os.Stat(taskDir); err != nil {
			t.Fatalf("falsely removed sandbox task dir on config.json EACCES: %v", err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("marker wiped on config.json EACCES: %v", err)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})

	t.Run("container_init_pid_and_log_json_0000_no_kill_and_enoent_cleans", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		id := "deadc0de" + strings.Repeat("a", 56)
		taskDir := filepath.Join(e.CtrDir, id)
		e.MkStatProc(t, 9106, "containerd-shim", "S", "")
		seedHostRootShim(t, e, 9106)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9106", "cmdline"),
			"containerd-shim-runc-v2\x00-id\x00"+id+"\x00-namespace\x00k8s.io\x00-address\x00/run/k0s/containerd.sock\x00")
		e.MkProc(t, 9107, "S", "app", "")
		e.Live[9107] = true
		initPath := filepath.Join(taskDir, "init.pid")
		logPath := filepath.Join(taskDir, "log.json")
		wdepstest.WriteFile(t, initPath, "9107\n")
		wdepstest.WriteFile(t, filepath.Join(taskDir, "config.json"), `{"annotations":{}}`)
		wdepstest.WriteFile(t, logPath, "{}\n")
		marker := filepath.Join(e.StateDir, "wedged-seen-"+id)
		wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-10*time.Minute).Unix()))

		// Case A: init.pid 0o000 -> no kill, no rm, marker preserved, abort=1.
		if err := os.Chmod(initPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(initPath, 0o644) })

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9106, 9107} },
			PidsOK:       func() bool { return true },
		}
		chk := e.H.Check(wdeps.CheckCtrTasks)
		chk.Run(context.Background(), ce)
		if len(e.Kills) != 0 {
			t.Fatalf("falsely killed shim on init.pid EACCES: %+v", e.Kills)
		}
		if _, err := os.Stat(taskDir); err != nil {
			t.Fatalf("falsely removed task dir on init.pid EACCES: %v", err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("marker wiped on init.pid EACCES: %v", err)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}

		// Case B: restore init.pid, replace log.json with ELOOP symlink -> os.Stat fails non-ENOENT -> no kill, no rm, marker preserved, abort=2.
		if err := os.Chmod(initPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(logPath, logPath); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), ce)
		if len(e.Kills) != 0 {
			t.Fatalf("falsely killed on log.json ELOOP: %+v", e.Kills)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("marker wiped on log.json ELOOP: %v", err)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 2 {
			t.Fatalf("abort=%v want 2", got)
		}

		// Case C: intentional ENOENT on init.pid (>5m) cleans up cleanly!
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(initPath); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), ce)
		if len(e.Kills) != 1 || e.Kills[0].PID != 9106 {
			t.Fatalf("kills=%+v want shim 9106 killed on ENOENT init.pid >5m", e.Kills)
		}
		if _, err := os.Stat(taskDir); !os.IsNotExist(err) {
			t.Fatalf("wedged task dir not removed on ENOENT init.pid >5m: err=%v", err)
		}
	})
}

func TestR11CtrTasksDZShimFdAndSShimCmdlineEACCES(t *testing.T) {
	t.Run("dz_shim_fd_0000_preserves_pod_teardown_wedged", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		sid := strings.Repeat("d", 64)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9400", "stat"),
			"9400 (containerd-shim) D 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		seedHostRootShim(t, e, 9400)
		fdDir := filepath.Join(e.ProcDir, "9400", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(e.CtrDir, sid, "log.json (deleted)"), filepath.Join(fdDir, "3")); err != nil {
			t.Fatal(err)
		}
		old := e.Now.Add(-10 * time.Minute)
		if err := os.Chtimes(filepath.Join(e.ProcDir, "9400"), old, old); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckCtrTasks)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9400} },
			PidsOK:       func() bool { return true },
		}
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("setup: LatchPodTeardownWedged not armed")
		}

		if err := os.Chmod(fdDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })

		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("LatchPodTeardownWedged falsely exited when /proc/9400/fd returned EACCES")
		}

		// Recovery: shim exits (ENOENT) -> releases CtrTasks hold cleanly.
		_ = os.Chmod(fdDir, 0o755)
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "9400"))
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("LatchPodTeardownWedged did not exit after D-state shim exited")
		}
	})

	t.Run("s_shim_cmdline_0000_preserves_sandbox_ctl_dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		sid := strings.Repeat("c", 64)
		sbDir := filepath.Join(e.H.Cfg.SandboxCtlRoot, sid)
		if err := os.MkdirAll(sbDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old := e.Now.Add(-45 * time.Minute)
		if err := os.Chtimes(sbDir, old, old); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sid),
			strconv.FormatInt(e.Now.Add(-40*time.Minute).Unix(), 10)+"\n")

		// S-state shim holding this sandbox id, with /proc/9500/cmdline 0o000.
		e.MkStatProc(t, 9500, "containerd-shim", "S", "")
		cmdPath := filepath.Join(e.ProcDir, "9500", "cmdline")
		wdepstest.WriteFile(t, cmdPath,
			"containerd-shim-runc-v2\x00-id\x00"+sid+"\x00-namespace\x00k8s.io\x00-address\x00/run/k0s/containerd.sock\x00")
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9500} },
			PidsOK:       func() bool { return true },
		})
		if _, err := os.Stat(sbDir); err != nil {
			t.Fatalf("cri-sandbox-reaper falsely removed live SandboxCtlRoot/%s when shim cmdline returned EACCES: %v", sid, err)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestR15CtrTasksStatErrorsAndCleanup(t *testing.T) {
	t.Run("stat_0000_with_fifo_cmdline_aborts_without_blocking", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		pdir := filepath.Join(e.ProcDir, "9300")
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath,
			"9300 (containerd-shim) D 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk := e.H.Check(wdeps.CheckCtrTasks)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9300} },
				PidsOK:       func() bool { return true },
				StatsOnce: func() map[int]procfs.Stat {
					return map[int]procfs.Stat{
						9300: {Comm: "containerd-shim", HasComm: true, Fields: []string{"D", "1"}},
					}
				},
			})
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9300} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 2 {
			t.Fatalf("abort=%v want 2", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "ok")); got != 0 {
			t.Fatalf("ok=%v want 0", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kills=%+v", e.Kills)
		}
	})

	t.Run("stat_eisdir_and_enotdir_abort_without_opening_fifo", func(t *testing.T) {
		e := fixture(t)
		// PID 9301: /proc/9301/stat is a directory (EISDIR) + FIFO cmdline.
		pdir := filepath.Join(e.ProcDir, "9301")
		if err := os.MkdirAll(filepath.Join(pdir, "stat"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		// PID 9302: /proc/9302 is a regular file (ENOTDIR).
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9302"), "not-a-dir")

		chk := e.H.Check(wdeps.CheckCtrTasks)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9301} },
				PidsOK:       func() bool { return true },
			})
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9302} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 2 {
			t.Fatalf("abort=%v want 2", got)
		}
	})

	t.Run("stat_enoent_with_fifo_cmdline_skips_cleanly", func(t *testing.T) {
		e := fixture(t)
		pdir := filepath.Join(e.ProcDir, "9303")
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckCtrTasks)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9303} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 0 {
			t.Fatalf("abort=%v want 0", got)
		}
	})

	t.Run("wedged_task_cleanup_with_unrelated_pid_stat_0000_fifo_cmdline", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		taskID := strings.Repeat("a", 64)
		taskDir := filepath.Join(e.CtrDir, taskID)
		if err := os.MkdirAll(taskDir, 0o755); err != nil {
			t.Fatal(err)
		}

		pdir := filepath.Join(e.ProcDir, "9304")
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath,
			"9304 (unrelated) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk := e.H.Check(wdeps.CheckCtrTasks)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9304} },
			PidsOK:       func() bool { return true },
		}
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), ce) // stamps wedged-seen-<id>
			e.Now = e.Now.Add(10 * time.Minute)
			chk.Run(context.Background(), ce) // >=5m confirmed -> cleans taskDir without blocking
		})
		if _, err := os.Stat(taskDir); !os.IsNotExist(err) {
			t.Fatalf("wedged task dir was not cleaned: err=%v", err)
		}
	})
}

func TestR31SpoofedShimInKubepodsOrNonRootRejected(t *testing.T) {
	cases := []struct {
		name   string
		state  string
		cgroup string
		status string
		noCg   bool
		noSt   bool
	}{
		{
			name:   "runnable_in_kubepods",
			state:  "S",
			cgroup: "0::/kubepods.slice/kubepods-burstable.slice/pod123.slice/app.scope\n",
			status: "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n",
		},
		{
			name:   "dz_in_kubepods",
			state:  "D",
			cgroup: "0::/kubepods.slice/kubepods-besteffort.slice/pod456.slice/app.scope\n",
			status: "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n",
		},
		{
			name:   "z_in_kubepods",
			state:  "Z",
			cgroup: "0::/kubepods.slice/pod789.slice/app.scope\n",
			status: "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n",
		},
		{
			name:   "non_root_uid",
			state:  "S",
			cgroup: "0::/system.slice/containerd.service\n",
			status: "Name:\tcontainerd-shim\nUid:\t1000\t1000\t1000\t1000\n",
		},
		{
			name:   "non_root_euid",
			state:  "S",
			cgroup: "0::/system.slice/containerd.service\n",
			status: "Name:\tcontainerd-shim\nUid:\t0\t1000\t0\t1000\n",
		},
		{
			name:   "empty_cgroup",
			state:  "S",
			cgroup: "\n",
			status: "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n",
		},
		{
			name:   "missing_cgroup",
			state:  "S",
			noCg:   true,
			status: "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n",
		},
		{
			name:   "missing_status",
			state:  "S",
			cgroup: "0::/system.slice/containerd.service\n",
			noSt:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			sid := strings.Repeat("a", 64)
			const pid = 9800
			e.MkStatProc(t, pid, "containerd-shim", tc.state, "")
			if tc.state == "D" || tc.state == "Z" {
				fdDir := filepath.Join(e.ProcDir, "9800", "fd")
				if err := os.MkdirAll(fdDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(e.CtrDir, sid, "log.json")+" (deleted)",
					filepath.Join(fdDir, "3")); err != nil {
					t.Fatal(err)
				}
			} else {
				wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9800", "cmdline"),
					"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
						"\x00-address\x00/run/k0s/containerd.sock\x00")
			}
			if !tc.noCg {
				wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9800", "cgroup"), tc.cgroup)
			}
			if !tc.noSt {
				wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9800", "status"), tc.status)
			}
			old := e.Now.Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(e.ProcDir, "9800"), old, old); err != nil {
				t.Fatal(err)
			}

			// Also seed a confirmed orphan sandbox matching sid: a spoofed shim
			// must NOT populate shimIDs[sid] to block sandbox reaping.
			sbDir := filepath.Join(e.SbDir, sid)
			if err := os.MkdirAll(sbDir, 0o755); err != nil {
				t.Fatal(err)
			}
			oldSB := e.Now.Add(-45 * time.Minute)
			if err := os.Chtimes(sbDir, oldSB, oldSB); err != nil {
				t.Fatal(err)
			}
			wdepstest.WriteFile(t, filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sid),
				"1\n")

			e.H.Cycle(context.Background())

			if len(e.Kills) != 0 {
				t.Fatalf("spoofed shim SIGKILLed: %+v", e.Kills)
			}
			if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
				t.Fatal("spoofed shim triggered LatchPodTeardownWedged")
			}
			if _, err := os.Stat(sbDir); !os.IsNotExist(err) {
				t.Fatalf("spoofed shim pinned shimIDs and blocked sandbox reaper: err=%v", err)
			}
		})
	}
}

func TestR31UnreadableCgroupOrStatusMarksInconclusive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	for _, target := range []string{"cgroup", "status"} {
		t.Run("unreadable_"+target, func(t *testing.T) {
			e := fixture(t)
			sid := strings.Repeat("b", 64)
			e.MkStatProc(t, 9801, "containerd-shim", "S", "")
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9801", "cmdline"),
				"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+sid+
					"\x00-address\x00/run/k0s/containerd.sock\x00")
			seedHostRootShim(t, e, 9801)
			old := e.Now.Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(e.ProcDir, "9801"), old, old); err != nil {
				t.Fatal(err)
			}

			// Pre-arm latch and orphan sandbox to verify inconclusive scan
			// preserves both and aborts.
			e.H.State.EnterFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckCtrTasks, "prior")
			sbDir := filepath.Join(e.SbDir, sid)
			if err := os.MkdirAll(sbDir, 0o755); err != nil {
				t.Fatal(err)
			}
			oldSB := e.Now.Add(-45 * time.Minute)
			if err := os.Chtimes(sbDir, oldSB, oldSB); err != nil {
				t.Fatal(err)
			}
			wdepstest.WriteFile(t, filepath.Join(e.StateDir, "sandbox-orphan-seen-"+sid), "1\n")

			targetPath := filepath.Join(e.ProcDir, "9801", target)
			if err := os.Chmod(targetPath, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(targetPath, 0o644) })

			e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9801} },
				PidsOK:       func() bool { return true },
			})

			if len(e.Kills) != 0 {
				t.Fatalf("killed shim despite unreadable %s: %+v", target, e.Kills)
			}
			if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
				t.Fatalf("latch released on unreadable %s", target)
			}
			if _, err := os.Stat(sbDir); err != nil {
				t.Fatalf("sandbox dir reaped on inconclusive %s: %v", target, err)
			}
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "abort")); got != 1 {
				t.Fatalf("abort=%v want 1", got)
			}
		})
	}
}

func TestCtrTasksH9MountSafetyAndM20SandboxGuards(t *testing.T) {
	t.Run("nil_hostexec_and_mountinfo_rootfs_abort_removeall", func(t *testing.T) {
		// Case 1: HostExec == nil with rootfs present aborts RemoveAll.
		e := fixture(t)
		e.H.Cfg.HostExec = nil
		id := strings.Repeat("e", 64)
		dir := filepath.Join(e.CtrDir, id)
		wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "77779")
		wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
		wdepstest.WriteFile(t, filepath.Join(dir, "rootfs", "bin", "sh"), "#!/bin/sh\n")
		e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		e.Now = e.Now.Add(6 * time.Minute)
		e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("dir removed when HostExec == nil: %v", err)
		}
		if v := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCtrTasks, "rm_dir")); v != 0 {
			t.Fatalf("rm_dir = %v, want 0", v)
		}

		// Case 2: umount -l returns 0, but rootfs is still listed in mountinfo (private propagation) -> abort RemoveAll.
		e2 := fixture(t)
		e2.SDReply.Set("umount", "")
		dir2 := filepath.Join(e2.CtrDir, id)
		wdepstest.WriteFile(t, filepath.Join(dir2, "init.pid"), "77780")
		wdepstest.WriteFile(t, filepath.Join(dir2, "config.json"), `{"annotations":{}}`)
		wdepstest.WriteFile(t, filepath.Join(dir2, "rootfs", "bin", "sh"), "#!/bin/sh\n")
		wdepstest.WriteFile(t, e2.H.Cfg.MountinfoFile,
			"260 1 0:60 / "+filepath.Join(dir2, "rootfs")+" rw - overlay overlay rw\n")
		e2.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		e2.Now = e2.Now.Add(6 * time.Minute)
		e2.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(dir2); err != nil {
			t.Fatalf("dir2 removed while rootfs still in mountinfo: %v", err)
		}
		if _, err := os.Stat(filepath.Join(e2.StateDir, "wedged-seen-"+id)); err != nil {
			t.Fatalf("wedged-seen marker cleared while rootfs still mounted: %v", err)
		}
	})

	t.Run("cri_sandbox_reaper_requires_hex_id_and_no_submounts", func(t *testing.T) {
		e := fixture(t)
		nonHex := filepath.Join(e.SbDir, "not-a-sandbox-id")
		hexID := strings.Repeat("d", 64)
		mountedSB := filepath.Join(e.SbDir, hexID)
		for _, d := range []string{nonHex, mountedSB} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			old := e.Now.Add(-45 * time.Minute)
			if err := os.Chtimes(d, old, old); err != nil {
				t.Fatal(err)
			}
		}
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"261 1 0:61 / "+filepath.Join(mountedSB, "shm")+" rw - tmpfs shm rw\n")

		chk := e.H.Check(wdeps.CheckCtrTasks)
		ce := &wdeps.CycleEnv{WorkerActive: true}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(35 * time.Minute)
		chk.Run(context.Background(), ce)

		if _, err := os.Stat(nonHex); err != nil {
			t.Fatalf("non-hex dir %s was removed by cri-sandbox-reaper: %v", nonHex, err)
		}
		if _, err := os.Stat(mountedSB); err != nil {
			t.Fatalf("sandbox dir %s with active submount was removed: %v", mountedSB, err)
		}
	})
}

func TestCtrTasksOrphanShimKillFailureSkipsActionAndMetric(t *testing.T) {
	e := fixture(t)
	id := "0a0d0b00" + strings.Repeat("e", 56)
	e.MkProc(t, 9806, "S",
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
			"\x00-address\x00/run/k0s/containerd.sock\x00", "")
	seedHostRootShim(t, e, 9806)
	old := e.Now.Add(-10 * time.Minute)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9806"), old, old); err != nil {
		t.Fatal(err)
	}
	e.Live[9806] = true
	e.H.Cfg.Seams.Host.KillFn = func(int, syscall.Signal) error {
		return errors.New("EPERM")
	}

	e.H.Check(wdeps.CheckCtrTasks).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{9806} },
		PidsOK:       func() bool { return true },
	})

	logs := e.LogLines(t)
	if strings.Contains(logs, "ACTION: kill orphan shim") {
		t.Fatalf("ACTION logged despite KillFn failure:\n%s", logs)
	}
	if !strings.Contains(logs, "suspect: kill orphan shim pid=9806 failed") {
		t.Fatalf("missing suspect kill failure log:\n%s", logs)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCtrTasks, "shim_kill")); got != 0 {
		t.Fatalf("shim_kill metric = %v, want 0", got)
	}
}

func TestCtrTasksConfigENOENTAndInitKillFailureFailClosed(t *testing.T) {
	t.Run("live_init_missing_log_json_and_config_json_ENOENT_fails_closed", func(t *testing.T) {
		e := fixture(t)
		id := "cafe0001" + strings.Repeat("a", 56)
		dir := filepath.Join(e.CtrDir, id)
		wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9910\n")
		// Live init process, missing log.json AND missing config.json (ENOENT).
		e.MkProc(t, 9910, "S", "", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9910", "cgroup"),
			"0::/kubepods.slice/pod.slice/cri-containerd-"+id+".scope\n")

		e.H.Cycle(context.Background())
		e.Now = e.Now.Add(10 * time.Minute)
		e.H.Cycle(context.Background())

		if len(e.Kills) != 0 {
			t.Fatalf("killed live init despite config.json ENOENT: %+v", e.Kills)
		}
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("removed task dir despite config.json ENOENT: %v", err)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+id)); !os.IsNotExist(err) {
			t.Fatalf("stamped wedged-seen marker on config.json ENOENT")
		}
	})

	t.Run("init_kill_failure_aborts_removeall_and_preserves_marker", func(t *testing.T) {
		e := fixture(t)
		id := "cafe0002" + strings.Repeat("b", 56)
		dir := filepath.Join(e.CtrDir, id)
		wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9911\n")
		wdepstest.WriteFile(t, filepath.Join(dir, "config.json"), `{"annotations":{}}`)
		e.MkProc(t, 9911, "S", "", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9911", "cgroup"),
			"0::/kubepods.slice/pod.slice/cri-containerd-"+id+".scope\n")

		origKill := e.H.Cfg.Seams.Host.KillFn
		e.H.Cfg.Seams.Host.KillFn = func(pid int, sig syscall.Signal) error {
			if pid == 9911 && sig == syscall.SIGKILL {
				return syscall.EPERM
			}
			return origKill(pid, sig)
		}

		e.H.Cycle(context.Background())
		e.Now = e.Now.Add(10 * time.Minute)
		e.H.Cycle(context.Background())

		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("removed task dir despite init SIGKILL EPERM failure: %v", err)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "wedged-seen-"+id)); err != nil {
			t.Fatalf("dropped wedged-seen marker after init SIGKILL failure: %v", err)
		}
		if !strings.Contains(e.LogLines(t), "skip rm") {
			t.Fatalf("expected skip rm log on init kill failure:\n%s", e.LogLines(t))
		}
	})
}
