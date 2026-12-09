// tasks_test.go — the shared /proc + containerd task helpers: the
// probe-series loop, liveness/age/cmdline/stat reads over the fake
// ProcDir, the raw state-dir probe, and the task-map build with its
// completeness + suspect-log contract.
package wdeps_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// TestProbeHTTPSeries — retry loop: first success returns nil,
// failures retry up to attempts, an exhausted series returns the
// last error, and a cancelled ctx aborts between attempts.
func TestProbeHTTPSeries(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	url := "http://127.0.0.1:10248/healthz"

	// First-attempt success: exactly one probe.
	calls := 0
	e.D.Cfg.Seams.Probe.ProbeHTTP = func(context.Context, string, time.Duration) error {
		calls++
		return nil
	}
	if err := e.D.ProbeHTTPSeries(ctx, url, 3, 10*time.Millisecond, 0); err != nil || calls != 1 {
		t.Fatalf("err=%v calls=%d want nil/1", err, calls)
	}

	// Second-attempt success.
	calls = 0
	e.D.Cfg.Seams.Probe.ProbeHTTP = func(context.Context, string, time.Duration) error {
		calls++
		if calls == 1 {
			return errors.New("blip")
		}
		return nil
	}
	if err := e.D.ProbeHTTPSeries(ctx, url, 3, 10*time.Millisecond, 0); err != nil || calls != 2 {
		t.Fatalf("err=%v calls=%d want nil/2", err, calls)
	}

	// Exhausted attempts: the last error is the verdict.
	calls = 0
	last := errors.New("still down")
	e.D.Cfg.Seams.Probe.ProbeHTTP = func(context.Context, string, time.Duration) error {
		calls++
		return last
	}
	if err := e.D.ProbeHTTPSeries(ctx, url, 3, 10*time.Millisecond, 0); !errors.Is(err, last) || calls != 3 {
		t.Fatalf("err=%v calls=%d want %v/3", err, calls, last)
	}

	// ctx cancelled between attempts: the gap wait observes it.
	cctx, cancel := context.WithCancel(ctx)
	e.D.Cfg.Seams.Probe.ProbeHTTP = func(context.Context, string, time.Duration) error {
		cancel()
		return errors.New("down")
	}
	if err := e.D.ProbeHTTPSeries(cctx, url, 3, 10*time.Millisecond, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v want context.Canceled", err)
	}
}

// TestPidLive — liveness rides the KillFn seam: registered pids are
// alive, zombies and unknown pids are not, and a pid whose stat is
// unreadable counts live (fail toward not-killing).
func TestPidLive(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 1001, "S", "", "")
	if !e.D.PidLive(1001) {
		t.Fatal("live pid reported dead")
	}
	e.MkProc(t, 1002, "Z", "", "")
	if e.D.PidLive(1002) {
		t.Fatal("zombie reported live")
	}
	if e.D.PidLive(9999) {
		t.Fatal("unknown pid reported live")
	}
	if e.D.PidLive(0) || e.D.PidLive(-1) {
		t.Fatal("non-pid reported live")
	}
	// kill -0 ok but no stat file → live on uncertainty.
	e.Live[1003] = true
	if !e.D.PidLive(1003) {
		t.Fatal("stat-less pid must read live")
	}
}

// TestProcAge — the pid dir mtime against the Clock seam.
func TestProcAge(t *testing.T) {
	e := fixture(t)
	pid := 1005
	e.MkProc(t, pid, "S", "", "")
	born := time.Unix(1_800_000_000, 0)
	pidDir := filepath.Join(e.ProcDir, strconv.Itoa(pid))
	if err := os.Chtimes(pidDir, born, born); err != nil {
		t.Fatal(err)
	}
	e.Now = born.Add(5 * time.Minute)
	got := e.D.ProcAge(pid)
	if got < 5*time.Minute-time.Second || got > 5*time.Minute+time.Second {
		t.Fatalf("age=%v want ~5m", got)
	}
	if e.D.ProcAge(9999) != 0 {
		t.Fatal("missing pid must age 0")
	}
}

// TestPidsWithCmdline — the pkill -f replacement over the caller's
// pid snapshot; the joined-argv match must span NUL-separated args.
func TestPidsWithCmdline(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 2001, "S", "nginx: worker process\x00", "")
	e.MkProc(t, 2002, "S", "kube-apiserver\x00--flag\x00", "")
	got := e.D.PidsWithCmdline("nginx", []int{2001, 2002, 3000})
	if len(got) != 1 || got[0] != 2001 {
		t.Fatalf("pids=%v want [2001]", got)
	}
	// The join is with spaces, so a multi-arg needle matches.
	if got := e.D.PidsWithCmdline("apiserver --flag", []int{2002}); len(got) != 1 {
		t.Fatalf("joined match failed: %v", got)
	}
	if got := e.D.PidsWithCmdline("nothing", []int{2001, 2002}); len(got) != 0 {
		t.Fatalf("unexpected matches: %v", got)
	}
}

// TestProcStatStatePPID — state+ppid parsed after the LAST ')'
// (comm with spaces/parens), with the failure shapes.
func TestProcStatStatePPID(t *testing.T) {
	e := fixture(t)
	// The fixture's MkProc shape (ppid field 0) and a direct write
	// with a real parent both parse after the fields' contract.
	e.MkProc(t, 2100, "S", "", "")
	if state, ppid, ok := e.D.ProcStatStatePPID(2100); !ok || state != "S" || ppid != 0 {
		t.Fatalf("state=%q ppid=%d ok=%v", state, ppid, ok)
	}
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2104", "stat"),
		"2104 (fakeproc) S 1 0 0\n")
	if state, ppid, ok := e.D.ProcStatStatePPID(2104); !ok || state != "S" || ppid != 1 {
		t.Fatalf("state=%q ppid=%d ok=%v", state, ppid, ok)
	}
	// comm holding parens and spaces — fields come after the last ')'.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2101", "stat"),
		"2101 (a (b) c) R 7 0 0\n")
	if state, ppid, ok := e.D.ProcStatStatePPID(2101); !ok || state != "R" || ppid != 7 {
		t.Fatalf("parens comm: state=%q ppid=%d ok=%v", state, ppid, ok)
	}
	if _, _, ok := e.D.ProcStatStatePPID(9999); ok {
		t.Fatal("missing pid must not parse")
	}
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2102", "stat"), "2102 (x) Z -5 0 0\n")
	if _, _, ok := e.D.ProcStatStatePPID(2102); ok {
		t.Fatal("negative ppid must not parse")
	}
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2105", "stat"), "2105 (x) S xx 0 0\n")
	if _, _, ok := e.D.ProcStatStatePPID(2105); ok {
		t.Fatal("non-numeric ppid must not parse")
	}
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2103", "stat"), "2103 (x)")
	if _, _, ok := e.D.ProcStatStatePPID(2103); ok {
		t.Fatal("field-less stat must not parse")
	}
}

// TestStateFileExists — RAW filename probes in the state dir (not
// state-* latches).
func TestStateFileExists(t *testing.T) {
	e := fixture(t)
	if e.D.StateFileExists("wedged-seen-x") {
		t.Fatal("absent marker reported present")
	}
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "wedged-seen-x"), "1\n")
	if !e.D.StateFileExists("wedged-seen-x") {
		t.Fatal("present marker reported absent")
	}
}

// TestBuildTaskMap — task dirs group by pod UID from both roots;
// unreadable runtime roots mark the map incomplete (fail closed for
// force-delete) while an absent sandbox root stays complete.
func TestBuildTaskMap(t *testing.T) {
	e := fixture(t)
	e.Live[300] = true
	e.Live[303] = true
	e.MkTask(t, wdepstest.UIDA, "app", 300)     // live init pid
	e.MkTask(t, wdepstest.UIDB, "sidecar", 301) // dead init pid
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "bogus"), "not a dir")
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "task-nocfg", "init.pid"), "302\n")
	// A sandbox-controller shim task in the second root.
	sbDir := filepath.Join(e.SbDir, "sb-"+wdepstest.UIDC[:8])
	wdepstest.WriteFile(t, filepath.Join(sbDir, "config.json"),
		fmt.Sprintf(`{"annotations":{"io.kubernetes.pod.uid":"%s","io.kubernetes.container.name":"POD"}}`,
			wdepstest.UIDC))
	wdepstest.WriteFile(t, filepath.Join(sbDir, "init.pid"), "303\n")
	// Annotation variations: uid without a container name → Name "",
	// a config without the uid annotation is not task evidence, and
	// a config without init.pid carries no pid.
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "task-nocname", "config.json"),
		fmt.Sprintf(`{"annotations":{"io.kubernetes.pod.uid":"%s"}}`, wdepstest.UIDD))
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "task-nouid", "config.json"), `{"no":"annotations"}`)
	wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "task-nopid", "config.json"),
		fmt.Sprintf(`{"annotations":{"io.kubernetes.pod.uid":"%s","io.kubernetes.container.name":"x"}}`,
			wdepstest.UIDE))

	m, complete := e.D.BuildTaskMap()
	if !complete {
		t.Fatal("map incomplete on healthy roots")
	}
	if got := len(m[wdepstest.UIDA]); got != 1 {
		t.Fatalf("uidA tasks=%d", got)
	}
	a := m[wdepstest.UIDA][0]
	if a.Name != "app" || a.PID != 300 || !a.Live {
		t.Fatalf("uidA task=%+v", a)
	}
	if b := m[wdepstest.UIDB][0]; b.Live || b.PID != 301 {
		t.Fatalf("uidB task=%+v", b)
	}
	if c := m[wdepstest.UIDC][0]; c.Name != "POD" || !c.Live || c.PID != 303 {
		t.Fatalf("uidC task=%+v", c)
	}
	if d := m[wdepstest.UIDD][0]; d.Name != "" || d.PID != 0 || d.Live {
		t.Fatalf("uidD task=%+v want nameless pid-less dead", d)
	}
	if p := m[wdepstest.UIDE][0]; p.Name != "x" || p.PID != 0 || p.Live {
		t.Fatalf("uidE task=%+v want no init.pid", p)
	}
	if _, seen := m["no-annotations-task"]; seen {
		t.Fatal("uid-less config must not group")
	}
	if n := e.D.TaskMapBuilds; n != 1 {
		t.Fatalf("TaskMapBuilds=%d want 1", n)
	}
	e.D.BuildTaskMap()
	if e.D.TaskMapBuilds != 2 {
		t.Fatalf("TaskMapBuilds after 2 calls=%d want 2", e.D.TaskMapBuilds)
	}

	// Runtime root unreadable → incomplete, and the map claims
	// nothing. An ENOENT runtime root is suspect for force-delete
	// (the root must exist on a live worker) but stays quiet — only
	// real IO/permission errors log.
	e2 := fixture(t)
	if err := os.RemoveAll(e2.CtrDir); err != nil {
		t.Fatal(err)
	}
	if _, complete := e2.D.BuildTaskMap(); complete {
		t.Fatal("missing runtime root must be incomplete")
	}
	if strings.Contains(e2.LogLines(t), "unreadable") {
		t.Fatalf("ENOENT must not log:\n%s", e2.LogLines(t))
	}

	// A permission/IO-class error (the root replaced by a plain
	// file → ENOTDIR) marks the map incomplete AND appends the
	// suspect line.
	e3 := fixture(t)
	if err := os.RemoveAll(e3.CtrDir); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, e3.CtrDir, "a file, not a dir")
	if _, complete := e3.D.BuildTaskMap(); complete {
		t.Fatal("unreadable runtime root must be incomplete")
	}
	if !strings.Contains(e3.LogLines(t), "unreadable") {
		t.Fatalf("missing suspect line:\n%s", e3.LogLines(t))
	}

	// Absent sandbox root is normal (no shim dir layout) — complete.
	e4 := fixture(t)
	if err := os.RemoveAll(e4.SbDir); err != nil {
		t.Fatal(err)
	}
	if _, complete := e4.D.BuildTaskMap(); !complete {
		t.Fatal("absent sandbox root must stay complete")
	}
}

// TestCountLive — the force-delete precondition counts live tasks.
func TestCountLive(t *testing.T) {
	cases := []struct {
		tasks []wdeps.CtrTask
		want  int
	}{
		{nil, 0},
		{[]wdeps.CtrTask{{Live: true}, {Live: false}, {Live: true}}, 2},
		{[]wdeps.CtrTask{{Live: false}}, 0},
	}
	for i, tc := range cases {
		if got := wdeps.CountLive(tc.tasks); got != tc.want {
			t.Fatalf("case %d: got %d want %d", i, got, tc.want)
		}
	}
}

func TestParseMountinfoFiveFieldsAndSuperOptsDash(t *testing.T) {
	// 5 pre-separator fields (no mount-opts field) must not panic on f[6:],
	// and " - " inside superopts must not shift the separator split.
	raw := []byte(strings.Join([]string{
		"10 1 0:50 / /mnt/five-fields - overlay overlay rw,upperdir=/var/lib/snaps/1/fs",
		"11 1 0:51 / /mnt/no-sep",
		"12 1 0:52 / /mnt/dash-opts rw shared:42 - cifs //srv/share rw,label=a - b",
	}, "\n"))
	entries, lines := wdeps.ParseMountinfo(raw)
	if lines != 3 || len(entries) != 3 {
		t.Fatalf("ParseMountinfo=(%d entries, %d lines) want (3, 3)", len(entries), lines)
	}
	if !entries[0].HasMount || entries[0].Mountpoint != "/mnt/five-fields" ||
		!entries[0].HasSep || entries[0].FSType != "overlay" || entries[0].Source != "overlay" {
		t.Fatalf("entry[0]=%+v", entries[0])
	}
	if !entries[1].HasMount || entries[1].Mountpoint != "/mnt/no-sep" || entries[1].HasSep {
		t.Fatalf("entry[1]=%+v", entries[1])
	}
	if !entries[2].HasSep || entries[2].FSType != "cifs" || entries[2].Source != "//srv/share" ||
		len(entries[2].SharedGroups) != 1 || entries[2].SharedGroups[0] != "42" {
		t.Fatalf("entry[2]=%+v", entries[2])
	}
}

func TestMountinfoEntriesCaching(t *testing.T) {
	e := fixture(t)
	miPath := filepath.Join(t.TempDir(), "mountinfo")
	wdepstest.WriteFile(t, miPath, "10 1 0:50 / /mnt/a rw - tmpfs tmpfs rw\n")
	e.D.Cfg.MountinfoFile = miPath

	// Without MountinfoOnce, each call reads MountinfoFile fresh.
	ents1, _, err := e.D.MountinfoEntries(&wdeps.CycleEnv{})
	if err != nil || len(ents1) != 1 || ents1[0].Mountpoint != "/mnt/a" {
		t.Fatalf("first uncached MountinfoEntries=%+v err=%v", ents1, err)
	}
	wdepstest.WriteFile(t, miPath, "10 1 0:50 / /mnt/b rw - tmpfs tmpfs rw\n")
	ents2, _, err := e.D.MountinfoEntries(&wdeps.CycleEnv{})
	if err != nil || len(ents2) != 1 || ents2[0].Mountpoint != "/mnt/b" {
		t.Fatalf("second uncached MountinfoEntries=%+v err=%v", ents2, err)
	}

	// With MountinfoOnce, ParseMountinfo runs once per CycleEnv.
	reads := 0
	env := &wdeps.CycleEnv{
		MountinfoOnce: func() ([]byte, error) {
			reads++
			return []byte("10 1 0:50 / /mnt/once rw - tmpfs tmpfs rw\n"), nil
		},
	}
	if got, _, err := e.D.MountinfoEntries(env); err != nil || len(got) != 1 || got[0].Mountpoint != "/mnt/once" {
		t.Fatalf("once[1]=%+v err=%v", got, err)
	}
	if got, _, err := e.D.MountinfoEntries(env); err != nil || len(got) != 1 || got[0].Mountpoint != "/mnt/once" {
		t.Fatalf("once[2]=%+v err=%v", got, err)
	}
	if reads != 1 {
		t.Fatalf("MountinfoOnce called %d times, want 1", reads)
	}
}

func TestCycleLeasesMemoization(t *testing.T) {
	e := fixture(t)
	e.D.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		return "ID CREATED\nk8s.io-lease-1 2026-01-02 15:04:05 +0000 UTC\n", nil
	}

	// Without LeasesOnce, falls back to Ctr.Leases directly.
	got, err := e.D.CycleLeases(context.Background(), &wdeps.CycleEnv{})
	if err != nil || len(got) != 1 || got[0].ID != "k8s.io-lease-1" {
		t.Fatalf("uncached CycleLeases=%+v err=%v", got, err)
	}

	calls := 0
	env := &wdeps.CycleEnv{
		LeasesOnce: func(context.Context) ([]wdeps.CtrLease, error) {
			calls++
			return []wdeps.CtrLease{{ID: "memo-lease"}}, nil
		},
	}
	if l1, err := e.D.CycleLeases(context.Background(), env); err != nil || len(l1) != 1 || l1[0].ID != "memo-lease" {
		t.Fatalf("first memo CycleLeases=%+v err=%v", l1, err)
	}
	if l2, err := e.D.CycleLeases(context.Background(), env); err != nil || len(l2) != 1 || l2[0].ID != "memo-lease" {
		t.Fatalf("second memo CycleLeases=%+v err=%v", l2, err)
	}
	if calls != 1 {
		t.Fatalf("LeasesOnce called %d times, want 1", calls)
	}
}

// TestBuildTaskMapNilStateUnreadableRoot — regression test for B9:
// an unreadable task root (non-ENOENT error) must mark the task map
// incomplete without panicking when d.State is nil.
func TestBuildTaskMapNilStateUnreadableRoot(t *testing.T) {
	rootFile := filepath.Join(t.TempDir(), "not-a-dir")
	wdepstest.WriteFile(t, rootFile, "plain file")
	d := &wdeps.Deps{
		Cfg: wdeps.Config{
			CtrTaskRoot:    rootFile,
			SandboxCtlRoot: filepath.Join(t.TempDir(), "absent"),
		},
		State: nil,
	}
	m, complete := d.BuildTaskMap()
	if complete {
		t.Fatal("BuildTaskMap returned complete=true on unreadable task root")
	}
	if len(m) != 0 {
		t.Fatalf("expected empty map, got %+v", m)
	}
}

func TestR10BuildTaskMapInitPidUnreadableMarksIncomplete(t *testing.T) {
	t.Run("EACCES_0000_marks_incomplete", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.MkTask(t, wdepstest.UIDA, "app", 400)
		initPid := filepath.Join(e.CtrDir, "task-app-"+wdepstest.UIDA[:8], "init.pid")
		if err := os.Chmod(initPid, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(initPid, 0o644) })

		tasks, complete := e.D.BuildTaskMap()
		if complete {
			t.Fatalf("BuildTaskMap returned complete=true (CountLive=%d) when init.pid had EACCES",
				wdeps.CountLive(tasks[wdepstest.UIDA]))
		}
		if !strings.Contains(e.LogLines(t), "init.pid unreadable") {
			t.Fatalf("missing suspect log:\n%s", e.LogLines(t))
		}

		// Recovery: chmod 0644 -> complete=true and live task detected.
		if err := os.Chmod(initPid, 0o644); err != nil {
			t.Fatal(err)
		}
		e.Live[400] = true
		tasks, complete = e.D.BuildTaskMap()
		if !complete || wdeps.CountLive(tasks[wdepstest.UIDA]) != 1 {
			t.Fatalf("recovered complete=%v live=%d want true/1",
				complete, wdeps.CountLive(tasks[wdepstest.UIDA]))
		}
	})

	t.Run("EISDIR_marks_incomplete", func(t *testing.T) {
		e := fixture(t)
		taskDir := filepath.Join(e.CtrDir, "task-init-dir")
		wdepstest.WriteFile(t, filepath.Join(taskDir, "config.json"),
			`{"annotations":{"io.kubernetes.pod.uid":"`+wdepstest.UIDB+`"}}`)
		if err := os.MkdirAll(filepath.Join(taskDir, "init.pid"), 0o755); err != nil {
			t.Fatal(err)
		}

		_, complete := e.D.BuildTaskMap()
		if complete {
			t.Fatal("BuildTaskMap returned complete=true when init.pid was a directory (EISDIR)")
		}
	})

	t.Run("ENOENT_remains_complete", func(t *testing.T) {
		e := fixture(t)
		taskDir := filepath.Join(e.CtrDir, "task-exited")
		wdepstest.WriteFile(t, filepath.Join(taskDir, "config.json"),
			`{"annotations":{"io.kubernetes.pod.uid":"`+wdepstest.UIDC+`"}}`)

		tasks, complete := e.D.BuildTaskMap()
		if !complete {
			t.Fatal("BuildTaskMap returned complete=false on benign ENOENT init.pid")
		}
		if wdeps.CountLive(tasks[wdepstest.UIDC]) != 0 {
			t.Fatalf("CountLive=%d want 0", wdeps.CountLive(tasks[wdepstest.UIDC]))
		}
	})
}

func TestR15PidsWithCmdlineStatGuards(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)

	mkFIFO := func(pid int) string {
		p := filepath.Join(e.ProcDir, string(rune('0'+pid/1000))+
			string(rune('0'+(pid/100)%10))+
			string(rune('0'+(pid/10)%10))+
			string(rune('0'+pid%10)), "cmdline")
		if err := unix.Mkfifo(p, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if fp, err := os.OpenFile(p, os.O_RDWR, 0); err == nil {
				_ = fp.Close()
			}
		})
		return p
	}

	// 2010: stat 0o000 (EACCES) + FIFO cmdline
	e.MkProc(t, 2010, "S", "", "")
	_ = os.Remove(filepath.Join(e.ProcDir, "2010", "cmdline"))
	mkFIFO(2010)
	stat2010 := filepath.Join(e.ProcDir, "2010", "stat")
	if err := os.Chmod(stat2010, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stat2010, 0o644) })

	// 2011: stat EISDIR + FIFO cmdline
	if err := os.MkdirAll(filepath.Join(e.ProcDir, "2011", "stat"), 0o755); err != nil {
		t.Fatal(err)
	}
	mkFIFO(2011)

	// 2012: /proc/2012 is a regular file (ENOTDIR)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2012"), "not-a-dir")

	// 2013: stat ENOENT + FIFO cmdline
	if err := os.MkdirAll(filepath.Join(e.ProcDir, "2013"), 0o755); err != nil {
		t.Fatal(err)
	}
	mkFIFO(2013)

	// 2014..2017: D/Z/X/x states + FIFO cmdline
	for idx, state := range []string{"D", "Z", "X", "x"} {
		pid := 2014 + idx
		e.MkProc(t, pid, state, "", "")
		_ = os.Remove(filepath.Join(e.ProcDir, string(rune('0'+pid/1000))+
			string(rune('0'+(pid/100)%10))+
			string(rune('0'+(pid/10)%10))+
			string(rune('0'+pid%10)), "cmdline"))
		mkFIFO(pid)
	}

	// 2018: readable S-state matching PID
	e.MkProc(t, 2018, "S", "containerd-shim\x00-id\x00target-needle\x00", "")

	done := make(chan []int, 1)
	go func() {
		done <- e.D.PidsWithCmdline("target-needle", []int{2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018})
	}()
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != 2018 {
			t.Fatalf("PidsWithCmdline=%v want [2018]", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PidsWithCmdline blocked opening FIFO cmdline on guarded stat")
	}
}

func TestBuildTaskMapConfigJSONUnreadableMarksIncomplete(t *testing.T) {
	t.Run("EACCES_0000_marks_incomplete", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.Live[400] = true
		e.MkTask(t, wdepstest.UIDA, "app", 400)
		lockedCfg := filepath.Join(e.CtrDir, "task-locked", "config.json")
		wdepstest.WriteFile(t, lockedCfg, `{"annotations":{"io.kubernetes.pod.uid":"`+wdepstest.UIDB+`"}}`)
		if err := os.Chmod(lockedCfg, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedCfg, 0o644) })

		_, complete := e.D.BuildTaskMap()
		if complete {
			t.Fatal("BuildTaskMap returned complete=true when task config.json had EACCES")
		}
		if !strings.Contains(e.LogLines(t), "config.json unreadable") {
			t.Fatalf("missing suspect log:\n%s", e.LogLines(t))
		}
	})

	t.Run("EISDIR_marks_incomplete", func(t *testing.T) {
		e := fixture(t)
		badCfgDir := filepath.Join(e.CtrDir, "task-dir-cfg", "config.json")
		if err := os.MkdirAll(badCfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_, complete := e.D.BuildTaskMap()
		if complete {
			t.Fatal("BuildTaskMap returned complete=true when task config.json was a directory (EISDIR)")
		}
	})

	t.Run("ENOENT_remains_complete", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, filepath.Join(e.CtrDir, "task-exited", "init.pid"), "401\n")
		_, complete := e.D.BuildTaskMap()
		if !complete {
			t.Fatal("BuildTaskMap returned complete=false on benign ENOENT config.json")
		}
	})
}

func TestEmitCheckEventBoundsNameAndNote(t *testing.T) {
	// L-29: Event Name must stay <= 253 chars and Note <= 1024 bytes (UTF-8 safe).
	e := fixture(t)
	ctx := context.Background()
	longPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      strings.Repeat("a", 250),
			Namespace: "default",
			UID:       types.UID("uid-long"),
		},
	}
	longNote := strings.Repeat("é", 600) // 1200 UTF-8 bytes
	if err := e.D.EmitPodEvent(ctx, longPod, "suffix", "TestReason", longNote); err != nil {
		t.Fatalf("EmitPodEvent: %v", err)
	}
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("events=%d want 1", len(evs.Items))
	}
	ev := evs.Items[0]
	if len(ev.Name) > 253 {
		t.Fatalf("event name len=%d > 253 (%q)", len(ev.Name), ev.Name)
	}
	if len(ev.Note) > 1024 {
		t.Fatalf("event note bytes=%d > 1024", len(ev.Note))
	}
	if !strings.HasSuffix(ev.Note, "...") {
		t.Fatalf("expected truncated note suffix, got %q", ev.Note)
	}

	// Invalid UTF-8 byte right before multi-byte runes must step by actual byte size (1),
	// never utf8.RuneLen(utf8.RuneError) == 3 which could split the trailing rune mid-sequence.
	invalidNote := strings.Repeat("a", 1018) + "\xffééé"
	if err := e.D.EmitPodEvent(ctx, longPod, "suffix2", "TestReasonInvalidUTF8", invalidNote); err != nil {
		t.Fatalf("EmitPodEvent invalid UTF-8: %v", err)
	}
	evs2, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var gotNote string
	var found bool
	for _, item := range evs2.Items {
		if item.Reason == "TestReasonInvalidUTF8" {
			gotNote = item.Note
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing TestReasonInvalidUTF8 event in %d items", len(evs2.Items))
	}
	if len(gotNote) > 1024 || !strings.HasSuffix(gotNote, "...") {
		t.Fatalf("unexpected bounded note len=%d note=%q", len(gotNote), gotNote)
	}
	// Prefix "aaaa...a" (1018) + "\xff" (1) = 1019 bytes; next "é" (2 bytes) fits at 1021!
	tail := strings.TrimSuffix(gotNote[1019:], "...")
	if !utf8.ValidString(tail) {
		t.Fatalf("truncated tail split multi-byte rune after invalid UTF-8 byte: %q", tail)
	}
}

func TestLazyUmountOptionTerminatorAndFreshHelpers(t *testing.T) {
	// L-28: LazyUmount must include `--` before target.
	e := fixture(t)
	e.SDReply.Set("umount", "")
	if _, err := e.D.LazyUmount(context.Background(), "/mnt/--tricky"); err != nil {
		t.Fatalf("LazyUmount: %v", err)
	}
	if !e.SDRan("umount -l -- /mnt/--tricky") {
		t.Fatalf("expected -- option terminator in umount argv, cmds=%v", e.SDCmds)
	}

	// M-29: FreshMountinfoRaw fails closed on 0-entry mountinfo and bypasses MountinfoOnce.
	wdepstest.WriteFile(t, e.D.Cfg.MountinfoFile, "")
	if _, _, err := e.D.FreshMountinfoRaw(); err == nil {
		t.Fatal("expected FreshMountinfoRaw to fail closed on 0-entry mountinfo")
	}
	wdepstest.WriteFile(t, e.D.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
	if entries, err := e.D.FreshMountinfoEntries(); err != nil || len(entries) != 1 {
		t.Fatalf("FreshMountinfoEntries = %d, err=%v", len(entries), err)
	}

	// M-29: FreshProcFDs bypasses CycleEnv.MemoPodCgroup cache.
	ce := &wdeps.CycleEnv{
		MemoPodCgroup: true,
		PidsOnce:      func() []int { return nil },
		PidsOK:        func() bool { return true },
	}
	if snap := e.D.CycleProcFDs(ce); !snap.OK || len(snap.ByPID) != 0 {
		t.Fatalf("expected empty memoized CycleProcFDs, got %+v", snap)
	}
	fdDir := filepath.Join(e.ProcDir, "909", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/mnt/live", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	fresh := e.D.FreshProcFDs(ce)
	if !fresh.OK || len(fresh.ByPID[909]) != 1 || fresh.ByPID[909][0].Target != "/mnt/live" {
		t.Fatalf("FreshProcFDs did not bypass CycleEnv cache: %+v", fresh)
	}
}
