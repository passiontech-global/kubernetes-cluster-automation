package procfs

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func mkDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFileJoinsUnderRoot(t *testing.T) {
	fs := New("/host/proc")
	if got, want := fs.File(4242), filepath.Join("/host/proc", "4242"); got != want {
		t.Fatalf("File(4242) = %q, want %q", got, want)
	}
	if got, want := fs.File(4242, "stat"), filepath.Join("/host/proc", "4242", "stat"); got != want {
		t.Fatalf("File(4242, stat) = %q, want %q", got, want)
	}
	if got, want := fs.File(4242, "task", "99", "comm"),
		filepath.Join("/host/proc", "4242", "task", "99", "comm"); got != want {
		t.Fatalf("File(4242, task, 99, comm) = %q, want %q", got, want)
	}
}

func TestPIDsListsNumericDirsInFilenameOrder(t *testing.T) {
	root := t.TempDir()
	// Dirs that count.
	mkDir(t, filepath.Join(root, "1234"))
	mkDir(t, filepath.Join(root, "42"))
	// Dirs that don't: non-numeric names and one that overflows Atoi.
	mkDir(t, filepath.Join(root, "self"))
	mkDir(t, filepath.Join(root, "99999999999999999999"))
	// Files never count, even numeric-named ones.
	testutil.WriteFile(t, filepath.Join(root, "987"), "")
	testutil.WriteFile(t, filepath.Join(root, "meminfo"), "x")

	pids, err := New(root).PIDs()
	if err != nil {
		t.Fatal(err)
	}
	// os.ReadDir order is filename order — "1234" sorts before "42",
	// so callers must not assume numeric order.
	if want := []int{1234, 42}; !reflect.DeepEqual(pids, want) {
		t.Fatalf("PIDs = %v, want %v", pids, want)
	}

	// An empty-but-readable root is an empty list, not an error.
	if pids, err := New(t.TempDir()).PIDs(); err != nil || len(pids) != 0 {
		t.Fatalf("PIDs on empty root = %v, %v", pids, err)
	}
}

func TestIsGone(t *testing.T) {
	if !IsGone(os.ErrNotExist) {
		t.Fatal("IsGone(os.ErrNotExist) = false, want true")
	}
	if !IsGone(syscall.ESRCH) {
		t.Fatal("IsGone(syscall.ESRCH) = false, want true")
	}
	if IsGone(syscall.EPERM) {
		t.Fatal("IsGone(syscall.EPERM) = true, want false")
	}
	if IsGone(nil) {
		t.Fatal("IsGone(nil) = true, want false")
	}
}

func TestPIDsMissingRootErrors(t *testing.T) {
	pids, err := New(filepath.Join(t.TempDir(), "gone")).PIDs()
	if err == nil {
		t.Fatal("unreadable root must surface the read error, not 'no processes'")
	}
	if pids != nil {
		t.Fatalf("PIDs on error = %v, want nil", pids)
	}
}

func TestCmdlineSplitsNulSeparatedArgv(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(1, "cmdline"), "agent\x00--root=/host/proc\x00")
	if got, want := fs.Cmdline(1), []string{"agent", "--root=/host/proc"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Cmdline = %v, want %v", got, want)
	}
	// No trailing NUL still splits.
	testutil.WriteFile(t, fs.File(2, "cmdline"), "a\x00b")
	if got, want := fs.Cmdline(2), []string{"a", "b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Cmdline = %v, want %v", got, want)
	}
	if got := fs.Cmdline(3); got != nil {
		t.Fatalf("missing cmdline = %v, want nil", got)
	}
	// Empty cmdline (kernel threads and zombies) must return nil, not []string{""}.
	testutil.WriteFile(t, fs.File(4, "cmdline"), "")
	if got := fs.Cmdline(4); got != nil {
		t.Fatalf("empty cmdline = %v, want nil", got)
	}
	testutil.WriteFile(t, fs.File(5, "cmdline"), "\x00\x00")
	if got := fs.Cmdline(5); got != nil {
		t.Fatalf("nul-only cmdline = %v, want nil", got)
	}
	if _, err := fs.PIDAgeSeconds(1, 0); err == nil {
		t.Fatal("PIDAgeSeconds with clkTck=0 must fail")
	}
}

func TestCmdlineSkipsDAndZState(t *testing.T) {
	fs := New(t.TempDir())
	// D-state: cmdline sits behind mm->mmap_lock — reading it would
	// wedge the caller. Z-state: the mm is already gone. Both must
	// return nil WITHOUT the read (the fixture can't prove the read
	// was skipped, but the verdict is the contract).
	for i, state := range []string{"D", "Z"} {
		pid := 100 + i
		testutil.WriteFile(t, fs.File(pid, "stat"),
			"100 (k0s) "+state+" 1 2 3")
		testutil.WriteFile(t, fs.File(pid, "cmdline"), "k0s\x00worker\x00")
		if got := fs.Cmdline(pid); got != nil {
			t.Fatalf("Cmdline on %s-state pid = %v, want nil", state, got)
		}
	}
	// R/S-state reads normally; a missing stat fails OPEN to the
	// file read (fixtures that plant cmdline without stat).
	testutil.WriteFile(t, fs.File(200, "stat"), "200 (k0s) S 1 2 3")
	testutil.WriteFile(t, fs.File(200, "cmdline"), "k0s\x00worker\x00")
	if got, want := fs.Cmdline(200), []string{"k0s", "worker"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Cmdline on S-state pid = %v, want %v", got, want)
	}
	testutil.WriteFile(t, fs.File(300, "cmdline"), "bare\x00")
	if got, want := fs.Cmdline(300), []string{"bare"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Cmdline with no stat = %v, want fail-open %v", got, want)
	}
}

func TestEnvValueSkipsDAndZState(t *testing.T) {
	fs := New(t.TempDir())
	for i, state := range []string{"D", "Z"} {
		pid := 100 + i
		testutil.WriteFile(t, fs.File(pid, "stat"), "100 (x) "+state+" 1")
		testutil.WriteFile(t, fs.File(pid, "environ"), "KEY=secret\x00")
		if got := fs.EnvValue(pid, "KEY"); got != "" {
			t.Fatalf("EnvValue on %s-state pid = %q, want \"\"", state, got)
		}
	}
}

func TestMMBlockedSkipsDZXxWithFIFONonBlocking(t *testing.T) {
	fs := New(t.TempDir())
	for i, state := range []string{"D", "Z", "X", "x"} {
		pid := 400 + i
		mkDir(t, fs.File(pid))
		testutil.WriteFile(t, fs.File(pid, "stat"), "400 (k0s) "+state+" 1 2 3")

		cmdFIFO := fs.File(pid, "cmdline")
		if err := syscall.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		envFIFO := fs.File(pid, "environ")
		if err := syscall.Mkfifo(envFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, p := range []string{cmdFIFO, envFIFO} {
				if f, err := os.OpenFile(p, os.O_RDWR, 0); err == nil {
					_ = f.Close()
				}
			}
		})

		done := make(chan struct{})
		var gotCmd []string
		var gotEnv string
		go func() {
			defer close(done)
			gotCmd = fs.Cmdline(pid)
			gotEnv = fs.EnvValue(pid, "KEY")
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("state %q blocked opening FIFO cmdline/environ (violates mmBlocked safety)", state)
		}
		if gotCmd != nil {
			t.Fatalf("Cmdline on %s-state pid = %v, want nil", state, gotCmd)
		}
		if gotEnv != "" {
			t.Fatalf("EnvValue on %s-state pid = %q, want \"\"", state, gotEnv)
		}
	}
}

func TestCgroupContains(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(1, "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/pod.slice/cri-containerd-x.scope\n")
	if !fs.CgroupContains(1, "kubepods") {
		t.Fatal("kubepods substr not found in pod cgroup")
	}
	if fs.CgroupContains(1, "k0scontroller") {
		t.Fatal("foreign substr matched pod cgroup")
	}
	// v1 layout: multiple controller lines, substr still matches.
	testutil.WriteFile(t, fs.File(2, "cgroup"),
		"4:memory:/kubepods/pod1\n3:cpu:/kubepods/pod1\n")
	if !fs.CgroupContains(2, "kubepods") {
		t.Fatal("v1 cgroup lines not matched")
	}
	// Unreadable cgroup file → false: an unverifiable pid is never
	// signalled (fail closed).
	if fs.CgroupContains(3, "kubepods") {
		t.Fatal("missing cgroup file must read as not-contained")
	}
}

func TestFindByCommInCgroup(t *testing.T) {
	root := t.TempDir()
	fs := New(root)
	mk := func(pid int, comm, cgroup string) {
		d := fs.File(pid)
		mkDir(t, d)
		testutil.WriteFile(t, filepath.Join(d, "comm"), comm+"\n")
		testutil.WriteFile(t, filepath.Join(d, "cgroup"), cgroup)
	}
	// Two "kine" procs: the in-cgroup one is pid 300, the foreign
	// same-named daemon is pid 100 — lowest pid does NOT win when
	// only the scoped one qualifies.
	mk(100, "kine", "0::/system.slice/other.service\n")
	mk(300, "kine", "0::/system.slice/k0scontroller.service\n")
	mk(400, "other", "0::/system.slice/k0scontroller.service\n")
	mk(500, "kine", "") // comm match, empty cgroup — unverifiable

	if got := fs.FindByCommInCgroup("kine", "k0scontroller"); got != 300 {
		t.Fatalf("FindByCommInCgroup = %d, want 300", got)
	}
	if got := fs.FindByCommInCgroup("absent", "k0scontroller"); got != 0 {
		t.Fatalf("FindByCommInCgroup(absent) = %d, want 0", got)
	}
	if got := fs.FindByCommInCgroup("kine", "nosuchslice"); got != 0 {
		t.Fatalf("FindByCommInCgroup wrong slice = %d, want 0", got)
	}
	if got := New(filepath.Join(t.TempDir(), "gone")).FindByCommInCgroup("kine", "x"); got != 0 {
		t.Fatalf("FindByCommInCgroup unreadable root = %d, want 0", got)
	}
}

func TestEnvValue(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(1, "environ"), "HOME=/root\x00FOO=bar\x00FOOBAR=x\x00EMPTY=\x00")
	for _, tc := range []struct {
		key, want string
	}{
		{"HOME", "/root"},
		{"FOO", "bar"},
		{"FOOBAR", "x"},
		{"EMPTY", ""},   // present-but-empty reads same as absent
		{"MISSING", ""}, // absent
		{"FOO_B", ""},   // not a prefix of FOO= / FOOBAR=
	} {
		if got := fs.EnvValue(1, tc.key); got != tc.want {
			t.Errorf("EnvValue(%q) = %q, want %q", tc.key, got, tc.want)
		}
	}
	// Key "FOO" must not match entry "FOOBAR=x" — the '=' anchors it.
	testutil.WriteFile(t, fs.File(2, "environ"), "FOOBAR=x\x00")
	if got := fs.EnvValue(2, "FOO"); got != "" {
		t.Errorf("EnvValue(FOO) matched FOOBAR=x: %q", got)
	}
	if got := fs.EnvValue(3, "FOO"); got != "" {
		t.Errorf("missing environ: EnvValue = %q, want \"\"", got)
	}
}

func TestStatParsesPostCommFields(t *testing.T) {
	fs := New(t.TempDir())
	// comm itself contains spaces AND parens — every field must be
	// read after the LAST ')'.
	testutil.WriteFile(t, fs.File(99, "stat"), "99 (weird (name) x) R 7 8\n")
	st, ok := fs.Stat(99)
	if !ok {
		t.Fatal("Stat ok=false on valid stat")
	}
	if st.Comm != "weird (name) x" || !st.HasComm {
		t.Fatalf("Comm = %q HasComm=%v, want %q,true", st.Comm, st.HasComm, "weird (name) x")
	}
	if want := []string{"R", "7", "8"}; !reflect.DeepEqual(st.Fields, want) {
		t.Fatalf("Fields = %v, want %v", st.Fields, want)
	}
}

func TestStatMalformed(t *testing.T) {
	fs := New(t.TempDir())
	for i, content := range []string{
		"1 no-parens S 2", // no ')' at all
		"1 (cmd)",         // nothing after the ')'
		"1 (cmd)   \n",    // only whitespace after the ')'
	} {
		testutil.WriteFile(t, fs.File(100+i, "stat"), content)
		if _, ok := fs.Stat(100 + i); ok {
			t.Errorf("stat %q parsed as ok", content)
		}
	}
	// Misordered parens: fields still parse, but no valid comm.
	testutil.WriteFile(t, fs.File(200, "stat"), "200 )bad( S 2")
	st, ok := fs.Stat(200)
	if !ok {
		t.Fatal("misordered parens must still yield fields")
	}
	if st.HasComm {
		t.Fatal("first '(' after last ')' must not set HasComm")
	}
	// Unreadable file.
	if _, ok := fs.Stat(300); ok {
		t.Fatal("Stat on missing file returned ok")
	}
}

func TestLive(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(100, "stat"), "100 (z) Z 1")
	testutil.WriteFile(t, fs.File(200, "stat"), "200 (s) S 1")
	mkDir(t, fs.File(300)) // pid dir with no stat — fail-open case

	var lastPid int
	var lastSig syscall.Signal
	probe := func(pid int, sig syscall.Signal) error {
		lastPid, lastSig = pid, sig
		return nil
	}
	dead := func(int, syscall.Signal) error { return errors.New("esrch") }

	// Non-positive pids are dead without ever probing.
	for _, pid := range []int{0, -1, -4242} {
		if fs.Live(pid, probe) {
			t.Fatalf("Live(%d) = true", pid)
		}
	}
	if lastPid != 0 {
		t.Fatal("killFn invoked for a non-positive pid")
	}
	// kill -0 failure is dead regardless of stat content.
	if fs.Live(100, dead) {
		t.Fatal("kill -0 failure must read as dead")
	}
	// Zombie state is dead even though kill -0 succeeds.
	if fs.Live(100, probe) {
		t.Fatal("zombie must read as dead")
	}
	if lastPid != 100 || lastSig != syscall.Signal(0) {
		t.Fatalf("killFn got pid=%d sig=%d, want pid=100 sig=0", lastPid, lastSig)
	}
	if !fs.Live(200, probe) {
		t.Fatal("running proc must read as live")
	}
	// Unreadable stat after a successful probe fails open (live) —
	// callers must not force-kill on uncertainty.
	if !fs.Live(300, probe) {
		t.Fatal("missing stat after kill -0 must read as live")
	}
}

func TestPPID(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(1, "stat"), "1 (bash) S 1234 9 10")
	if got, ok := fs.PPID(1); !ok || got != 1234 {
		t.Fatalf("PPID = %d,%v, want 1234,true", got, ok)
	}
	testutil.WriteFile(t, fs.File(2, "stat"), "2 (x) S")     // no field 4
	testutil.WriteFile(t, fs.File(3, "stat"), "3 (x) S abc") // unparseable ppid
	testutil.WriteFile(t, fs.File(4, "stat"), "4 (x) S -1")  // negative ppid
	for _, pid := range []int{2, 3, 4, 5 /* stat missing */} {
		if got, ok := fs.PPID(pid); ok {
			t.Errorf("PPID(%d) = %d,true, want ok=false", pid, got)
		}
	}
}

func TestAge(t *testing.T) {
	fs := New(t.TempDir())
	dir := fs.File(77)
	mkDir(t, dir)
	mtime := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(dir, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if got := fs.Age(77, mtime.Add(90*time.Second)); got != 90*time.Second {
		t.Fatalf("Age = %v, want 90s", got)
	}
	if got := fs.Age(78, mtime.Add(90*time.Second)); got != 0 {
		t.Fatalf("Age on missing pid dir = %v, want 0", got)
	}
}

func TestUptimeSeconds(t *testing.T) {
	root := t.TempDir()
	testutil.WriteFile(t, filepath.Join(root, "uptime"), "12345.67 89012.34\n")
	if got, err := New(root).UptimeSeconds(); err != nil || got != 12345.67 {
		t.Fatalf("UptimeSeconds = %v,%v, want 12345.67,nil", got, err)
	}
	if _, err := New(t.TempDir()).UptimeSeconds(); err == nil {
		t.Fatal("missing uptime file must error")
	}
}

func TestPIDAgeSeconds(t *testing.T) {
	root := t.TempDir()
	fs := New(root)
	// 20 post-comm fields; Fields[19]=starttime=1000 jiffies.
	testutil.WriteFile(t, fs.File(42, "stat"),
		"42 (agent) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 1000")
	testutil.WriteFile(t, filepath.Join(root, "uptime"), "100.00 400.00")

	// clkTck 100 → start = 10s after boot, uptime 100s → age 90s.
	got, err := fs.PIDAgeSeconds(42, 100)
	if err != nil || got != 90 {
		t.Fatalf("PIDAgeSeconds = %v,%v, want 90,nil", got, err)
	}

	// Stat jiffies ahead of uptime clamps to 0, never negative.
	testutil.WriteFile(t, filepath.Join(root, "uptime"), "5.0 0.0")
	if got, err := fs.PIDAgeSeconds(42, 100); err != nil || got != 0 {
		t.Fatalf("negative age = %v,%v, want clamped 0,nil", got, err)
	}
}

func TestPIDAgeSecondsBadInput(t *testing.T) {
	root := t.TempDir()
	fs := New(root)
	testutil.WriteFile(t, fs.File(2, "stat"), "2 no paren") // no ')'
	testutil.WriteFile(t, fs.File(3, "stat"), "3 (x) S 1 2")
	testutil.WriteFile(t, fs.File(4, "stat"),
		"4 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 1000")
	testutil.WriteFile(t, fs.File(5, "stat"),
		"5 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 junk")
	for _, pid := range []int{1 /* missing */, 2 /* bad */, 3 /* short */, 5 /* bad starttime */} {
		if _, err := fs.PIDAgeSeconds(pid, 100); err == nil {
			t.Errorf("PIDAgeSeconds(%d) = nil error on bad stat", pid)
		}
	}
	// Valid stat but no uptime file still errors.
	if _, err := fs.PIDAgeSeconds(4, 100); err == nil {
		t.Error("PIDAgeSeconds with missing uptime = nil error")
	}
}

func TestFindByComm(t *testing.T) {
	root := t.TempDir()
	fs := New(root)
	testutil.WriteFile(t, fs.File(50, "comm"), "other\n")
	testutil.WriteFile(t, fs.File(100, "comm"), "target\n") // trailing newline trimmed
	testutil.WriteFile(t, fs.File(200, "comm"), "target")
	mkDir(t, fs.File(300)) // pid dir with no comm file — skipped

	// Both 100 and 200 match — lowest pid wins (pgrep|head -1 parity).
	if got := fs.FindByComm("target"); got != 100 {
		t.Fatalf("FindByComm = %d, want lowest pid 100", got)
	}
	if got := fs.FindByComm("absent"); got != 0 {
		t.Fatalf("FindByComm(absent) = %d, want 0", got)
	}
	if got := New(filepath.Join(t.TempDir(), "gone")).FindByComm("target"); got != 0 {
		t.Fatalf("FindByComm on unreadable root = %d, want 0", got)
	}
}

func TestParseMounts(t *testing.T) {
	ms := ParseMounts([]byte(
		"proc /proc proc rw,nosuid,nodev 0 0\n" +
			"/dev/vda1 / ext4 rw,relatime 0 0\n" +
			"/dev/vdb1 /var ext4 ro,relatime 0 0\n" +
			"bad line\n" +
			"short row three\n" +
			"/dev/vdc1 /var/lib/k0s xfs ro 0 0\n"))
	if len(ms) != 4 {
		t.Fatalf("parsed %d mounts, want 4 (bad/short rows skipped)", len(ms))
	}
	if ms[1].Source != "/dev/vda1" || ms[1].MountPoint != "/" || ms[1].FSType != "ext4" {
		t.Fatalf("mount[1] = %+v", ms[1])
	}
	if ms[0].HasOpt("ro") || !ms[2].HasOpt("ro") || !ms[3].HasOpt("ro") {
		t.Fatal("ro opt lookup wrong")
	}
	if !ms[0].HasOpt("nosuid") || !ms[1].HasOpt("relatime") {
		t.Fatal("non-ro opts missing")
	}
}

func TestLastByMountPoint(t *testing.T) {
	// Stacked binds on the same mountpoint keep the LAST row — the
	// kernel's topmost-mount view.
	by := LastByMountPoint(ParseMounts([]byte(
		"/dev/vda1 /var ext4 rw 0 0\n" +
			"/dev/vdb1 /var ext4 ro 0 0\n" +
			"/dev/vdc1 /other xfs rw 0 0\n")))
	if len(by) != 2 {
		t.Fatalf("got %d mountpoints, want 2", len(by))
	}
	if m := by["/var"]; !m.HasOpt("ro") || m.Source != "/dev/vdb1" {
		t.Fatalf("/var = %+v, want the LAST (ro) row", m)
	}
	if m := by["/other"]; m.FSType != "xfs" || m.HasOpt("ro") {
		t.Fatalf("/other = %+v", m)
	}
}

func TestIsDigits(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"0", true},
		{"1234567890", true},
		{"123a", false},
		{"-1", false},
		{" 12", false},
		{"12 ", false},
		{"١٢", false},
	}
	for _, tc := range cases {
		if got := IsDigits(tc.in); got != tc.want {
			t.Errorf("IsDigits(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestBootID(t *testing.T) {
	if got := BootID(""); got != "" {
		t.Fatalf("BootID(\"\") = %q, want empty", got)
	}
	root := t.TempDir()
	if got := BootID(root); got != "" {
		t.Fatalf("BootID(missing) = %q, want empty", got)
	}
	p := filepath.Join(root, "sys", "kernel", "random", "boot_id")
	testutil.WriteFile(t, p, "  12345678-1234-1234-1234-123456789abc\n")
	if got := BootID(root); got != "12345678-1234-1234-1234-123456789abc" {
		t.Fatalf("BootID(valid) = %q", got)
	}
	if got := New(root).BootID(); got != "12345678-1234-1234-1234-123456789abc" {
		t.Fatalf("FS.BootID() = %q", got)
	}
}

func TestKillPIDVerifiedAndReadARPTableEmpty(t *testing.T) {
	root := t.TempDir()
	// Full 22+-field /proc/<pid>/stat row (field 22 overall = Fields[19] starttime).
	fields := make([]string, 22)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[19] = "998877"
	statLine := "42 (pause) " + func() string {
		s := ""
		for i, f := range fields {
			if i > 0 {
				s += " "
			}
			s += f
		}
		return s
	}() + "\n"
	testutil.WriteFile(t, filepath.Join(root, "42", "stat"), statLine)

	fs := New(root)
	comm, start, ok := fs.Identity(42)
	if !ok || comm != "pause" || start != "998877" {
		t.Fatalf("Identity(42) = (%q, %q, %v), want (pause, 998877, true)", comm, start, ok)
	}

	var killed []int
	killFn := func(pid int, sig syscall.Signal) error {
		killed = append(killed, pid)
		return nil
	}

	if err := fs.KillPIDVerified(killFn, 42, syscall.SIGKILL, "pause", "111111"); err == nil {
		t.Fatal("expected KillPIDVerified error on mismatched starttime (PID reuse)")
	}
	if err := fs.KillPIDVerified(killFn, 42, syscall.SIGKILL, "coredns", "998877"); err == nil {
		t.Fatal("expected KillPIDVerified error on mismatched comm")
	}
	if len(killed) != 0 {
		t.Fatalf("unexpected kills on mismatched identity: %v", killed)
	}
	if err := fs.KillPIDVerified(killFn, 42, syscall.SIGKILL, "pause", "998877"); err != nil {
		t.Fatalf("KillPIDVerified matching identity failed: %v", err)
	}
	if len(killed) != 1 || killed[0] != 42 {
		t.Fatalf("killed=%v want [42]", killed)
	}

	// Empty 0-byte /proc/net/arp returns ok=false (inconclusive).
	emptyARP := filepath.Join(root, "empty-arp")
	testutil.WriteFile(t, emptyARP, "")
	if entries, ok := ReadARPTable(emptyARP); ok || entries != nil {
		t.Fatalf("ReadARPTable(0-byte) = (%v, %v), want (nil, false)", entries, ok)
	}
}

func TestCmdlineIfUnblocked(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(10, "stat"), "10 (ip) S 1 1 1 0 -1")
	testutil.WriteFile(t, fs.File(10, "cmdline"), "ip\x00monitor\x00")
	st, ok := fs.Stat(10)
	if !ok {
		t.Fatal("Stat(10) failed")
	}
	if argv := fs.CmdlineIfUnblocked(10, st, true); len(argv) != 2 || argv[0] != "ip" || argv[1] != "monitor" {
		t.Fatalf("CmdlineIfUnblocked(running) = %q, want [ip monitor]", argv)
	}

	testutil.WriteFile(t, fs.File(11, "stat"), "11 (ip) D 1 1 1 0 -1")
	testutil.WriteFile(t, fs.File(11, "cmdline"), "ip\x00monitor\x00")
	stD, ok := fs.Stat(11)
	if !ok {
		t.Fatal("Stat(11) failed")
	}
	if argv := fs.CmdlineIfUnblocked(11, stD, true); argv != nil {
		t.Fatalf("CmdlineIfUnblocked(D-state) = %q, want nil", argv)
	}

	// Missing stat fails open like Cmdline.
	testutil.WriteFile(t, fs.File(12, "cmdline"), "ip\x00monitor\x00")
	if argv := fs.CmdlineIfUnblocked(12, Stat{}, false); len(argv) != 2 {
		t.Fatalf("CmdlineIfUnblocked(no stat) = %q, want [ip monitor]", argv)
	}
}

func TestReadStatusUIDs(t *testing.T) {
	fs := New(t.TempDir())
	testutil.WriteFile(t, fs.File(10, "status"), "Name:\tfoo\nUid:\t1000\t2000\t1000\t1000\n")
	ruid, euid, err := fs.StatusUIDs(10)
	if err != nil || ruid != 1000 || euid != 2000 {
		t.Fatalf("StatusUIDs(10) = (%d, %d, %v)", ruid, euid, err)
	}

	testutil.WriteFile(t, fs.File(11, "status"), "Name:\troot\nUid:\t0\n")
	ruid, euid, err = fs.StatusUIDs(11)
	if err != nil || ruid != 0 || euid != -1 {
		t.Fatalf("StatusUIDs(11) = (%d, %d, %v)", ruid, euid, err)
	}

	testutil.WriteFile(t, fs.File(12, "status"), "Name:\tbad\n")
	if _, _, err := fs.StatusUIDs(12); err == nil {
		t.Fatal("expected error when Uid line missing")
	}
}
