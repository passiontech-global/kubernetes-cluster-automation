package etcdmaint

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
)

// recordedCall is one CmdRunner invocation (or a fake-temp-etcd
// lifecycle marker) — ordering assertions read the sequence.
type recordedCall struct {
	name string
	args string
}

// fakeEtcd answers etcdctl/systemctl calls like a scripted etcd.
type fakeEtcd struct {
	calls []recordedCall

	// statusJSON is a queue: each `endpoint status -w json` pops the
	// head; the last entry repeats once the queue drains.
	statusJSON []string
	alarms     string
	healthy    bool

	failCompact       bool
	failAlarmList     bool
	failOnlineDefrag  bool // only the --command-timeout=120s call
	failOfflineDefrag bool // only the --command-timeout=180s call
	failDisarm        bool
	failPut           bool
	failDel           bool
	failStart         bool // systemctl start errors
	failStop          bool // systemctl stop errors
	failMemberList    bool // member list errors
	memberCount       int  // <=0 defaults to 1 member

	// onCall fires before responding — tests use it e.g. to remove
	// the fake /proc/<pid> dir when `systemctl stop` lands.
	onCall func(name string, args []string)
}

func (f *fakeEtcd) run(_ context.Context, name string,
	args ...string) ([]byte, error) {
	joined := strings.Join(args, " ")
	f.calls = append(f.calls, recordedCall{name: name, args: joined})
	if f.onCall != nil {
		f.onCall(name, args)
	}
	switch {
	case name == "systemctl":
		if len(args) > 0 && args[0] == "start" && f.failStart {
			return nil, errors.New("fake: start failed")
		}
		if len(args) > 0 && args[0] == "stop" && f.failStop {
			return nil, errors.New("fake: stop failed")
		}
		return nil, nil
	case strings.Contains(joined, "endpoint status") &&
		strings.Contains(joined, "-w json"):
		if len(f.statusJSON) == 0 {
			return nil, errors.New("fake: no canned status")
		}
		s := f.statusJSON[0]
		if len(f.statusJSON) > 1 {
			f.statusJSON = f.statusJSON[1:]
		}
		return []byte(s), nil
	case strings.Contains(joined, "endpoint status"):
		return []byte("+------------+---------+\n|  fake table  |\n"), nil
	case strings.Contains(joined, "endpoint health"):
		if !f.healthy {
			return nil, errors.New("fake: unhealthy")
		}
		return []byte("https://127.0.0.1:2379 is healthy\n"), nil
	case strings.Contains(joined, "alarm disarm"):
		if f.failDisarm {
			return nil, errors.New("fake: disarm failed")
		}
		return nil, nil
	case strings.Contains(joined, "alarm list"):
		if f.failAlarmList {
			return nil, errors.New("fake: alarm list failed")
		}
		return []byte(f.alarms), nil
	case strings.Contains(joined, "compact"):
		if f.failCompact {
			return nil, errors.New(
				"mvcc: required revision has been compacted")
		}
		return []byte("compacted revision\n"), nil
	case strings.Contains(joined, "defrag"):
		fail := f.failOnlineDefrag &&
			strings.Contains(joined, "--command-timeout=120s") ||
			f.failOfflineDefrag &&
				strings.Contains(joined, "--command-timeout=180s")
		if fail {
			return nil, errors.New("fake: defrag failed")
		}
		return []byte("Finished defragmenting etcd member\n"), nil
	case strings.Contains(joined, "put "+canaryKey):
		if f.failPut {
			return nil, errors.New("mvcc: database space exceeded")
		}
		return []byte("OK\n"), nil
	case strings.Contains(joined, "del "+canaryKey):
		if f.failDel {
			return nil, errors.New("fake: del failed")
		}
		return []byte("1\n"), nil
	case strings.Contains(joined, "member list"):
		if f.failMemberList {
			return nil, errors.New("fake: member list failed")
		}
		n := f.memberCount
		if n <= 0 {
			n = 1
		}
		var b strings.Builder
		b.WriteString(`{"members":[`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"name":"m%d"}`, i)
		}
		b.WriteString(`]}`)
		return []byte(b.String()), nil
	}
	return nil, fmt.Errorf("fake: unexpected call: %s %s", name, joined)
}

// fakeCompactor records the offline bbolt.Compact call into f.calls.
type fakeCompactor struct {
	calls  *[]recordedCall
	dbPath string
	err    error
	called bool
}

func (c *fakeCompactor) compact(_ context.Context, dbPath string) error {
	c.dbPath = dbPath
	c.called = true
	*c.calls = append(*c.calls, recordedCall{
		name: "bbolt:compact",
		args: dbPath,
	})
	return c.err
}

func statusJSON(rev, dbSize, inUse int64) string {
	return fmt.Sprintf(`[{"Endpoint":"https://127.0.0.1:2379",`+
		`"Status":{"header":{"revision":%d},"dbSize":%d,"dbSizeInUse":%d}}]`,
		rev, dbSize, inUse)
}

// fakeProc lays out a fake /proc: pid -> NUL-joined cmdline.
func fakeProc(t *testing.T, cmdlines map[int]string) string {
	t.Helper()
	root := t.TempDir()
	for pid, cl := range cmdlines {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"),
			[]byte(cl), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const etcdProcCmdline = "/fake/k0s/bin/etcd\x00" +
	"--data-dir=/fake/k0s/etcd\x00" +
	"--quota-backend-bytes=8589934592\x00" +
	"--listen-client-urls=https://10.0.0.1:2379\x00" +
	"--advertise-client-urls=https://10.0.0.1:2379\x00"

// testRig wires a Config against the fakes; procRoot may be "" (no
// etcd process → findEtcdProcess fails).
func testRig(f *fakeEtcd, compactor *fakeCompactor, procRoot string) Config {
	return Config{
		K0sDir:           "/fake/k0s",
		Endpoint:         "https://127.0.0.1:2379",
		ProcRoot:         procRoot,
		CmdRunner:        f.run,
		OfflineCompactFn: compactor.compact,
		SleepFn:          func(time.Duration) {},
	}
}

// callIndex finds the first recorded call whose name+args contains
// substr (-1 when absent).
func callIndex(calls []recordedCall, substr string) int {
	for i, c := range calls {
		if strings.Contains(c.name+" "+c.args, substr) {
			return i
		}
	}
	return -1
}

func TestParseStatusJSON(t *testing.T) {
	st, err := parseStatusJSON([]byte(statusJSON(1234, 2048, 1024)))
	if err != nil {
		t.Fatalf("parseStatusJSON err=%v want nil", err)
	}
	if st.Revision != 1234 || st.DBSize != 2048 || st.DBSizeInUse != 1024 {
		t.Fatalf("st=%+v want rev=1234 db=2048 inUse=1024", st)
	}
	if _, err := parseStatusJSON([]byte("not json")); err == nil {
		t.Fatal("parseStatusJSON(bad) err=nil want error")
	}
	if _, err := parseStatusJSON([]byte("[]")); err == nil {
		t.Fatal("parseStatusJSON([]) err=nil want error")
	}
}

func TestMatchEtcdCmdline(t *testing.T) {
	bin := "/fake/k0s/bin/etcd"
	if !matchEtcdCmdline([]byte(bin+"\x00--data-dir=/x\x00"), bin) {
		t.Fatal("exact etcd cmdline not matched")
	}
	if !matchEtcdCmdline([]byte(bin), bin) {
		t.Fatal("bare etcd cmdline not matched")
	}
	// Prefix alone must NOT match etcdctl — the script's pgrep -f
	// could hit it, the Go port must not.
	if matchEtcdCmdline([]byte(bin+"ctl\x00endpoint\x00status\x00"), bin) {
		t.Fatal("etcdctl cmdline wrongly matched as etcd")
	}
	if matchEtcdCmdline([]byte("/usr/bin/etcd\x00"), bin) {
		t.Fatal("foreign etcd path wrongly matched")
	}
}

func TestRunOnlineDefragSuccess(t *testing.T) {
	f := &fakeEtcd{
		healthy: true,
		statusJSON: []string{
			statusJSON(100, 1000, 800), // before
			statusJSON(100, 850, 800),  // post-defrag: 850 <= 1600
			statusJSON(100, 850, 800),  // [4/6] display
		},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	var out strings.Builder
	err := Run(context.Background(), testRig(f, compactor, ""), &out)
	if err != nil {
		t.Fatalf("Run err=%v want nil:\n%s", err, out.String())
	}
	// No offline machinery: no systemctl, no bbolt compact.
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("unexpected systemctl call %d:\n%v", i, f.calls)
	}
	if i := callIndex(f.calls, "bbolt:compact"); i >= 0 {
		t.Fatalf("unexpected bbolt:compact call %d:\n%v", i, f.calls)
	}
	for _, want := range []string{
		"BEFORE RESCUE", "compact to revision 100",
		"trying online defrag", "alarm disarm", "WRITE OK",
		"AFTER RESCUE", "DONE",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}
	// Command ordering: compact -> online defrag -> disarm -> canary.
	seq := []string{"compact", "--command-timeout=120s defrag",
		"alarm disarm", "put " + canaryKey, "del " + canaryKey}
	prev := -1
	for _, s := range seq {
		i := callIndex(f.calls, s)
		if i < 0 || i <= prev {
			t.Fatalf("call %q at %d — want after %d:\n%v", s, i, prev, f.calls)
		}
		prev = i
	}
}

func TestRunCompactErrorTolerated(t *testing.T) {
	f := &fakeEtcd{
		healthy:     true,
		failCompact: true,
		statusJSON:  []string{statusJSON(100, 100, 90)},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	var out strings.Builder
	if err := Run(context.Background(), testRig(f, compactor, ""), &out); err != nil {
		t.Fatalf("Run err=%v want nil (compact tolerated):\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "skipping") {
		t.Fatalf("missing tolerate note:\n%s", out.String())
	}
}

// runOffline is the shared driver for the offline-defrag tests:
// bloated post-defrag status forces the fallback (or the caller
// pre-flags it via forceOff/failOnlineDefrag).
func runOffline(t *testing.T, f *fakeEtcd, forceOff bool) (
	*fakeCompactor, string, error) {
	t.Helper()
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	compactor := &fakeCompactor{calls: &f.calls}
	// The old etcd pid must disappear once the service stops —
	// waitPidExit polls /proc/4242.
	pidDir := filepath.Join(procRoot, "4242")
	f.onCall = func(name string, args []string) {
		if name == "systemctl" && len(args) > 0 && args[0] == "stop" {
			_ = os.RemoveAll(pidDir)
		}
	}
	cfg := testRig(f, compactor, procRoot)
	cfg.ForceOffline = forceOff
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	return compactor, out.String(), err
}

// assertOfflineOrder checks the offline block ordering:
// systemctl stop -> bbolt compact -> systemctl start.
func assertOfflineOrder(t *testing.T, calls []recordedCall) {
	t.Helper()
	seq := []struct{ substr, desc string }{
		{"systemctl stop", "service stop"},
		{"bbolt:compact", "offline bbolt compact"},
		{"systemctl start", "service start"},
	}
	prev := -1
	for _, s := range seq {
		i := callIndex(calls, s.substr)
		if i < 0 {
			t.Fatalf("missing %s (%q):\n%v", s.desc, s.substr, calls)
		}
		if i <= prev {
			t.Fatalf("%s (%q) at %d — want after index %d:\n%v",
				s.desc, s.substr, i, prev, calls)
		}
		prev = i
	}
}

func TestRunOfflineOnBloat(t *testing.T) {
	f := &fakeEtcd{
		healthy: true,
		statusJSON: []string{
			statusJSON(100, 5000, 1000), // before
			statusJSON(100, 5000, 1000), // post-defrag: 5000 > 2000
			statusJSON(100, 1500, 1000), // post-offline
		},
	}
	compactor, out, err := runOffline(t, f, false)
	if err != nil {
		t.Fatalf("Run err=%v want nil:\n%s", err, out)
	}
	assertOfflineOrder(t, f.calls)
	if !compactor.called || compactor.dbPath != "/fake/k0s/etcd/member/snap/db" {
		t.Fatalf("compactor called=%v dbPath=%q, want /fake/k0s/etcd/member/snap/db",
			compactor.called, compactor.dbPath)
	}
	for _, c := range f.calls {
		if strings.Contains(c.args, "force-new-cluster") || strings.Contains(c.args, "22380") {
			t.Fatalf("forbidden --force-new-cluster / loopback peerURL call recorded: %+v", c)
		}
	}
	// Post-restart health probes keep the live cert endpoint.
	startIdx := callIndex(f.calls, "systemctl start")
	postRestartHealth := false
	for _, c := range f.calls[startIdx:] {
		if strings.Contains(c.args, "endpoint health") {
			postRestartHealth = true
			if !strings.Contains(c.args, "--endpoints=https://127.0.0.1:2379") {
				t.Fatalf("post-restart health lost live endpoint: %s", c.args)
			}
		}
	}
	if !postRestartHealth {
		t.Fatal("no post-restart health probe recorded")
	}
	if !strings.Contains(out, "OFFLINE DEFRAG") {
		t.Fatalf("missing offline notice:\n%s", out)
	}
}

func TestRunOfflineOnDefragError(t *testing.T) {
	f := &fakeEtcd{
		healthy:          true,
		failOnlineDefrag: true, // only the 120s call errors
		statusJSON:       []string{statusJSON(100, 100, 90)},
	}
	if _, out, err := runOffline(t, f, false); err != nil {
		t.Fatalf("Run err=%v want nil:\n%s", err, out)
	}
	assertOfflineOrder(t, f.calls)
}

func TestRunForceOffline(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		statusJSON: []string{statusJSON(100, 100, 90)},
	}
	if _, _, err := runOffline(t, f, true); err != nil {
		t.Fatalf("Run err=%v want nil", err)
	}
	// --force-offline skips the online defrag attempt entirely.
	if i := callIndex(f.calls, "--command-timeout=120s"); i >= 0 {
		t.Fatalf("online defrag ran despite --force-offline:\n%v", f.calls)
	}
	assertOfflineOrder(t, f.calls)
}

func TestRunOfflineNoEtcdProcess(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		statusJSON: []string{statusJSON(100, 5000, 1000), statusJSON(100, 5000, 1000)},
	}
	procRoot := fakeProc(t, map[int]string{
		// An etcdctl process must not be mistaken for etcd.
		1111: "/fake/k0s/bin/etcdctl\x00endpoint\x00status\x00",
		2222: "/usr/bin/k0s\x00controller\x00",
	})
	compactor := &fakeCompactor{calls: &f.calls}
	var out strings.Builder
	err := Run(context.Background(), testRig(f, compactor, procRoot), &out)
	if err == nil {
		t.Fatalf("Run err=nil want find-process error:\n%s", out.String())
	}
	if !strings.Contains(err.Error(), "no running etcd process") {
		t.Fatalf("err=%v want the script's not-found message", err)
	}
	// The service was never stopped — no systemctl calls.
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("systemctl ran without an etcd process:\n%v", f.calls)
	}
}

func TestRunOfflineErrorRestartsService(t *testing.T) {
	// Mid-block failure (bbolt compact fails): the deferred
	// systemctl start MUST still run — the bash under set -e would
	// have left the control plane down.
	f := &fakeEtcd{
		healthy:    true,
		statusJSON: []string{statusJSON(100, 5000, 1000), statusJSON(100, 5000, 1000)},
	}
	compactor, _, err := func() (*fakeCompactor, string, error) {
		procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
		c := &fakeCompactor{calls: &f.calls, err: errors.New("fake: bbolt corrupt")}
		pidDir := filepath.Join(procRoot, "4242")
		f.onCall = func(name string, args []string) {
			if name == "systemctl" && len(args) > 0 && args[0] == "stop" {
				_ = os.RemoveAll(pidDir)
			}
		}
		var out strings.Builder
		return c, out.String(), Run(context.Background(),
			testRig(f, c, procRoot), &out)
	}()
	if err == nil {
		t.Fatal("Run err=nil want compact failure")
	}
	if !compactor.called {
		t.Fatal("compactor was not invoked")
	}
	stop := callIndex(f.calls, "systemctl stop")
	start := callIndex(f.calls, "systemctl start")
	if start < 0 || start <= stop {
		t.Fatalf("systemctl start=%d want after stop=%d:\n%v",
			start, stop, f.calls)
	}
}

func TestRunCanaryFailures(t *testing.T) {
	statuses := []string{
		statusJSON(100, 100, 90), statusJSON(100, 90, 85),
	}
	for _, tc := range []struct {
		name    string
		failPut bool
		failDel bool
		want    string
	}{
		{"put fails", true, false, "put:"},
		{"del fails", false, true, "del:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeEtcd{
				healthy:    true,
				statusJSON: statuses,
				failPut:    tc.failPut,
				failDel:    tc.failDel,
			}
			compactor := &fakeCompactor{calls: &f.calls}
			var out strings.Builder
			err := Run(context.Background(), testRig(f, compactor, ""), &out)
			if err == nil {
				t.Fatalf("Run err=nil want canary failure:\n%s", out.String())
			}
			if !strings.Contains(err.Error(), "WRITE STILL FAILING") {
				t.Fatalf("err=%v want the script's write-fail message", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v want %q", err, tc.want)
			}
		})
	}
}

// --- OnlineOnly (background auto-maintenance: the offline path is
// forbidden — systemctl stop/start + bbolt compact never run) ---

func TestRunOnlineOnlySkipsOfflineOnBloat(t *testing.T) {
	f := &fakeEtcd{
		healthy: true,
		statusJSON: []string{
			statusJSON(100, 5000, 1000), // before
			statusJSON(100, 5000, 1000), // post-defrag: 5000 > 2000
			statusJSON(100, 5000, 1000), // [4/6] display
		},
	}
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	compactor := &fakeCompactor{calls: &f.calls}
	cfg := testRig(f, compactor, procRoot)
	cfg.OnlineOnly = true
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	// The bloat could not be reclaimed online — Run reports the
	// required manual offline defrag as an error.
	if err == nil {
		t.Fatal("Run err=nil want offline-required error")
	}
	if !errors.Is(err, ErrOfflineDefragRequired) {
		t.Fatalf("err=%v want errors.Is(ErrOfflineDefragRequired)", err)
	}
	if !strings.Contains(err.Error(), "offline defrag") {
		t.Fatalf("err=%v want offline-defrag hint", err)
	}
	// The offline machinery NEVER ran: no systemctl, no bbolt compact.
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("systemctl ran under OnlineOnly:\n%v", f.calls)
	}
	if compactor.called {
		t.Fatalf("bbolt compact ran under OnlineOnly:\n%v", f.calls)
	}
	// The remaining online steps still completed: alarm disarm +
	// write canary must have run (they often restore writes).
	for _, want := range []string{"alarm disarm", "put " + canaryKey} {
		if i := callIndex(f.calls, want); i < 0 {
			t.Fatalf("missing %q under OnlineOnly:\n%v", want, f.calls)
		}
	}
	if !strings.Contains(out.String(), "ONLINE-ONLY") {
		t.Fatalf("missing online-only notice:\n%s", out.String())
	}
}

func TestRunOnlineOnlySkipsOfflineOnDefragError(t *testing.T) {
	f := &fakeEtcd{
		healthy:          true,
		failOnlineDefrag: true, // the 120s defrag errors → wants offline
		statusJSON:       []string{statusJSON(100, 100, 90)},
	}
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	compactor := &fakeCompactor{calls: &f.calls}
	cfg := testRig(f, compactor, procRoot)
	cfg.OnlineOnly = true
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	if !errors.Is(err, ErrOfflineDefragRequired) {
		t.Fatalf("err=%v want errors.Is(ErrOfflineDefragRequired)", err)
	}
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("systemctl ran under OnlineOnly:\n%v", f.calls)
	}
	if compactor.called {
		t.Fatal("bbolt compact touched under OnlineOnly")
	}
}

func TestRunOnlineOnlyForceOfflineIgnored(t *testing.T) {
	// ForceOffline + OnlineOnly is contradictory: OnlineOnly wins —
	// the run degrades to a plain online attempt.
	f := &fakeEtcd{
		healthy: true,
		statusJSON: []string{
			statusJSON(100, 1000, 800), // before
			statusJSON(100, 850, 800),  // post-defrag: 850 <= 1600
			statusJSON(100, 850, 800),  // [4/6] display
		},
	}
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	compactor := &fakeCompactor{calls: &f.calls}
	cfg := testRig(f, compactor, procRoot)
	cfg.ForceOffline = true
	cfg.OnlineOnly = true
	var out strings.Builder
	if err := Run(context.Background(), cfg, &out); err != nil {
		t.Fatalf("Run err=%v want nil:\n%s", err, out.String())
	}
	// The online defrag WAS attempted (ForceOffline ignored) and the
	// offline machinery never ran.
	if i := callIndex(f.calls, "--command-timeout=120s defrag"); i < 0 {
		t.Fatalf("online defrag not attempted:\n%v", f.calls)
	}
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("systemctl ran under OnlineOnly:\n%v", f.calls)
	}
}

func TestRunOnlineOnlySuccessNoError(t *testing.T) {
	// When the online defrag reclaims enough, OnlineOnly changes
	// nothing — the run completes cleanly.
	f := &fakeEtcd{
		healthy: true,
		statusJSON: []string{
			statusJSON(100, 1000, 800),
			statusJSON(100, 850, 800),
			statusJSON(100, 850, 800),
		},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	cfg := testRig(f, compactor, "")
	cfg.OnlineOnly = true
	var out strings.Builder
	if err := Run(context.Background(), cfg, &out); err != nil {
		t.Fatalf("Run err=%v want nil:\n%s", err, out.String())
	}
	if i := callIndex(f.calls, "systemctl"); i >= 0 {
		t.Fatalf("unexpected systemctl call:\n%v", f.calls)
	}
}

func TestCallTimeoutBoundsCommandCtx(t *testing.T) {
	// CallTimeout caps every spawned command's ctx — the
	// controllerhygiene guard relies on it to keep ~12 sequential
	// etcdctl calls near its own run budget instead of ~2h at the
	// 10m interactive default.
	for _, tc := range []struct {
		name string
		call time.Duration
		want time.Duration
	}{
		{"explicit cap", 42 * time.Second, 42 * time.Second},
		{"default", 0, defaultCallTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeEtcd{
				healthy: true,
				statusJSON: []string{
					statusJSON(100, 1000, 800),
					statusJSON(100, 850, 800),
					statusJSON(100, 850, 800),
				},
			}
			base := f.run
			var worst time.Duration
			cfg := testRig(f, &fakeCompactor{calls: &f.calls}, "")
			cfg.CallTimeout = tc.call
			cfg.CmdRunner = func(ctx context.Context, name string,
				args ...string) ([]byte, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Error("command ctx carries no deadline")
				} else if rem := time.Until(d); rem > worst {
					worst = rem
				}
				return base(ctx, name, args...)
			}
			var out strings.Builder
			if err := Run(context.Background(), cfg, &out); err != nil {
				t.Fatalf("Run err=%v want nil:\n%s", err, out.String())
			}
			if worst == 0 || worst > tc.want {
				t.Fatalf("command ctx deadline %s — want <= %s", worst, tc.want)
			}
		})
	}
}

func TestRunStatusFailureFatal(t *testing.T) {
	// Under set -e the bash died on the very first endpoint status —
	// the port does too.
	f := &fakeEtcd{statusJSON: []string{statusJSON(1, 1, 1)}}
	compactor := &fakeCompactor{calls: &f.calls}
	cfg := testRig(f, compactor, "")
	cfg.CmdRunner = func(_ context.Context, name string,
		args ...string) ([]byte, error) {
		f.calls = append(f.calls, recordedCall{name: name,
			args: strings.Join(args, " ")})
		return nil, errors.New("fake: connection refused")
	}
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	if err == nil {
		t.Fatalf("Run err=nil want status failure:\n%s", out.String())
	}
	if !strings.Contains(err.Error(), "endpoint status") {
		t.Fatalf("err=%v want endpoint status failure", err)
	}
}

// --- offlineDefrag failure branches: every early return must still
// run the deferred `systemctl start` once the service is stopped ---

// offlineRig is runOffline with knobs: forceOff skips the online
// attempt; dropPidOnStop controls whether waitPidExit sees the old
// etcd vanish (false → the wait times out).
func offlineRig(t *testing.T, f *fakeEtcd, compactor *fakeCompactor,
	dropPidOnStop bool) (string, error) {
	t.Helper()
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	pidDir := filepath.Join(procRoot, "4242")
	f.onCall = func(name string, args []string) {
		if name == "systemctl" && len(args) > 0 && args[0] == "stop" &&
			dropPidOnStop {
			_ = os.RemoveAll(pidDir)
		}
	}
	cfg := testRig(f, compactor, procRoot)
	cfg.ForceOffline = true
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	return out.String(), err
}

// TestRunOfflineStopFails: a failed `systemctl stop` aborts before
// the service is down — the deferred restart was never armed, so
// no `systemctl start` may run.
func TestRunOfflineStopFails(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		failStop:   true,
		statusJSON: []string{statusJSON(100, 100, 90)},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	_, err := offlineRig(t, f, compactor, true)
	if err == nil {
		t.Fatal("Run err=nil want systemctl stop failure")
	}
	if !strings.Contains(err.Error(), "systemctl stop") {
		t.Fatalf("err=%v want the stop failure", err)
	}
	if i := callIndex(f.calls, "systemctl start"); i >= 0 {
		t.Fatalf("start ran although stop failed:\n%v", f.calls)
	}
	if compactor.called {
		t.Fatalf("bbolt compact ran although stop failed:\n%v", f.calls)
	}
}

// TestRunOfflineWaitPidExitFails: the old etcd pid survives the
// stop — waitPidExit exhausts its budget, errors, and the deferred
// start + health-wait still bring the service back.
func TestRunOfflineWaitPidExitFails(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		statusJSON: []string{statusJSON(100, 100, 90)},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	_, err := offlineRig(t, f, compactor, false) // pid dir stays
	if err == nil {
		t.Fatal("Run err=nil want waitPidExit failure")
	}
	if !strings.Contains(err.Error(), "did not exit") {
		t.Fatalf("err=%v want the pid-exit timeout", err)
	}
	// The defer armed AFTER stop still ran: start + healthy wait.
	stop := callIndex(f.calls, "systemctl stop")
	start := callIndex(f.calls, "systemctl start")
	if start < 0 || start <= stop {
		t.Fatalf("start=%d want after stop=%d:\n%v", start, stop, f.calls)
	}
	if compactor.called {
		t.Fatal("bbolt compact ran although old etcd never exited")
	}
}

// TestRunOfflineRestartFailsAfterSuccess: the offline defrag
// itself succeeds, but the deferred `systemctl start` fails — the
// restart error becomes Run's error (the script's set -e tail).
func TestRunOfflineRestartFailsAfterSuccess(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		failStart:  true,
		statusJSON: []string{statusJSON(100, 100, 90)},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	_, err := offlineRig(t, f, compactor, true)
	if err == nil {
		t.Fatal("Run err=nil want restart failure")
	}
	if !strings.Contains(err.Error(), "systemctl start") {
		t.Fatalf("err=%v want the restart failure", err)
	}
	if !compactor.called {
		t.Fatal("bbolt compact was not called before restart failure")
	}
}

// TestRunOfflineUnhealthyAfterRestart: start succeeds but the
// k0s-managed etcd never comes back — the deferred health wait
// surfaces "unhealthy after restart" when nothing earlier failed.
func TestRunOfflineUnhealthyAfterRestart(t *testing.T) {
	f := &fakeEtcd{
		healthy:    true,
		statusJSON: []string{statusJSON(100, 100, 90)},
	}
	compactor := &fakeCompactor{calls: &f.calls}
	// Flip healthy→false the moment `systemctl start` lands: the
	// post-restart wait then sees an unhealthy etcd.
	procRoot := fakeProc(t, map[int]string{4242: etcdProcCmdline})
	pidDir := filepath.Join(procRoot, "4242")
	f.onCall = func(name string, args []string) {
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "stop":
			_ = os.RemoveAll(pidDir)
		case name == "systemctl" && len(args) > 0 && args[0] == "start":
			f.healthy = false
		}
	}
	cfg := testRig(f, compactor, procRoot)
	cfg.ForceOffline = true
	var out strings.Builder
	err := Run(context.Background(), cfg, &out)
	if err == nil {
		t.Fatal("Run err=nil want post-restart health failure")
	}
	if !strings.Contains(err.Error(), "unhealthy after") {
		t.Fatalf("err=%v want the post-restart health failure", err)
	}
}

func TestRunOfflineSafeOnMultiMemberCluster(t *testing.T) {
	f := &fakeEtcd{
		healthy:     true,
		memberCount: 3,
		statusJSON: []string{
			statusJSON(100, 5000, 1000),
			statusJSON(100, 5000, 1000),
			statusJSON(100, 1500, 1000),
		},
	}
	compactor, _, err := runOffline(t, f, false)
	if err != nil {
		t.Fatalf("multi-member offline bbolt compact failed: %v", err)
	}
	if !compactor.called {
		t.Fatal("expected native bbolt compact to succeed safely on 3-member cluster")
	}
}

func TestParseEtcdctlJSONHelpersAndFormatMemberID(t *testing.T) {
	statusRaw := []byte(`[
		{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1001,"revision":500},"dbSize":2048,"dbSizeInUse":1024,"leader":1001,"isLearner":false,"raftIndex":900,"raftAppliedIndex":900}},
		{"Endpoint":"https://10.0.0.2:2379","Status":{"header":{"member_id":2002,"revision":450},"dbSize":2048,"dbSizeInUse":1024,"leader":1001,"isLearner":true,"raftIndex":899,"raftAppliedIndex":800}}
	]`)
	st, err := ParseStatusJSON(statusRaw)
	if err != nil {
		t.Fatalf("ParseStatusJSON: %v", err)
	}
	if st.MemberID != 1001 || st.Leader != 1001 || st.Revision != 500 || st.IsLearner {
		t.Fatalf("unexpected status: %+v", st)
	}
	clusterSt, err := ParseClusterStatusJSON(statusRaw)
	if err != nil || len(clusterSt) != 2 || !clusterSt[1].IsLearner || clusterSt[1].RaftAppliedIndex != 800 {
		t.Fatalf("unexpected cluster status: len=%d err=%v %+v", len(clusterSt), err, clusterSt)
	}
	members, err := ParseMemberListJSON([]byte(`{"members":[{"ID":1001,"name":"c1","clientURLs":["https://10.0.0.1:2379"],"isLearner":false},{"ID":2002,"name":"c2","clientURLs":["https://10.0.0.2:2379"],"isLearner":true}]}`))
	if err != nil || len(members) != 2 || members[0].ID != 1001 || !members[1].IsLearner {
		t.Fatalf("ParseMemberListJSON: members=%+v err=%v", members, err)
	}
	health, err := ParseEndpointHealthJSON([]byte(`[{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},{"endpoint":"https://10.0.0.2:2379","health":false,"error":"timeout"}]`))
	if err != nil || len(health) != 2 || !health[0].Health || health[1].Health {
		t.Fatalf("ParseEndpointHealthJSON: health=%+v err=%v", health, err)
	}
	if got := FormatMemberID(8845123669947417847); got != "7ac0311d459d84f7" {
		t.Fatalf("FormatMemberID = %q", got)
	}
}

func TestRunAbortsOnCorruptAlarmUnlessAllowCorrupt(t *testing.T) {
	t.Run("corrupt_alarm_aborts_before_any_mutation", func(t *testing.T) {
		f := &fakeEtcd{
			alarms: "memberID:12345 alarm:CORRUPT\n",
			statusJSON: []string{
				statusJSON(100, 5000, 1000),
			},
		}
		cfg := testRig(f, nil, "")
		var out strings.Builder
		err := Run(context.Background(), cfg, &out)
		if err == nil || !strings.Contains(err.Error(), "CORRUPT") {
			t.Fatalf("Run err = %v, want CORRUPT abort", err)
		}
		for _, forbidden := range []string{"compact", "defrag", "alarm disarm", "put " + canaryKey} {
			if idx := callIndex(f.calls, forbidden); idx >= 0 {
				t.Fatalf("mutating call %q ran despite CORRUPT alarm: %v", forbidden, f.calls)
			}
		}
	})

	t.Run("alarm_list_error_fails_closed", func(t *testing.T) {
		f := &fakeEtcd{
			failAlarmList: true,
			statusJSON: []string{
				statusJSON(100, 5000, 1000),
			},
		}
		cfg := testRig(f, nil, "")
		var out strings.Builder
		err := Run(context.Background(), cfg, &out)
		if err == nil || !strings.Contains(err.Error(), "alarm list failed") {
			t.Fatalf("Run err = %v, want fail-closed alarm list error", err)
		}
		if idx := callIndex(f.calls, "compact"); idx >= 0 {
			t.Fatalf("compact ran when alarm list failed: %v", f.calls)
		}
	})

	t.Run("allow_corrupt_override_proceeds", func(t *testing.T) {
		f := &fakeEtcd{
			alarms: "memberID:12345 alarm:CORRUPT\n",
			statusJSON: []string{
				statusJSON(100, 5000, 1000),
				statusJSON(100, 1500, 1000),
				statusJSON(100, 1500, 1000),
			},
		}
		cfg := testRig(f, nil, "")
		cfg.AllowCorrupt = true
		var out strings.Builder
		if err := Run(context.Background(), cfg, &out); err != nil {
			t.Fatalf("Run with AllowCorrupt=true failed: %v\n%s", err, out.String())
		}
		if idx := callIndex(f.calls, "alarm disarm"); idx < 0 {
			t.Fatalf("expected alarm disarm with AllowCorrupt=true: %v", f.calls)
		}
	})
}
