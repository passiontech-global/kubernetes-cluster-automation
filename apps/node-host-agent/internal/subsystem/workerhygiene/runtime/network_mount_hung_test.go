// network_mount_hung_test.go — external -race tests for Wave-4 #10-L1
// Network/FUSE mount hung guard.
package runtime_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	whruntime "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func setupMountinfo(t *testing.T, e *env, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mountinfo")
	wdepstest.WriteFile(t, p, content)
	e.H.Cfg.MountinfoFile = p
	return p
}

func runMountHung(e *env, ctx context.Context) {
	e.H.Check(wdeps.CheckNetworkMountHung).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
}

func mountHungCycles(e *env, result string) float64 {
	return testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetworkMountHung, result))
}

func TestNetworkMountHungMountinfoParsingFilteringAndStackedDedupe(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()

	mi := strings.Join([]string{
		// Ignored local/pseudo filesystems.
		"20 1 0:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw",
		"21 20 0:2 / /run rw,nosuid - tmpfs tmpfs rw",
		"22 20 0:3 / /var/lib/overlay rw - overlay overlay rw",
		"23 20 0:4 / /sys/fs/fuse/connections rw - fusectl fusectl rw",
		"24 20 0:5 / /var/lib/lxcfs rw,nosuid - fuse.lxcfs lxcfs rw",
		// Probed network/FUSE filesystems (with variable optional fields and \040 space).
		"30 20 0:30 / /mnt/nfs3 rw shared:10 master:2 - nfs 10.0.0.1:/export rw",
		"31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw",
		"32 20 0:32 / /mnt/cifs rw - cifs //10.0.0.3/share rw",
		"33 20 0:33 / /mnt/smb3 rw - smb3 //10.0.0.4/share rw",
		"34 20 0:34 / /mnt/ceph rw - ceph 10.0.0.5:/vol rw",
		`35 20 0:35 / /mnt/ssh\040dir rw - fuse.sshfs user@host:/dir rw`,
		"36 20 0:36 / /mnt/s3 rw - fuse.s3fs bucket rw",
		// Stacked duplicate nfs4 mount -> probed only once.
		"37 31 0:37 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export2 rw",
		// Network mount shadowed by topmost ext4 -> 0 probes!
		"38 20 0:38 / /mnt/shadowed rw - nfs4 10.0.0.6:/old rw",
		"39 38 0:39 / /mnt/shadowed rw - ext4 /dev/vdb1 rw",
	}, "\n") + "\n"
	setupMountinfo(t, e, mi)

	var probed []string
	e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		if name != "stat" || len(args) != 3 || args[0] != "-f" || args[1] != "--" {
			t.Fatalf("unexpected HostExec call: %s %v", name, args)
		}
		probed = append(probed, args[2])
		return "ok", nil
	}

	runMountHung(e, ctx)

	want := []string{
		"/mnt/ceph",
		"/mnt/cifs",
		"/mnt/nfs3",
		"/mnt/nfs4",
		"/mnt/s3",
		"/mnt/smb3",
		"/mnt/ssh dir",
	}
	if !reflect.DeepEqual(probed, want) {
		t.Fatalf("probed mounts = %v, want %v", probed, want)
	}
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("healthy mounts must not raise LatchNetworkMountHung")
	}
}

func TestNetworkMountHungSingleCycleHysteresis(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 20 * time.Millisecond
	e.H.Cfg.TextfileDir = t.TempDir()

	setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")

	// Cycle 1: timeout -> streak 1/2, NO latch, NO textfile sample.
	e.MountStatErrs["/mnt/nfs4"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	e.H.WriteNodeAgentPromTextfile()

	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("single-cycle hang must NOT raise LatchNetworkMountHung")
	}
	if len(e.H.Series.NetworkMountHung) != 0 {
		t.Fatalf("single-cycle hang must NOT populate Series.NetworkMountHung: %+v", e.H.Series.NetworkMountHung)
	}
	if !strings.Contains(e.LogLines(t), "(check 1/2)") {
		t.Fatalf("expected (check 1/2) suspect line in log:\n%s", e.LogLines(t))
	}

	// Cycle 2: healthy -> resets streak to 0.
	delete(e.MountStatErrs, "/mnt/nfs4")
	runMountHung(e, ctx)

	// Cycle 3: single hang again -> still 1/2, must NOT raise latch.
	e.MountStatErrs["/mnt/nfs4"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("reset streak + single hang must NOT raise LatchNetworkMountHung")
	}
}

func TestNetworkMountHungIndefiniteHangBoundedGoroutinesAndRecovery(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 20 * time.Millisecond
	textDir := t.TempDir()
	e.H.Cfg.TextfileDir = textDir

	setupMountinfo(t, e, "31 20 0:31 / /mnt/hung-nfs rw - nfs4 10.0.0.2:/export rw\n")

	release := make(chan struct{})
	var releasedOnce sync.Once
	unblock := func() { releasedOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	var calls atomic.Int64
	var probeMode atomic.Int32 // 0 = block on release, 1 = healthy immediate
	e.HostExec = func(context.Context, time.Duration, string, ...string) (string, error) {
		calls.Add(1)
		if probeMode.Load() == 0 {
			// Simulate uninterruptible D-state hang ignoring pctx.
			<-release
		}
		return "ok", nil
	}

	initialGoroutines := runtime.NumGoroutine()

	// Cycle 1: spawns 1 goroutine that blocks; returns after ProbeTimeout (~20ms).
	runMountHung(e, ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("after cycle 1 calls = %d, want 1", got)
	}
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("cycle 1 must not latch yet")
	}

	// Cycles 2..6: must immediately treat mount as hung WITHOUT spawning
	// duplicate goroutines. Widen ProbeTimeout so the two outcomes are
	// separated by seconds instead of scheduler/filesystem noise: the
	// wedged probe ignores ctx, so only the in-flight short-circuit can
	// return early — a cycle that waits out the timer instead costs the
	// whole timeout. A cycle's own latch/log I/O has been observed to
	// reach ~164ms on a loaded CI runner, so the threshold sits at half
	// the widened timeout. Restored before the recovery phase below.
	const inFlightProbeTimeout = 3 * time.Second
	chk.ProbeTimeout = inFlightProbeTimeout
	for i := 2; i <= 6; i++ {
		start := time.Now()
		runMountHung(e, ctx)
		elapsed := time.Since(start)
		if elapsed >= inFlightProbeTimeout/2 {
			t.Fatalf("cycle %d took %v; expected immediate hung verdict while probe in-flight", i, elapsed)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("cycle %d spawned duplicate probe goroutine: calls=%d want 1", i, got)
		}
	}
	chk.ProbeTimeout = 20 * time.Millisecond
	if goroutines := runtime.NumGoroutine(); goroutines > initialGoroutines+2 {
		t.Fatalf("goroutines grew during repeated hung cycles: initial=%d now=%d", initialGoroutines, goroutines)
	}

	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected LatchNetworkMountHung after >= 2 cycles")
	}
	if !slices.Equal(e.H.Series.NetworkMountHung, []wdeps.NetworkMountHungEntry{
		{Mountpoint: "/mnt/hung-nfs", FSType: "nfs4"},
	}) {
		t.Fatalf("Series.NetworkMountHung = %+v", e.H.Series.NetworkMountHung)
	}
	e.H.WriteNodeAgentPromTextfile()
	promPath := filepath.Join(textDir, "node-agent-hygiene.prom")
	promBytes, err := os.ReadFile(promPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(promBytes), `node_agent_network_mount_hung{mountpoint="/mnt/hung-nfs",fstype="nfs4"} 1`) {
		t.Fatalf("missing hung mount metric in prom file:\n%s", string(promBytes))
	}

	// Unblock the wedged goroutine and verify clean recovery + zero goroutine leak.
	probeMode.Store(1)
	unblock()

	// Wait briefly for the background probe goroutine to exit and clear inflight.
	deadline := time.Now().Add(time.Second)
	for calls.Load() == 1 && time.Now().Before(deadline) {
		runMountHung(e, ctx)
		if calls.Load() >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := calls.Load(); got < 2 {
		t.Fatalf("expected fresh probe after wedged goroutine unblocked, calls=%d", got)
	}

	e.H.WriteNodeAgentPromTextfile()
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected LatchNetworkMountHung to clear after recovery")
	}
	if len(e.H.Series.NetworkMountHung) != 0 {
		t.Fatalf("expected empty Series.NetworkMountHung after recovery, got %+v", e.H.Series.NetworkMountHung)
	}
	promBytes, err = os.ReadFile(promPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(promBytes), "node_agent_network_mount_hung{") {
		t.Fatalf("stale node_agent_network_mount_hung sample leaked after recovery:\n%s", string(promBytes))
	}
	if !strings.Contains(e.LogLines(t), "STATE-EXIT: network-mount-hung") {
		t.Fatalf("expected STATE-EXIT: network-mount-hung in log:\n%s", e.LogLines(t))
	}

	// Allow runtime scheduler to reap exited goroutine and verify <= initialGoroutines.
	leakDeadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > initialGoroutines && time.Now().Before(leakDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if goroutines := runtime.NumGoroutine(); goroutines > initialGoroutines {
		t.Fatalf("possible goroutine leak: initial=%d after unblock=%d", initialGoroutines, goroutines)
	}
}

func TestNetworkMountHungUnmountAndMultiMountpointIndependence(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 20 * time.Millisecond
	textDir := t.TempDir()
	e.H.Cfg.TextfileDir = textDir

	miPath := setupMountinfo(t, e,
		"31 20 0:31 / /mnt/a rw - nfs4 10.0.0.2:/a rw\n"+
			"32 20 0:32 / /mnt/b rw - cifs //10.0.0.3/b rw\n")

	// Cycle 1: only B hangs (B=1, A=0).
	e.MountStatErrs["/mnt/b"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("cycle 1 B=1 must not latch")
	}

	// Cycle 2: A hangs too, B hangs again (A=1, B=2 -> B confirmed!).
	e.MountStatErrs["/mnt/a"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("cycle 2 B=2 must latch")
	}
	if !slices.Equal(e.H.Series.NetworkMountHung, []wdeps.NetworkMountHungEntry{
		{Mountpoint: "/mnt/b", FSType: "cifs"},
	}) {
		t.Fatalf("expected only /mnt/b confirmed, got %+v", e.H.Series.NetworkMountHung)
	}

	// Cycle 3: B recovers while A is healthy for a moment? No — keep A at streak 1
	// by simulating B recovering and A failing on cycle 3? Wait: if A hangs on cycle 3
	// A hits streak 2. To test A staying at streak 1 independently while B recovers,
	// test B=2, A=0 -> Cycle 3: A=1, B=0 (B recovers -> latch clears, A at 1) ->
	// Cycle 4: A=2 (A reaches 2 -> latch re-enters for A).
	delete(e.MountStatErrs, "/mnt/a")
	delete(e.MountStatErrs, "/mnt/b")
	runMountHung(e, ctx) // reset both
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected latch clear after both recover")
	}

	e.MountStatErrs["/mnt/b"] = context.DeadlineExceeded
	runMountHung(e, ctx) // B=1
	runMountHung(e, ctx) // B=2 -> latched
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected latch for B=2")
	}

	// Cycle: B recovers, A starts hanging (A=1, B=0 -> latch clears!).
	delete(e.MountStatErrs, "/mnt/b")
	e.MountStatErrs["/mnt/a"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected latch to exit when B recovered and A is only at 1/2")
	}

	// Next cycle: A hangs again -> A=2 -> latch re-enters for A only!
	runMountHung(e, ctx)
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected latch to re-enter when A reaches 2/2")
	}
	if !slices.Equal(e.H.Series.NetworkMountHung, []wdeps.NetworkMountHungEntry{
		{Mountpoint: "/mnt/a", FSType: "nfs4"},
	}) {
		t.Fatalf("expected only /mnt/a confirmed, got %+v", e.H.Series.NetworkMountHung)
	}

	// Unmount /mnt/a completely (no network mounts remain) -> clears latch, metrics, and streak!
	wdepstest.WriteFile(t, miPath, "20 1 0:1 / / rw - ext4 /dev/vda1 rw\n")
	runMountHung(e, ctx)
	e.H.WriteNodeAgentPromTextfile()
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected unmount to clear LatchNetworkMountHung")
	}
	if len(e.H.Series.NetworkMountHung) != 0 {
		t.Fatalf("expected unmount to clear Series.NetworkMountHung, got %+v", e.H.Series.NetworkMountHung)
	}
	promBytes, err := os.ReadFile(filepath.Join(textDir, "node-agent-hygiene.prom"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(promBytes), "node_agent_network_mount_hung{") {
		t.Fatalf("stale metric leaked after unmount:\n%s", string(promBytes))
	}

	// Remount /mnt/a while still failing -> must start at streak 1/2 (previous streak pruned on unmount).
	wdepstest.WriteFile(t, miPath, "31 20 0:31 / /mnt/a rw - nfs4 10.0.0.2:/a rw\n")
	runMountHung(e, ctx)
	if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected pruned streak after unmount so first hang after remount is 1/2")
	}
}

func TestNetworkMountHungFailClosedAborts(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 20 * time.Millisecond

	miPath := setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")
	e.MountStatErrs["/mnt/nfs4"] = context.DeadlineExceeded
	runMountHung(e, ctx)
	runMountHung(e, ctx)
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) || len(e.H.Series.NetworkMountHung) != 1 {
		t.Fatal("precondition failed: expected armed latch and series")
	}

	// 1. Non-timeout HostExec error (e.g., ENOENT) -> abort preserving latch & series.
	e.MountStatErrs["/mnt/nfs4"] = errors.Join(syscall.ENOENT, errors.New("stat binary missing"))
	runMountHung(e, ctx)
	if got := mountHungCycles(e, "abort"); got != 1 {
		t.Fatalf("non-timeout abort cycles = %v, want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) || len(e.H.Series.NetworkMountHung) != 1 {
		t.Fatal("non-timeout probe error must preserve latch and series")
	}

	// 2. HostExecFn == nil -> abort preserving latch & series.
	savedExec := e.H.Cfg.Seams.Host.HostExecFn
	e.H.Cfg.Seams.Host.HostExecFn = nil
	runMountHung(e, ctx)
	e.H.Cfg.Seams.Host.HostExecFn = savedExec
	if got := mountHungCycles(e, "abort"); got != 2 {
		t.Fatalf("nil HostExecFn abort cycles = %v, want 2", got)
	}
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) || len(e.H.Series.NetworkMountHung) != 1 {
		t.Fatal("nil HostExecFn must preserve latch and series")
	}

	// 3. Canceled ctx -> abort preserving latch & series.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	runMountHung(e, cctx)
	if got := mountHungCycles(e, "abort"); got != 3 {
		t.Fatalf("canceled ctx abort cycles = %v, want 3", got)
	}
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) || len(e.H.Series.NetworkMountHung) != 1 {
		t.Fatal("canceled ctx must preserve latch and series")
	}

	// 4. Unreadable mountinfo -> abort preserving latch & series.
	if err := os.Remove(miPath); err != nil {
		t.Fatal(err)
	}
	runMountHung(e, ctx)
	if got := mountHungCycles(e, "abort"); got != 4 {
		t.Fatalf("unreadable mountinfo abort cycles = %v, want 4", got)
	}
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) || len(e.H.Series.NetworkMountHung) != 1 {
		t.Fatal("unreadable mountinfo must preserve latch and series")
	}
}

func TestNetworkMountHungErrWaitDelayPreventsProcessLeak(t *testing.T) {
	t.Run("tracked_d_state_pid_holds_inflight_until_exit_and_guards_pid_reuse", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
		chk.ProbeTimeout = 100 * time.Millisecond

		setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")

		var statCalls atomic.Int32
		e.HostExec = func(_ context.Context, _ time.Duration, name string, _ ...string) (string, error) {
			if name == "stat" {
				n := statCalls.Add(1)
				if n == 1 {
					// Simulate an unkillable D-state stat child appearing before WaitDelay triggers.
					// Fields[0]=state(D) ... Fields[19]=starttime(999999).
					wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "54321", "stat"),
						"54321 (stat) D 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 999999 0\n")
					return "", exec.ErrWaitDelay
				}
				return "nfs\n", nil
			}
			return "", nil
		}

		// Cycle 1: spawns probe #1, gets ErrWaitDelay -> mountProbeHung (1/2).
		runMountHung(e, ctx)
		if statCalls.Load() != 1 {
			t.Fatalf("statCalls after cycle 1 = %d, want 1", statCalls.Load())
		}
		if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected latch not armed after 1/2")
		}

		// Cycle 2: D-state PID 54321 is still live in /proc -> MUST NOT spawn another stat child!
		runMountHung(e, ctx)
		if statCalls.Load() != 1 {
			t.Fatalf("leaked extra stat subprocess while D-state child live: statCalls=%d want 1", statCalls.Load())
		}
		if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected latch armed on cycle 2 while inflight D-state child held")
		}

		// Simulate PID 54321 exited and reused by unrelated process (new comm & starttime at Fields[19]).
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "54321", "stat"),
			"54321 (sleep) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1000555 0\n")

		// Cycle 3: tracked child exited (starttime/comm changed) -> re-probes once and recovers!
		runMountHung(e, ctx)
		if statCalls.Load() != 2 {
			t.Fatalf("statCalls after D-state child exited = %d, want 2", statCalls.Load())
		}
		if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected latch exit once tracked D-state child exited and mount recovered")
		}
	})

	t.Run("wait_delay_without_proc_pid_holds_until_fallback_expiry", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
		chk.ProbeTimeout = 100 * time.Millisecond
		chk.WaitDelayHold = 5 * time.Minute

		setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")

		var statCalls atomic.Int32
		e.HostExec = func(_ context.Context, _ time.Duration, name string, _ ...string) (string, error) {
			if name == "stat" {
				if statCalls.Add(1) == 1 {
					return "", exec.ErrWaitDelay
				}
				return "nfs\n", nil
			}
			return "", nil
		}

		runMountHung(e, ctx)
		// Cycle 2 inside fallback hold (even with no /proc entry matched): no extra child spawned.
		e.Now = e.Now.Add(2 * time.Minute)
		runMountHung(e, ctx)
		if statCalls.Load() != 1 {
			t.Fatalf("spawned probe inside WaitDelay fallback hold: statCalls=%d want 1", statCalls.Load())
		}
		if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected latch armed while fallback hold active")
		}

		// After WaitDelayHold expires: re-probes cleanly and clears latch.
		e.Now = e.Now.Add(4 * time.Minute)
		runMountHung(e, ctx)
		if statCalls.Load() != 2 {
			t.Fatalf("expected re-probe after WaitDelayHold expiry: statCalls=%d want 2", statCalls.Load())
		}
		if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected recovery after WaitDelayHold expiry")
		}
	})
}

func runMountEnv(e *env, ctx context.Context, ce *wdeps.CycleEnv) {
	e.H.Check(wdeps.CheckNetworkMountHung).Run(ctx, ce)
}

func TestNetworkMountStaleDetectionMetricsAndRecovery(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 100 * time.Millisecond

	textDir := t.TempDir()
	e.H.Cfg.TextfileDir = textDir

	const podUID1 = "11111111-2222-3333-4444-555555555555"
	const podUID2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	staleNFS := "/var/lib/k0s/kubelet/pods/" + podUID1 + "/volumes/kubernetes.io~nfs/pv-stale"
	staleFUSE := "/var/lib/k0s/kubelet/pods/" + podUID2 + "/volumes/kubernetes.io~csi/fuse-stale/mount"
	hungCeph := "/mnt/hung-ceph"
	healthyNFS := "/mnt/healthy-nfs"

	miPath := setupMountinfo(t, e, strings.Join([]string{
		"30 20 0:30 / " + staleNFS + " rw - nfs4 10.0.0.1:/export rw",
		"31 20 0:31 / " + staleFUSE + " rw - fuse.s3fs bucket rw",
		"32 20 0:32 / " + hungCeph + " rw - ceph 10.0.0.2:/vol rw",
		"33 20 0:33 / " + healthyNFS + " rw - nfs4 10.0.0.3:/ok rw",
	}, "\n")+"\n")

	e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		if name != "stat" || len(args) != 3 {
			t.Fatalf("unexpected HostExec: %s %v", name, args)
		}
		mp := args[2]
		switch mp {
		case staleNFS:
			return "stat: cannot read file system information for '" + mp + "': Stale file handle\n", errors.New("exit status 1")
		case staleFUSE:
			return "stat: cannot read file system information for '" + mp + "': Transport endpoint is not connected\n", errors.New("exit status 1")
		case hungCeph:
			return "", context.DeadlineExceeded
		case healthyNFS:
			return "nfs4\n", nil
		default:
			return "", fmt.Errorf("unexpected mount %s", mp)
		}
	}

	// Cycle 1: ESTALE/ENOTCONN MUST NOT abort sibling hung/healthy checks, and streak=1/2 does not latch yet.
	runMountHung(e, ctx)
	if got := mountHungCycles(e, "abort"); got != 0 {
		t.Fatalf("stale errors aborted cycle (abort=%v, want 0)", got)
	}
	if e.H.State.Exists(latchdefs.LatchNetworkMountStale) || e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("latches must not fire on cycle 1/2")
	}

	// Cycle 2: both stale and hung reach 2/2 and fire independently; default OFF never calls umount.
	runMountHung(e, ctx)
	if !e.H.State.Exists(latchdefs.LatchNetworkMountStale) {
		t.Fatal("expected LatchNetworkMountStale after 2 consecutive ESTALE/ENOTCONN cycles")
	}
	if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected sibling LatchNetworkMountHung to remain active alongside stale mounts")
	}
	if e.SDRan("umount") {
		t.Fatalf("umount ran when opt-in is disabled by default: %v", e.SDCmds)
	}
	wantStale := []wdeps.NetworkMountStaleEntry{
		{Mountpoint: staleNFS, FSType: "nfs4", PodUID: podUID1},
		{Mountpoint: staleFUSE, FSType: "fuse.s3fs", PodUID: podUID2},
	}
	if !slices.Equal(e.H.Series.NetworkMountStale, wantStale) {
		t.Fatalf("Series.NetworkMountStale = %+v, want %+v", e.H.Series.NetworkMountStale, wantStale)
	}
	e.H.WriteNodeAgentPromTextfile()
	promBytes, err := os.ReadFile(filepath.Join(textDir, "node-agent-hygiene.prom"))
	if err != nil {
		t.Fatal(err)
	}
	promStr := string(promBytes)
	for _, want := range []string{
		fmt.Sprintf(`node_agent_network_mount_stale{mountpoint=%q,fstype="nfs4",pod_uid=%q} 1`, staleNFS, podUID1),
		fmt.Sprintf(`node_agent_network_mount_stale{mountpoint=%q,fstype="fuse.s3fs",pod_uid=%q} 1`, staleFUSE, podUID2),
		fmt.Sprintf(`node_agent_network_mount_hung{mountpoint=%q,fstype="ceph"} 1`, hungCeph),
	} {
		if !strings.Contains(promStr, want) {
			t.Fatalf("missing series %q in prom textfile:\n%s", want, promStr)
		}
	}

	// Also verify typed syscall.ESTALE / syscall.ENOTCONN matching recovers cleanly once fixed.
	e.HostExec = func(_ context.Context, _ time.Duration, _ string, args ...string) (string, error) {
		switch args[2] {
		case staleNFS:
			return "", syscall.ESTALE
		case staleFUSE:
			return "ok", nil
		default:
			return "ok", nil
		}
	}
	// Cycle 3: staleFUSE & hungCeph recover, staleNFS stays stale -> only staleNFS remains in Series.NetworkMountStale.
	runMountHung(e, ctx)
	if !e.H.State.Exists(latchdefs.LatchNetworkMountStale) || e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
		t.Fatal("expected LatchNetworkMountStale active for remaining staleNFS and LatchNetworkMountHung cleared")
	}
	if !slices.Equal(e.H.Series.NetworkMountStale, []wdeps.NetworkMountStaleEntry{
		{Mountpoint: staleNFS, FSType: "nfs4", PodUID: podUID1},
	}) {
		t.Fatalf("unexpected remaining NetworkMountStale: %+v", e.H.Series.NetworkMountStale)
	}

	// Recover remaining mount -> latch exits and textfile prunes all stale series.
	wdepstest.WriteFile(t, miPath, "33 20 0:33 / "+healthyNFS+" rw - nfs4 10.0.0.3:/ok rw\n")
	runMountHung(e, ctx)
	e.H.WriteNodeAgentPromTextfile()
	if e.H.State.Exists(latchdefs.LatchNetworkMountStale) || len(e.H.Series.NetworkMountStale) != 0 {
		t.Fatal("expected LatchNetworkMountStale and series cleared after recovery")
	}
	promBytes, err = os.ReadFile(filepath.Join(textDir, "node-agent-hygiene.prom"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(promBytes), "node_agent_network_mount_stale{") {
		t.Fatalf("stale sample remained in prom textfile:\n%s", string(promBytes))
	}
}

func TestNetworkMountStaleOptInOrphanUmountSafetyAndBounds(t *testing.T) {
	ctx := context.Background()

	t.Run("fail_closed_gates_protect_live_pinned_and_inconclusive", func(t *testing.T) {
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{Key: "weave.works/kured-node-reboot", Effect: corev1.TaintEffectNoSchedule}},
			},
		}
		e := fixture(t, node)
		e.H.Cfg.Runtime.StaleMountUmountEnabled = true

		const liveUID = "11111111-1111-1111-1111-111111111111"
		const taskUID = "22222222-2222-2222-2222-222222222222"
		const fdUID = "33333333-3333-3333-3333-333333333333"
		const freeUID = "44444444-4444-4444-4444-444444444444"

		mpLive := filepath.Join(e.KubepodsDir, liveUID, "volumes", "kubernetes.io~nfs", "v1")
		mpTask := filepath.Join(e.KubepodsDir, taskUID, "volumes", "kubernetes.io~nfs", "v2")
		mpFD := filepath.Join(e.KubepodsDir, fdUID, "volumes", "kubernetes.io~csi", "v3")
		mpFree := filepath.Join(e.KubepodsDir, freeUID, "volumes", "kubernetes.io~nfs", "v4")
		mpHost := "/mnt/host-non-pod-stale"

		setupMountinfo(t, e, strings.Join([]string{
			"30 20 0:30 / " + mpLive + " rw - nfs4 10.0.0.1:/a rw",
			"31 20 0:31 / " + mpTask + " rw - nfs4 10.0.0.1:/b rw",
			"32 20 0:32 / " + mpFD + " rw - fuse.sshfs x:/c rw",
			"33 20 0:33 / " + mpFree + " rw - nfs4 10.0.0.1:/d rw",
			"34 20 0:34 / " + mpHost + " rw - nfs4 10.0.0.1:/host rw",
		}, "\n")+"\n")
		e.MountStatErrs[mpLive] = syscall.ESTALE
		e.MountStatErrs[mpTask] = syscall.ESTALE
		e.MountStatErrs[mpFD] = syscall.ENOTCONN
		e.MountStatErrs[mpFree] = syscall.ESTALE
		e.MountStatErrs[mpHost] = syscall.ESTALE
		e.SDReply.Set("umount", "")

		// PID 9001 holds an open FD inside mpFD.
		fdDir := filepath.Join(e.ProcDir, "9001", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(mpFD, "data.bin"), filepath.Join(fdDir, "3")); err != nil {
			t.Fatal(err)
		}

		// 1. APIOK=false fails closed even when streak confirms.
		ceAPIDown := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        false,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, true },
		}
		runMountEnv(e, ctx, ceAPIDown)
		runMountEnv(e, ctx, ceAPIDown)
		if !e.H.State.Exists(latchdefs.LatchNetworkMountStale) {
			t.Fatal("expected LatchNetworkMountStale armed on cycle 2")
		}
		if e.SDRan("umount") {
			t.Fatalf("umount ran with APIOK=false: %v", e.SDCmds)
		}

		// 2. Incomplete TasksOnce fails closed.
		ceTasksBad := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{UID: types.UID(liveUID)}}},
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
		}
		runMountEnv(e, ctx, ceTasksBad)
		if e.SDRan("umount") {
			t.Fatalf("umount ran with incomplete TasksOnce: %v", e.SDCmds)
		}

		// 3. Maintenance hold (kured taint) suppresses umount.
		e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
		ceLiveAll := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{UID: types.UID(liveUID)}}},
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{taskUID: {{ID: "t1", UID: taskUID, Live: true}}}, true
			},
		}
		runMountEnv(e, ctx, ceLiveAll)
		if e.SDRan("umount") {
			t.Fatalf("umount ran while held by kured maintenance taint: %v", e.SDCmds)
		}
		e.H.Cfg.Coord = nil

		// 4. Lift hold: ONLY mpFree is unmounted; liveUID (pod alive), taskUID (task alive), fdUID (open fd), mpHost (non-pod) stay untouched.
		runMountEnv(e, ctx, ceLiveAll)
		if !e.SDRan("umount -l -- " + mpFree) {
			t.Fatalf("expected lazy umount of truly orphaned %s, cmds=%v", mpFree, e.SDCmds)
		}
		for _, protected := range []string{mpLive, mpTask, mpFD, mpHost} {
			if e.SDRan("umount -l -- " + protected) {
				t.Fatalf("protected mount %s was wrongly unmounted; cmds=%v", protected, e.SDCmds)
			}
		}
	})

	t.Run("proc_fd_incomplete_fails_closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Runtime.StaleMountUmountEnabled = true
		const freeUID = "55555555-5555-5555-5555-555555555555"
		mpFree := filepath.Join(e.KubepodsDir, freeUID, "volumes", "kubernetes.io~nfs", "v1")
		setupMountinfo(t, e, "30 20 0:30 / "+mpFree+" rw - nfs4 10.0.0.1:/d rw\n")
		e.MountStatErrs[mpFree] = syscall.ESTALE
		e.SDReply.Set("umount", "")

		fdDir := filepath.Join(e.ProcDir, "9002", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fdDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}
		runMountEnv(e, ctx, ce)
		runMountEnv(e, ctx, ce)
		if e.SDRan("umount") {
			t.Fatalf("umount ran despite unreadable /proc/9002/fd: %v", e.SDCmds)
		}
	})

	t.Run("wd_sig_opt_in_max2_cap_and_15m_cooldown", func(t *testing.T) {
		e := fixture(t)
		wd, err := watchdogconf.Parse([]byte("WD_SIG_STALE_MOUNT_UMOUNT=on\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd

		const uid1 = "66666666-6666-6666-6666-666666666661"
		const uid2 = "66666666-6666-6666-6666-666666666662"
		const uid3 = "66666666-6666-6666-6666-666666666663"
		mp1 := filepath.Join(e.KubepodsDir, uid1, "volumes", "kubernetes.io~nfs", "v1")
		mp2 := filepath.Join(e.KubepodsDir, uid2, "volumes", "kubernetes.io~nfs", "v2")
		mp3 := filepath.Join(e.KubepodsDir, uid3, "volumes", "kubernetes.io~nfs", "v3")
		miPath := setupMountinfo(t, e, strings.Join([]string{
			"30 20 0:30 / " + mp1 + " rw - nfs4 10.0.0.1:/1 rw",
			"31 20 0:31 / " + mp2 + " rw - nfs4 10.0.0.1:/2 rw",
			"32 20 0:32 / " + mp3 + " rw - nfs4 10.0.0.1:/3 rw",
		}, "\n")+"\n")
		e.MountStatErrs[mp1] = syscall.ESTALE
		e.MountStatErrs[mp2] = syscall.ESTALE
		e.MountStatErrs[mp3] = syscall.ESTALE
		e.SDReply.Set("umount", "")

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}
		runMountEnv(e, ctx, ce)
		runMountEnv(e, ctx, ce)

		// Max 2 per cycle: mp1 + mp2 unmounted, mp3 deferred; Latch remains active for mp3.
		if !e.SDRan("umount -l -- "+mp1) || !e.SDRan("umount -l -- "+mp2) || e.SDRan("umount -l -- "+mp3) {
			t.Fatalf("expected exactly mp1+mp2 unmounted in cycle 2 (max 2/cycle); cmds=%v", e.SDCmds)
		}
		if !e.H.State.Exists(latchdefs.LatchNetworkMountStale) {
			t.Fatal("expected LatchNetworkMountStale active while mp3 remains")
		}

		// Cycle 3: simulate mp1 still returning in mountinfo (even after 2 cycles) -> cooldown suppresses re-umounting mp1 within 15m, while mp3 gets unmounted.
		runMountEnv(e, ctx, ce) // mp3 is 3rd consecutive stale, unmounted; mp1/mp2 streaks were reset on umount (1/2)
		if !e.SDRan("umount -l -- " + mp3) {
			t.Fatalf("expected mp3 unmounted in cycle 3; cmds=%v", e.SDCmds)
		}
		// Keep only mp1 for cooldown check: after 2 cycles inside 15m, cooldown blocks re-umounting mp1.
		wdepstest.WriteFile(t, miPath, "30 20 0:30 / "+mp1+" rw - nfs4 10.0.0.1:/1 rw\n")
		e.SDCmds = nil
		e.Now = e.Now.Add(5 * time.Minute)
		runMountEnv(e, ctx, ce)
		if e.SDRan("umount") {
			t.Fatalf("15m cooldown failed to suppress repeat umount of mp1: %v", e.SDCmds)
		}

		// After 15m cooldown passes, mp1 unmounts again.
		e.Now = e.Now.Add(16 * time.Minute)
		runMountEnv(e, ctx, ce)
		if !e.SDRan("umount -l -- " + mp1) {
			t.Fatalf("expected mp1 umount after 15m cooldown elapsed; cmds=%v", e.SDCmds)
		}
	})
}

func TestNetworkMountHungResetsPrePIDsAfterHungMount(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 100 * time.Millisecond
	chk.WaitDelayHold = 5 * time.Millisecond

	setupMountinfo(t, e,
		"31 20 0:31 / /mnt/a rw - nfs4 10.0.0.1:/a rw\n"+
			"32 20 0:32 / /mnt/b rw - nfs4 10.0.0.2:/b rw\n")

	var callsA, callsB atomic.Int32
	e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		if name != "stat" {
			return "", nil
		}
		target := args[len(args)-1]
		switch target {
		case "/mnt/a":
			if callsA.Add(1) == 1 {
				wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "54321", "stat"),
					"54321 (stat) D 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 999999 0\n")
				return "", exec.ErrWaitDelay
			}
			return "nfs\n", nil
		case "/mnt/b":
			if callsB.Add(1) == 1 {
				return "", exec.ErrWaitDelay
			}
			return "nfs\n", nil
		}
		return "", nil
	}

	// Cycle 1: /mnt/a spawns PID 54321 and hangs (WaitDelay); /mnt/b also gets WaitDelay
	// but spawns no child PID. prePIDs must reset between /mnt/a and /mnt/b so PID 54321
	// is NOT misattributed to /mnt/b.
	runMountHung(e, ctx)
	if callsA.Load() != 1 || callsB.Load() != 1 {
		t.Fatalf("cycle 1 calls=(%d,%d), want (1,1)", callsA.Load(), callsB.Load())
	}

	// Wait past /mnt/b's short WaitDelayHold while PID 54321 remains alive for /mnt/a.
	e.Now = e.Now.Add(15 * time.Millisecond)

	// Cycle 2: /mnt/a stays pinned by live PID 54321 (callsA==1), while /mnt/b must
	// re-probe and recover (callsB==2).
	runMountHung(e, ctx)
	if callsA.Load() != 1 {
		t.Fatalf("/mnt/a re-probed while PID 54321 alive: callsA=%d want 1", callsA.Load())
	}
	if callsB.Load() != 2 {
		t.Fatalf("/mnt/b remained falsely pinned by /mnt/a's leaked PID 54321: callsB=%d want 2", callsB.Load())
	}
}

func TestNetworkMountHungOptInUmountFreshRecheck(t *testing.T) {
	t.Run("fresh_mountinfo_empty_fails_closed", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		e.H.Cfg.Runtime.StaleMountUmountEnabled = true
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")

		cachedMI := "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n"
		var umounts int
		e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			if name == "stat" {
				return "", errors.New("timed out")
			}
			if name == "umount" {
				umounts++
			}
			return "", nil
		}

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			MountinfoOnce: func() ([]byte, error) {
				return []byte(cachedMI), nil
			},
		}
		chk := e.H.Check(wdeps.CheckNetworkMountHung)
		chk.Run(ctx, ce)
		chk.Run(ctx, ce)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(ctx, ce)
		if umounts != 0 {
			t.Fatalf("expected fail-closed 0 umount calls on empty fresh mountinfo, got %d", umounts)
		}
	})

	t.Run("fresh_proc_fd_opened_after_pids_cache_aborts_umount", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		e.H.Cfg.Runtime.StaleMountUmountEnabled = true
		setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")

		fdDir := filepath.Join(e.ProcDir, "7777", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/mnt/nfs4/openfile", filepath.Join(fdDir, "0")); err != nil {
			t.Fatal(err)
		}

		var umounts int
		e.HostExec = func(_ context.Context, _ time.Duration, name string, _ ...string) (string, error) {
			if name == "stat" {
				return "", errors.New("timed out")
			}
			if name == "umount" {
				umounts++
			}
			return "", nil
		}

		ce := &wdeps.CycleEnv{
			WorkerActive:  true,
			APIOK:         true,
			MemoPodCgroup: true,
			PidsOnce:      func() []int { return nil },
			PidsOK:        func() bool { return true },
		}
		chk := e.H.Check(wdeps.CheckNetworkMountHung)
		chk.Run(ctx, ce)
		chk.Run(ctx, ce)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(ctx, ce)
		if umounts != 0 {
			t.Fatalf("expected fresh /proc/*/fd check to abort umount, got %d", umounts)
		}
	})
}

func TestNetworkMountHungUnrelatedPPIDAndInflightPrune(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
	chk.ProbeTimeout = 100 * time.Millisecond
	chk.WaitDelayHold = 10 * time.Minute

	setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")

	// Unrelated sleeping stat process owned by PPID=99999 (!= self and != 1).
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "55555", "stat"),
		"55555 (stat) S 99999 55555 55555 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 111 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "55555", "cmdline"),
		"stat\x00-f\x00-c\x00%T\x00/mnt/nfs4\x00")

	var statCalls atomic.Int32
	e.HostExec = func(_ context.Context, _ time.Duration, name string, _ ...string) (string, error) {
		if name == "stat" {
			if statCalls.Add(1) == 1 {
				return "", exec.ErrWaitDelay
			}
			return "nfs\n", nil
		}
		return "", nil
	}

	// Cycle 1: spawns stat -> ErrWaitDelay. Unrelated PID 55555 must NOT be latched into inflight.
	runMountHung(e, ctx)
	if statCalls.Load() != 1 {
		t.Fatalf("cycle 1 statCalls=%d want 1", statCalls.Load())
	}

	// Cycle 2 (+11m > WaitDelayHold, with /proc/55555 STILL alive): unmount /mnt/nfs4 so
	// pruneInflightUnmounted runs even when len(targets) == 0 and drops /mnt/nfs4.
	e.Now = e.Now.Add(11 * time.Minute)
	setupMountinfo(t, e, "30 20 8:1 / / rw - ext4 /dev/sda1 rw\n")
	runMountHung(e, ctx)

	// Cycle 3: re-mount /mnt/nfs4 while /proc/55555 is STILL present -> must re-probe!
	setupMountinfo(t, e, "31 20 0:31 / /mnt/nfs4 rw - nfs4 10.0.0.2:/export rw\n")
	runMountHung(e, ctx)
	if statCalls.Load() != 2 {
		t.Fatalf("expected re-probe after unmount pruned inflight entry (and unrelated PPID ignored), statCalls=%d want 2", statCalls.Load())
	}
}

func TestNetworkMountHungIsolatesInconclusiveFUSEAndBoundsRoundBudget(t *testing.T) {
	t.Run("rootless_fuse_eacces_does_not_blind_hung_nfs_mount", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
		chk.ProbeTimeout = 30 * time.Millisecond

		setupMountinfo(t, e, strings.Join([]string{
			"30 20 0:30 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw",
			"31 20 0:31 / /mnt/hung-nfs rw - nfs4 10.0.0.2:/export rw",
		}, "\n")+"\n")

		e.MountStatErrs["/run/user/1000/gvfs"] = syscall.EACCES
		e.MountStatErrs["/mnt/hung-nfs"] = context.DeadlineExceeded

		// Cycle 1: FUSE is EACCES (inconclusive), NFS hits 1/2 -> check completes (not node-wide abort).
		runMountHung(e, ctx)
		if got := mountHungCycles(e, "abort"); got != 0 {
			t.Fatalf("mixed FUSE EACCES + hung NFS aborted cycle: abort=%v want 0", got)
		}
		if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("cycle 1/2 must not latch yet")
		}

		// Cycle 2: NFS reaches 2/2 -> LatchNetworkMountHung arms despite sibling FUSE EACCES!
		runMountHung(e, ctx)
		if !e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected LatchNetworkMountHung for /mnt/hung-nfs despite rootless FUSE EACCES")
		}
		if !slices.Equal(e.H.Series.NetworkMountHung, []wdeps.NetworkMountHungEntry{
			{Mountpoint: "/mnt/hung-nfs", FSType: "nfs4"},
		}) {
			t.Fatalf("Series.NetworkMountHung = %+v, want [/mnt/hung-nfs]", e.H.Series.NetworkMountHung)
		}

		// Cycle 3: NFS recovers while rootless FUSE still returns EACCES -> latch clears cleanly.
		delete(e.MountStatErrs, "/mnt/hung-nfs")
		runMountHung(e, ctx)
		if e.H.State.Exists(latchdefs.LatchNetworkMountHung) {
			t.Fatal("expected LatchNetworkMountHung cleared once /mnt/hung-nfs recovered")
		}
	})

	t.Run("round_budget_bounds_multi_mount_outage_wall_time", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		chk := e.H.Check(wdeps.CheckNetworkMountHung).(*whruntime.NetworkMountHungCheck)
		chk.ProbeTimeout = 150 * time.Millisecond
		chk.RoundBudget = 200 * time.Millisecond

		var lines []string
		for i := range 6 {
			lines = append(lines, fmt.Sprintf("%d 20 0:%d / /mnt/nfs-%d rw - nfs4 10.0.0.%d:/export rw",
				30+i, 30+i, i, i+1))
		}
		setupMountinfo(t, e, strings.Join(lines, "\n")+"\n")

		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		var probed atomic.Int32
		e.HostExec = func(pctx context.Context, _ time.Duration, _ string, _ ...string) (string, error) {
			probed.Add(1)
			select {
			case <-pctx.Done():
				return "", pctx.Err()
			case <-release:
				return "ok", nil
			}
		}

		start := time.Now()
		runMountHung(e, ctx)
		elapsed := time.Since(start)
		// Without RoundBudget, 6 * 150ms = >=900ms. With 200ms RoundBudget, at most ~2 mounts run.
		if probed.Load() >= 4 {
			t.Fatalf("expected RoundBudget to stop probing well before all 6 mounts ran, probed=%d (elapsed=%v)",
				probed.Load(), elapsed)
		}
		if elapsed >= 750*time.Millisecond {
			t.Fatalf("round took %v, expected bounded well below 6*150ms=900ms", elapsed)
		}
	})
}
