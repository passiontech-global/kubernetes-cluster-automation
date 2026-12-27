package guards_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestR12NetfilterGuardCmdlineAndStatEACCES(t *testing.T) {
	setupNetfilterProc := func(t *testing.T, e *env, pid int, comm, state string, argv []string, age time.Duration) {
		t.Helper()
		const hz = 100
		startJiffies := int64(1000)
		uptimeSec := startJiffies/hz + int64(age.Seconds())
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "uptime"), fmt.Sprintf("%d.0 0\n", uptimeSec))
		pdir := filepath.Join(e.ProcDir, strconv.Itoa(pid))
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			fmt.Sprintf("%d (%s) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n",
				pid, comm, state, startJiffies))
		if len(argv) > 0 {
			var cmd string
			for _, a := range argv {
				cmd += a + "\x00"
			}
			wdepstest.WriteFile(t, filepath.Join(pdir, "cmdline"), cmd)
		}
		old := e.Now.Add(-age)
		if err := os.Chtimes(pdir, old, old); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("nft_monitor_cmdline_0000_no_kill_and_aborts", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 2
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		setupNetfilterProc(t, e, 6201, "nft", "S", []string{"nft", "monitor"}, 2*time.Hour)

		cmdPath := filepath.Join(e.ProcDir, "6201", "cmdline")
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6201} },
			PidsOK:       func() bool { return true },
		}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if len(e.Kills) != 0 {
			t.Fatalf("falsely SIGKILLed nft monitor on cmdline EACCES: %+v", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 2 {
			t.Fatalf("abort=%v want 2", got)
		}

		if err := os.Chmod(cmdPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), ce)
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kill after cmdline restored: %+v", e.Kills)
		}
	})

	t.Run("stat_0000_preserves_streak_and_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 2
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		setupNetfilterProc(t, e, 6210, "iptables", "S", []string{"iptables", "-L"}, 2*time.Hour)

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6210} },
			PidsOK:       func() bool { return true },
		}
		chk.Run(context.Background(), ce) // streak = 1
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kill on cycle 1: %+v", e.Kills)
		}

		statPath := filepath.Join(e.ProcDir, "6210", "stat")
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk.Run(context.Background(), ce) // abort, preserves streak=1
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}

		if err := os.Chmod(statPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), ce) // streak = 2 -> SIGKILL
		if len(e.Kills) != 1 || e.Kills[0].PID != 6210 {
			t.Fatalf("kills=%+v want PID 6210 killed from preserved streak", e.Kills)
		}

		// Exited PID (ENOENT) drops streak cleanly without aborting.
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "6210"))
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1 (ENOENT should not abort)", got)
		}
	})
}

func runWithFIFOGuard(t *testing.T, fifoPath string, fn func()) {
	t.Helper()
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifoPath, os.O_RDWR, 0); err == nil {
			_ = f.Close()
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked opening FIFO %s (violates D/Z/X mmBlocked safety)", fifoPath)
	}
}

func TestR14NetfilterGuardDStateNftSafety(t *testing.T) {
	setupStat := func(t *testing.T, e *env, pid int, comm, state string, age time.Duration) string {
		t.Helper()
		const hz = 100
		startJiffies := int64(1000)
		uptimeSec := startJiffies/hz + int64(age.Seconds())
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "uptime"), fmt.Sprintf("%d.0 0\n", uptimeSec))
		pdir := filepath.Join(e.ProcDir, strconv.Itoa(pid))
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			fmt.Sprintf("%d (%s) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n",
				pid, comm, state, startJiffies))
		if age > 0 {
			old := e.Now.Add(-age)
			if err := os.Chtimes(pdir, old, old); err != nil {
				t.Fatal(err)
			}
		}
		return pdir
	}

	t.Run("dstate_nft_fifo_cmdline_never_opened_and_logs_dstate", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 1
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		pdir := setupStat(t, e, 6300, "nft", "D", 0)
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6300} },
			PidsOK:       func() bool { return true },
		}
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), ce)
		})

		if len(e.Kills) != 0 {
			t.Fatalf("D-state nft must not be SIGKILLed: %+v", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 0 {
			t.Fatalf("abort=%v want 0", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
		if logs := e.LogLines(t); !strings.Contains(logs, "uninterruptible D-state") {
			t.Fatalf("missing uninterruptible D-state log:\n%s", logs)
		}
	})

	t.Run("dstate_nft_cmdline_0000_logs_dstate_and_records_ok", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 1
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		pdir := setupStat(t, e, 6301, "nft", "D", 0)
		cmdPath := filepath.Join(pdir, "cmdline")
		wdepstest.WriteFile(t, cmdPath, "nft\x00add\x00table\x00")
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6301} },
			PidsOK:       func() bool { return true },
		})

		if len(e.Kills) != 0 {
			t.Fatalf("D-state nft must not be SIGKILLed: %+v", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 0 {
			t.Fatalf("abort=%v want 0", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
		if logs := e.LogLines(t); !strings.Contains(logs, "uninterruptible D-state") {
			t.Fatalf("missing uninterruptible D-state log:\n%s", logs)
		}
	})

	t.Run("sstate_nft_monitor_0000_aborts_and_readable_still_works", func(t *testing.T) {
		// Readable S-state nft monitor is excluded; readable S-state non-monitor nft is killed.
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 1
		e.H.Cfg.Wave2.NetfilterGuardHungCmdSec = 1
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0

		pMon := setupStat(t, e, 6302, "nft", "S", 0)
		wdepstest.WriteFile(t, filepath.Join(pMon, "cmdline"), "nft\x00monitor\x00")
		old := e.Now.Add(-2 * time.Hour)
		if err := os.Chtimes(pMon, old, old); err != nil {
			t.Fatal(err)
		}
		pAdd := setupStat(t, e, 6303, "nft", "S", 0)
		wdepstest.WriteFile(t, filepath.Join(pAdd, "cmdline"), "nft\x00add\x00table\x00")
		if err := os.Chtimes(pAdd, old, old); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6302, 6303} },
			PidsOK:       func() bool { return true },
		})
		if len(e.Kills) != 1 || e.Kills[0].PID != 6303 {
			t.Fatalf("kills=%+v want only PID 6303 (nft monitor 6302 must be excluded)", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}

		if os.Geteuid() == 0 {
			return
		}
		// S-state nft with 0o000 cmdline must still abort cleanly without killing.
		cmdMon := filepath.Join(pMon, "cmdline")
		if err := os.Chmod(cmdMon, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdMon, 0o644) })
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6302} },
			PidsOK:       func() bool { return true },
		})
		if len(e.Kills) != 1 {
			t.Fatalf("S-state nft monitor with 0o000 cmdline must not be killed: %+v", e.Kills)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestR15NetfilterGuardNftMonitorMidScanAndToggle(t *testing.T) {
	t.Run("nft_monitor_concurrent_sdzx_enoent_toggle_never_sigkills", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 1
		e.H.Cfg.Wave2.NetfilterGuardHungCmdSec = 1
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0

		const hz = 100
		startJiffies := int64(1000)
		age := 2 * time.Hour
		uptimeSec := startJiffies/hz + int64(age.Seconds())
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "uptime"), fmt.Sprintf("%d.0 0\n", uptimeSec))

		pdir := filepath.Join(e.ProcDir, "6400")
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(pdir, "cmdline"), "nft\x00monitor\x00")
		old := e.Now.Add(-age)
		if err := os.Chtimes(pdir, old, old); err != nil {
			t.Fatal(err)
		}
		statPath := filepath.Join(pdir, "stat")
		tmpPath := filepath.Join(pdir, "stat.tmp")
		writeState := func(state string) {
			body := fmt.Sprintf("6400 (nft) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n",
				state, startJiffies)
			_ = os.WriteFile(tmpPath, []byte(body), 0o644)
			_ = os.Rename(tmpPath, statPath)
		}
		writeState("S")

		var stop atomic.Bool
		toggleDone := make(chan struct{})
		go func() {
			defer close(toggleDone)
			states := []string{"S", "D", "Z", "X", "x", "ENOENT", "S"}
			i := 0
			for !stop.Load() {
				st := states[i%len(states)]
				if st == "ENOENT" {
					_ = os.Remove(statPath)
				} else {
					writeState(st)
				}
				i++
			}
		}()

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{6400} },
			PidsOK:       func() bool { return true },
		}
		for range 150 {
			chk.Run(context.Background(), ce)
		}
		stop.Store(true)
		<-toggleDone

		if len(e.Kills) != 0 {
			t.Fatalf("falsely SIGKILLed nft monitor during S/D/Z/X/ENOENT toggle: %+v", e.Kills)
		}
	})

	t.Run("nft_stat_0000_aborts_without_killing", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardKillEnabled = true
		e.H.Cfg.Wave2.NetfilterGuardStuckCycles = 1
		e.H.Cfg.Wave2.NetfilterGuardHungCmdSec = 1
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0

		pdir := filepath.Join(e.ProcDir, "6401")
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath,
			"6401 (nft) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6401} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kills=%+v", e.Kills)
		}
	})
}

func TestNetfilterGuardLockPathAndProcLocksErrorsPreserveLatch(t *testing.T) {
	armLatch := func(t *testing.T) (*env, string, int) {
		t.Helper()
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		e.H.Cfg.Wave2.NetfilterGuardLegacyProbe = false
		runDir := t.TempDir()
		lockPath := filepath.Join(runDir, "xtables.lock")
		if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(lockPath, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatalf("flock: %v", err)
		}
		e.H.Cfg.Disk.HostRunDir = runDir
		e.H.Cfg.Wave2.NetfilterGuardLockPath = ""
		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("setup: LatchNetfilterLocked not armed")
		}
		return e, runDir, fd
	}

	t.Run("HostRunDir_0000_preserves_latch_and_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, runDir, fd := armLatch(t)
		if err := os.Chmod(runDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(runDir, 0o755) })

		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		e.H.Check(wdeps.CheckNetfilterGuard).Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("LatchNetfilterLocked falsely exited when HostRunDir returned EACCES")
		}

		if err := os.Chmod(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = unix.Flock(fd, unix.LOCK_UN)
		e.H.Check(wdeps.CheckNetfilterGuard).Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("LatchNetfilterLocked did not exit after unlock")
		}
	})

	t.Run("HostRunDir_ENOTDIR_preserves_latch", func(t *testing.T) {
		e, _, _ := armLatch(t)
		badFile := filepath.Join(t.TempDir(), "notadir")
		wdepstest.WriteFile(t, badFile, "file")
		e.H.Cfg.Disk.HostRunDir = badFile

		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		e.H.Check(wdeps.CheckNetfilterGuard).Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("LatchNetfilterLocked falsely exited on HostRunDir ENOTDIR")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})

	t.Run("ProcLocks_0000_no_fallback_to_host_proc_locks", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave2.NetfilterGuardIntervalSec = 0
		e.H.Cfg.Wave2.NetfilterGuardLegacyProbe = false
		runDir := t.TempDir()
		lockPath := filepath.Join(runDir, "xtables.lock")
		wdepstest.WriteFile(t, lockPath, "")
		var st unix.Stat_t
		if err := unix.Stat(lockPath, &st); err != nil {
			t.Fatal(err)
		}
		target := fmt.Sprintf("%02x:%02x:%d", unix.Major(st.Dev), unix.Minor(st.Dev), st.Ino)
		locksPath := filepath.Join(e.ProcDir, "locks")
		wdepstest.WriteFile(t, locksPath, fmt.Sprintf("1: FLOCK ADVISORY WRITE 1234 %s 0 EOF\n", target))
		e.H.Cfg.Disk.HostRunDir = runDir

		chk := e.H.Check(wdeps.CheckNetfilterGuard)
		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("setup: LatchNetfilterLocked not armed")
		}

		if err := os.Chmod(locksPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locksPath, 0o644) })
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchNetfilterLocked) {
			t.Fatal("LatchNetfilterLocked cleared via silent /proc/locks fallback when <ProcRoot>/locks returned EACCES")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckNetfilterGuard, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestGuardsNilClientDoesNotPanic(t *testing.T) {
	t.Run("SpegelCheck", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Client = nil
		sp := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "spegel-abcde",
				Namespace:         "spegel",
				UID:               types.UID(wdepstest.UIDA),
				CreationTimestamp: metav1.NewTime(e.Now.Add(-10 * time.Minute)),
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		chk := wdepstest.Check[*guards.SpegelCheck](e.H, wdeps.CheckSpegel)
		chk.Fails = e.H.Cfg.ConsecNeeded - 1
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{sp},
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSpegel, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "last-spegel-restart")); !os.IsNotExist(err) {
			t.Fatal("last-spegel-restart spent while Client==nil")
		}
	})

	t.Run("CalicoCheck", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Client = nil
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.SysClassNet, "cali123", "carrier"), "1\n")
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.SysClassNet, "wireguard.cali", "operstate"), "down\n")
		e.H.Cfg.Calico.FelixReadyURL = "http://127.0.0.1:9099/readiness"
		e.H.Cfg.Seams.Probe.ProbeHTTPStatus = func(context.Context, string, string, time.Duration) (int, error) {
			return 503, nil
		}
		felix := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "calico-node-abc12",
				Namespace: "kube-system",
				UID:       types.UID(wdepstest.UIDB),
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		chk := wdepstest.Check[*guards.CalicoCheck](e.H, wdeps.CheckCalico)
		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{felix}}
		for range 3 {
			chk.Run(context.Background(), ce)
		}
		if !strings.Contains(e.LogLines(t), "kubernetes client nil") {
			t.Fatalf("expected nil-client guard log:\n%s", e.LogLines(t))
		}
	})

	t.Run("PSIThrashCheck", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Client = nil
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "memory"),
			"some avg10=50.00 avg60=50.00 avg300=50.00 total=100\n"+
				"full avg10=50.00 avg60=50.00 avg300=50.00 total=100\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"),
			"MemTotal: 1000000 kB\nMemAvailable: 10000 kB\nSUnreclaim: 10000 kB\n")
		uid := wdepstest.UIDC
		cgRel := "kubepods.slice/kubepods-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.Runtime.CgroupRoot, cgRel, "memory.current"),
			fmt.Sprintf("%d\n", 2<<30))
		e.MkStatProc(t, 5001, "hog", "S", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5001", "cgroup"), "0::/"+cgRel+"/c.scope\n")
		isCtrl := true
		victim := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "hog", Namespace: "default", UID: types.UID(uid),
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs", Controller: &isCtrl}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		chk := wdepstest.Check[*guards.PSIThrashCheck](e.H, wdeps.CheckPSIThrash)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{victim},
			PidsOnce:     func() []int { return []int{5001} },
			PidsOK:       func() bool { return true },
		}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPSIThrash, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "last-psi-evict")); !os.IsNotExist(err) {
			t.Fatal("last-psi-evict spent while Client==nil")
		}
	})
}

func TestW13CalicoVethLeakExitPrunesMarkers(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Calico.OrphanVethThreshold = 2
	for _, name := range []string{"cali1", "cali2", "cali3", "cali4"} {
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.SysClassNet, name, "carrier"), "0\n")
	}

	chk := wdepstest.Check[*guards.CalicoCheck](e.H, wdeps.CheckCalico)
	ceLeak := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk.Run(context.Background(), ceLeak)
	chk.Run(context.Background(), ceLeak)
	if !e.H.State.Exists(latchdefs.LatchCalicoVethLeak) {
		t.Fatal("setup: LatchCalicoVethLeak not armed")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "veth-seen-cali1")); err != nil {
		t.Fatalf("setup: veth-seen-cali1 marker missing: %v", err)
	}

	// Pod count rises to cover cali count -> latch exits and all veth-seen-* markers prune.
	pods := make([]corev1.Pod, 4)
	for i := range pods {
		pods[i] = corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("p%d", i), Namespace: "default"}}
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods})
	if e.H.State.Exists(latchdefs.LatchCalicoVethLeak) {
		t.Fatal("LatchCalicoVethLeak did not exit")
	}
	ents, err := os.ReadDir(e.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), "veth-seen-") {
			t.Fatalf("stale marker %s survived latch exit", ent.Name())
		}
	}
}

func TestPSIThrash429FallbackToSecondCandidateAndCooldownOnSuccess(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "memory"),
		"some avg10=50.00 avg60=50.00 avg300=50.00 total=100\n"+
			"full avg10=50.00 avg60=50.00 avg300=50.00 total=100\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"),
		"MemTotal: 1000000 kB\nMemAvailable: 10000 kB\nSUnreclaim: 10000 kB\n")

	isCtrl := true
	mkVictim := func(name, uid string, pid int, memBytes int64) corev1.Pod {
		cgRel := "kubepods.slice/kubepods-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.Runtime.CgroupRoot, cgRel, "memory.current"),
			fmt.Sprintf("%d\n", memBytes))
		e.MkStatProc(t, pid, name, "S", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprintf("%d", pid), "cgroup"), "0::/"+cgRel+"/c.scope\n")
		p := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: "default", UID: types.UID(uid),
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs-" + name, Controller: &isCtrl}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), &p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		return p
	}

	pod1 := mkVictim("pdb-blocked-1", wdepstest.UIDA, 6001, 4<<30)
	pod2 := mkVictim("fallback-2", wdepstest.UIDB, 6002, 2<<30)

	var attempted []string
	e.CS.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ca := action.(k8stesting.CreateAction)
		obj := ca.GetObject().(metav1.Object)
		attempted = append(attempted, obj.GetName())
		if obj.GetName() == "pdb-blocked-1" {
			return true, nil, apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget", 0)
		}
		return true, ca.GetObject(), nil
	})

	chk := wdepstest.Check[*guards.PSIThrashCheck](e.H, wdeps.CheckPSIThrash)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{pod1, pod2},
		PidsOnce:     func() []int { return []int{6001, 6002} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)

	if len(attempted) != 2 || attempted[0] != "pdb-blocked-1" || attempted[1] != "fallback-2" {
		t.Fatalf("eviction attempts = %v, want [pdb-blocked-1 fallback-2]", attempted)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-psi-evict")); err != nil {
		t.Fatalf("expected last-psi-evict cooldown spent on successful #2 eviction: %v", err)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckPSIThrash, "pod_evict")); got != 1 {
		t.Fatalf("pod_evict action = %v, want 1", got)
	}
}
