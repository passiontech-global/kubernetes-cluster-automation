// ctr_dz_shim_test.go — orphan-sandbox-netns coverage: an orphan containerd
// shim wedged in D (uninterruptible) or Z (zombie) state cannot
// be SIGKILLed away — ctr-tasks escalates it into the
// pod-teardown-wedged latch instead of burning a pointless kill.
package ctr_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// TestCtrTasksUnkillableShimEscalates: a D/Z-state orphan shim
// (in-scope socket, task dir gone, proc aged past the 5m window)
// must NOT consume a SIGKILL — the kernel can't deliver it — and
// must light state-pod-teardown-wedged for the NHC→SNR path.
func TestCtrTasksUnkillableShimEscalates(t *testing.T) {
	for _, state := range []string{"D", "Z"} {
		t.Run(state, func(t *testing.T) {
			e := fixture(t)
			sid := strings.Repeat("d", 64)
			e.MkStatProc(t, 9400, "containerd-shim-runc-v2", state, "")
			seedHostRootShim(t, e, 9400)
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9400", "cmdline"),
				"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+
					sid+"\x00-address\x00/run/k0s/containerd.sock\x00")
			// D/Z-state cmdline is unreadable (mm->mmap_lock) — the
			// shim's fd table carries the task-dir evidence instead:
			// an orphan's log fd reads "<taskdir>/log.json (deleted)".
			fdDir := filepath.Join(e.ProcDir, "9400", "fd")
			if err := os.MkdirAll(fdDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(e.CtrDir, sid, "log.json")+" (deleted)",
				filepath.Join(fdDir, "9")); err != nil {
				t.Fatal(err)
			}
			// Age the /proc entry past the 5m orphan window.
			old := e.Now.Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(e.ProcDir, "9400"), old, old); err != nil {
				t.Fatal(err)
			}
			env := &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     wdepstest.PidsOf(9400),
			}
			wdepstest.Check[*ctr.CtrTasksCheck](e.H,
				wdeps.CheckCtrTasks).Run(context.Background(), env)

			for _, k := range e.Kills {
				if k.PID == 9400 {
					t.Fatalf("%s-state orphan shim was signalled: %v", state, k)
				}
			}
			if !e.H.State.Exists("pod-teardown-wedged") {
				t.Fatalf("state-pod-teardown-wedged missing after %s-state shim", state)
			}
			if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(
				wdeps.CheckCtrTasks, "shim_escalate")); got != 1 {
				t.Fatalf("shim_escalate actions=%v want 1", got)
			}
			if got := e.LogLines(t); !strings.Contains(got,
				"SIGKILL cannot clear") {
				t.Fatalf("missing escalation suspect line:\n%s", got)
			}
		})
	}
}

// TestCtrTasksRunnableShimStillKilled: a plain S-state orphan shim
// keeps the old SIGKILL verdict — the escalation only claims
// unkillable states.
func TestCtrTasksRunnableShimStillKilled(t *testing.T) {
	e := fixture(t)
	sid := strings.Repeat("e", 64)
	e.MkStatProc(t, 9401, "containerd-shim-runc-v2", "S", "")
	seedHostRootShim(t, e, 9401)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9401", "cmdline"),
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+
			sid+"\x00-address\x00/run/k0s/containerd.sock\x00")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.ProcDir, "9401"), old, old); err != nil {
		t.Fatal(err)
	}
	env := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     wdepstest.PidsOf(9401),
	}
	wdepstest.Check[*ctr.CtrTasksCheck](e.H,
		wdeps.CheckCtrTasks).Run(context.Background(), env)

	if len(e.Kills) != 1 || e.Kills[0].PID != 9401 ||
		e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("S-state orphan shim not SIGKILLed, kills=%v", e.Kills)
	}
	if e.H.State.Exists("pod-teardown-wedged") {
		t.Fatal("pod-teardown-wedged latched for a runnable shim")
	}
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

func TestR14CtrDZXStateFIFOCmdlineNeverOpened(t *testing.T) {
	t.Run("ctr_meta_xstate_shim_fifo_cmdline", func(t *testing.T) {
		e := fixture(t)
		pdir := filepath.Join(e.ProcDir, "9200")
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			"9200 (containerd-shim) X 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}

		chk := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9200} },
				PidsOK:       func() bool { return true },
				JournalOnce:  func() string { return "" },
				JournalOK:    func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
	})

	t.Run("ctr_tasks_xstate_shim_fifo_cmdline", func(t *testing.T) {
		e := fixture(t)
		pdir := filepath.Join(e.ProcDir, "9201")
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			"9201 (containerd-shim) X 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckCtrTasks)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9201} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrTasks, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
	})

	t.Run("hung_runc_dstate_fifo_cmdline", func(t *testing.T) {
		e := hungEnv(t, 1)
		pdir := filepath.Join(e.ProcDir, "9202")
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			"9202 (runc) D 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "wchan"), "blk_mq_get_tag\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		ageProc(t, e, 9202, 10*time.Minute)

		chk := hungCheck(e)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{9202} },
				PidsOK:       func() bool { return true },
			})
		})
		if len(e.Kills) != 0 {
			t.Fatalf("D-state runc must not be SIGKILLed: %+v", e.Kills)
		}
	})
}
