package kernelfail

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestSystemSliceOOMPressurePresenceGateAndDetection(t *testing.T) {
	t.Run("missing_cgroup_v2_files_is_noop", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.CgroupRoot = filepath.Join(t.TempDir(), "no-cgroup")
		f.r.updateSystemSliceOOMPressure()
		if f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("unexpected latch when cgroup v2 files are absent")
		}
	})

	t.Run("oom_kill_delta_latches_and_clears_after_hold", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		cgRoot := t.TempDir()
		f.r.deps.CgroupRoot = cgRoot
		evPath := filepath.Join(cgRoot, "system.slice", "kubelet.service", "memory.events")
		if err := os.MkdirAll(filepath.Dir(evPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(evPath, []byte("low 0\nhigh 10\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Tick 1: seeds baseline.
		f.r.updateSystemSliceOOMPressure()
		if f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("must not latch on baseline tick")
		}

		// Tick 2: oom_kill increments -> immediate latch.
		if err := os.WriteFile(evPath, []byte("low 0\nhigh 10\nmax 0\noom 1\noom_kill 1\noom_group_kill 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		f.r.updateSystemSliceOOMPressure()
		if !f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("expected state-system-slice-oom-pressure latch on oom_kill delta")
		}

		// Within 15m hold window: stays latched.
		now = now.Add(5 * time.Minute)
		f.r.updateSystemSliceOOMPressure()
		if !f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("latch cleared prematurely inside 15m episode hold")
		}

		// Past 15m hold window + 2 clean ticks: clears.
		now = now.Add(16 * time.Minute)
		f.r.updateSystemSliceOOMPressure()
		f.r.updateSystemSliceOOMPressure()
		if f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("expected latch to clear after hold window and 2 clean ticks")
		}
	})

	t.Run("sustained_high_pressure_latches_on_3rd_tick", func(t *testing.T) {
		f := kfixture(t)
		cgRoot := t.TempDir()
		f.r.deps.CgroupRoot = cgRoot
		evPath := filepath.Join(cgRoot, "system.slice", "containerd.service", "memory.events")
		if err := os.MkdirAll(filepath.Dir(evPath), 0o755); err != nil {
			t.Fatal(err)
		}
		writeHigh := func(h string) {
			if err := os.WriteFile(evPath, []byte("high "+h+"\noom_kill 0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		writeHigh("100")
		f.r.updateSystemSliceOOMPressure() // baseline

		writeHigh("105")
		f.r.updateSystemSliceOOMPressure() // high streak 1
		writeHigh("112")
		f.r.updateSystemSliceOOMPressure() // high streak 2
		if f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("must not latch before 3 consecutive high-delta ticks")
		}

		writeHigh("120")
		f.r.updateSystemSliceOOMPressure() // high streak 3 -> latch
		if !f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("expected latch on 3rd consecutive high-delta tick")
		}

		// Absent cgroup v2 files exit held latch symmetrically.
		f.r.deps.CgroupRoot = filepath.Join(t.TempDir(), "absent")
		f.r.updateSystemSliceOOMPressure()
		if f.r.deps.Store.Exists(latchdefs.LatchSystemSliceOOMPressure) {
			t.Fatal("expected latch to exit when cgroup v2 files are absent")
		}
	})
}
