// round2_fixes_test.go — Round 2 regression tests for workerhygiene/runtime:
//   - Item 11: run-tmpfs checks mnt_id (tmpfsMntIDs) before netMounts, never
//     applies PID 1 netMounts across foreign mount namespaces, and returns
//     inconclusive (not ok) when openFDsOK == false.
//   - Item 13: runtime_io_pressure verifies readable non-kubepods cgroup and
//     uses CmdlineIfUnblocked (never reads cmdline of D-state process).
//   - Item 21: daemon_fd_pressure cold-start rehydration does NOT arm fdLatched
//     when persisted latch content is meta.db-only.
package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func highStatfsFn(_ string, st *unix.Statfs_t) error {
	st.Blocks = 100
	st.Bavail = 10 // 90% used > 80% threshold
	st.Files = 100
	st.Ffree = 10
	return nil
}

func TestRunTmpfsOvermountForeignNSAndInconclusiveOpenFDs(t *testing.T) {
	t.Run("tmpfs_overmounted_under_nfs_prefix_protects_open_fd", func(t *testing.T) {
		e := fixture(t)
		runDir := t.TempDir()
		e.H.Cfg.Disk.HostRunDir = runDir
		e.H.Cfg.Seams.Host.StatfsFn = highStatfsFn

		// Create an old .tmp file under runDir held open by PID 501.
		spoolFile := filepath.Join(runDir, "spool.tmp")
		wdepstest.WriteFile(t, spoolFile, "live-spool-data")
		old := e.Now.Add(-5 * time.Hour)
		if err := os.Chtimes(spoolFile, old, old); err != nil {
			t.Fatal(err)
		}

		// PID 1 mountinfo: runDir is listed as nfs4 (mnt_id 80), AND an overmounted
		// tmpfs (mnt_id 81) sits beneath it. Checking mnt_id BEFORE netMounts
		// guarantees mnt_id 81 is statted instead of skipped by the nfs4 prefix!
		mi := "80 1 0:40 / " + runDir + " rw - nfs4 10.0.0.1:/export rw\n" +
			"81 80 0:41 / " + runDir + "/over rw - tmpfs tmpfs rw\n"
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, mi)

		// PID 1 & PID 501 share the same mount namespace.
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		pidDir := filepath.Join(e.ProcDir, "501")
		if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(pidDir, "fdinfo"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(pidDir, "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(spoolFile, filepath.Join(pidDir, "fd", "3")); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(pidDir, "fdinfo", "3"), "pos:\t0\nflags:\t0100002\nmnt_id:\t81\n")

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(501),
			PidsOK:       func() bool { return true },
		}
		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), ce)

		if _, err := os.Stat(spoolFile); err != nil {
			t.Fatalf("live spool.tmp on tmpfs overmount was unlinked: %v", err)
		}
	})

	t.Run("foreign_mount_ns_without_mountinfo_does_not_apply_pid1_netMounts", func(t *testing.T) {
		e := fixture(t)
		runDir := t.TempDir()
		e.H.Cfg.Disk.HostRunDir = runDir
		e.H.Cfg.Seams.Host.StatfsFn = highStatfsFn

		spoolDir := filepath.Join(runDir, "sub")
		if err := os.MkdirAll(spoolDir, 0o755); err != nil {
			t.Fatal(err)
		}
		spoolFile := filepath.Join(spoolDir, "held.tmp")
		wdepstest.WriteFile(t, spoolFile, "container-open-file")
		old := e.Now.Add(-5 * time.Hour)
		if err := os.Chtimes(spoolFile, old, old); err != nil {
			t.Fatal(err)
		}

		// PID 1 has an NFS mount at spoolDir, while PID 601 is in a FOREIGN mount
		// namespace whose mountinfo is unreadable.
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"80 1 0:40 / "+spoolDir+" rw - nfs4 10.0.0.1:/export rw\n")
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		pidDir := filepath.Join(e.ProcDir, "601")
		if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026539999]", filepath.Join(pidDir, "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(spoolFile, filepath.Join(pidDir, "fd", "3")); err != nil {
			t.Fatal(err)
		}

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(601),
			PidsOK:       func() bool { return true },
		}
		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), ce)

		if _, err := os.Stat(spoolFile); err != nil {
			t.Fatalf("PID 1 netMounts leaked into foreign mount ns and unlinked open spool file: %v", err)
		}
	})

	t.Run("failed_open_fd_census_reports_inconclusive_not_ok", func(t *testing.T) {
		e := fixture(t)
		runDir := t.TempDir()
		e.H.Cfg.Disk.HostRunDir = runDir
		e.H.Cfg.Seams.Host.StatfsFn = highStatfsFn

		spoolFile := filepath.Join(runDir, "orphan.tmp")
		wdepstest.WriteFile(t, spoolFile, "stale")
		old := e.Now.Add(-5 * time.Hour)
		if err := os.Chtimes(spoolFile, old, old); err != nil {
			t.Fatal(err)
		}

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
			PidsOK:       func() bool { return false },
		}
		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), ce)

		if _, err := os.Stat(spoolFile); err != nil {
			t.Fatalf("spool file unlinked despite failed open-fd census: %v", err)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckRunTmpfs, "inconclusive")); got != 1 {
			t.Fatalf("run-tmpfs inconclusive cycles = %v, want 1", got)
		}
	})
}

func TestIOPressureShortCommSkipsDStateAndUnreadableOrKubepodsCgroup(t *testing.T) {
	e := fixture(t)
	diskstatsPath := filepath.Join(e.ProcDir, "diskstats")
	psiIOPath := filepath.Join(e.ProcDir, "pressure", "io")
	// Baseline diskstats (cycle 1), then high write await (>200ms) + high PSI full (cycle 2).
	wdepstest.WriteFile(t, diskstatsPath, "   8       0 sda 100 0 800 100 100 0 800 100 0 100 200\n")
	wdepstest.WriteFile(t, psiIOPath, "some avg10=50.00 avg60=50.00 avg300=50.00 total=100\nfull avg10=50.00 avg60=50.00 avg300=50.00 total=100\n")

	// PID 701: host "ig" in D-state (must NOT read cmdline or throttle).
	e.MkStatProc(t, 701, "ig", "D", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "701", "comm"), "ig\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "701", "cgroup"), "0::/system.slice/ig.service\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "701", "cmdline"), "/usr/bin/ig\x00daemon\x00")

	// PID 702: "ig" in kubepods cgroup with no pod UID parseable (must NOT fall through to host cmdline).
	e.MkStatProc(t, 702, "ig", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "702", "comm"), "ig\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "702", "cgroup"), "0::/kubepods.slice/unknown\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "702", "cmdline"), "/usr/bin/ig\x00daemon\x00")

	// PID 703: "ig" with unreadable/missing cgroup (must fail closed).
	e.MkStatProc(t, 703, "ig", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "703", "comm"), "ig\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "703", "cmdline"), "/usr/bin/ig\x00daemon\x00")

	// PID 704: unblocked host "ig" with valid non-kubepods cgroup -> SHOULD throttle.
	e.MkStatProc(t, 704, "ig", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "704", "comm"), "ig\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "704", "cgroup"), "0::/system.slice/ig.service\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "704", "cmdline"), "/usr/bin/ig\x00daemon\x00")

	var throttled []int
	e.H.Cfg.Seams.Host.ReniceFn = func(pid int) error {
		throttled = append(throttled, pid)
		return nil
	}
	e.H.Cfg.Seams.Host.IoniceIdleFn = func(int) error { return nil }

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     wdepstest.PidsOf(701, 702, 703, 704),
		PidsOK:       func() bool { return true },
	}
	chk := e.H.Check(wdeps.CheckIOPressure)
	// Cycle 1: establishes baseline diskstats.
	chk.Run(context.Background(), ce)

	// Cycle 2: 10 writes taking 5000ms total -> await=500ms (>200ms) + ioTicks=5000ms.
	e.Now = e.Now.Add(10 * time.Second)
	wdepstest.WriteFile(t, diskstatsPath, "   8       0 sda 100 0 800 100 110 0 880 5100 0 5100 5200\n")
	chk.Run(context.Background(), ce)

	if len(throttled) != 1 || throttled[0] != 704 {
		t.Fatalf("throttled PIDs = %v, want [704] only (D-state 701, kubepods 702, missing-cgroup 703 must be skipped)", throttled)
	}
}

func TestDaemonFDPressureColdStartMetaDBOnlyLatchDoesNotArmFDHysteresis(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)

	// Pre-seed a meta.db-only persisted latch + source marker before cold start
	// (matching what DaemonFDPressureCheck persists when only meta.db tripped).
	e.H.State.Enter(latchdefs.LatchDaemonFDPressure, "meta.db=500000000B cri_latency=2.500s")
	if err := e.H.State.WriteString("daemon-fd-pressure-source", "meta"); err != nil {
		t.Fatal(err)
	}

	// Seed containerd at 80% FD utilization (inside the [75%, 85%) hysteresis band).
	seedProcDaemonFDs(t, e.ProcDir, 101, "containerd", nil, 100, makeTargets(80, "socket:[1]"))

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     wdepstest.PidsOf(101),
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)

	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatalf("cold-start meta.db-only latch falsely armed fdLatched in [75%%, 85%%): %q",
			strings.TrimSpace(e.H.State.ReadString(latchdefs.LatchDaemonFDPressure)))
	}
}
