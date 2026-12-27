// run_tmpfs_test.go — cycle-accounting regression for the /run tmpfs
// guard: an unreadable /run root device is inconclusive evidence, but
// the frame must still be counted exactly once (the periodic wrapper
// counts cycles), never double-bumped by both the guard and Run.
package runtime_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestRunTmpfsCycleResultOnceWhenRootDevUnreadable(t *testing.T) {
	e := fixture(t)
	// A missing /run root makes os.Stat fail → the mount-boundary
	// precondition (rootDevOK) cannot be established.
	e.H.Cfg.Disk.HostRunDir = filepath.Join(t.TempDir(), "missing-run")
	e.DiskUsed = 0.85 // above the 0.80 sweep trigger so the guard reaches the stat

	inconclusive := e.H.Deps.Cycles.WithLabelValues(wdeps.CheckRunTmpfs, "inconclusive")
	ok := e.H.Deps.Cycles.WithLabelValues(wdeps.CheckRunTmpfs, "ok")
	beforeInconclusive, beforeOK := testutil.ToFloat64(inconclusive), testutil.ToFloat64(ok)

	e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(),
		&wdeps.CycleEnv{WorkerActive: true, APIOK: true})

	if got := testutil.ToFloat64(inconclusive) - beforeInconclusive; got != 1 {
		t.Fatalf("inconclusive CycleResult delta=%v want 1", got)
	}
	if got := testutil.ToFloat64(ok) - beforeOK; got != 0 {
		t.Fatalf("ok CycleResult delta=%v want 0 (double-count)", got)
	}
}

// TestRunTmpfsVacuumMetricSurvivesUnreadableRootDev: the journal
// vacuum runs BEFORE the sweep's mount-boundary precondition. When
// the vacuum succeeded, its cleanup log/metric must be emitted even
// though the missing /run root makes the cycle inconclusive; a
// failed vacuum still emits nothing. The CycleResult accounting must
// stay exactly one inconclusive bump in both cases.
func TestRunTmpfsVacuumMetricSurvivesUnreadableRootDev(t *testing.T) {
	for _, tc := range []struct {
		name      string
		vacuumOK  bool
		wantClean int
	}{
		{name: "vacuum_ok", vacuumOK: true, wantClean: 1},
		{name: "vacuum_failed", vacuumOK: false, wantClean: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.Disk.HostRunDir = filepath.Join(t.TempDir(), "missing-run")
			if tc.vacuumOK {
				// The fake systemd client matches argv substrings —
				// every journalctl call now succeeds.
				e.SDReply.Set("journalctl", "ok\n")
			}
			e.DiskUsed = 0.85 // above the 0.80 trigger

			cycle := e.H.Deps.Cycles.WithLabelValues(wdeps.CheckRunTmpfs, "inconclusive")
			clean := e.H.Actions.WithLabelValues(wdeps.CheckRunTmpfs, "run_tmpfs_clean")
			beforeCycle, beforeClean := testutil.ToFloat64(cycle), testutil.ToFloat64(clean)
			beforeCount := e.H.Series.RunTmpfsCleanups

			e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(),
				&wdeps.CycleEnv{WorkerActive: true, APIOK: true})

			if got := testutil.ToFloat64(cycle) - beforeCycle; got != 1 {
				t.Fatalf("inconclusive CycleResult delta=%v want 1", got)
			}
			if got := testutil.ToFloat64(clean) - beforeClean; got != float64(tc.wantClean) {
				t.Fatalf("run_tmpfs_clean delta=%v want %d", got, tc.wantClean)
			}
			if got := e.H.Series.RunTmpfsCleanups - beforeCount; got != int64(tc.wantClean) {
				t.Fatalf("RunTmpfsCleanups delta=%d want %d", got, tc.wantClean)
			}
			log := e.LogLines(t)
			if strings.Contains(log, "ACTION: run-tmpfs-clean") != (tc.wantClean == 1) {
				t.Fatalf("cleanup log mismatch (want=%d):\n%s", tc.wantClean, log)
			}
		})
	}
}

func TestRunTmpfsHoldLocalAction(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Disk.HostRunDir = t.TempDir()
	e.DiskUsed = 0.90
	e.SDReply.Set("journalctl", "ok\n")
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(),
		&wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if e.SDRan("journalctl") {
		t.Fatal("journalctl vacuum ran despite HoldLocalAction")
	}
}

func TestR11ProactiveRuntimeAudit(t *testing.T) {
	t.Run("run_tmpfs_partial_proc_fd_0000_does_not_unlink_open_tmp", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.DiskUsed = 0.85
		runDir := t.TempDir()
		e.H.Cfg.Disk.HostRunDir = runDir
		tmpFile := filepath.Join(runDir, "spool.tmp")
		wdepstest.WriteFile(t, tmpFile, "data\n")
		old := e.Now.Add(-3 * time.Hour)
		if err := os.Chtimes(tmpFile, old, old); err != nil {
			t.Fatal(err)
		}

		// PID 1 readable, PID 4001 /proc/4001/fd 0o000 -> must NOT delete spool.tmp!
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		fd4001 := filepath.Join(e.ProcDir, "4001", "fd")
		if err := os.MkdirAll(fd4001, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fd4001, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fd4001, 0o755) })

		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if _, err := os.Stat(tmpFile); err != nil {
			t.Fatalf("run_tmpfs deleted .tmp file while /proc/4001/fd returned 0o000: %v", err)
		}

		// Restoring fdDir (with PID 4001 holding no fds) past cooldown deletes unheld .tmp cleanly.
		if err := os.Chmod(fd4001, 0o755); err != nil {
			t.Fatal(err)
		}
		e.Now = e.Now.Add(20 * time.Minute)
		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
			t.Fatalf("unheld stale .tmp not deleted after fd readability recovered: err=%v", err)
		}
	})

	t.Run("sa_token_ttl_token_0000_aborts_preserves_gauge", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		now := e.Now
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "tok-pod", UID: types.UID(wdepstest.UIDA)},
			Spec:       corev1.PodSpec{NodeName: "node-a"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		tokPath := filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "kube-api", "token")
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, now.Unix()+100)))
		wdepstest.WriteFile(t, tokPath, hdr+"."+pay+".sig")

		chk := e.H.Check(wdeps.CheckSATokenTTL)
		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
		chk.Run(context.Background(), ce)
		if e.H.SATokenMinTTLSec != 100 {
			t.Fatalf("setup SATokenMinTTLSec=%v want 100", e.H.SATokenMinTTLSec)
		}

		if err := os.Chmod(tokPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tokPath, 0o644) })
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSATokenTTL, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if e.H.SATokenMinTTLSec != 100 {
			t.Fatalf("SATokenMinTTLSec clobbered=%v want 100", e.H.SATokenMinTTLSec)
		}

		// Restore with fresh TTL=1200 -> updates cleanly.
		if err := os.Chmod(tokPath, 0o644); err != nil {
			t.Fatal(err)
		}
		payFresh := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, now.Unix()+1200)))
		wdepstest.WriteFile(t, tokPath, hdr+"."+payFresh+".sig")
		chk.Run(context.Background(), ce)
		if e.H.SATokenMinTTLSec != 1200 {
			t.Fatalf("recovered SATokenMinTTLSec=%v want 1200", e.H.SATokenMinTTLSec)
		}
	})

	t.Run("disk_bloat_pods_dir_0000_aborts_preserves_latch", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.DiskUsed = 0.90
		e.H.Cfg.Disk.BloatWatermark = 0.80
		e.H.State.Enter(latchdefs.LatchDiskBloat, "prior")
		if err := os.Chmod(e.KubepodsDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(e.KubepodsDir, 0o755) })

		chk := e.H.Check(wdeps.CheckDiskBloat)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckDiskBloat, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchDiskBloat) {
			t.Fatal("LatchDiskBloat falsely exited on PodsDir 0o000")
		}

		// Restore with 0 bloat (without advancing clock since lastScan wasn't stamped) -> exits cleanly.
		if err := os.Chmod(e.KubepodsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if e.H.State.Exists(latchdefs.LatchDiskBloat) {
			t.Fatal("LatchDiskBloat did not exit after PodsDir recovered")
		}
	})

	t.Run("localpv_quota_unreadable_root_aborts", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		prov := t.TempDir()
		e.H.Cfg.Disk.LocalPVQuotaDir = prov
		if err := os.Chmod(prov, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(prov, 0o755) })

		e.H.Check(wdeps.CheckLocalPVQuota).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckLocalPVQuota, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestRunTmpfsBindMountedFDTargetAndFreshScanProtected(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.85
	base := t.TempDir()
	runDir := filepath.Join(base, "host-run")
	bindDir := filepath.Join(base, "container-rootfs", "mnt", "bind")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bindDir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Disk.HostRunDir = runDir

	heldTmp := filepath.Join(runDir, "active.tmp")
	wdepstest.WriteFile(t, heldTmp, "in-use\n")
	old := e.Now.Add(-3 * time.Hour)
	if err := os.Chtimes(heldTmp, old, old); err != nil {
		t.Fatal(err)
	}
	// Hard-link to a path outside /run and HostRunDir to emulate a container
	// bind-mount exposing the same (dev, ino) under a different path prefix.
	bindAlias := filepath.Join(bindDir, "alias.tmp")
	if err := os.Link(heldTmp, bindAlias); err != nil {
		t.Fatal(err)
	}

	// Pre-populate stale CycleProcFDs BEFORE PID 6100 opens bindAlias to prove
	// run-tmpfs-guard uses FreshProcFDs rather than the stale cycle cache.
	ce := &wdeps.CycleEnv{
		WorkerActive:  true,
		APIOK:         true,
		MemoPodCgroup: true,
	}
	_ = e.H.Deps.CycleProcFDs(ce)

	fdDir := filepath.Join(e.ProcDir, "6100", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bindAlias, filepath.Join(fdDir, "7")); err != nil {
		t.Fatal(err)
	}

	e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), ce)
	if _, err := os.Stat(heldTmp); err != nil {
		t.Fatalf("bind-mounted open .tmp file was wrongly unlinked: %v", err)
	}
	if !strings.Contains(e.LogLines(t), "SKIP open-fd "+heldTmp) {
		t.Fatalf("expected SKIP open-fd log for bind-mounted target:\n%s", e.LogLines(t))
	}
}

func TestRunTmpfsContainerMountNamespaceDoesNotDropOpenFDs(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.85
	base := t.TempDir()
	runDir := filepath.Join(base, "host-run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Disk.HostRunDir = runDir

	heldTmp := filepath.Join(runDir, "cilium-active.tmp")
	wdepstest.WriteFile(t, heldTmp, "live-container-spool\n")
	old := e.Now.Add(-3 * time.Hour)
	if err := os.Chtimes(heldTmp, old, old); err != nil {
		t.Fatal(err)
	}

	// PID 1 mount namespace has /run tmpfs at mnt_id=22.
	pid1MI := filepath.Join(e.ProcDir, "1", "mountinfo")
	wdepstest.WriteFile(t, pid1MI,
		"22 1 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"+
			"30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
	e.H.Cfg.MountinfoFile = pid1MI
	if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
		t.Fatal(err)
	}

	// Container PID 7700 lives in a DIFFERENT mount namespace where hostPath /run
	// has a different mnt_id (415 != 22). Its open FD MUST NOT be dropped!
	ctrDir := filepath.Join(e.ProcDir, "7700")
	if err := os.MkdirAll(filepath.Join(ctrDir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026532999]", filepath.Join(ctrDir, "ns", "mnt")); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(ctrDir, "mountinfo"),
		"410 400 8:1 / / rw - ext4 /dev/sda1 rw\n"+
			"415 410 0:21 / /host-run rw - tmpfs tmpfs rw\n")
	if err := os.MkdirAll(filepath.Join(ctrDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(heldTmp, filepath.Join(ctrDir, "fd", "7")); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(ctrDir, "fdinfo", "7"), "pos:\t0\nflags:\t0100002\nmnt_id:\t415\n")

	e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
	})
	if _, err := os.Stat(heldTmp); err != nil {
		t.Fatalf("container open .tmp file in separate mount namespace was wrongly unlinked: %v", err)
	}
	if !strings.Contains(e.LogLines(t), "SKIP open-fd "+heldTmp) {
		t.Fatalf("expected SKIP open-fd log for container FD:\n%s", e.LogLines(t))
	}
}

func TestRunTmpfsForeignMntIDFailSafeAndTransientMountinfoNotCached(t *testing.T) {
	t.Run("foreign_mnt_id_not_in_mountinfo_is_preserved_in_openFDs", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.85
		runDir := filepath.Join(t.TempDir(), "host-run")
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Disk.HostRunDir = runDir

		heldTmp := filepath.Join(runDir, "pre-unshare.tmp")
		wdepstest.WriteFile(t, heldTmp, "opened-before-pivot-root\n")
		old := e.Now.Add(-3 * time.Hour)
		if err := os.Chtimes(heldTmp, old, old); err != nil {
			t.Fatal(err)
		}

		pid1MI := filepath.Join(e.ProcDir, "1", "mountinfo")
		wdepstest.WriteFile(t, pid1MI,
			"22 1 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n"+
				"30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		e.H.Cfg.MountinfoFile = pid1MI
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}

		// Process in a private mount ns holds an FD whose originating mnt_id (999)
		// is NOT present in its mountinfo (e.g. inherited across unshare/pivot_root
		// or received over SCM_RIGHTS). Must fail safe to statFD and NOT unlink.
		ctrDir := filepath.Join(e.ProcDir, "8801")
		if err := os.MkdirAll(filepath.Join(ctrDir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026533111]", filepath.Join(ctrDir, "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(ctrDir, "mountinfo"),
			"410 400 8:1 / / rw - ext4 /dev/sda1 rw\n"+
				"415 410 0:21 / /tmp rw - tmpfs tmpfs rw\n")
		if err := os.MkdirAll(filepath.Join(ctrDir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(heldTmp, filepath.Join(ctrDir, "fd", "5")); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(ctrDir, "fdinfo", "5"), "pos:\t0\nflags:\t0100002\nmnt_id:\t999\n")

		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
		})
		if _, err := os.Stat(heldTmp); err != nil {
			t.Fatalf("foreign/detached mnt_id open .tmp file was wrongly unlinked: %v", err)
		}
	})

	t.Run("transient_mountinfo_read_failure_does_not_poison_mntns_cache", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.85
		runDir := filepath.Join(t.TempDir(), "host-run")
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Disk.HostRunDir = runDir

		// Create an orphan .tmp so the lazy open-fd scan actually executes.
		orphanTmp := filepath.Join(runDir, "orphan.tmp")
		wdepstest.WriteFile(t, orphanTmp, "orphan\n")
		old := e.Now.Add(-3 * time.Hour)
		if err := os.Chtimes(orphanTmp, old, old); err != nil {
			t.Fatal(err)
		}

		pid1MI := filepath.Join(e.ProcDir, "1", "mountinfo")
		wdepstest.WriteFile(t, pid1MI,
			"22 1 0:21 / /run rw - tmpfs tmpfs rw\n"+
				"30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		e.H.Cfg.MountinfoFile = pid1MI
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}

		// Two PIDs share mount namespace mnt:[4026534444]:
		// PID 9001 has NO mountinfo (simulates transient ENOENT from exiting PID),
		// PID 9002 has mountinfo with a container-private NFS mount at /mnt/nfs (mnt_id 555)
		// and a non-regular/unreadable symlink pointing under /mnt/nfs that would
		// trigger nonENOENT if statFD were NOT skipped by PID 9002's mountinfo!
		for _, pid := range []string{"9001", "9002"} {
			d := filepath.Join(e.ProcDir, pid)
			if err := os.MkdirAll(filepath.Join(d, "ns"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("mnt:[4026534444]", filepath.Join(d, "ns", "mnt")); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// PID 9001 intentionally lacks mountinfo; PID 9002 has private NFS mount.
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9002", "mountinfo"),
			"555 400 0:99 / /mnt/nfs rw - nfs4 10.0.0.1:/export rw\n")
		// Put an unreadable target dir under a 0o000 parent to make os.Stat fail with EACCES
		// if PID 9002's NFS mount exclusion was poisoned by PID 9001's missing mountinfo.
		if err := os.Symlink("/mnt/nfs/hung-file", filepath.Join(e.ProcDir, "9002", "fd", "9")); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9002", "fdinfo", "9"), "pos:\t0\nflags:\t0100002\nmnt_id:\t555\n")

		e.H.Check(wdeps.CheckRunTmpfs).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
		})
		// Orphan .tmp must be removed (proving the scan stayed clean and skipped PID 9002's NFS fd).
		if _, err := os.Stat(orphanTmp); !os.IsNotExist(err) {
			t.Fatalf("orphan .tmp was not removed: err=%v", err)
		}
	})
}
