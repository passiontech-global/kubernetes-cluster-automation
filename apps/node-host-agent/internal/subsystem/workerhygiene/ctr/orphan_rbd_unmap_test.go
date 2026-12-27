// orphan_rbd_unmap_test.go — tests for P2-2 guarded opt-in orphan kernel RBD unmap.
package ctr_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	nhatestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func seedRBDDevice(t *testing.T, e *env, id, devMajMin, imageName, pool string, createHolders bool) {
	t.Helper()
	devDir := filepath.Join(e.Cfg.Ctr.SysRBDDevicesDir, id)
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if devMajMin != "" {
		if maj, min, ok := strings.Cut(devMajMin, ":"); ok {
			// Real Linux sysfs exposes /sys/bus/rbd/devices/<id>/{major,minor}
			// and /sys/block/rbd<id>/dev (no "dev" file under /sys/bus/rbd/devices/<id>).
			wdepstest.WriteFile(t, filepath.Join(devDir, "major"), maj+"\n")
			wdepstest.WriteFile(t, filepath.Join(devDir, "minor"), min+"\n")
			wdepstest.WriteFile(t, filepath.Join(e.Cfg.Wave3.SysBlockDir, "rbd"+id, "dev"), devMajMin+"\n")
		}
	}
	if imageName != "" {
		wdepstest.WriteFile(t, filepath.Join(devDir, "name"), imageName+"\n")
	}
	if pool != "" {
		wdepstest.WriteFile(t, filepath.Join(devDir, "pool"), pool+"\n")
	}
	if createHolders {
		if err := os.MkdirAll(filepath.Join(e.Cfg.Wave3.SysBlockDir, "rbd"+id, "holders"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func runOrphanRBD3Cycles(t *testing.T, e *env, cycle *wdeps.CycleEnv) {
	t.Helper()
	chk := wdepstest.Check[*ctr.OrphanRBDUnmapCheck](e.H, wdeps.CheckOrphanRBDUnmap)
	if chk == nil {
		t.Fatal("orphan-rbd-unmap check not registered")
	}
	chk.Run(context.Background(), cycle)
	e.Now = e.Now.Add(31 * time.Minute)
	chk.Run(context.Background(), cycle)
	chk.Run(context.Background(), cycle)
}

func TestOrphanRBDUnmapDefaultOffAndOptIn(t *testing.T) {
	t.Run("default_off_never_runs_rbd_unmap", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "0", "252:0", "csi-vol-1111", "rbd-pool", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		runOrphanRBD3Cycles(t, e, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 0 {
			t.Fatalf("expected 0 host execs when opt-in default OFF, got %v", cmds)
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckOrphanRBDUnmap, "unmap")); got != 0 {
			t.Fatalf("actions=%v want 0", got)
		}
	})

	t.Run("wd_sig_opt_in_runs_graceful_rbd_unmap_without_force", func(t *testing.T) {
		e := fixture(t)
		wd, err := watchdogconf.Parse([]byte("WD_SIG_ORPHAN_RBD_UNMAP=on\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "1", "252:16", "csi-vol-aaaa-bbbb", "pool0", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		runOrphanRBD3Cycles(t, e, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 1 || !slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd1"}) {
			t.Fatalf("cmds = %v, want [[rbd unmap /dev/rbd1]]", cmds)
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckOrphanRBDUnmap, "unmap")); got != 1 {
			t.Fatalf("actions=%v want 1", got)
		}
		logText := nhatestutil.ReadFile(t, e.Cfg.WatchdogLogFile)
		if !strings.Contains(logText, "ACTION: orphan-rbd-unmap rbd unmap /dev/rbd1") {
			t.Fatalf("expected ACTION log after unmap, got:\n%s", logText)
		}
	})

	t.Run("env_opt_in_and_wd_sig_off_veto", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wd, err := watchdogconf.Parse([]byte("WD_SIG_ORPHAN_RBD_UNMAP=off\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "2", "252:32", "csi-vol-2222", "pool0", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		runOrphanRBD3Cycles(t, e, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 0 {
			t.Fatalf("WD_SIG_ORPHAN_RBD_UNMAP=off must veto env opt-in, got %v", cmds)
		}
	})
}

func TestOrphanRBDUnmapFiveInvariants(t *testing.T) {
	t.Run("invariant1_requires_30m_age_3_cycles_and_unreferenced", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		miPath := e.H.Cfg.MountinfoFile
		wdepstest.WriteFile(t, miPath, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "0", "252:0", "csi-vol-0", "pool0", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		chk := wdepstest.Check[*ctr.OrphanRBDUnmapCheck](e.H, wdeps.CheckOrphanRBDUnmap)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

		// 3 cycles within 10m (< 30m) -> must NOT unmap.
		chk.Run(context.Background(), cycle)
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(context.Background(), cycle)
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(context.Background(), cycle)
		if len(cmds) != 0 {
			t.Fatalf("unmapped before 30m age: %v", cmds)
		}

		// Re-referenced in mountinfo -> resets age and streak.
		wdepstest.WriteFile(t, miPath, "36 1 252:0 / /var/lib/kubelet/pods/p1/volumes/kubernetes.io~csi/vol/mount rw - ext4 /dev/rbd0 rw\n")
		e.Now = e.Now.Add(25 * time.Minute)
		chk.Run(context.Background(), cycle)
		if len(cmds) != 0 {
			t.Fatalf("unmapped while mounted: %v", cmds)
		}

		// Unmounted again: cycle 1 & cycle 2 after +31m still < 3 consecutive cycles.
		wdepstest.WriteFile(t, miPath, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		chk.Run(context.Background(), cycle)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), cycle)
		if len(cmds) != 0 {
			t.Fatalf("unmapped with < 3 consecutive cycles after reset: %v", cmds)
		}

		// Cycle 3 -> now aged >= 30m AND 3 consecutive cycles -> unmaps.
		chk.Run(context.Background(), cycle)
		if len(cmds) != 1 {
			t.Fatalf("expected unmap on 3rd cycle, got %v", cmds)
		}
	})

	t.Run("invariant2_blocks_non_empty_or_missing_holders", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		// rbd0 has dm-0 holder; rbd1 has missing holders dir; rbd2 has partition holder.
		seedRBDDevice(t, e, "0", "252:0", "img0", "pool0", true)
		wdepstest.WriteFile(t, filepath.Join(e.Cfg.Wave3.SysBlockDir, "rbd0", "holders", "dm-0"), "")
		seedRBDDevice(t, e, "1", "252:16", "img1", "pool0", false)
		seedRBDDevice(t, e, "2", "252:32", "img2", "pool0", true)
		wdepstest.WriteFile(t, filepath.Join(e.Cfg.Wave3.SysBlockDir, "rbd2", "rbd2p1", "holders", "dm-1"), "")

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}
		runOrphanRBD3Cycles(t, e, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 0 {
			t.Fatalf("expected 0 unmaps when holders non-empty/missing, got %v", cmds)
		}
	})

	t.Run("invariant3_blocks_open_fds_and_incomplete_fd_scan", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "1", "252:16", "img1", "pool0", true)
		seedRBDDevice(t, e, "2", "252:32", "img2", "pool0", true)

		// pid 401 holds /dev/rbd10 (must NOT block rbd1!), pid 402 holds /dev/rbd2.
		fd401 := filepath.Join(e.ProcDir, "401", "fd")
		fd402 := filepath.Join(e.ProcDir, "402", "fd")
		if err := os.MkdirAll(fd401, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(fd402, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/rbd10", filepath.Join(fd401, "3")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/rbd2", filepath.Join(fd402, "4")); err != nil {
			t.Fatal(err)
		}

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		// Incomplete FD scan (PidsOK=false) -> fail-closed, unmap NOTHING.
		chk := wdepstest.Check[*ctr.OrphanRBDUnmapCheck](e.H, wdeps.CheckOrphanRBDUnmap)
		badCycle := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			PidsOnce:     func() []int { return nil },
			PidsOK:       func() bool { return false },
		}
		chk.Run(context.Background(), badCycle)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), badCycle)
		chk.Run(context.Background(), badCycle)
		if len(cmds) != 0 {
			t.Fatalf("expected fail-closed on incomplete FD scan, got %v", cmds)
		}

		// Complete FD scan -> rbd1 unmapped (rbd10 FD does not match rbd1), rbd2 blocked.
		goodCycle := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			PidsOnce:     func() []int { return []int{401, 402} },
			PidsOK:       func() bool { return true },
		}
		chk.Run(context.Background(), goodCycle)
		if len(cmds) != 1 || !slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd1"}) {
			t.Fatalf("cmds = %v, want [[rbd unmap /dev/rbd1]]", cmds)
		}
	})

	t.Run("invariant4_live_va_confirm_and_fail_closed", func(t *testing.T) {
		pvName := "pvc-rbd-1"
		uuid := "12345678-1234-1234-1234-123456789abc"
		pv := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: pvName},
			Spec: corev1.PersistentVolumeSpec{
				PersistentVolumeSource: corev1.PersistentVolumeSource{
					CSI: &corev1.CSIPersistentVolumeSource{
						Driver:           "rbd.csi.ceph.com",
						VolumeHandle:     "0001-0009-rook-ceph-0000000000000002-" + uuid,
						VolumeAttributes: map[string]string{"pool": "replicapool"},
					},
				},
			},
		}
		vaSameNode := &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: "va-node-a"},
			Spec: storagev1.VolumeAttachmentSpec{
				Attacher: "rbd.csi.ceph.com",
				NodeName: "node-a",
				Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvName},
			},
		}
		otherPV := "pvc-rbd-other"
		vaOtherNode := &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: "va-node-b"},
			Spec: storagev1.VolumeAttachmentSpec{
				Attacher: "rbd.csi.ceph.com",
				NodeName: "node-b",
				Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: &otherPV},
			},
		}
		pvOther := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: otherPV},
			Spec: corev1.PersistentVolumeSpec{
				PersistentVolumeSource: corev1.PersistentVolumeSource{
					CSI: &corev1.CSIPersistentVolumeSource{
						Driver:       "rbd.csi.ceph.com",
						VolumeHandle: "0001-0009-rook-ceph-0000000000000002-deadbeef",
					},
				},
			},
		}

		e := fixture(t, pv, pvOther, vaSameNode, vaOtherNode)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		// rbd0 matches vaSameNode; rbd1 matches only vaOtherNode (on node-b) -> unmappable.
		seedRBDDevice(t, e, "0", "252:0", "csi-vol-"+uuid, "replicapool", true)
		seedRBDDevice(t, e, "1", "252:16", "csi-vol-deadbeef", "replicapool", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		chk := wdepstest.Check[*ctr.OrphanRBDUnmapCheck](e.H, wdeps.CheckOrphanRBDUnmap)
		// !APIOK -> fail-closed.
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
		if len(cmds) != 0 {
			t.Fatalf("expected 0 unmaps while !APIOK, got %v", cmds)
		}

		// Live VA query error -> fail-closed.
		origVA := e.H.Cfg.Seams.Probe.NodeVolumeAttachmentsFn
		e.H.Cfg.Seams.Probe.NodeVolumeAttachmentsFn = func(context.Context, string) ([]storagev1.VolumeAttachment, error) {
			return nil, errors.New("apiserver timeout")
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 0 {
			t.Fatalf("expected 0 unmaps when VA query fails, got %v", cmds)
		}

		// Live VA query succeeds -> rbd0 skipped (VA on node-a), rbd1 unmapped (VA only on node-b).
		e.H.Cfg.Seams.Probe.NodeVolumeAttachmentsFn = origVA
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 1 || !slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd1"}) {
			t.Fatalf("cmds = %v, want [[rbd unmap /dev/rbd1]]", cmds)
		}
	})

	t.Run("invariant5_cap2_cooldown30m_hold_and_action_only_on_success", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		held := true
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if held {
					return map[string]string{
						nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(time.Hour).UTC().Format(time.RFC3339),
					}, nil
				}
				return map[string]string{}, nil
			},
		}
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "0", "252:0", "img0", "pool0", true)
		seedRBDDevice(t, e, "1", "252:16", "img1", "pool0", true)
		seedRBDDevice(t, e, "2", "252:32", "img2", "pool0", true)

		failUnmap := true
		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			if failUnmap {
				return "rbd: sysfs write failed", errors.New("exit status 16")
			}
			return "", nil
		}

		// Held by cluster maintenance -> 0 unmaps.
		runOrphanRBD3Cycles(t, e, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 0 {
			t.Fatalf("expected 0 unmaps under HoldLocalAction, got %v", cmds)
		}

		// Clear maintenance hold and expire Coord cache; failUnmap=true -> 0 ACTION logs
		// and cooldown is spent on attempt to prevent 2m retry storms.
		held = false
		e.Now = e.Now.Add(nodecoord.CacheTTL + time.Second)
		chk := wdepstest.Check[*ctr.OrphanRBDUnmapCheck](e.H, wdeps.CheckOrphanRBDUnmap)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckOrphanRBDUnmap, "unmap")); got != 0 {
			t.Fatalf("actions=%v want 0 on failed rbd unmap", got)
		}
		if strings.Contains(nhatestutil.ReadFile(t, e.Cfg.WatchdogLogFile), "ACTION:") {
			t.Fatal("ACTION: must NOT be logged when rbd unmap fails")
		}
		if len(cmds) != 2 {
			t.Fatalf("failed attempts must still honor cap=2 per cycle, got %v", cmds)
		}

		// Immediate retry inside 30m cooldown must NOT retry rbd0/rbd1 (only rbd2 allowed).
		cmds = nil
		e.Now = e.Now.Add(2 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 1 || !slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd2"}) {
			t.Fatalf("failed rbd0/rbd1 must stay on cooldown, expected only rbd2, got %v", cmds)
		}

		// Advance past 30m cooldown and succeed: cycle 1 unmaps max 2 (rbd0, rbd1), leaving rbd2 for next cycle.
		cmds = nil
		failUnmap = false
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 2 ||
			!slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd0"}) ||
			!slices.Equal(cmds[1], []string{"rbd", "unmap", "/dev/rbd1"}) {
			t.Fatalf("expected cap=2 unmaps [rbd0, rbd1], got %v", cmds)
		}

		// Simulate rbd0/rbd1 lingering in sysfs; within 30m cooldown only rbd2 unmaps on next cycle.
		cmds = nil
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if len(cmds) != 1 || !slices.Equal(cmds[0], []string{"rbd", "unmap", "/dev/rbd2"}) {
			t.Fatalf("expected cooldown to skip rbd0/rbd1 and unmap only rbd2, got %v", cmds)
		}
	})
}

func TestOrphanRBDUnmapFreshVerifyBeforeUnmap(t *testing.T) {
	t.Run("fresh_mountinfo_empty_fails_closed", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		seedRBDDevice(t, e, "0", "252:0", "img0", "pool0", true)

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		cachedMI := "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			MountinfoOnce: func() ([]byte, error) {
				return []byte(cachedMI), nil
			},
		}
		runOrphanRBD3Cycles(t, e, ce)
		if len(cmds) != 0 {
			t.Fatalf("expected fail-closed 0 unmaps when fresh mountinfo is empty, got %v", cmds)
		}
	})

	t.Run("fresh_proc_fd_opened_after_pids_cache_skips_unmap", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.OrphanRBDUnmapEnabled = true
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		seedRBDDevice(t, e, "0", "252:0", "img0", "pool0", true)

		fdDir := filepath.Join(e.ProcDir, "8888", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/rbd0", filepath.Join(fdDir, "3")); err != nil {
			t.Fatal(err)
		}

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		ce := &wdeps.CycleEnv{
			WorkerActive:  true,
			APIOK:         true,
			MemoPodCgroup: true,
			PidsOnce:      func() []int { return nil },
			PidsOK:        func() bool { return true },
		}
		runOrphanRBD3Cycles(t, e, ce)
		if len(cmds) != 0 {
			t.Fatalf("expected fresh /proc/*/fd recheck to skip unmap, got %v", cmds)
		}
	})
}
