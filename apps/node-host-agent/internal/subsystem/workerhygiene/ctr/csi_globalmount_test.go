package ctr_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestCSIGlobalMountDetectConfirmAndOptInUnmount(t *testing.T) {
	t.Run("detects_confirms_30m_latches_and_skips_umount_when_disabled", func(t *testing.T) {
		e := fixture(t)
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash1", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"200 1 259:1 / "+gmPath+" rw - ext4 /dev/nvme1n1 rw\n")

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("must not latch before 30m confirm window")
		}
		if got := promtestutil.ToFloat64(e.H.CSIGlobalMountStaleCount); got != 0 {
			t.Fatalf("unconfirmed gauge = %v, want 0", got)
		}

		// Within 30m: still unconfirmed.
		e.Now = e.Now.Add(20 * time.Minute)
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("must not latch at 20m (<30m)")
		}

		// Past 30m: confirmed -> enters LatchCSIStaleGlobalMount, opt-in unmount disabled so no umount runs.
		e.Now = e.Now.Add(15 * time.Minute)
		e.SDReply.Set("umount", "")
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected LatchCSIStaleGlobalMount after 30m confirm")
		}
		if got := promtestutil.ToFloat64(e.H.CSIGlobalMountStaleCount); got != 1 {
			t.Fatalf("confirmed gauge = %v, want 1", got)
		}
		if e.SDRan("umount") {
			t.Fatal("umount must not run when CSIGlobalMountUnmountEnabled is false")
		}

		// Cleared from mountinfo -> latch exits cleanly.
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected latch to exit once globalmount vanishes")
		}
		if got := promtestutil.ToFloat64(e.H.CSIGlobalMountStaleCount); got != 0 {
			t.Fatalf("cleared gauge = %v, want 0", got)
		}
	})

	t.Run("skips_active_pod_submount_and_active_vol_data", func(t *testing.T) {
		e := fixture(t)
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmSub := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-sub", "globalmount")
		gmPod := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-pod", "globalmount")
		subMount := filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDA), "volumes", "kubernetes.io~csi", "pvc-1", "mount")
		wdepstest.WriteFile(t, filepath.Join(filepath.Dir(gmPod), "vol_data.json"),
			`{"driverName":"ebs.csi.aws.com","volumeHandle":"vol-live-handle","specVolID":"pvc-live"}`)
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDB), "volumes", "kubernetes.io~csi", "pvc-live", "vol_data.json"),
			`{"driverName":"ebs.csi.aws.com","volumeHandle":"vol-live-handle","specVolID":"pvc-live"}`)
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, strings.Join([]string{
			"201 1 259:2 / " + gmSub + " rw - ext4 /dev/nvme2n1 rw",
			"202 1 259:2 / " + subMount + " rw - ext4 /dev/nvme2n1 rw",
			"203 1 259:3 / " + gmPod + " rw - ext4 /dev/nvme3n1 rw",
		}, "\n")+"\n")

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", UID: types.UID(wdepstest.UIDB)},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name:         "v",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "my-claim"}},
			}}},
		}
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{*pod}}
		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(40 * time.Minute)
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("referenced globalmounts must not latch as stale")
		}
	})

	t.Run("fail_closed_on_api_down_or_incomplete_tasks", func(t *testing.T) {
		e := fixture(t)
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-fc", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"204 1 259:4 / "+gmPath+" rw - ext4 /dev/nvme4n1 rw\n")

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		// APIOK=false -> abort, no marker/latch.
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: false, WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCSIGlobalMount, "abort")); got != 1 {
			t.Fatalf("abort count = %v, want 1", got)
		}
		// Incomplete task map -> abort.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
		})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCSIGlobalMount, "abort")); got != 2 {
			t.Fatalf("abort count = %v, want 2", got)
		}
	})

	t.Run("opt_in_unmount_checks_open_fds_maintenance_and_runs_umount", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-um", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"205 1 259:5 / "+gmPath+" rw - ext4 /dev/nvme5n1 rw\n")

		// Seed an open FD pointing inside gmPath.
		e.MkStatProc(t, 4242, "app", "S", "")
		fdDir := filepath.Join(e.ProcDir, "4242", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(gmPath, "data.db"), filepath.Join(fdDir, "3")); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(35 * time.Minute)
		e.SDReply.Set("umount", "")
		chk.Run(context.Background(), ce)

		// Open FD must block umount while still latching.
		if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected LatchCSIStaleGlobalMount")
		}
		if e.SDRan("umount") {
			t.Fatal("umount must not run while process holds open FD on globalmount")
		}

		// Close the FD -> umount -l fires and latch clears.
		_ = os.Remove(filepath.Join(fdDir, "3"))
		chk.Run(context.Background(), ce)
		if !e.SDRan("umount -l -- " + gmPath) {
			t.Fatalf("expected umount -l %s, sdcmds=%v", gmPath, e.SDCmds)
		}
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected LatchCSIStaleGlobalMount to exit after successful umount")
		}
		if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCSIGlobalMount, "umount")); got != 1 {
			t.Fatalf("umount action count = %v, want 1", got)
		}
	})

	t.Run("raw_block_volumeDevices_csi_mounts_and_handles_prevent_false_positive", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmBlockSub := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "lvm.csi.io", "blockhash-sub", "globalmount")
		gmBlockVolData := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "lvm.csi.io", "blockhash-vd", "globalmount")
		blockSubMount := filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDA), "volumeDevices", "kubernetes.io~csi", "pvc-block-1")

		wdepstest.WriteFile(t, filepath.Join(filepath.Dir(gmBlockVolData), "vol_data.json"),
			`{"driverName":"lvm.csi.io","volumeHandle":"vol-block-live","specVolID":"pvc-block-2"}`)
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDB), "volumeDevices", "kubernetes.io~csi", "pvc-block-2", "vol_data.json"),
			`{"driverName":"lvm.csi.io","volumeHandle":"vol-block-live","specVolID":"pvc-block-2"}`)
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, strings.Join([]string{
			"210 1 259:10 / " + gmBlockSub + " rw - ext4 /dev/mapper/vg-lv1 rw",
			"211 1 259:10 / " + blockSubMount + " rw - ext4 /dev/mapper/vg-lv1 rw",
			"212 1 259:11 / " + gmBlockVolData + " rw - ext4 /dev/mapper/vg-lv2 rw",
		}, "\n")+"\n")

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "block-pod", UID: types.UID(wdepstest.UIDB)},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name:         "blk",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "block-claim"}},
			}}},
		}
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{*pod}}
		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(40 * time.Minute)
		e.SDReply.Set("umount", "")
		chk.Run(context.Background(), ce)

		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("active volumeMode: Block CSI globalmounts must not latch as stale")
		}
		if e.SDRan("umount") {
			t.Fatal("umount must not run on active volumeMode: Block CSI globalmounts")
		}
	})

	t.Run("opt_in_unmount_checks_proc_cwd_root_and_maps", func(t *testing.T) {
		for _, kind := range []string{"cwd", "root", "maps"} {
			t.Run(kind, func(t *testing.T) {
				e := fixture(t)
				e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
				kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
				gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-"+kind, "globalmount")
				wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
					"220 1 259:20 / "+gmPath+" rw - ext4 /dev/nvme20n1 rw\n")

				e.MkStatProc(t, 5151, "holder", "S", "")
				procPIDDir := filepath.Join(e.ProcDir, "5151")
				var targetFile string
				switch kind {
				case "cwd", "root":
					targetFile = filepath.Join(procPIDDir, kind)
					if err := os.Symlink(filepath.Join(gmPath, "subdir"), targetFile); err != nil {
						t.Fatal(err)
					}
				case "maps":
					targetFile = filepath.Join(procPIDDir, "maps")
					wdepstest.WriteFile(t, targetFile,
						"7f000000-7f001000 r--p 00000000 fd:01 1234 /usr/lib/libc.so.6\n"+
							"7f002000-7f003000 rw-p 00000000 fd:01 5678 "+filepath.Join(gmPath, "mapped file.bin")+" (deleted)\n")
				}

				chk := e.H.Check(wdeps.CheckCSIGlobalMount)
				ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
				chk.Run(context.Background(), ce)
				e.Now = e.Now.Add(35 * time.Minute)
				e.SDReply.Set("umount", "")
				chk.Run(context.Background(), ce)

				if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
					t.Fatalf("%s: expected LatchCSIStaleGlobalMount", kind)
				}
				if e.SDRan("umount") {
					t.Fatalf("%s: umount must not run while process holds %s reference on globalmount", kind, kind)
				}

				_ = os.Remove(targetFile)
				chk.Run(context.Background(), ce)
				if !e.SDRan("umount -l -- " + gmPath) {
					t.Fatalf("%s: expected umount -l %s after reference released, sdcmds=%v", kind, gmPath, e.SDCmds)
				}
			})
		}
	})

	t.Run("pending_pvc_or_ephemeral_pod_fail_closed_and_resolves_via_client", func(t *testing.T) {
		t.Run("nil_client_aborts_fail_closed", func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.Client = nil
			e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
			kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
			gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-pend", "globalmount")
			wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
				"230 1 259:30 / "+gmPath+" rw - ext4 /dev/nvme30n1 rw\n")

			pendPod := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "creating-pod", UID: types.UID(wdepstest.UIDA)},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name:         "data",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "claim-pend"}},
				}}},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			}
			chk := e.H.Check(wdeps.CheckCSIGlobalMount)
			ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{pendPod}}
			chk.Run(context.Background(), ce)
			e.Now = e.Now.Add(40 * time.Minute)
			e.SDReply.Set("umount", "")
			chk.Run(context.Background(), ce)

			if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
				t.Fatal("must not latch staged globalmount while non-terminating Pending PVC pod is unresolved")
			}
			if e.SDRan("umount") {
				t.Fatal("must not umount staged globalmount while Pending PVC pod is unresolved")
			}
			if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCSIGlobalMount, "abort")); got != 2 {
				t.Fatalf("abort count = %v, want 2", got)
			}
		})

		t.Run("client_resolves_ephemeral_pv_and_still_detects_unrelated_stale", func(t *testing.T) {
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "eph-pod-scratch"},
				Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-eph-1"},
			}
			pv := &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: "pv-eph-1"},
				Spec: corev1.PersistentVolumeSpec{
					PersistentVolumeSource: corev1.PersistentVolumeSource{
						CSI: &corev1.CSIPersistentVolumeSource{
							Driver:       "ebs.csi.aws.com",
							VolumeHandle: "vol-eph-handle",
						},
					},
				},
			}
			e := fixture(t, pvc, pv)
			kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
			gmPending := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-eph", "globalmount")
			gmStale := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-old", "globalmount")
			wdepstest.WriteFile(t, filepath.Join(filepath.Dir(gmPending), "vol_data.json"),
				`{"driverName":"ebs.csi.aws.com","volumeHandle":"vol-eph-handle","specVolID":"pv-eph-1"}`)
			wdepstest.WriteFile(t, filepath.Join(filepath.Dir(gmStale), "vol_data.json"),
				`{"driverName":"ebs.csi.aws.com","volumeHandle":"vol-deleted","specVolID":"pv-deleted"}`)
			wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, strings.Join([]string{
				"231 1 259:31 / " + gmPending + " rw - ext4 /dev/nvme31n1 rw",
				"232 1 259:32 / " + gmStale + " rw - ext4 /dev/nvme32n1 rw",
			}, "\n")+"\n")

			pendPod := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "eph-pod", UID: types.UID(wdepstest.UIDA)},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name:         "scratch",
					VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}},
				}}},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			}
			// Terminating Pending pod must not shield unrelated stale mounts.
			now := metav1.NewTime(e.Now)
			termPod := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "term-pod", UID: types.UID(wdepstest.UIDB), DeletionTimestamp: &now},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name:         "old",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "missing-claim"}},
				}}},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			}

			chk := e.H.Check(wdeps.CheckCSIGlobalMount)
			ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{pendPod, termPod}}
			chk.Run(context.Background(), ce)
			e.Now = e.Now.Add(35 * time.Minute)
			chk.Run(context.Background(), ce)

			if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
				t.Fatal("expected LatchCSIStaleGlobalMount for unrelated stale volume")
			}
			if got := promtestutil.ToFloat64(e.H.CSIGlobalMountStaleCount); got != 1 {
				t.Fatalf("stale count = %v, want 1 (only gmStale, not gmPending)", got)
			}
		})

		t.Run("non_csi_pending_pvc_does_not_abort_and_caches_lookups", func(t *testing.T) {
			localPVC := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "local-claim"},
				Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-local-1"},
			}
			localPV := &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: "pv-local-1"},
				Spec: corev1.PersistentVolumeSpec{
					PersistentVolumeSource: corev1.PersistentVolumeSource{
						HostPath: &corev1.HostPathVolumeSource{Path: "/var/openebs/local/pv-local-1"},
					},
				},
			}
			e := fixture(t, localPVC, localPV)
			kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
			gmStale := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-noncsi-stale", "globalmount")
			wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
				"233 1 259:33 / "+gmStale+" rw - ext4 /dev/nvme33n1 rw\n")

			// Two Pending pods sharing the same non-CSI LocalPV PVC must only
			// issue 1 PVC Get and 1 PV Get per cycle, and must NOT abort or
			// shield an unrelated stale CSI globalmount without vol_data.json.
			pend1 := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "local-pend-1", UID: types.UID(wdepstest.UIDA)},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name:         "data",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "local-claim"}},
				}}},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			}
			pend2 := pend1
			pend2.Name = "local-pend-2"
			pend2.UID = types.UID(wdepstest.UIDB)

			e.CS.ClearActions()
			chk := e.H.Check(wdeps.CheckCSIGlobalMount)
			ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{pend1, pend2}}
			chk.Run(context.Background(), ce)
			if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCSIGlobalMount, "abort")); got != 0 {
				t.Fatalf("non-CSI Pending PVC aborted scan: abort=%v", got)
			}
			pvcGets, pvGets := 0, 0
			for _, a := range e.CS.Actions() {
				if a.GetVerb() == "get" && a.GetResource().Resource == "persistentvolumeclaims" {
					pvcGets++
				}
				if a.GetVerb() == "get" && a.GetResource().Resource == "persistentvolumes" {
					pvGets++
				}
			}
			if pvcGets != 1 || pvGets != 1 {
				t.Fatalf("expected cached 1 PVC get and 1 PV get, got pvc=%d pv=%d", pvcGets, pvGets)
			}

			e.Now = e.Now.Add(35 * time.Minute)
			chk.Run(context.Background(), ce)
			if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
				t.Fatal("expected LatchCSIStaleGlobalMount even with non-CSI Pending PVC pod")
			}
		})
	})

	t.Run("source_none_csi_submount_correlates_without_plugin_voldata", func(t *testing.T) {
		e := fixture(t)
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmNone := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "csi-hostpath", "hash-none-1", "globalmount")
		gmOtherNone := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "other-driver", "hash-none-2", "globalmount")
		subCSI := filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDA), "volumes", "kubernetes.io~csi", "pvc-none", "mount")
		subEmpty := filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDB), "volumes", "kubernetes.io~empty-dir", "tmp", "mount")

		// Pod CSI dir exists with driverName="csi-hostpath" (no plugins/.../vol_data.json).
		wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.PodsDir, string(wdepstest.UIDA), "volumes", "kubernetes.io~csi", "pvc-none", "vol_data.json"),
			`{"driverName":"csi-hostpath","volumeHandle":"vh-other","specVolID":"pvc-none"}`)
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, strings.Join([]string{
			"240 1 0:60 / " + gmNone + " rw - fuse none rw",
			"241 1 0:60 / " + subCSI + " rw - fuse none rw",
			"242 1 0:61 / " + gmOtherNone + " rw - fuse none rw",
			"243 1 0:62 / " + subEmpty + " rw - tmpfs none rw",
		}, "\n")+"\n")

		podA := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "pod-a", UID: types.UID(wdepstest.UIDA)}}
		podB := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "pod-b", UID: types.UID(wdepstest.UIDB)}}
		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{podA, podB}}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(40 * time.Minute)
		chk.Run(context.Background(), ce)

		// gmNone is correlated by subCSI (same driver csi-hostpath, source=="none"),
		// while gmOtherNone (different driver, matched only against empty-dir or csi-hostpath) is stale.
		if !e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected gmOtherNone to be detected as stale")
		}
		if got := promtestutil.ToFloat64(e.H.CSIGlobalMountStaleCount); got != 1 {
			t.Fatalf("stale count = %v, want 1 (gmNone protected, gmOtherNone stale)", got)
		}
	})
}

func TestCSIGlobalMountPrunesExpiredBudgetsAndStalePinnedSuspects(t *testing.T) {
	e := fixture(t)
	staleCooldown := "last-csi-gm-umount-deadbeef"
	stalePinned := hoststate.SuspectBudgetPrefix + wdeps.CheckCSIGlobalMount + "-pinned-deadbeef"
	e.H.State.RateSpend(staleCooldown)
	e.H.State.RateSpend(stalePinned)

	e.Now = e.Now.Add(35 * time.Minute)
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
	e.H.Check(wdeps.CheckCSIGlobalMount).Run(context.Background(), &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
	})

	if _, err := os.Stat(filepath.Join(e.StateDir, staleCooldown)); !os.IsNotExist(err) {
		t.Fatalf("expired dynamic cooldown %s survived prune: err=%v", staleCooldown, err)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, stalePinned)); !os.IsNotExist(err) {
		t.Fatalf("stale dynamic suspect key %s survived prune: err=%v", stalePinned, err)
	}
}

func TestCSIGlobalMountDStateMapsFIFOAndNilHostExec(t *testing.T) {
	t.Run("d_state_process_skips_blocking_maps_fifo_and_aborts_fail_closed", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-dfifo", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"250 1 259:50 / "+gmPath+" rw - ext4 /dev/nvme50n1 rw\n")

		// Seed process 5252 in D-state with an unbuffered FIFO at /proc/5252/maps:
		// opening it without skipping D-state would block forever.
		e.MkStatProc(t, 5252, "wedged-io", "D", "")
		mapsFIFO := filepath.Join(e.ProcDir, "5252", "maps")
		if err := unix.Mkfifo(mapsFIFO, 0o600); err != nil {
			t.Fatalf("mkfifo %s: %v", mapsFIFO, err)
		}

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(35 * time.Minute)
		e.SDReply.Set("umount", "")

		done := make(chan struct{})
		go func() {
			chk.Run(context.Background(), ce)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("CSIGlobalMountCheck hung opening /proc/<pid>/maps on a D-state process")
		}
		if e.SDRan("umount") {
			t.Fatal("umount must not run when D-state maps scan is inconclusive")
		}
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCSIGlobalMount, "abort")); got != 1 {
			t.Fatalf("abort count = %v, want 1", got)
		}
	})

	t.Run("nil_hostexec_skips_umount_cleanly_even_with_systemd", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		e.H.Cfg.HostExec = nil
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-nohx", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"251 1 259:51 / "+gmPath+" rw - ext4 /dev/nvme51n1 rw\n")

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(35 * time.Minute)
		chk.Run(context.Background(), ce)
		if !strings.Contains(e.LogLines(t), "no hostexec runner") {
			t.Fatalf("expected no hostexec runner log:\n%s", e.LogLines(t))
		}
	})
}

func TestCSIGlobalMountFreshVerifyBeforeLazyUmount(t *testing.T) {
	t.Run("fresh_mountinfo_empty_fails_closed", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-empty", "globalmount")

		// Seed empty MountinfoFile on disk while CycleEnv supplies cached entries.
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		cachedMI := "200 1 259:1 / " + gmPath + " rw - ext4 /dev/nvme1n1 rw\n"
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			MountinfoOnce: func() ([]byte, error) {
				return []byte(cachedMI), nil
			},
		}

		var cmds [][]string
		e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			cmds = append(cmds, append([]string{name}, args...))
			return "", nil
		}

		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), ce)

		if len(cmds) != 0 {
			t.Fatalf("expected fail-closed 0 umount commands when fresh mountinfo is empty, got %v", cmds)
		}
	})

	t.Run("fresh_proc_fd_opened_after_pids_cache_aborts_umount", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-fd", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"200 1 259:1 / "+gmPath+" rw - ext4 /dev/nvme1n1 rw\n")

		// Real proc FD symlink on disk referencing gmPath, hidden behind stale PidsOnce cache!
		fdDir := filepath.Join(e.ProcDir, "7777", "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(gmPath, "data"), filepath.Join(fdDir, "0")); err != nil {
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
		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(31 * time.Minute)
		chk.Run(context.Background(), ce)

		if len(cmds) != 0 {
			t.Fatalf("expected fresh /proc/*/fd recheck to abort umount, got %v", cmds)
		}
	})

	t.Run("failed_umount_spends_cooldown_to_prevent_retry_storm", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.CSIGlobalMountUnmountEnabled = true
		kubeletRoot := filepath.Dir(e.H.Cfg.PodsDir)
		gmPath := filepath.Join(kubeletRoot, "plugins", "kubernetes.io", "csi", "ebs.csi.aws.com", "volhash-fail", "globalmount")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
			"200 1 259:1 / "+gmPath+" rw - ext4 /dev/nvme1n1 rw\n")

		// Leaving e.SDReply["umount"] unset causes LazyUmount to fail.
		chk := e.H.Check(wdeps.CheckCSIGlobalMount)
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(35 * time.Minute)
		chk.Run(context.Background(), ce)
		firstAttempts := 0
		for _, cmd := range e.SDCmds {
			if strings.Contains(strings.Join(cmd, " "), "umount") {
				firstAttempts++
			}
		}
		if firstAttempts != 1 {
			t.Fatalf("first umount attempts = %d, want 1", firstAttempts)
		}

		// 2 minutes later (inside 10m cooldown) -> must NOT retry!
		e.Now = e.Now.Add(2 * time.Minute)
		chk.Run(context.Background(), ce)
		afterRetryAttempts := 0
		for _, cmd := range e.SDCmds {
			if strings.Contains(strings.Join(cmd, " "), "umount") {
				afterRetryAttempts++
			}
		}
		if afterRetryAttempts != 1 {
			t.Fatalf("failed umount retried inside cooldown (retry storm): attempts=%d", afterRetryAttempts)
		}
	})
}
