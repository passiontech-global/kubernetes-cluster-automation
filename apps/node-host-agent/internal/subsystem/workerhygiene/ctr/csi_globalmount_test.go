package ctr_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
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
		e.SDReply["umount"] = ""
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
		e.SDReply["umount"] = ""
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
		if !e.SDRan("umount -l " + gmPath) {
			t.Fatalf("expected umount -l %s, sdcmds=%v", gmPath, e.SDCmds)
		}
		if e.H.State.Exists(latchdefs.LatchCSIStaleGlobalMount) {
			t.Fatal("expected LatchCSIStaleGlobalMount to exit after successful umount")
		}
		if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCSIGlobalMount, "umount")); got != 1 {
			t.Fatalf("umount action count = %v, want 1", got)
		}
	})
}
