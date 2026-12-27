// shim_mount_wedge_test.go — table-driven and scenario tests for K3
// containerd-shim EBUSY mount-namespace wedge detection & remediation.
package ctr_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func writeManagedShimCmdline(t *testing.T, e *env, pid int, taskID, addr string) {
	t.Helper()
	if taskID == "" {
		taskID = strings.Repeat("a", 64)
	}
	if addr == "" {
		addr = fsx.HostSidePath(e.H.Cfg.CtrSocket)
	}
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "cmdline"),
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+taskID+"\x00-address\x00"+addr+"\x00")
}

func setupPinningProc(t *testing.T, e *env, pid int, comm, state, cgroup, uidLine string, fdTarget, procMountLine string) {
	t.Helper()
	e.MkStatProc(t, pid, comm, state, "")
	pdir := filepath.Join(e.ProcDir, strconv.Itoa(pid))
	wdepstest.WriteFile(t, filepath.Join(pdir, "cgroup"), cgroup)
	wdepstest.WriteFile(t, filepath.Join(pdir, "status"), "Name:\t"+comm+"\n"+uidLine)
	if strings.HasPrefix(comm, "containerd-shim") && state != "D" && state != "Z" {
		writeManagedShimCmdline(t, e, pid, "", "")
	}
	if procMountLine != "" {
		wdepstest.WriteFile(t, filepath.Join(pdir, "mountinfo"), procMountLine)
	}
	fdDir := filepath.Join(pdir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if fdTarget != "" {
		if err := os.Symlink(fdTarget, filepath.Join(fdDir, "4")); err != nil {
			t.Fatal(err)
		}
	}
}

func runMountinfoCycle(e *env, apiOK bool, pods ...corev1.Pod) {
	e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        apiOK,
		Pods:         pods,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{}, true
		},
	})
}

func TestShimMountWedgeScenarios(t *testing.T) {
	t.Run("confirmed_dead_pod_mount_remediated_and_recovery_clears_latch", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 2
		e.SDReply.Set("umount", "")

		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-1", "volumes", "kubernetes.io~empty-dir", "cache")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41001, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))

		// Cycle 1: below ConsecNeeded (2) -> suspect only, no ebusy, no umount, no latch.
		runMountinfoCycle(e, true)
		if e.SDRan("umount") {
			t.Fatal("umount ran before ConsecNeeded cycles")
		}
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("latch entered before ConsecNeeded cycles")
		}
		if strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") {
			t.Fatalf("ebusy logged before ConsecNeeded:\n%s", e.LogLines(t))
		}

		// Cycle 2: confirmed -> enters latch, runs umount -l, logs EBUSY.
		e.Now = e.Now.Add(e.H.Cfg.Interval)
		runMountinfoCycle(e, true)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected LatchPodTeardownWedged after ConsecNeeded cycles")
		}
		if !e.SDRan("umount") {
			t.Fatal("expected umount -l on confirmed host-root shim EBUSY wedge")
		}
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected SIGKILL when umount -l succeeded: %v", e.Kills)
		}
		if !strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") {
			t.Fatalf("expected EBUSY log:\n%s", e.LogLines(t))
		}

		// Recovery: mountinfo clears -> resets streak and releases LatchPodTeardownWedged.
		writeMountinfo(t, e, nil)
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "41001"))
		runMountinfoCycle(e, true)
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected LatchPodTeardownWedged cleared on recovery")
		}
	})

	t.Run("umount_failure_falls_back_to_sigkill_for_host_root_shim", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		// Leaving e.SDReply["umount"] unset makes sdRun return ENOENT.

		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-kill", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41002, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))

		runMountinfoCycle(e, true)
		if len(e.Kills) != 1 || e.Kills[0].PID != 41002 {
			t.Fatalf("Kills = %v, want PID 41002 fallback SIGKILL when umount fails", e.Kills)
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_shim_kill")); v != 1 {
			t.Fatalf("ebusy_shim_kill action count = %v, want 1", v)
		}
	})

	t.Run("live_pod_mount_and_unpinned_dead_mount_untouched", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		liveUID := wdepstest.UIDA
		livePod := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live", Namespace: "default", UID: types.UID(liveUID)},
		}
		liveMount := filepath.Join(e.KubepodsDir, liveUID, "volumes", "kubernetes.io~empty-dir", "data")
		unpinnedDeadMount := filepath.Join(e.KubepodsDir, "dead-unpinned", "volumes", "kubernetes.io~empty-dir", "cache")
		writeMountinfo(t, e, []string{miLine(liveMount), miLine(unpinnedDeadMount)})

		// Shim pins only liveMount.
		setupPinningProc(t, e, 41003, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			liveMount, miLine(liveMount))

		runMountinfoCycle(e, true, livePod)
		runMountinfoCycle(e, true, livePod)
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("live or unpinned mount touched: umount=%v killed=%v", e.SDRan("umount"), e.Kills)
		}
		if strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") {
			t.Fatalf("unexpected ebusy log:\n%s", e.LogLines(t))
		}
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("unexpected latch for live/unpinned mounts")
		}
	})

	t.Run("octal_040_escaped_mount_path_decoded", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		deadMount := filepath.Join(e.KubepodsDir, "dead-octal", "volumes", "kubernetes.io~empty-dir", "my dir")
		escaped := strings.ReplaceAll(deadMount, " ", `\040`)
		writeMountinfo(t, e, []string{miLine(escaped)})
		setupPinningProc(t, e, 41004, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(escaped))

		runMountinfoCycle(e, true)
		if !e.SDRan("umount") {
			t.Fatal("expected umount -l for octal-escaped dead mount")
		}
		if !strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") {
			t.Fatalf("expected ebusy log for octal-escaped dead mount:\n%s", e.LogLines(t))
		}
	})

	t.Run("dstate_shim_escalates_without_reading_cmdline_or_sigkill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		deadMount := filepath.Join(e.KubepodsDir, "dead-dstate", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41005, "containerd-shim", "D",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		// Make cmdline unreadable (000) to verify D-state path never opens cmdline.
		cmdlinePath := filepath.Join(e.ProcDir, "41005", "cmdline")
		wdepstest.WriteFile(t, cmdlinePath, "containerd-shim-runc-v2")
		if err := os.Chmod(cmdlinePath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdlinePath, 0o644) })

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("D-state shim must never be SIGKILLed: %v", e.Kills)
		}
		if e.SDRan("umount") {
			t.Fatalf("D-state shim escalation should not run umount")
		}
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected LatchPodTeardownWedged for D-state shim")
		}
		if !strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") {
			t.Fatalf("expected EBUSY log for D-state shim:\n%s", e.LogLines(t))
		}
	})

	t.Run("spoofed_kubepods_nonroot_pid_never_sigkilled", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		// Leave e.SDReply["umount"] unset so umount fails; anti-spoof must still block SIGKILL.

		deadMount := filepath.Join(e.KubepodsDir, "dead-spoof", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41006, "containerd-shim", "S",
			"0::/kubepods.slice/kubepods-pod123.slice/cri-containerd-spoof.scope\n",
			"Uid:\t1000\t1000\t1000\t1000\n",
			deadMount, miLine(deadMount))

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("spoofed kubepods/non-root PID was SIGKILLed: %v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "shim kill refused") {
			t.Fatalf("expected anti-spoof refusal log:\n%s", e.LogLines(t))
		}
	})

	t.Run("api_unreachable_and_maintenance_hold_suppress_destructive_heal", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			apiOK bool
			held  bool
		}{
			{name: "api_unreachable", apiOK: false, held: false},
			{name: "maintenance_hold", apiOK: true, held: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				e.H.Cfg.ConsecNeeded = 1
				if tc.held {
					e.H.Cfg.Coord = &nodecoord.Coord{
						Now: func() time.Time { return e.Now },
						GetAnnos: func(context.Context) (map[string]string, error) {
							return map[string]string{
								nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(time.Hour).UTC().Format(time.RFC3339),
							}, nil
						},
					}
				}
				deadMount := filepath.Join(e.KubepodsDir, "dead-hold", "volumes", "kubernetes.io~empty-dir", "c")
				writeMountinfo(t, e, []string{miLine(deadMount)})
				setupPinningProc(t, e, 41007, "containerd-shim", "S",
					"0::/system.slice/k0sworker.service\n",
					"Uid:\t0\t0\t0\t0\n",
					deadMount, miLine(deadMount))

				runMountinfoCycle(e, tc.apiOK)
				if e.SDRan("umount") || len(e.Kills) != 0 {
					t.Fatalf("%s failed to suppress destructive action: umount=%v killed=%v",
						tc.name, e.SDRan("umount"), e.Kills)
				}
			})
		}
	})

	t.Run("unreadable_proc_fd_fails_closed_preserving_latch_and_streak", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 2
		e.SDReply.Set("umount", "")

		deadMount := filepath.Join(e.KubepodsDir, "dead-fd-err", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41008, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))

		// Confirm wedge across 2 cycles so latch is entered.
		runMountinfoCycle(e, true)
		e.Now = e.Now.Add(e.H.Cfg.Interval)
		runMountinfoCycle(e, true)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected latch to be active")
		}

		// Now remove pinning mountinfo/fd and make /proc/41008/fd unreadable (000).
		_ = os.Remove(filepath.Join(e.ProcDir, "41008", "mountinfo"))
		fdDir := filepath.Join(e.ProcDir, "41008", "fd")
		if err := os.Chmod(fdDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })

		runMountinfoCycle(e, true)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("inconclusive /proc/<pid>/fd error must preserve LatchPodTeardownWedged")
		}
		if v := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckMountinfo, "abort")); v != 1 {
			t.Fatalf("abort cycles = %v, want 1", v)
		}
	})

	t.Run("shared_latch_preserved_while_pod_teardown_holds_it", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		// Both pod-teardown and mountinfo-hygiene enter the shared latch.
		e.H.State.EnterFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckTeardown, "stuck pod")
		deadMount := filepath.Join(e.KubepodsDir, "dead-shared", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41009, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		runMountinfoCycle(e, true)

		// Mountinfo recovers -> releases CheckMountinfo hold, but pod-teardown still holds it.
		writeMountinfo(t, e, nil)
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "41009"))
		runMountinfoCycle(e, true)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("shared latch cleared while pod-teardown still holds it")
		}

		// Once pod-teardown also releases, latch clears.
		e.H.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckTeardown, nil)
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("shared latch stayed after all holders released")
		}
	})

	t.Run("post_restart_teardown_and_ctr_tasks_clear_preserves_mountinfo_hold", func(t *testing.T) {
		e := fixture(t)
		// Simulate post-restart: latch exists on disk from prior run,
		// no RAM holders entered yet; pod-teardown & ctr-tasks pass.
		wdepstest.WriteFile(t, filepath.Join(e.StateDir, "state-"+latchdefs.LatchPodTeardownWedged), "1\n")
		e.H.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckTeardown, nil)
		e.H.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckCtrTasks, nil)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("shared latch cleared prematurely before mountinfo-hygiene reported")
		}
		// Once mountinfo-hygiene also reports healthy, the latch clears.
		e.H.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("shared latch stayed after mountinfo-hygiene also released")
		}
	})
}

func TestShimMountWedgePID1Skipped(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.ConsecNeeded = 1
	deadMount := filepath.Join(e.KubepodsDir, "dead-pid1", "volumes", "kubernetes.io~empty-dir", "c")
	writeMountinfo(t, e, []string{miLine(deadMount)})
	// Even if PID 1 has stat & mountinfo, PID 1 must never be treated as a pinning shim.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "1", "stat"), "1 (containerd-shim) S 0 0 0")
	runMountinfoCycle(e, true)
	if strings.Contains(strings.ToLower(e.LogLines(t)), "ebusy") || e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
		t.Fatalf("PID 1 triggered K3 false positive:\n%s", e.LogLines(t))
	}
}

func TestShimMountWedgeMultiHolderFailedUmountAndPIDReuse(t *testing.T) {
	t.Run("failed_umount_on_non_shim_still_kills_subsequent_host_root_shim", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		// Leave e.SDReply["umount"] unset so umount -l fails.
		deadMount := filepath.Join(e.KubepodsDir, "dead-multi", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})

		// Lower PID: non-host-root process pinning deadMount (triggers umount -l first, which fails).
		setupPinningProc(t, e, 40001, "containerd-shim", "S",
			"0::/kubepods.slice/kubepods-pod123.slice/cri-containerd-spoof.scope\n",
			"Uid:\t1000\t1000\t1000\t1000\n",
			deadMount, miLine(deadMount))
		// Higher PID: real host-root containerd-shim pinning the SAME mount.
		setupPinningProc(t, e, 40002, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))

		runMountinfoCycle(e, true)
		if len(e.Kills) != 1 || e.Kills[0].PID != 40002 {
			t.Fatalf("Kills = %v, want SIGKILL on host-root shim PID 40002 after failed umount", e.Kills)
		}
	})

	t.Run("pid_reuse_during_hold_check_refuses_sigkill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-reuse", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})

		// Write 22-field stat with starttime=12345 for PID 40010.
		fields1 := "40010 (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0"
		setupPinningProc(t, e, 40010, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "40010", "stat"), fields1)

		// Simulate PID reuse inside HoldLocalAction (same PID now has new starttime=99999).
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				fields2 := "40010 (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0"
				wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "40010", "stat"), fields2)
				return map[string]string{}, nil
			},
		}

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("reused PID was SIGKILLed: %v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "identity changed before kill") {
			t.Fatalf("expected identity-changed refusal log:\n%s", e.LogLines(t))
		}
	})

	t.Run("prunes_expired_shim_wedge_cooldowns", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		staleKey := "last-shim-wedge-deadbeef01234567"
		freshKey := "last-shim-wedge-cafe0123456789ab"
		e.H.State.RateSpend(staleKey)
		e.Now = e.Now.Add(15 * time.Minute)
		e.H.State.RateSpend(freshKey)

		runMountinfoCycle(e, true)
		if _, err := os.Stat(filepath.Join(e.StateDir, staleKey)); !os.IsNotExist(err) {
			t.Fatalf("expired %s survived prune: err=%v", staleKey, err)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, freshKey)); err != nil {
			t.Fatalf("fresh %s prematurely pruned: err=%v", freshKey, err)
		}
	})
}

func TestShimMountWedgeHostMntNSSafetyAndPerMountMarker(t *testing.T) {
	t.Run("realistic_shared_host_mnt_ns_never_matches_or_sigkills_healthy_shims", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		// Leave e.SDReply["umount"] unset so umount -l fails — healthy shims must still NEVER be killed.

		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}

		liveUID := wdepstest.UIDA
		livePod := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "cilium-pod", Namespace: "kube-system", UID: types.UID(liveUID)},
		}
		liveMount := filepath.Join(e.KubepodsDir, liveUID, "volumes", "kubernetes.io~empty-dir", "cilium")
		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-hostns", "volumes", "kubernetes.io~empty-dir", "tmp")
		sharedMountinfo := strings.Join([]string{miLine(liveMount), miLine(deadMount)}, "\n") + "\n"
		writeMountinfo(t, e, []string{miLine(liveMount), miLine(deadMount)})

		// Realistic Linux shims: every healthy shim shares /proc/1/ns/mnt and has
		// the identical /proc/<pid>/mountinfo containing deadMount, while holding
		// fds only to its own live pod mount.
		for _, pid := range []int{42001, 42002} {
			setupPinningProc(t, e, pid, "containerd-shim", "S",
				"0::/system.slice/k0sworker.service\n",
				"Uid:\t0\t0\t0\t0\n",
				liveMount, sharedMountinfo)
			if err := os.MkdirAll(filepath.Join(e.ProcDir, strconv.Itoa(pid), "ns"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, strconv.Itoa(pid), "ns", "mnt")); err != nil {
				t.Fatal(err)
			}
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "cmdline"),
				"containerd-shim-runc-v2\x00-id\x00"+strings.Repeat(strconv.Itoa(pid%10), 64)+"\x00")
		}

		for range 3 {
			runMountinfoCycle(e, true, livePod)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("healthy host-mnt-ns shims were SIGKILLed: %+v", e.Kills)
		}
		if e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("healthy host-mnt-ns shims triggered false LatchPodTeardownWedged")
		}
		if e.SDRan("umount") {
			t.Fatal("unpinned dead mount triggered premature umount -l")
		}
	})

	t.Run("private_mnt_ns_shim_still_detected_via_proc_mountinfo", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531840]", filepath.Join(e.ProcDir, "1", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}

		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-privns", "volumes", "kubernetes.io~empty-dir", "data")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 42010, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			"", miLine(deadMount))
		if err := os.MkdirAll(filepath.Join(e.ProcDir, "42010", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026539999]", filepath.Join(e.ProcDir, "42010", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}

		runMountinfoCycle(e, true)
		if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) || !e.SDRan("umount") {
			t.Fatalf("private mnt-ns shim pinning dead mount was not remediated; latch=%v sd=%v",
				e.H.State.Exists(latchdefs.LatchPodTeardownWedged), e.SDCmds)
		}
	})

	t.Run("live_pod_shim_never_sigkilled_and_hostexec_nil_blocks_sigkill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		liveUID := wdepstest.UIDA
		liveSID := strings.Repeat("a", 64)
		livePod := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live", Namespace: "default", UID: types.UID(liveUID)},
		}
		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-pinned-by-live", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})

		setupPinningProc(t, e, 42020, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "42020", "cmdline"),
			"containerd-shim-runc-v2\x00-id\x00"+liveSID+"\x00")

		e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{livePod},
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{
					liveUID: {{ID: liveSID, UID: liveUID, PID: 42020, Live: true}},
				}, true
			},
		})
		if len(e.Kills) != 0 {
			t.Fatalf("live-pod shim was SIGKILLed: %+v", e.Kills)
		}

		// Also verify HostExec == nil never escalates to SIGKILL even for a dead-pod shim.
		e2 := fixture(t)
		e2.H.Cfg.ConsecNeeded = 1
		e2.H.Cfg.HostExec = nil
		deadMount2 := filepath.Join(e2.KubepodsDir, "dead-pod-no-hx", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e2, []string{miLine(deadMount2)})
		setupPinningProc(t, e2, 42021, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount2, "")
		runMountinfoCycle(e2, true)
		if len(e2.Kills) != 0 {
			t.Fatalf("SIGKILL ran when HostExec == nil: %+v", e2.Kills)
		}
	})

	t.Run("per_mount_confirm_marker_does_not_leak_across_distinct_mounts", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 2
		e.SDReply.Set("umount", "")

		deadA := filepath.Join(e.KubepodsDir, "dead-a", "volumes", "kubernetes.io~empty-dir", "c")
		deadB := filepath.Join(e.KubepodsDir, "dead-b", "volumes", "kubernetes.io~empty-dir", "c")

		// Cycle 1: mount A pinned -> pending only.
		writeMountinfo(t, e, []string{miLine(deadA)})
		setupPinningProc(t, e, 42030, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n", deadA, "")
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("mount A acted on cycle 1")
		}

		// Cycle 2: mount A gone, brand-new mount B appears -> must NOT act immediately!
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "42030"))
		writeMountinfo(t, e, []string{miLine(deadB)})
		setupPinningProc(t, e, 42031, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n", deadB, "")
		e.Now = e.Now.Add(e.H.Cfg.Interval)
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("mount B inherited mount A's confirmation streak")
		}

		// Cycle 3: mount B still pinned -> now confirmed!
		e.Now = e.Now.Add(e.H.Cfg.Interval)
		runMountinfoCycle(e, true)
		if !e.SDRan("umount -l -- "+deadB) || !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatalf("mount B not confirmed on cycle 2 of its own sighting; sd=%v", e.SDCmds)
		}
	})

	t.Run("mount_cleared_before_fallback_sigkill_skips_kill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-raced-umount", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 42040, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		// Simulate kubelet concurrently unmounting deadMount while umount -l is called
		// (so umount fails without SDReply, and fresh mountinfo no longer lists deadMount).
		e.SDHook = func(joined string) {
			if strings.Contains(joined, "umount -l") {
				writeMountinfo(t, e, []string{"1 1 0:1 / / rw - ext4 /dev/vda1 rw\n"})
			}
		}

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("SIGKILLed shim after mount disappeared from refreshed mountinfo: %+v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "cleared before shim pid=42040 kill") {
			t.Fatalf("expected refreshed-mountinfo skip log:\n%s", e.LogLines(t))
		}
	})

	t.Run("ctx_cancelled_before_fallback_sigkill_skips_kill", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-ctx-cancel", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 42041, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		ctx, cancel := context.WithCancel(context.Background())
		e.SDHook = func(joined string) {
			if strings.Contains(joined, "umount -l") {
				cancel()
			}
		}

		e.H.Check(wdeps.CheckMountinfo).Run(ctx, &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{}, true
			},
		})
		if len(e.Kills) != 0 {
			t.Fatalf("SIGKILLed shim after ctx cancellation: %+v", e.Kills)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckMountinfo, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on ctx cancellation", got)
		}
	})

	t.Run("empty_mountinfo_reread_fails_closed_without_spending_cooldown", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-empty-mi", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 42042, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		e.SDHook = func(joined string) {
			if strings.Contains(joined, "umount -l") {
				wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
			}
		}

		e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{}, true
			},
		})
		if len(e.Kills) != 0 {
			t.Fatalf("SIGKILLed shim after empty mountinfo re-read: %+v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "mountinfo re-read failed") {
			t.Fatalf("expected fail-closed mountinfo re-read log:\n%s", e.LogLines(t))
		}
		if strings.Contains(e.LogLines(t), "cleared before shim") {
			t.Fatalf("empty mountinfo must not report mount cleared:\n%s", e.LogLines(t))
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckMountinfo, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on empty mountinfo re-read", got)
		}

		// Cooldown must NOT have been burned: restoring valid mountinfo on the next cycle
		// still finds the dead mount and remediates with SIGKILL immediately.
		writeMountinfo(t, e, []string{miLine(deadMount)})
		e.SDHook = nil
		e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{}, true
			},
		})
		if len(e.Kills) != 1 || e.Kills[0].PID != 42042 {
			t.Fatalf("expected fallback SIGKILL on next cycle after unspent cooldown, got %+v", e.Kills)
		}
	})

	t.Run("unrelated_proc_fd_eacces_does_not_poison_shim_wedge", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-unrel-eacces", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})

		// Unrelated process with EACCES on /proc/<pid>/fd.
		setupPinningProc(t, e, 42050, "chrome", "S",
			"0::/user.slice/app.scope\n", "Uid:\t1000\t1000\t1000\t1000\n",
			"", "")
		unrelFD := filepath.Join(e.ProcDir, "42050", "fd")
		if err := os.Chmod(unrelFD, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unrelFD, 0o755) })

		// Actual pinning shim has readable /proc/<pid>/fd.
		setupPinningProc(t, e, 42051, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n",
			deadMount, "")

		runMountinfoCycle(e, true)
		if !e.SDRan("umount -l -- "+deadMount) || !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatalf("unrelated process fd EACCES poisoned shim wedge; sd=%v", e.SDCmds)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckMountinfo, "abort")); got != 0 {
			t.Fatalf("abort=%v want 0 when only unrelated PID had fd EACCES", got)
		}
	})

	t.Run("shim_fd_eacces_still_marks_inconclusive", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-shim-eacces", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 42052, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n", "Uid:\t0\t0\t0\t0\n",
			"", "")
		shimFD := filepath.Join(e.ProcDir, "42052", "fd")
		if err := os.Chmod(shimFD, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shimFD, 0o755) })

		runMountinfoCycle(e, true)
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckMountinfo, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1 when containerd-shim fd returned EACCES", got)
		}
	})
}

func TestShimMountWedgeMinAgeConsecNeededAndJitter(t *testing.T) {
	setupWedgedShim := func(t *testing.T, need int) *env {
		t.Helper()
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = need
		e.H.Cfg.Interval = time.Hour
		e.SDReply.Set("umount", "")
		deadMount := filepath.Join(e.KubepodsDir, "dead-pod-age", "volumes", "kubernetes.io~empty-dir", "cache")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 41099, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		return e
	}

	t.Run("consec_needed_3_waits_full_2_intervals_before_confirm", func(t *testing.T) {
		e := setupWedgedShim(t, 3)
		// Cycle 1 (t=0): streak=1.
		runMountinfoCycle(e, true)
		// Cycle 2 (t=+1h): age 1h < minAge (2h - 15m = 1h45m) -> must NOT confirm yet!
		e.Now = e.Now.Add(time.Hour)
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("confirmed wedge prematurely after only 1h for ConsecNeeded=3")
		}
		// Cycle 3 (t=+2h): age 2h >= 1h45m -> confirms and remediates!
		e.Now = e.Now.Add(time.Hour)
		runMountinfoCycle(e, true)
		if !e.SDRan("umount") || !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected wedge confirmation at t=+2h for ConsecNeeded=3")
		}
	})

	t.Run("consec_needed_2_confirms_within_jitter_window", func(t *testing.T) {
		e := setupWedgedShim(t, 2)
		// Cycle 1 (t=0): streak=1.
		runMountinfoCycle(e, true)
		// Cycle 2 at t=+50m (within Interval - Interval/4 = 45m jitter allowance) -> confirms!
		e.Now = e.Now.Add(50 * time.Minute)
		runMountinfoCycle(e, true)
		if !e.SDRan("umount") || !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
			t.Fatal("expected wedge confirmation with 10m timer jitter for ConsecNeeded=2")
		}
	})
}

func TestShimMountWedgeForeignScopeAndKillFailure(t *testing.T) {
	t.Run("foreign_address_shim_never_sigkilled", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		// Leave e.SDReply["umount"] unset so umount -l fails and SIGKILL fallback would run if unscoped.
		deadMount := filepath.Join(e.KubepodsDir, "dead-foreign", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 43001, "containerd-shim", "S",
			"0::/system.slice/docker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		// Overwrite cmdline with foreign containerd socket address.
		writeManagedShimCmdline(t, e, 43001, strings.Repeat("b", 64), "/run/docker/containerd/containerd.sock")

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("foreign containerd shim was SIGKILLed: %+v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "pinned by foreign-shim pid=43001 — shim kill refused") {
			t.Fatalf("expected foreign-shim refusal log:\n%s", e.LogLines(t))
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_shim_kill")); v != 0 {
			t.Fatalf("ebusy_shim_kill = %v, want 0 for foreign shim", v)
		}
	})

	t.Run("missing_address_cmdline_fails_closed", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-noaddr", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 43002, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "43002", "cmdline"),
			"containerd-shim-runc-v2\x00-id\x00"+strings.Repeat("c", 64)+"\x00")

		runMountinfoCycle(e, true)
		if len(e.Kills) != 0 {
			t.Fatalf("unscoped shim missing -address was SIGKILLed: %+v", e.Kills)
		}
		if !strings.Contains(e.LogLines(t), "pinned by foreign-shim pid=43002 — shim kill refused") {
			t.Fatalf("expected foreign-shim refusal log:\n%s", e.LogLines(t))
		}
	})

	t.Run("failed_kill_does_not_log_action_or_bump_metric", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		deadMount := filepath.Join(e.KubepodsDir, "dead-kill-fail", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 43003, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))
		e.H.Cfg.Seams.Host.KillFn = func(pid int, sig syscall.Signal) error {
			return errors.New("operation not permitted")
		}

		runMountinfoCycle(e, true)
		logs := e.LogLines(t)
		if strings.Contains(logs, "ACTION: mountinfo-hygiene EBUSY kill wedged shim") {
			t.Fatalf("ACTION logged despite KillFn failure:\n%s", logs)
		}
		if !strings.Contains(logs, "EBUSY kill shim pid=43003 failed: operation not permitted") {
			t.Fatalf("expected kill failure suspect log:\n%s", logs)
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_shim_kill")); v != 0 {
			t.Fatalf("ebusy_shim_kill = %v, want 0 when KillFn failed", v)
		}
	})

	t.Run("fresh_pod_dir_and_live_task_skipped_and_reaped_mounts_filtered", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		// 1. Fresh pod dir (< 30m) absent from RV=0 Pods must NOT be unmounted or SIGKILLed.
		freshUID := "fresh-flushing-pod"
		freshPodDir := filepath.Join(e.KubepodsDir, freshUID)
		if err := os.MkdirAll(freshPodDir, 0o755); err != nil {
			t.Fatal(err)
		}
		freshMtime := e.Now.Add(-5 * time.Minute)
		if err := os.Chtimes(freshPodDir, freshMtime, freshMtime); err != nil {
			t.Fatal(err)
		}
		freshMount := filepath.Join(freshPodDir, "volumes", "kubernetes.io~csi", "pvc-1", "mount")
		writeMountinfo(t, e, []string{miLine(freshMount)})
		setupPinningProc(t, e, 43010, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			freshMount, miLine(freshMount))

		runMountinfoCycle(e, true)
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("fresh <30m pod dir was touched: umount=%v kills=%v", e.SDRan("umount"), e.Kills)
		}

		// 2. Old pod dir (>= 30m) WITH a live containerd task (t.Live=true) must NOT be touched.
		oldMtime := e.Now.Add(-45 * time.Minute)
		if err := os.Chtimes(freshPodDir, oldMtime, oldMtime); err != nil {
			t.Fatal(err)
		}
		e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{
					freshUID: {{ID: strings.Repeat("d", 64), UID: freshUID, PID: 43011, Live: true}},
				}, true
			},
		})
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("live containerd task pod was touched: umount=%v kills=%v", e.SDRan("umount"), e.Kills)
		}

		// 3. Once pod dir is >=30m AND task is !Live, orphan unmount runs and filters
		// the reaped mount out of entries so shim_mount_wedge does not double-umount it.
		e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				return map[string][]wdeps.CtrTask{}, true
			},
		})
		// Orphan pod-vol needs 30m marker first; shim wedge sees it once marker is absent -> 1 umount.
		umountCount := 0
		for _, cmd := range e.SDCmds {
			if strings.Contains(strings.Join(cmd, " "), "umount") {
				umountCount++
			}
		}
		if umountCount != 1 {
			t.Fatalf("expected exactly 1 umount after age>=30m and !Live, got %d (%v)", umountCount, e.SDCmds)
		}
	})

	t.Run("stale_rv0_cache_omits_live_pod_but_quorum_list_protects_it", func(t *testing.T) {
		liveUID := "quorum-live-uid"
		livePod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "flushing-db",
				Namespace: "default",
				UID:       types.UID(liveUID),
			},
			Spec: corev1.PodSpec{NodeName: "node-a"},
		}
		e := fixture(t, livePod)
		e.H.Cfg.ConsecNeeded = 1
		e.SDReply.Set("umount", "")

		// Old podDir (>30m) + empty RV="0" e.Pods + !Live task, BUT livePod still exists at quorum!
		podDir := filepath.Join(e.KubepodsDir, liveUID)
		if err := os.MkdirAll(podDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old := e.Now.Add(-2 * time.Hour)
		if err := os.Chtimes(podDir, old, old); err != nil {
			t.Fatal(err)
		}
		liveMount := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-1", "mount")
		writeMountinfo(t, e, []string{miLine(liveMount)})
		setupPinningProc(t, e, 43020, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			liveMount, miLine(liveMount))

		// Pass empty Pods slice to simulate stale RV="0" watch-cache omission.
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("quorum-live pod was unmounted/killed despite existing in apiserver: umount=%v kills=%v", e.SDRan("umount"), e.Kills)
		}
	})

	t.Run("unavailable_quorum_with_missing_poddir_requires_30m_confirm_marker", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.ConsecNeeded = 1
		e.H.Cfg.Client = nil // quorum API unavailable
		e.SDReply.Set("umount", "")

		// Note: podDir does NOT exist on disk (os.IsNotExist).
		deadMount := filepath.Join(e.KubepodsDir, "missing-poddir-uid", "volumes", "kubernetes.io~empty-dir", "c")
		writeMountinfo(t, e, []string{miLine(deadMount)})
		setupPinningProc(t, e, 43021, "containerd-shim", "S",
			"0::/system.slice/k0sworker.service\n",
			"Uid:\t0\t0\t0\t0\n",
			deadMount, miLine(deadMount))

		// t=0: arms 30m ConfirmMarker; must NOT unmount or kill.
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("acted immediately without quorum confirmation or 30m marker: umount=%v kills=%v", e.SDRan("umount"), e.Kills)
		}
		// t=+10m: still <30m -> must NOT unmount or kill.
		e.Now = e.Now.Add(10 * time.Minute)
		runMountinfoCycle(e, true)
		if e.SDRan("umount") || len(e.Kills) != 0 {
			t.Fatalf("acted at 10m (<30m ConfirmMarker) without quorum: umount=%v kills=%v", e.SDRan("umount"), e.Kills)
		}
		// t=+31m: >=30m ConfirmMarker elapsed -> confirms and unmounts.
		e.Now = e.Now.Add(21 * time.Minute)
		runMountinfoCycle(e, true)
		if !e.SDRan("umount") {
			t.Fatal("expected umount after 30m ConfirmMarker elapsed")
		}
	})
}
