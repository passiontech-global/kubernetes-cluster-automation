// npd_ship_test.go — the npd.Monitor → syncConditions shipping
// seam: monitor-computed condition state lands on the node ONE
// cycle after the monitor computes it (syncConditions runs first
// inside Cycle — the 2026-11-07 wedge fix — so the monitors ship
// the previous cycle's state). Monitor internals are covered by the
// npd package's own suite.
package nodereporter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// TestMonitorConditionsShip: a kmsg hung-task record latches the
// permanent KernelDeadlock and an ro mount row latches
// ReadonlyFilesystem — both ship to the node status on the cycle
// after the monitors ran.
func TestMonitorConditionsShip(t *testing.T) {
	e := fixture(t)
	// An ro watched mount, plus a hung-task kmsg record inside the
	// 5m lookback window (the uptime fixture is 3600s).
	if err := os.WriteFile(e.mounts, []byte(
		"/dev/vda1 / ext4 rw,relatime 0 0\n"+
			"/dev/vdb1 /var/lib/k0s ext4 ro,relatime 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(e.kmsg, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(
		"6,1,3599000000,-;INFO: task jbd2/vda1-8:439 blocked for more than 120 seconds.\n")
	_ = f.Close()

	e.cycle() // monitors compute AFTER this cycle's syncConditions…
	e.cycle() // …so the state ships here.

	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue ||
		c.Reason != "KernelDeadlock" {
		t.Fatalf("KernelDeadlock = {%s %s}, want True/KernelDeadlock", c.Status, c.Reason)
	}
	if got := e.gauge("KernelDeadlock", "KernelDeadlock"); got != 1 {
		t.Fatalf("problem_gauge = %v, want 1", got)
	}
	if c := e.cond(t, "ReadonlyFilesystem"); c.Status != corev1.ConditionTrue ||
		c.Reason != "FilesystemIsReadOnly" {
		t.Fatalf("ReadonlyFilesystem = {%s %s}, want True/FilesystemIsReadOnly",
			c.Status, c.Reason)
	}
}

// TestMonitorSeedFromLiveNode: a restarted agent's monitor latches
// are empty — without seeding, the first syncConditions would
// evaluate KernelDeadlock (permanent-class) and ReadonlyFilesystem
// as False and PATCH the previous instance's True values away.
// syncConditions folds the node's live conditions into the monitor
// BEFORE evaluating, so the True values survive the restart.
func TestMonitorSeedFromLiveNode(t *testing.T) {
	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "INFO: task x blocked",
				LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: "ReadonlyFilesystem", Status: corev1.ConditionTrue,
				Reason: "FilesystemIsReadOnly", Message: "ro mount",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	e := fixture(t, node)
	e.cycle()
	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue {
		t.Fatalf("KernelDeadlock = %s, want True (seeded, not patched away)", c.Status)
	}
	if c := e.cond(t, "ReadonlyFilesystem"); c.Status != corev1.ConditionTrue {
		t.Fatalf("ReadonlyFilesystem = %s, want True (seeded, not patched away)", c.Status)
	}
}

func writeProcBootID(t *testing.T, procRoot, bootID string) {
	t.Helper()
	p := filepath.Join(procRoot, "sys", "kernel", "random", "boot_id")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(bootID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestMonitorRebootClearsPreRebootLatchesAndDeadlock verifies the
// cross-boot OS reboot path vs subsequent same-boot agent restarts:
//  1. Cross-boot (savedBootID != currentBootID) clears pre-reboot
//     boot-scoped latches (kernel-softlockup, kernel-rcu-stall,
//     d-state-storm, clocksource-unstable, fs-readonly, kmsg-fs-error)
//     before syncConditions runs, skips seeding pre-reboot
//     KernelDeadlock/ReadonlyFilesystem, and resets them to False while
//     preserving persistent latches (disk-pre-fail).
//  2. Post-reboot kmsg deadlock on the new boot latches KernelDeadlock=True
//     and survives a subsequent same-boot agent restart.
func TestMonitorRebootClearsPreRebootLatchesAndDeadlock(t *testing.T) {
	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "watchdog: BUG: soft lockup - CPU#4 stuck for 25s!",
				LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: "KernelHungTasks", Status: corev1.ConditionTrue,
				Reason: "KernelHungTasksDetected", Message: "watchdog state kernel-softlockup active since 1",
				LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: "ReadonlyFilesystem", Status: corev1.ConditionTrue,
				Reason: "FilesystemIsReadOnly", Message: "ro mount",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	e := fixture(t, node)
	e.writeFile("boot-id", "boot-1\n")
	e.writeFile("state-"+latchdefs.LatchKernelSoftLockup, "1700000001\n")
	e.writeFile("state-"+latchdefs.LatchKernelRCUStall, "1700000001\n")
	e.writeFile("state-"+latchdefs.LatchDStateStorm, "1700000001\n")
	e.writeFile("state-"+latchdefs.LatchClocksourceUnstable, "1700000001\n")
	e.writeFile("state-"+latchdefs.LatchFSReadonly, "1700000001\n")
	e.writeFile("kmsg-fs-error", "1700000001 EXT4-fs error\n")
	e.writeFile("state-"+latchdefs.LatchDiskPreFail, "1700000001\n")
	writeProcBootID(t, e.proc, "boot-2")

	e.cycle()

	for _, name := range []string{
		latchdefs.LatchKernelSoftLockup,
		latchdefs.LatchKernelRCUStall,
		latchdefs.LatchDStateStorm,
		latchdefs.LatchClocksourceUnstable,
		latchdefs.LatchFSReadonly,
	} {
		if _, err := os.Stat(filepath.Join(e.dir, "state-"+name)); !os.IsNotExist(err) {
			t.Fatalf("boot-scoped latch state-%s survived reboot", name)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "state-"+latchdefs.LatchDiskPreFail)); err != nil {
		t.Fatalf("persistent latch state-disk-pre-fail removed on reboot: %v", err)
	}
	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionFalse {
		t.Fatalf("KernelDeadlock = %s, want False after cross-boot reboot", c.Status)
	}
	if c := e.cond(t, "KernelHungTasks"); c.Status != corev1.ConditionFalse {
		t.Fatalf("KernelHungTasks = %s, want False after cross-boot reboot", c.Status)
	}
	if c := e.cond(t, "ReadonlyFilesystem"); c.Status != corev1.ConditionFalse {
		t.Fatalf("ReadonlyFilesystem = %s, want False after cross-boot reboot", c.Status)
	}
	if c := e.cond(t, "DiskPreFail"); c.Status != corev1.ConditionTrue {
		t.Fatalf("DiskPreFail = %s, want True (persistent latch preserved)", c.Status)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "npd-reboot-pending")); !os.IsNotExist(err) {
		t.Fatalf("npd-reboot-pending should be cleared after syncConditions succeeds")
	}

	// Simulate a fresh post-reboot soft-lockup on boot-2, followed by a
	// same-boot agent restart: KernelDeadlock=True and state-kernel-softlockup
	// MUST survive the same-boot restart.
	f, err := os.OpenFile(e.kmsg, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("6,1,3599000000,-;watchdog: BUG: soft lockup - CPU#0 stuck for 23s! [kworker:1]\n")
	_ = f.Close()
	e.cycle() // latches KernelDeadlock + state-kernel-softlockup
	e.cycle() // ships KernelDeadlock=True + KernelHungTasks=True to Node

	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue {
		t.Fatalf("post-reboot KernelDeadlock = %s, want True", c.Status)
	}

	// Same-boot agent restart (new Reporter instance, same e.dir + e.proc=boot-2).
	r2, err := New(Config{
		Base: subframe.Base{
			WatchdogStateDir: e.dir,
			WatchdogLogFile:  e.log,
			HostRoot:         e.root,
			ProcRoot:         e.proc,
			Clock:            timex.NewCell(func() time.Time { return e.now }),
		},
		NodeName:       "n1",
		Client:         e.cs,
		KmsgFile:       e.kmsg,
		ProcMountsFile: e.mounts,
		ProcUptimeFile: e.uptime,
		journalFetch:   func(context.Context, ...string) (string, error) { return "", nil },
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	r2.Cycle(context.Background())

	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue {
		t.Fatalf("same-boot restart lost KernelDeadlock=True: got %s", c.Status)
	}
	if c := e.cond(t, "KernelHungTasks"); c.Status != corev1.ConditionTrue {
		t.Fatalf("same-boot restart lost KernelHungTasks=True: got %s", c.Status)
	}
}

// TestMonitorRebootSurvivesTransientNodeGetFailure verifies that if the
// first post-reboot syncConditions fails to reach the apiserver and the
// agent restarts before patching KernelDeadlock=False, the pending reboot
// marker survives and suppresses pre-reboot KernelDeadlock seeding on retry.
func TestMonitorRebootSurvivesTransientNodeGetFailure(t *testing.T) {
	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "pre-reboot lockup",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	e := fixture(t, node)
	e.writeFile("boot-id", "boot-1\n")
	writeProcBootID(t, e.proc, "boot-2")

	failGet := true
	e.cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failGet {
			return true, nil, errors.New("apiserver unavailable")
		}
		return false, nil, nil
	})

	e.cycle() // ReconcileBoot updates boot-id & writes npd-reboot-pending; syncConditions fails GET
	if _, err := os.Stat(filepath.Join(e.dir, "npd-reboot-pending")); err != nil {
		t.Fatalf("npd-reboot-pending missing after failed sync: %v", err)
	}

	// Simulate pod restart on boot-2 with apiserver now reachable.
	failGet = false
	r2, err := New(Config{
		Base: subframe.Base{
			WatchdogStateDir: e.dir,
			WatchdogLogFile:  e.log,
			HostRoot:         e.root,
			ProcRoot:         e.proc,
			Clock:            timex.NewCell(func() time.Time { return e.now }),
		},
		NodeName:       "n1",
		Client:         e.cs,
		KmsgFile:       e.kmsg,
		ProcMountsFile: e.mounts,
		ProcUptimeFile: e.uptime,
		journalFetch:   func(context.Context, ...string) (string, error) { return "", nil },
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	r2.Cycle(context.Background())

	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionFalse {
		t.Fatalf("KernelDeadlock = %s, want False after delayed post-reboot sync", c.Status)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "npd-reboot-pending")); !os.IsNotExist(err) {
		t.Fatalf("npd-reboot-pending should be cleared after successful sync")
	}
}

// TestMonitorFirstUpgradeMissingBootIDPreservesState verifies that rolling
// out this change on a running node (no boot-id marker yet) records boot-id
// without wiping live latches or clearing KernelDeadlock=True.
func TestMonitorFirstUpgradeMissingBootIDPreservesState(t *testing.T) {
	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "live lockup",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	e := fixture(t, node)
	e.writeFile("state-"+latchdefs.LatchKernelSoftLockup, "1700000001\n")
	writeProcBootID(t, e.proc, "boot-1")

	e.cycle()

	if _, err := os.Stat(filepath.Join(e.dir, "state-"+latchdefs.LatchKernelSoftLockup)); err != nil {
		t.Fatalf("first upgrade wiped live state-kernel-softlockup: %v", err)
	}
	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue {
		t.Fatalf("first upgrade cleared KernelDeadlock: got %s, want True", c.Status)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "boot-id")); err != nil {
		t.Fatalf("first upgrade did not record boot-id: %v", err)
	}
}

// TestMonitorMissingProcBootIDPreservesState verifies safe degradation when
// ProcRoot/sys/kernel/random/boot_id is missing or unreadable (e.g. unit tests).
func TestMonitorMissingProcBootIDPreservesState(t *testing.T) {
	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "live lockup",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	e := fixture(t, node)
	e.writeFile("boot-id", "boot-1\n")
	e.writeFile("state-"+latchdefs.LatchKernelSoftLockup, "1700000001\n")
	// e.proc has no sys/kernel/random/boot_id.

	e.cycle()

	if _, err := os.Stat(filepath.Join(e.dir, "state-"+latchdefs.LatchKernelSoftLockup)); err != nil {
		t.Fatalf("missing proc boot_id wiped state-kernel-softlockup: %v", err)
	}
	if c := e.cond(t, "KernelDeadlock"); c.Status != corev1.ConditionTrue {
		t.Fatalf("missing proc boot_id cleared KernelDeadlock: got %s, want True", c.Status)
	}
}
