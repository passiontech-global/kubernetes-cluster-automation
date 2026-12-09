package guards_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestCNINetnsPresenceGateAndSymlinkSafety(t *testing.T) {
	t.Run("missing_dir_or_zero_cni_entries_skips_proc_scan", func(t *testing.T) {
		e := fixture(t)
		pidScans := 0
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce: func() []int {
				pidScans++
				return nil
			},
		}

		// Missing dir.
		e.H.Cfg.Net.NetnsDir = filepath.Join(t.TempDir(), "absent")
		wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(context.Background(), ce)

		// Present dir with zero cni-* entries.
		dir := t.TempDir()
		wdepstest.WriteFile(t, filepath.Join(dir, "default"), "")
		e.H.Cfg.Net.NetnsDir = dir
		wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(context.Background(), ce)

		if pidScans != 0 {
			t.Fatalf("expected 0 /proc scans when no cni-* entries exist, got %d", pidScans)
		}
	})

	t.Run("rejects_symlink_entries_and_honors_hold", func(t *testing.T) {
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "node-a",
				Annotations: map[string]string{},
			},
		}
		e := fixture(t, node)
		e.H.Cfg.NodeName = "node-a"
		e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
		e.H.Cfg.Coord.Now = func() time.Time { return e.Now }

		dir := t.TempDir()
		e.H.Cfg.Net.NetnsDir = dir
		e.SDReply.Set("umount", "")

		target := filepath.Join(t.TempDir(), "sensitive")
		wdepstest.WriteFile(t, target, "keep")
		if err := os.Symlink(target, filepath.Join(dir, "cni-symlink")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		orphan := filepath.Join(dir, "cni-realorphan")
		wdepstest.WriteFile(t, orphan, "")

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
		}
		chk := wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns)
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(31 * time.Minute)

		// Hold maintenance: orphan must not be unmounted yet.
		node.Annotations[nodecond.AnnoClusterMaintenanceUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)
		if e.SDRan("umount") {
			t.Fatalf("expected HoldLocalAction to suppress umount; sdcmds=%v", e.SDCmds)
		}

		// Clear maintenance: real orphan reaped, symlink never touched.
		delete(node.Annotations, nodecond.AnnoClusterMaintenanceUntil)
		if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)
		if e.SDRan("cni-symlink") {
			t.Fatalf("symlink entry was passed to umount: %v", e.SDCmds)
		}
		if !e.SDRan("umount -l -- /run/netns/cni-realorphan") {
			t.Fatalf("real orphan not reaped; sdcmds=%v", e.SDCmds)
		}
		if _, err := os.Lstat(filepath.Join(dir, "cni-symlink")); err != nil {
			t.Fatalf("symlink entry removed: %v", err)
		}
	})

	t.Run("vanished_netns_before_fresh_stat_skips_reap", func(t *testing.T) {
		e := fixture(t)
		dir := t.TempDir()
		e.H.Cfg.Net.NetnsDir = dir
		e.SDReply.Set("umount", "")
		orphan := filepath.Join(dir, "cni-vanish")
		wdepstest.WriteFile(t, orphan, "")

		chk := wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, true },
		})
		e.Now = e.Now.Add(31 * time.Minute)
		old := e.Now.Add(-35 * time.Minute)
		if err := os.Chtimes(orphan, old, old); err != nil {
			t.Fatal(err)
		}

		// Vanish cni-vanish inside TasksOnce so netnsInodeChecked returns !ok3,!nonENOENT3.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
			TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
				_ = os.Remove(orphan)
				return nil, true
			},
		})
		if e.SDRan("umount") {
			t.Fatalf("reapCNINetns called on vanished netns (!ok3): sdcmds=%v", e.SDCmds)
		}
	})
}
