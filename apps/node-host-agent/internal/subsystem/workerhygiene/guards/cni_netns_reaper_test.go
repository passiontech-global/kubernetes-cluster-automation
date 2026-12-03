// cni_netns_reaper_test.go — orphan-sandbox-netns coverage for the orphan
// /run/netns/cni-* reaper: the file-mtime qualifier, the
// containerd live-task cross-check (fail closed on an unreadable
// task map) and the 10-per-cycle reap cap.
package guards_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// netnsReaperFixture points the reaper at a tempdir netns root inside
// the proc tree (same filesystem → hardlinks work for the
// live-inode tests) and returns the dir.
func netnsReaperFixture(t *testing.T, e *env) string {
	t.Helper()
	dir := filepath.Join(e.ProcDir, "netns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Net.NetnsDir = dir
	return dir
}

// armOrphan creates a confirmed orphan candidate: the cni-* file
// backdated past the 30m mtime qualifier plus a pre-armed
// cni-netns-seen-<name> marker already past the confirm window.
func armOrphan(t *testing.T, e *env, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	wdepstest.WriteFile(t, p, "")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(e.StateDir,
		"cni-netns-seen-"+name), fmt.Sprintf("%d\n",
		e.Now.Add(-time.Hour).Unix()))
	return p
}

// TestOrphanNetnsLiveTaskProtected: a netns whose inode a LIVE
// containerd task's init still sits inside must not be unmounted
// — the task map is the stronger verdict even when the pid sweep
// (empty here) missed it.
func TestOrphanNetnsLiveTaskProtected(t *testing.T) {
	e := fixture(t)
	dir := netnsReaperFixture(t, e)
	p := armOrphan(t, e, dir, "cni-heldbytask")
	e.SDReply.Set("umount", "")
	// The pid sweep sees nothing, but a live task init (8001)
	// references the same nsfs inode — reap must skip.
	nsdir := filepath.Join(e.ProcDir, "8001", "ns")
	if err := os.MkdirAll(nsdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, filepath.Join(nsdir, "net")); err != nil {
		t.Fatalf("hardlink netns: %v", err)
	}
	tasksOnce := func() (map[string][]wdeps.CtrTask, bool) {
		return map[string][]wdeps.CtrTask{
			"uid-a": {{UID: "uid-a", Name: "app", PID: 8001, Live: true}},
		}, true
	}
	wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
			TasksOnce:    tasksOnce,
		})
	if e.SDRan("umount") {
		t.Fatal("umount ran on a netns held by a live containerd task")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("netns file removed while a live task references it")
	}
}

// TestOrphanNetnsIncompleteTaskMapSkips: an unreadable task map
// makes "no live containerd task" unverifiable — the reap fails
// closed and retries next cycle.
func TestOrphanNetnsIncompleteTaskMapSkips(t *testing.T) {
	e := fixture(t)
	dir := netnsReaperFixture(t, e)
	p := armOrphan(t, e, dir, "cni-unknownmap")
	e.SDReply.Set("umount", "")
	wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
		})
	if e.SDRan("umount") {
		t.Fatal("umount ran with an unverifiable task map")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("netns file removed with an incomplete task map")
	}
}

// TestOrphanNetnsReapCap: the reaper drains at most 10 confirmed
// orphans per cycle — the rest wait for the next pass (marker
// intact).
func TestOrphanNetnsReapCap(t *testing.T) {
	e := fixture(t)
	dir := netnsReaperFixture(t, e)
	for i := 0; i < 12; i++ {
		armOrphan(t, e, dir, fmt.Sprintf("cni-orphan%02d", i))
	}
	e.SDReply.Set("umount", "")
	wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
		})
	umounts := 0
	for _, argv := range e.SDCmds {
		if strings.Contains(strings.Join(argv, " "), "umount") {
			umounts++
		}
	}
	remaining := 0
	for i := 0; i < 12; i++ {
		if _, err := os.Stat(filepath.Join(dir,
			fmt.Sprintf("cni-orphan%02d", i))); err == nil {
			remaining++
		}
	}
	if umounts != 10 {
		t.Fatalf("umount count=%d want 10 (reap cap)", umounts)
	}
	if remaining != 2 {
		t.Fatalf("remaining orphans=%d want 2 (cap left the tail)", remaining)
	}
	if got := e.LogLines(t); !strings.Contains(got, "reap cap") {
		t.Fatalf("missing reap-cap suspect line:\n%s", got)
	}
}

// TestOrphanNetnsFreshMtimeProtected: a file whose marker aged
// past the confirm window but whose mtime is fresh (recreated,
// or the sweep raced a CNI ADD) is never unmounted.
func TestOrphanNetnsFreshMtimeProtected(t *testing.T) {
	e := fixture(t)
	dir := netnsReaperFixture(t, e)
	p := filepath.Join(dir, "cni-toofresh")
	wdepstest.WriteFile(t, p, "") // fresh mtime ~ now
	wdepstest.WriteFile(t, filepath.Join(e.StateDir,
		"cni-netns-seen-cni-toofresh"), fmt.Sprintf("%d\n",
		e.Now.Add(-time.Hour).Unix()))
	e.SDReply.Set("umount", "")
	wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
		})
	if e.SDRan("umount") {
		t.Fatal("umount ran on a fresh-mtime netns")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("fresh netns file removed")
	}
}

func TestOrphanNetnsHoldLocalActionPreservesMarker(t *testing.T) {
	e := fixture(t)
	dir := netnsReaperFixture(t, e)
	p := armOrphan(t, e, dir, "cni-held")
	e.SDReply.Set("umount", "")
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}
	wdepstest.Check[*guards.CNINetnsCheck](e.H, wdeps.CheckCNINetns).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(),
		})
	if e.SDRan("umount") {
		t.Fatal("umount ran while held by maintenance")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("netns file removed while held")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "cni-netns-seen-cni-held")); err != nil {
		t.Fatal("cni-netns-seen marker dropped while held")
	}
}

func TestR12CNINetnsProcNsNetEACCESAbortsWithoutReap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	netnsDir := filepath.Join(t.TempDir(), "netns")
	if err := os.MkdirAll(netnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Net.NetnsDir = netnsDir
	netnsFile := filepath.Join(netnsDir, "cni-live-pod")
	wdepstest.WriteFile(t, netnsFile, "nsfs")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(netnsFile, old, old); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(e.StateDir, "cni-netns-seen-cni-live-pod")
	wdepstest.WriteFile(t, marker, fmt.Sprintf("%d\n", e.Now.Add(-45*time.Minute).Unix()))

	// PID 1 has readable ns/net (different inode); PID 500 owns the netns via hardlink (same inode)
	// while /proc/500/ns is 0o000.
	ns1 := filepath.Join(e.ProcDir, "1", "ns")
	if err := os.MkdirAll(ns1, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(ns1, "net"), "host-ns")

	ns500 := filepath.Join(e.ProcDir, "500", "ns")
	if err := os.MkdirAll(ns500, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(netnsFile, filepath.Join(ns500, "net")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ns500, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ns500, 0o755) })

	e.SDReply.Set("umount", "")
	chk := e.H.Check(wdeps.CheckCNINetns)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{1, 500} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)

	if e.SDRan("umount") {
		t.Fatalf("falsely umounted live netns when /proc/500/ns returned EACCES: cmds=%v", e.SDCmds)
	}
	if _, err := os.Stat(netnsFile); err != nil {
		t.Fatalf("live netns file removed: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker wiped on abort: %v", err)
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCNINetns, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}

	// Restore /proc/500/ns -> sees inode is live, drops marker without umount.
	if err := os.Chmod(ns500, 0o755); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.SDRan("umount") {
		t.Fatalf("umounted live netns after recovery: cmds=%v", e.SDCmds)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("expected stale marker cleared once live process seen: err=%v", err)
	}
}
