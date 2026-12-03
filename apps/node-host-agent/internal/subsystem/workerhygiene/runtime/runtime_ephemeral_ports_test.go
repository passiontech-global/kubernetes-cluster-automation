// runtime_ephemeral_ports_test.go — Wave 1.3 regression tests:
// per-netns threshold evaluation (no cross-pod summation) and
// CLOSE_WAIT minimum eviction floor.
package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestEphemeralPortsPerNetnsNotSummedAcrossPods(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	var pids []int
	for i := 1; i <= 20; i++ {
		pid := 100 + i
		pids = append(pids, pid)
		nsDir := filepath.Join(e.ProcDir, strconv.Itoa(pid), "ns")
		if err := os.MkdirAll(nsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("net:["+strconv.Itoa(1000+i)+"]", filepath.Join(nsDir, "net")); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cfg.Seams.Host.TCPTablesFn = func(pid int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{
			1: 500, // ESTABLISHED
			8: 500, // CLOSE_WAIT — 20 * 500 = 10000 across pods, but 500 per netns
		}}, nil
	}
	for range 3 {
		e.H.Check(wdeps.CheckEphemeralPorts).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true, APIOK: true, PidsOnce: func() []int { return pids },
		})
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-"+latchdefs.LatchEphemeralPortPressure)); err == nil {
		t.Fatal("per-netns healthy sockets were summed across pods to falsely arm latch")
	}
}

func TestEphemeralPortsCloseWaitEvictRespectsFloor(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Wave2.PortEvictRunawayPod = true
	e.H.Cfg.Wave2.PortCloseWaitMax = 1 // low warn threshold, but eviction requires minCloseWaitFloor
	e.H.Cfg.Wave2.PortLeakMinPct = 50
	e.H.Cfg.Wave2.PortLeakWindowSec = 1
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "1", "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:1F90 0100007F:C350 08 00000000:00000000 00:00000000 00000000     0        0 99001 1 00000000 0\n")
	nsDir := filepath.Join(e.ProcDir, "1", "ns")
	if err := os.MkdirAll(nsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("net:[1001]", filepath.Join(nsDir, "net"))

	uid := "123e4567-e89b-12d3-a456-426614174099"
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "200", "cgroup"),
		"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod"+
			"123e4567_e89b_12d3_a456_426614174099.slice/cri-containerd-abc.scope\n")
	fdDir := filepath.Join(e.ProcDir, "200", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("socket:[99001]", filepath.Join(fdDir, "0"))

	isCtrl := true
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "app", Name: "one-socket", UID: types.UID(uid),
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", UID: "rs-1", Controller: &isCtrl,
		}},
	}}
	if _, err := e.CS.CoreV1().Pods("app").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Seams.Host.TCPTablesFn = func(pid int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{8: 1}}, nil
	}
	for range 3 {
		e.H.Check(wdeps.CheckEphemeralPorts).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true, APIOK: true,
			Pods:     []corev1.Pod{*pod},
			PidsOnce: func() []int { return []int{1, 200} },
		})
		e.Now = e.Now.Add(5 * time.Second)
	}
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("healthy pod with 1 CLOSE_WAIT evicted (floor ignored): %d deletes", n)
	}
}

func TestEphemeralPortsReapSynSentHoldLocalAction(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Wave2.SynSentKillEnabled = true
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	coordCalls := 0
	synSent := 1
	e.H.Cfg.Seams.Host.TCPTablesFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{2: synSent}}, nil
	}
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			coordCalls++
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	chk := e.H.Check(wdeps.CheckEphemeralPorts)
	// Below floor -> must not consult Coord.
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, PidsOnce: wdepstest.PidsOf()})
	if coordCalls != 0 {
		t.Fatalf("healthy cycle called Coord %d times, want 0", coordCalls)
	}

	// Above synSentKillFloor -> HoldLocalAction blocks netlinkx.DestroyStuckSynSent.
	synSent = 40
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, PidsOnce: wdepstest.PidsOf()})
	if coordCalls == 0 {
		t.Fatal("reapSynSent did not consult HoldLocalAction")
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "syn_sent destroy held") {
		t.Fatalf("missing syn_sent hold log:\n%s", logs)
	}
	if strings.Contains(logs, "syn_sent destroy failed") {
		t.Fatalf("DestroyStuckSynSent ran despite maintenance hold:\n%s", logs)
	}
}

func TestEphemeralPortsEvictSkipsWalkBelowFloor(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Wave2.PortEvictRunawayPod = true
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	// Pre-existing stale port-leak-* marker must still be pruned when closeWait < floor.
	staleMarker := filepath.Join(e.StateDir, "port-leak-stale-uid")
	wdepstest.WriteFile(t, staleMarker, "1\n")

	e.H.Cfg.Seams.Host.TCPTablesFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{8: 10}}, nil
	}
	e.H.Check(wdeps.CheckEphemeralPorts).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true, APIOK: true, PidsOnce: wdepstest.PidsOf(),
	})
	if _, err := os.Stat(staleMarker); !os.IsNotExist(err) {
		t.Fatal("stale port-leak marker not pruned when closeWait < floor")
	}
}

func TestEphemeralPortsPidsOKFalseAndProcErrorPreserveFailsAndLatch(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	for _, pair := range []struct {
		pid int
		ns  string
	}{
		{1, "net:[1001]"},
		{500, "net:[5000]"},
	} {
		nsDir := filepath.Join(e.ProcDir, strconv.Itoa(pair.pid), "ns")
		if err := os.MkdirAll(nsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(pair.ns, filepath.Join(nsDir, "net")); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cfg.Seams.Host.TCPTablesFn = func(pid int) (netlinkx.TCPCensus, error) {
		if pid == 500 {
			return netlinkx.TCPCensus{States: map[uint8]int{8: 6000}}, nil
		}
		return netlinkx.TCPCensus{States: map[uint8]int{1: 10}}, nil
	}

	chk := e.H.Check(wdeps.CheckEphemeralPorts)
	ctx := context.Background()
	validEnv := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return []int{1, 500} },
		PidsOK:       func() bool { return true },
	}
	// Cycle 1: pending (fails=1).
	chk.Run(ctx, validEnv)
	if e.H.Deps.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("latch armed on cycle 1")
	}

	// PidsOK() == false during pending must abort inconclusive and preserve fails=1.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return false },
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "inconclusive")); got != 1 {
		t.Fatalf("inconclusive cycles=%v want 1", got)
	}

	// Cycle 2: preserved fails=1 confirms and arms LatchEphemeralPortPressure.
	chk.Run(ctx, validEnv)
	if !e.H.Deps.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("expected LatchEphemeralPortPressure to arm on preserved fails=2")
	}

	// PidsOK() == false while armed must abort inconclusive and NOT fall back to PID 1 only / clear latch.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return false },
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "inconclusive")); got != 2 {
		t.Fatalf("inconclusive cycles=%v want 2", got)
	}
	if !e.H.Deps.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("LatchEphemeralPortPressure cleared on PidsOK()=false")
	}

	// Proc.PIDs() error with PidsOnce == nil must also abort inconclusive and preserve latch.
	e.H.Deps.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "inconclusive")); got != 3 {
		t.Fatalf("inconclusive cycles=%v want 3", got)
	}
	if !e.H.Deps.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("LatchEphemeralPortPressure cleared on Proc.PIDs() error")
	}
}

func TestR10EphemeralPortsProcUnreadablePreservesPortLeakMarkers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	isCtrl := true
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "leaker", UID: types.UID(wdepstest.UIDA),
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", UID: "rs-1", Controller: &isCtrl,
		}},
	}}
	e := fixture(t, pod)
	e.H.Cfg.Wave2.PortEvictRunawayPod = true
	e.H.Cfg.Wave2.PortLeakMinPct = 50
	e.H.Cfg.Wave2.PortLeakWindowSec = 120
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"), "32768 33767\n")

	var tcpBuf strings.Builder
	tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	fdDir := filepath.Join(e.ProcDir, "200", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 1200 {
		inode := 90000 + i
		fmt.Fprintf(&tcpBuf, "%4d: 0100007F:1F90 0100007F:C350 08 00000000:00000000 00:00000000 00000000 0 0 %d 1 00000000 0\n", i, inode)
		if err := os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(fdDir, fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	tcpPath := filepath.Join(e.ProcDir, "1", "net", "tcp")
	wdepstest.WriteFile(t, tcpPath, tcpBuf.String())
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "200", "cgroup"),
		"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod"+
			strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-abc.scope\n")
	nsDir := filepath.Join(e.ProcDir, "1", "ns")
	if err := os.MkdirAll(nsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("net:[1001]", filepath.Join(nsDir, "net"))

	e.H.Cfg.Seams.Host.TCPTablesFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{8: 1200}}, nil
	}
	chk := e.H.Check(wdeps.CheckEphemeralPorts)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*pod},
		PidsOnce:     func() []int { return []int{1, 200} },
		PidsOK:       func() bool { return true },
	}

	// Cycle 1: stamps port-leak-<uid> marker.
	chk.Run(context.Background(), ce)
	markerPath := filepath.Join(e.StateDir, "port-leak-"+wdepstest.UIDA)
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("setup marker missing: %v", err)
	}

	// Cycle 2 at t+60s: /proc/1/net/tcp 0o000 -> must abort and preserve port-leak-<uid>.
	e.Now = e.Now.Add(60 * time.Second)
	if err := os.Chmod(tcpPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(tcpPath, 0o644) })
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("port-leak marker wiped when /proc/1/net/tcp returned 0o000: %v", err)
	}

	// Restore /proc/1/net/tcp, make /proc/200/fd 0o000 -> still preserves port-leak-<uid>.
	if err := os.Chmod(tcpPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fdDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "abort")); got != 2 {
		t.Fatalf("abort=%v want 2", got)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("port-leak marker wiped when /proc/200/fd returned 0o000: %v", err)
	}

	// Restore /proc/200/fd at t+130s -> preserved confirm window fires eviction cleanly!
	if err := os.Chmod(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(70 * time.Second)
	chk.Run(context.Background(), ce)
	if dels := wdepstest.DeleteActions(e.CS); len(dels) != 1 || dels[0].GetName() != "leaker" {
		t.Fatalf("deletes=%+v want 1 delete of leaker after preserved window", dels)
	}
}

func TestR11EphemeralPortsPartialProcUnreadablePreservesMarkerAndLatch(t *testing.T) {
	const tcpStateCloseWait = 8
	setupTwoPods := func(t *testing.T) (*env, *corev1.Pod, *corev1.Pod, string) {
		t.Helper()
		isCtrl := true
		podA := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "leaker-a", UID: types.UID(wdepstest.UIDA),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", UID: "rs-1", Controller: &isCtrl,
			}},
		}}
		podB := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "other-b", UID: types.UID(wdepstest.UIDB),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs2", UID: "rs-2", Controller: &isCtrl,
			}},
		}}
		e := fixture(t, podA, podB)
		e.H.Cfg.Wave2.PortEvictRunawayPod = true
		e.H.Cfg.Wave2.PortLeakMinPct = 50
		e.H.Cfg.Wave2.PortLeakWindowSec = 120
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"), "32768 33767\n")

		mkNS := func(pid int, ino string) {
			nsDir := filepath.Join(e.ProcDir, fmt.Sprint(pid), "ns")
			if err := os.MkdirAll(nsDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.Symlink("net:["+ino+"]", filepath.Join(nsDir, "net"))
		}
		mkNS(1, "1001")
		mkNS(4001, "4001")
		mkNS(4002, "4002")

		// PID 1 has 1 CLOSE_WAIT socket (inode 1), PID 4002 has 1 CLOSE_WAIT socket (inode 2),
		// PID 4001 has 1200 CLOSE_WAIT sockets (inodes 90000..91199).
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "1", "net", "tcp"),
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
				"   0: 0100007F:1F90 0100007F:C350 08 00000000:00000000 00:00000000 00000000 0 0 1 1 00000000 0\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4002", "net", "tcp"),
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
				"   0: 0100007F:1F90 0100007F:C350 08 00000000:00000000 00:00000000 00000000 0 0 2 1 00000000 0\n")
		fd4002 := filepath.Join(e.ProcDir, "4002", "fd")
		if err := os.MkdirAll(fd4002, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink("socket:[2]", filepath.Join(fd4002, "3"))
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4002", "cgroup"),
			"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod"+
				strings.ReplaceAll(wdepstest.UIDB, "-", "_")+".slice/cri-containerd-b.scope\n")

		var tcpBuf strings.Builder
		tcpBuf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
		fd4001 := filepath.Join(e.ProcDir, "4001", "fd")
		if err := os.MkdirAll(fd4001, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 1200 {
			inode := 90000 + i
			fmt.Fprintf(&tcpBuf, "%4d: 0100007F:1F90 0100007F:C350 08 00000000:00000000 00:00000000 00000000 0 0 %d 1 00000000 0\n", i, inode)
			_ = os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(fd4001, fmt.Sprint(i)))
		}
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4001", "net", "tcp"), tcpBuf.String())
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4001", "cgroup"),
			"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod"+
				strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-a.scope\n")

		e.H.Cfg.Seams.Host.TCPTablesFn = func(pid int) (netlinkx.TCPCensus, error) {
			if pid == 4001 {
				return netlinkx.TCPCensus{
					States:           map[uint8]int{tcpStateCloseWait: 3000},
					OutboundPerTuple: map[string]int{"127.0.0.1:50000": 3000},
				}, nil
			}
			return netlinkx.TCPCensus{States: map[uint8]int{tcpStateCloseWait: 1}}, nil
		}
		markerPath := filepath.Join(e.StateDir, "port-leak-"+wdepstest.UIDA)
		return e, podA, podB, markerPath
	}

	t.Run("partial_net_tcp_0000_across_netns", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, podA, podB, markerPath := setupTwoPods(t)
		ce := &wdeps.CycleEnv{
			WorkerActive: true, APIOK: true,
			Pods:     []corev1.Pod{*podA, *podB},
			PidsOnce: func() []int { return []int{1, 4001, 4002} },
			PidsOK:   func() bool { return true },
		}
		chk := e.H.Check(wdeps.CheckEphemeralPorts)
		chk.Run(context.Background(), ce) // stamps port-leak-<UIDA>
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("setup marker missing: %v", err)
		}

		tcp4001 := filepath.Join(e.ProcDir, "4001", "net", "tcp")
		if err := os.Chmod(tcp4001, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tcp4001, 0o644) })
		e.Now = e.Now.Add(60 * time.Second)
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("port-leak marker wiped under partial net/tcp 0o000: %v", err)
		}
	})

	t.Run("partial_pod_fd_0000_across_pods", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, podA, podB, markerPath := setupTwoPods(t)
		ce := &wdeps.CycleEnv{
			WorkerActive: true, APIOK: true,
			Pods:     []corev1.Pod{*podA, *podB},
			PidsOnce: func() []int { return []int{1, 4001, 4002} },
			PidsOK:   func() bool { return true },
		}
		chk := e.H.Check(wdeps.CheckEphemeralPorts)
		chk.Run(context.Background(), ce)

		fd4001 := filepath.Join(e.ProcDir, "4001", "fd")
		if err := os.Chmod(fd4001, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fd4001, 0o755) })
		e.Now = e.Now.Add(60 * time.Second)
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("port-leak marker wiped under partial pod fd 0o000: %v", err)
		}
	})

	t.Run("pod_ns_net_0000_aborts_and_enoent_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, podA, podB, markerPath := setupTwoPods(t)
		ce := &wdeps.CycleEnv{
			WorkerActive: true, APIOK: true,
			Pods:     []corev1.Pod{*podA, *podB},
			PidsOnce: func() []int { return []int{1, 4001, 4002} },
			PidsOK:   func() bool { return true },
		}
		chk := e.H.Check(wdeps.CheckEphemeralPorts)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchEphemeralPortPressure) {
			t.Fatal("setup: LatchEphemeralPortPressure not armed")
		}

		ns4001 := filepath.Join(e.ProcDir, "4001", "ns")
		if err := os.Chmod(ns4001, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ns4001, 0o755) })
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckEphemeralPorts, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchEphemeralPortPressure) {
			t.Fatal("LatchEphemeralPortPressure falsely exited on /proc/4001/ns 0o000")
		}
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("port-leak marker wiped on /proc/4001/ns 0o000: %v", err)
		}

		// Exited PID (ENOENT) clears latch and prunes marker cleanly.
		_ = os.Chmod(ns4001, 0o755)
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "4001"))
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchEphemeralPortPressure) {
			t.Fatal("LatchEphemeralPortPressure did not exit after PID 4001 exited (ENOENT)")
		}
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("stale port-leak marker not pruned after recovery: err=%v", err)
		}
	})
}

func TestEphemeralPorts25kInbound443NotPressuredVsSaturatedOutboundTuple(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "net", "ipv4", "ip_local_port_range"),
		"32768 60999\n")
	nsDir := filepath.Join(e.ProcDir, "1", "ns")
	if err := os.MkdirAll(nsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("net:[1001]", filepath.Join(nsDir, "net"))

	// Case 1: 25,000 ESTABLISHED inbound sockets on listening port :443 plus
	// 25,000 outbound connections distributed evenly across 50 destinations
	// (500 per tuple) -> neither saturates the 28,232-port per-tuple ceiling.
	outboundSaturated := false
	e.H.Cfg.Seams.Host.TCPTablesFn = func(int) (netlinkx.TCPCensus, error) {
		if outboundSaturated {
			return netlinkx.TCPCensus{
				States: map[uint8]int{1: 23500},
				OutboundPerTuple: map[string]int{
					"10.0.0.50:443": 23500, // 23500 / 28232 = 83.2% >= 80%
				},
			}, nil
		}
		perTuple := make(map[string]int, 50)
		for i := 0; i < 50; i++ {
			perTuple[fmt.Sprintf("10.0.1.%d:443", i)] = 500
		}
		return netlinkx.TCPCensus{
			States:           map[uint8]int{1: 50000, 10: 1}, // 25k inbound + 25k distributed outbound
			ListenPorts:      map[uint16]bool{443: true},
			OutboundPerTuple: perTuple,
		}, nil
	}

	chk := e.H.Check(wdeps.CheckEphemeralPorts)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return []int{1} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("25k inbound :443 + distributed outbound connections falsely armed LatchEphemeralPortPressure")
	}

	// Case 2: single destination tuple hits 23,500 / 28,232 (83.2% >= 80%) -> arms after 2 cycles.
	outboundSaturated = true
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchEphemeralPortPressure) {
		t.Fatal("saturated single outbound tuple (23500/28232) failed to arm LatchEphemeralPortPressure")
	}
}
