package ctr_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	snapshotsv1 "github.com/containerd/containerd/api/services/snapshots/v1"
	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestSnapshotterWedgePresenceGate(t *testing.T) {
	t.Run("missing_dir_is_noop", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.SnapshotterSockDir = filepath.Join(t.TempDir(), "missing")
		probed := false
		e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(context.Context, string, string, time.Duration) error {
			probed = true
			return errors.New("should not probe")
		}
		e.H.Check(wdeps.CheckCtrSnapshotter).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if probed {
			t.Fatal("expected zero probes when socket dir is missing")
		}
		if e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
			t.Fatal("unexpected latch on missing dir")
		}
	})

	t.Run("no_proxy_snapshotter_sockets_is_noop", func(t *testing.T) {
		e := fixture(t)
		sockDir := t.TempDir()
		e.H.Cfg.Ctr.SnapshotterSockDir = sockDir
		// Regular unrelated sockets (including substring "soci" in associate.sock) must not trigger probing.
		wdepstest.WriteFile(t, filepath.Join(sockDir, "containerd.sock"), "")
		wdepstest.WriteFile(t, filepath.Join(sockDir, "cilium.sock"), "")
		wdepstest.WriteFile(t, filepath.Join(sockDir, "associate.sock"), "")
		wdepstest.WriteFile(t, filepath.Join(sockDir, "social", "app.sock"), "")
		probed := false
		e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(context.Context, string, string, time.Duration) error {
			probed = true
			return errors.New("should not probe")
		}
		e.H.Check(wdeps.CheckCtrSnapshotter).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if probed {
			t.Fatal("expected zero probes when no proxy snapshotter socket exists")
		}
	})
}

func TestSnapshotterWedgeThreeHangsLatchRestartHoldAndCooldown(t *testing.T) {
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

	sockDir := t.TempDir()
	e.H.Cfg.Ctr.SnapshotterSockDir = sockDir
	sockPath := filepath.Join(sockDir, "soci-snapshotter-grpc", "soci-snapshotter-grpc.sock")
	wdepstest.WriteFile(t, sockPath, "")
	e.SDReply.Set("systemctl show -p LoadState --value soci-snapshotter.service", "loaded\n")
	e.SDReply.Set("systemctl restart soci-snapshotter.service", "")

	var probeTimeouts []time.Duration
	probeErr := context.DeadlineExceeded
	e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(_ context.Context, gotSock, gotSnap string, timeout time.Duration) error {
		if gotSock != sockPath || gotSnap != "soci" {
			t.Fatalf("unexpected probe target (%q, %q)", gotSock, gotSnap)
		}
		probeTimeouts = append(probeTimeouts, timeout)
		return probeErr
	}

	chk := e.H.Check(wdeps.CheckCtrSnapshotter)
	ce := &wdeps.CycleEnv{WorkerActive: true}

	// Hang 1 & 2: pending, no latch and no restart.
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
		t.Fatal("latched before 3 consecutive hangs")
	}
	if e.SDRan("systemctl restart") {
		t.Fatal("restarted before 3 consecutive hangs")
	}

	// Hold L1 maintenance on 3rd hang: latch MUST still engage, restart MUST be held without spending cooldown.
	node.Annotations[nodecond.AnnoClusterMaintenanceUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
		t.Fatal("expected state-containerd-snapshotter-wedged latch on 3rd hang")
	}
	if e.SDRan("systemctl restart") {
		t.Fatal("restart ran while L1 HoldLocalAction was active")
	}

	// Release maintenance (on next cycle): restart runs once.
	delete(node.Annotations, nodecond.AnnoClusterMaintenanceUntil)
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if !e.SDRan("systemctl restart soci-snapshotter.service") {
		t.Fatalf("expected soci-snapshotter.service restart; sdcmds=%v", e.SDCmds)
	}
	if len(probeTimeouts) == 0 || probeTimeouts[0] != 5*time.Second {
		t.Fatalf("probe timeout = %v, want 5s", probeTimeouts)
	}

	// Subsequent hangs within 30m cooldown must not restart again.
	e.SDCmds = nil
	e.Now = e.Now.Add(10 * time.Minute)
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.SDRan("systemctl restart") {
		t.Fatalf("restarted inside 30m cooldown; sdcmds=%v", e.SDCmds)
	}

	// Recovery clears latch.
	probeErr = nil
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
		t.Fatal("expected latch to clear after snapshotter recovers")
	}
}

type fakeSnapshotsServer struct {
	snapshotsv1.UnimplementedSnapshotsServer
	hang time.Duration
}

func (s *fakeSnapshotsServer) List(_ *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	if s.hang > 0 {
		select {
		case <-time.After(s.hang):
		case <-srv.Context().Done():
			return srv.Context().Err()
		}
	}
	return nil
}

func TestProbeSnapshotterGRPCDeadline(t *testing.T) {
	dir := t.TempDir()
	liveSock := filepath.Join(dir, "stargz-snapshotter.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "unix", liveSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := grpc.NewServer()
	snapshotsv1.RegisterSnapshotsServer(srv, &fakeSnapshotsServer{})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	if err := wdeps.ProbeSnapshotter(context.Background(), liveSock, "stargz", 2*time.Second); err != nil {
		t.Fatalf("ProbeSnapshotter healthy = %v, want nil", err)
	}

	hungSock := filepath.Join(dir, "nydus-snapshotter.sock")
	hlis, err := lc.Listen(context.Background(), "unix", hungSock)
	if err != nil {
		t.Fatalf("listen unix hung: %v", err)
	}
	hsrv := grpc.NewServer()
	snapshotsv1.RegisterSnapshotsServer(hsrv, &fakeSnapshotsServer{hang: 5 * time.Second})
	go func() { _ = hsrv.Serve(hlis) }()
	defer hsrv.Stop()

	err = wdeps.ProbeSnapshotter(context.Background(), hungSock, "nydus", 80*time.Millisecond)
	if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "DeadlineExceeded")) {
		t.Fatalf("ProbeSnapshotter hung = %v, want DeadlineExceeded", err)
	}
	_ = os.Remove(liveSock)
	_ = os.Remove(hungSock)
}

func TestSnapshotterWedgeNilSystemdDoesNotBurnCooldown(t *testing.T) {
	e := fixture(t)
	sockDir := t.TempDir()
	e.H.Cfg.Ctr.SnapshotterSockDir = sockDir
	sockPath := filepath.Join(sockDir, "soci-snapshotter.sock")
	wdepstest.WriteFile(t, sockPath, "")
	e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(context.Context, string, string, time.Duration) error {
		return context.DeadlineExceeded
	}
	savedSD := e.H.Cfg.Systemd
	e.H.Cfg.Systemd = nil

	chk := e.H.Check(wdeps.CheckCtrSnapshotter)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	for range 3 {
		chk.Run(context.Background(), ce)
	}
	if !e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
		t.Fatal("expected latch even when systemd client is nil")
	}
	budgetPath := filepath.Join(e.StateDir, "last-snapshotter-restart-soci-snapshotter.service")
	if _, err := os.Stat(budgetPath); !os.IsNotExist(err) {
		t.Fatalf("nil systemd burned cooldown budget file: err=%v", err)
	}

	// Wiring Systemd afterward must restart immediately without cooldown wait.
	e.H.Cfg.Systemd = savedSD
	e.SDReply.Set("systemctl show -p LoadState --value soci-snapshotter.service", "loaded\n")
	e.SDReply.Set("systemctl restart soci-snapshotter.service", "")
	chk.Run(context.Background(), ce)
	if !e.SDRan("systemctl restart soci-snapshotter.service") {
		t.Fatalf("expected immediate restart once Systemd is wired; sdcmds=%v", e.SDCmds)
	}
}

func TestSnapshotterWedgeSkipsRestartWhenUnitMissing(t *testing.T) {
	e := fixture(t)
	sockDir := t.TempDir()
	e.H.Cfg.Ctr.SnapshotterSockDir = sockDir
	sockPath := filepath.Join(sockDir, "soci-snapshotter.sock")
	wdepstest.WriteFile(t, sockPath, "")
	e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(context.Context, string, string, time.Duration) error {
		return context.DeadlineExceeded
	}
	// UnitExists returns false because no LoadState reply is stubbed.
	chk := e.H.Check(wdeps.CheckCtrSnapshotter)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	for range 3 {
		chk.Run(context.Background(), ce)
	}
	if e.SDRan("systemctl restart") {
		t.Fatalf("restarted nonexistent snapshotter unit; sdcmds=%v", e.SDCmds)
	}
}

func TestSnapshotterWedgeDistinguishesParentCancelFromTimeout(t *testing.T) {
	e := fixture(t)
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "stargz-snapshotter.sock")
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Ctr.SnapshotterSockDir = sockDir
	// Simulate gRPC returning a status error that does NOT wrap context.Canceled via errors.Is
	// when the parent context is canceled during graceful shutdown.
	e.H.Cfg.Seams.Probe.SnapshotterProbeFn = func(ctx context.Context, _, _ string, _ time.Duration) error {
		return errors.New("rpc error: code = Canceled desc = context canceled")
	}

	chk := e.H.Check(wdeps.CheckCtrSnapshotter)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()

	for range 4 {
		chk.Run(cctx, &wdeps.CycleEnv{WorkerActive: true})
	}
	if e.H.State.Exists(latchdefs.LatchContainerdSnapshotterWedged) {
		t.Fatal("parent context cancellation falsely latched ContainerdSnapshotterWedged")
	}
}
