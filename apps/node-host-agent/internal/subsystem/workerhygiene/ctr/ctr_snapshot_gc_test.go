package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	snapshotsv1 "github.com/containerd/containerd/api/services/snapshots/v1"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type stubSnapServer struct {
	snapshotsv1.UnimplementedSnapshotsServer
	mu      sync.Mutex
	snaps   []*snapshotsv1.Info
	removed []string
	rmErr   error
}

func (s *stubSnapServer) List(_ *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	s.mu.Lock()
	items := append([]*snapshotsv1.Info(nil), s.snaps...)
	s.mu.Unlock()
	return srv.Send(&snapshotsv1.ListSnapshotsResponse{Info: items})
}

func (s *stubSnapServer) Remove(_ context.Context, req *snapshotsv1.RemoveSnapshotRequest) (*emptypb.Empty, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rmErr != nil {
		return nil, s.rmErr
	}
	s.removed = append(s.removed, req.GetKey())
	return &emptypb.Empty{}, nil
}

func startStubSnapGRPC(t *testing.T, srv *stubSnapServer) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "containerd.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	snapshotsv1.RegisterSnapshotsServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	return sock
}

func TestDetachedSnapshotGC_DisabledByDefaultZeroSideEffects(t *testing.T) {
	e := fixture(t)
	called := false
	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
		called = true
		return "", nil
	}
	e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, _ ...string) error {
		called = true
		return nil
	}

	chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			called = true
			return nil, true
		},
	})
	if called {
		t.Fatal("disabled detached snapshot GC must be a strict zero-syscall no-op")
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrDetachedSnapshotGC, "ok")); got != 1 {
		t.Fatalf("ok cycles=%v want 1", got)
	}
}

func TestDetachedSnapshotGC_StrictSafetyInvariantsAndTwoSweepGRPCPrune(t *testing.T) {
	e := fixture(t)
	cs := fake.NewClientset()
	e.H.Cfg.Client = cs
	e.H.Cfg.NodeName = "wrk-01"
	e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
	e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
	e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute

	tmp := t.TempDir()
	e.H.Cfg.CtrTaskRoot = filepath.Join(tmp, "tasks")
	e.H.Cfg.SandboxCtlRoot = filepath.Join(tmp, "sandboxes")
	e.H.Cfg.MountinfoFile = filepath.Join(tmp, "mountinfo")

	oldAt := timestamppb.New(e.Now.Add(-3 * time.Hour))
	freshAt := timestamppb.New(e.Now.Add(-10 * time.Minute))

	detachedOldKey := shaHex('1')
	recentKey := shaHex('2')
	committedKey := shaHex('3')
	parentKey := shaHex('4')
	childKey := shaHex('5')
	liveTaskKey := shaHex('6')
	liveTaskDirKey := shaHex('7')
	liveSandboxKey := shaHex('8')
	livePodCtrKey := shaHex('9')
	liveShimKey := shaHex('a')
	mountedKey := shaHex('b')
	shaLayerKey := "sha256:" + shaHex('c')

	testutil.WriteFile(t, filepath.Join(e.H.Cfg.CtrTaskRoot, liveTaskDirKey, "config.json"), "{}")
	testutil.WriteFile(t, filepath.Join(e.H.Cfg.SandboxCtlRoot, liveSandboxKey, "config.json"), "{}")
	testutil.WriteFile(t, e.H.Cfg.MountinfoFile,
		"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"+
			"99 36 0:50 / /run/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/"+mountedKey+"/rootfs rw - overlay overlay rw\n")

	snapSrv := &stubSnapServer{
		snaps: []*snapshotsv1.Info{
			// Eligible: Active, aged 3h, unreferenced everywhere.
			{Name: detachedOldKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: recently updated (10m < 1h minAge).
			{Name: recentKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: freshAt},
			// Protected: Committed layer.
			{Name: committedKey, Kind: snapshotsv1.Kind_COMMITTED, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: parent of childKey.
			{Name: parentKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			{Name: childKey, Parent: parentKey, Kind: snapshotsv1.Kind_COMMITTED, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: live task in TasksOnce.
			{Name: liveTaskKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: live dir under CtrTaskRoot.
			{Name: liveTaskDirKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: live sandbox dir under SandboxCtlRoot.
			{Name: liveSandboxKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: running pod container ID from apiserver Pods list.
			{Name: livePodCtrKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: live containerd-shim process in /proc.
			{Name: liveShimKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: referenced in /proc/1/mountinfo.
			{Name: mountedKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: sha256: prefix.
			{Name: shaLayerKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
		},
	}
	sock := startStubSnapGRPC(t, snapSrv)
	e.H.Cfg.CtrSocket = sock
	e.H.Cfg.Seams.Ctr = wdeps.Ctr{Client: wdeps.NewCtrClient(sock)}
	t.Cleanup(func() { _ = e.H.Cfg.Seams.Ctr.Client.Close() })

	writeFakeShim(t, e.H.Cfg.ProcRoot, 5100, liveShimKey, sock, 32<<10, 20*time.Minute, e.Now)

	pods := []corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0"},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:        "web",
				ContainerID: "containerd://" + livePodCtrKey,
			}},
		},
	}}

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         pods,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{
				"k8s.io": {{ID: liveTaskKey, PID: 9999}},
			}, true
		},
	}

	chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)

	// Sweep 1: records firstSeen/prevDetached — MUST NOT remove on first sighting.
	chk.Run(context.Background(), ce)
	snapSrv.mu.Lock()
	if len(snapSrv.removed) != 0 {
		t.Fatalf("removed on sweep 1 without 2-sweep confirmation: %v", snapSrv.removed)
	}
	snapSrv.mu.Unlock()

	// Sweep 2: confirms detachedOldKey across 2 consecutive sweeps -> removes ONLY detachedOldKey!
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)

	snapSrv.mu.Lock()
	removed := append([]string(nil), snapSrv.removed...)
	snapSrv.mu.Unlock()
	if len(removed) != 1 || removed[0] != detachedOldKey {
		t.Fatalf("removed = %v, want [%s]", removed, detachedOldKey)
	}
	if got := promtest.ToFloat64(e.H.Deps.CtrDetachedSnapshotsReaped); got != 1 {
		t.Fatalf("CtrDetachedSnapshotsReaped=%v want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCtrDetachedSnapshotGC, "snapshot_rm")); got != 1 {
		t.Fatalf("snapshot_rm action=%v want 1", got)
	}
	if !strings.Contains(e.LogLines(t), "ACTION: ctr-detached-snapshot-gc removed 1/1") {
		t.Fatalf("missing ACTION log:\n%s", e.LogLines(t))
	}
	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerdDetachedSnapshotReaped" {
		t.Fatalf("unexpected events: %+v", evs.Items)
	}
}

func TestDetachedSnapshotGC_CLIFallbackFirstSeenAgeCooldownHoldAndFailClosed(t *testing.T) {
	t.Run("cli_fallback_enforces_firstSeen_min_age_and_cooldown_and_cap", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		// 12 detached Active snapshots without gRPC timestamps (CLI fallback).
		var sb strings.Builder
		sb.WriteString("KEY PARENT KIND\n")
		for i := range 12 {
			fmt.Fprintf(&sb, "detached-snap-%02d - Active\n", i)
		}
		listOut := sb.String()

		var removed []string
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			if strings.Contains(strings.Join(argv, " "), "snapshots ls") {
				return listOut, nil
			}
			return "", nil
		}
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
			removed = append(removed, argv[len(argv)-1])
			return nil
		}

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}

		// Sweep 1 at T0: records firstSeen, removes 0.
		chk.Run(context.Background(), ce)
		if len(removed) != 0 {
			t.Fatalf("sweep 1 removed %v, want 0", removed)
		}

		// Sweep 2 at T+30m (< 1h minAge): still too fresh -> removes 0.
		e.Now = e.Now.Add(30 * time.Minute)
		chk.Run(context.Background(), ce)
		if len(removed) != 0 {
			t.Fatalf("sweep 2 (<minAge) removed %v, want 0", removed)
		}

		// Sweep 3 at T+65m (>= 1h minAge, confirmed): removes capped 10 of 12.
		e.Now = e.Now.Add(35 * time.Minute)
		chk.Run(context.Background(), ce)
		if len(removed) != 10 {
			t.Fatalf("sweep 3 removed %d (%v), want cap=10", len(removed), removed)
		}

		// Sweep 4 at T+70m (within 30m cooldown): removes 0 more.
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(context.Background(), ce)
		if len(removed) != 10 {
			t.Fatalf("cooldown violated: total removed=%d want 10", len(removed))
		}
	})

	t.Run("maintenance_hold_does_not_burn_cooldown", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		snapKey := shaHex('f')
		var removed []string
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", snapKey), nil
		}
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
			removed = append(removed, argv[len(argv)-1])
			return nil
		}

		hold := true
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if hold {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"wrk-01"}`}, nil
				}
				return nil, nil
			},
		}

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}

		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(65 * time.Minute)
		// Held by maintenance -> must NOT remove and must NOT burn cooldown.
		chk.Run(context.Background(), ce)
		if len(removed) != 0 {
			t.Fatalf("removed under maintenance hold: %v", removed)
		}

		// Clear hold 1m later -> executes immediately without waiting 30m cooldown!
		hold = false
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)
		if len(removed) != 1 || removed[0] != snapKey {
			t.Fatalf("expected immediate prune after hold cleared, removed=%v", removed)
		}
	})

	t.Run("fails_closed_on_api_down_or_tasks_incomplete_or_ctr_error", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		rmCalled := false
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
			return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", shaHex('9')), nil
		}
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, _ ...string) error {
			rmCalled = true
			return nil
		}
		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)

		// APIOK=false -> abort.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        false,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})
		// TasksOnce incomplete -> abort.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
		})
		// Ctr.Snapshots error -> abort.
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
			return "", errors.New("containerd timeout")
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})
		// Unreadable mountinfo -> abort.
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "missing-mountinfo")
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})

		if rmCalled {
			t.Fatal("RmSnapshot called despite fail-closed abort conditions")
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrDetachedSnapshotGC, "abort")); got != 4 {
			t.Fatalf("abort cycles=%v want 4", got)
		}
	})
}
