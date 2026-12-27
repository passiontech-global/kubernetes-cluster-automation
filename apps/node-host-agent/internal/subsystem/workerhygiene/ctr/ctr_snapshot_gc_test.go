package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	containersv1 "github.com/containerd/containerd/api/services/containers/v1"
	snapshotsv1 "github.com/containerd/containerd/api/services/snapshots/v1"
	ctrtypes "github.com/containerd/containerd/api/types"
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
	mu         sync.Mutex
	snaps      []*snapshotsv1.Info
	mountsByID map[string][]*ctrtypes.Mount
	mountsErr  error
	removed    []string
	rmErr      error
	onRemove   func(key string)
}

func (s *stubSnapServer) List(_ *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	s.mu.Lock()
	items := append([]*snapshotsv1.Info(nil), s.snaps...)
	s.mu.Unlock()
	return srv.Send(&snapshotsv1.ListSnapshotsResponse{Info: items})
}

func (s *stubSnapServer) Mounts(_ context.Context, req *snapshotsv1.MountsRequest) (*snapshotsv1.MountsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mountsErr != nil {
		return nil, s.mountsErr
	}
	if ms, ok := s.mountsByID[req.GetKey()]; ok {
		return &snapshotsv1.MountsResponse{Mounts: ms}, nil
	}
	return &snapshotsv1.MountsResponse{}, nil
}

func (s *stubSnapServer) Remove(_ context.Context, req *snapshotsv1.RemoveSnapshotRequest) (*emptypb.Empty, error) {
	s.mu.Lock()
	if s.rmErr != nil {
		err := s.rmErr
		s.mu.Unlock()
		return nil, err
	}
	key := req.GetKey()
	s.removed = append(s.removed, key)
	cb := s.onRemove
	s.mu.Unlock()
	if cb != nil {
		cb(key)
	}
	return &emptypb.Empty{}, nil
}

type stubContainerServer struct {
	containersv1.UnimplementedContainersServer
	mu         sync.Mutex
	containers []*containersv1.Container
	listErr    error
}

func (s *stubContainerServer) List(context.Context, *containersv1.ListContainersRequest) (*containersv1.ListContainersResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	return &containersv1.ListContainersResponse{
		Containers: append([]*containersv1.Container(nil), s.containers...),
	}, nil
}

func startStubSnapGRPC(t *testing.T, snapSrv *stubSnapServer, ctrSrv *stubContainerServer) (string, *grpc.Server) {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "ctrgc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "c.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if ctrSrv == nil {
		ctrSrv = &stubContainerServer{}
	}
	gs := grpc.NewServer()
	snapshotsv1.RegisterSnapshotsServer(gs, snapSrv)
	containersv1.RegisterContainersServer(gs, ctrSrv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	return sock, gs
}

func overlayMountForNum(num int) []*ctrtypes.Mount {
	return []*ctrtypes.Mount{{
		Type:   "overlay",
		Source: "overlay",
		Options: []string{
			fmt.Sprintf("workdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/%d/work", num),
			fmt.Sprintf("upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/%d/fs", num),
			"lowerdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs",
		},
	}}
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
	createdContainerSnapKey := shaHex('d')
	backingMountedKey := shaHex('e')

	testutil.WriteFile(t, filepath.Join(e.H.Cfg.CtrTaskRoot, liveTaskDirKey, "config.json"), "{}")
	testutil.WriteFile(t, filepath.Join(e.H.Cfg.SandboxCtlRoot, liveSandboxKey, "config.json"), "{}")
	// Mountinfo references mountedKey by path AND backingMountedKey ONLY by numeric backing dir 77!
	testutil.WriteFile(t, e.H.Cfg.MountinfoFile,
		"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"+
			"99 36 0:50 / /run/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/"+mountedKey+"/rootfs rw - overlay overlay rw\n"+
			"100 36 0:51 / /custom/mount/rootfs rw - overlay overlay rw,lowerdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs,upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/77/fs,workdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/77/work\n")

	snapSrv := &stubSnapServer{
		snaps: []*snapshotsv1.Info{
			// Eligible: Active, aged 3h, unreferenced everywhere (backing ID 88 not mounted).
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
			// Protected: logical key referenced in /proc/1/mountinfo.
			{Name: mountedKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: sha256: prefix.
			{Name: shaLayerKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: referenced by a Created container's SnapshotKey (no task, no pod status ID!).
			{Name: createdContainerSnapKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			// Protected: mounted ONLY by overlay numeric backing dir 77 (logical key absent from mountinfo!).
			{Name: backingMountedKey, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
		},
		mountsByID: map[string][]*ctrtypes.Mount{
			detachedOldKey:    overlayMountForNum(88),
			backingMountedKey: overlayMountForNum(77),
		},
	}
	ctrSrv := &stubContainerServer{
		containers: []*containersv1.Container{{
			ID:          "created-ctr-id",
			SnapshotKey: createdContainerSnapKey,
			Snapshotter: "overlayfs",
		}},
	}
	sock, _ := startStubSnapGRPC(t, snapSrv, ctrSrv)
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
	// Both createdContainerSnapKey and backingMountedKey MUST survive.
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
	if !strings.Contains(e.LogLines(t), "ACTION: ctr-detached-snapshot-gc removed 1/2") {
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

func TestDetachedSnapshotGC_PerCandidateMountinfoMidBatchAndNoSplitEndpointFallback(t *testing.T) {
	t.Run("per_candidate_fresh_mountinfo_catches_mid_batch_mount", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		oldAt := timestamppb.New(e.Now.Add(-3 * time.Hour))
		snapA := shaHex('1')
		snapB := shaHex('2')
		snapSrv := &stubSnapServer{
			snaps: []*snapshotsv1.Info{
				{Name: snapA, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
				{Name: snapB, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			},
			mountsByID: map[string][]*ctrtypes.Mount{
				snapA: overlayMountForNum(101),
				snapB: overlayMountForNum(102),
			},
		}
		// Immediately after snapA is removed, simulate snapB's backing dir 102
		// getting mounted by containerd mid-batch!
		snapSrv.onRemove = func(key string) {
			if key == snapA {
				testutil.WriteFile(t, e.H.Cfg.MountinfoFile,
					"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"+
						"102 36 0:52 / /tmp/late-mount rw - overlay overlay rw,upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/102/fs,workdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/102/work\n")
			}
		}

		sock, _ := startStubSnapGRPC(t, snapSrv, nil)
		e.H.Cfg.CtrSocket = sock
		e.H.Cfg.Seams.Ctr = wdeps.Ctr{Client: wdeps.NewCtrClient(sock)}
		t.Cleanup(func() { _ = e.H.Cfg.Seams.Ctr.Client.Close() })

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}

		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)

		snapSrv.mu.Lock()
		removed := append([]string(nil), snapSrv.removed...)
		snapSrv.mu.Unlock()
		if len(removed) != 1 || removed[0] != snapA {
			t.Fatalf("mid-batch mounted snapB must NOT be removed; removed=%v want [%s]", removed, snapA)
		}
	})

	t.Run("grpc_transport_loss_mid_pass_never_falls_back_to_cli", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		oldAt := timestamppb.New(e.Now.Add(-3 * time.Hour))
		snapA := shaHex('1')
		snapB := shaHex('2')
		snapSrv := &stubSnapServer{
			snaps: []*snapshotsv1.Info{
				{Name: snapA, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
				{Name: snapB, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			},
			mountsByID: map[string][]*ctrtypes.Mount{
				snapA: overlayMountForNum(201),
				snapB: overlayMountForNum(202),
			},
		}
		sock, gs := startStubSnapGRPC(t, snapSrv, nil)
		// Drop gRPC server right after snapA is removed to simulate mid-pass transport loss.
		snapSrv.onRemove = func(key string) {
			if key == snapA {
				go gs.Stop()
				time.Sleep(15 * time.Millisecond)
			}
		}

		cliCalled := false
		e.H.Cfg.CtrSocket = sock
		e.H.Cfg.Seams.Ctr = wdeps.Ctr{
			Client: wdeps.NewCtrClient(sock),
			Exec: func(context.Context, ...string) error {
				cliCalled = true
				return nil
			},
			ExecOut: func(context.Context, ...string) (string, error) {
				cliCalled = true
				return "", nil
			},
		}
		t.Cleanup(func() { _ = e.H.Cfg.Seams.Ctr.Client.Close() })

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}

		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)

		if cliCalled {
			t.Fatal("gRPC transport loss mid-pass MUST fail closed and NEVER fall back to CLI")
		}
	})
}

func TestDetachedSnapshotGC_CLIFallbackFirstSeenResetAgeCooldownHoldAndFailClosed(t *testing.T) {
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
			line := strings.Join(argv, " ")
			switch {
			case strings.Contains(line, "snapshots ls"):
				return listOut, nil
			case strings.Contains(line, "containers ls"):
				return "CONTAINER IMAGE RUNTIME\n", nil
			case strings.Contains(line, "snapshots mounts"):
				return "mount -t overlay overlay -o workdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/999/work,upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/999/fs /dev/null\n", nil
			default:
				return "", nil
			}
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

	t.Run("interrupted_sweep_resets_firstSeen_so_recreated_snapshot_cannot_inherit_stale_age", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

		snapKey := shaHex('a')
		var removed []string
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			line := strings.Join(argv, " ")
			switch {
			case strings.Contains(line, "snapshots ls"):
				return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", snapKey), nil
			case strings.Contains(line, "containers ls"):
				return "CONTAINER IMAGE RUNTIME\n", nil
			case strings.Contains(line, "snapshots mounts"):
				return "mount -t overlay overlay -o upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/55/fs /dev/null\n", nil
			default:
				return "", nil
			}
		}
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
			removed = append(removed, argv[len(argv)-1])
			return nil
		}

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ceOK := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}

		// Sweep 1 at T0: records firstSeen=T0.
		chk.Run(context.Background(), ceOK)

		// Interrupted sweep at T+50m (APIOK=false): MUST reset BOTH prevDetached and firstSeen!
		e.Now = e.Now.Add(50 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        false,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})

		// Recovery sweeps at T+65m and T+70m: would be >1h from T0, but only 5m
		// since post-recovery baseline T+65m -> MUST NOT remove yet!
		e.Now = e.Now.Add(15 * time.Minute)
		chk.Run(context.Background(), ceOK)
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(context.Background(), ceOK)
		if len(removed) != 0 {
			t.Fatalf("stale firstSeen leaked across aborted sweep: removed=%v", removed)
		}

		// Once >=1h has elapsed since post-recovery baseline T+65m (at T+130m), removal proceeds.
		e.Now = e.Now.Add(60 * time.Minute)
		chk.Run(context.Background(), ceOK)
		if len(removed) != 1 || removed[0] != snapKey {
			t.Fatalf("expected removal after full fresh minAge, removed=%v", removed)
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
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			line := strings.Join(argv, " ")
			switch {
			case strings.Contains(line, "snapshots ls"):
				return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", snapKey), nil
			case strings.Contains(line, "containers ls"):
				return "CONTAINER IMAGE RUNTIME\n", nil
			case strings.Contains(line, "snapshots mounts"):
				return "mount -t overlay overlay -o upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/66/fs /dev/null\n", nil
			default:
				return "", nil
			}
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

	t.Run("fails_closed_on_api_down_tasks_incomplete_ctr_error_containers_error_or_mountinfo_error", func(t *testing.T) {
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

		// 1. APIOK=false -> abort.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        false,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})
		// 2. TasksOnce incomplete -> abort.
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
		})
		// 3. Ctr.Snapshots error -> abort.
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
			return "", errors.New("containerd timeout")
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})
		// 4. Containers.List error -> abort (fail-closed!).
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			if strings.Contains(strings.Join(argv, " "), "snapshots ls") {
				return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", shaHex('9')), nil
			}
			return "", errors.New("containers ls failed")
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})
		// 5. Unreadable mountinfo -> abort.
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "missing-mountinfo")
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		})

		if rmCalled {
			t.Fatal("RmSnapshot called despite fail-closed abort conditions")
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrDetachedSnapshotGC, "abort")); got != 5 {
			t.Fatalf("abort cycles=%v want 5", got)
		}
	})

	t.Run("single_segment_mount_root_does_not_false_match_snapshot_backing_paths", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
		e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = 1 * time.Hour
		e.H.Cfg.Ctr.DetachedSnapshotGCCooldown = 30 * time.Minute
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		// Unrelated single-segment bind mounts with Root == "/fs" and "/work"
		// must NOT suffix-match .../snapshots/301/fs or .../work and stall GC,
		// while a multi-segment separate-partition Root matching snapshots/302/fs MUST protect snapB.
		testutil.WriteFile(t, e.H.Cfg.MountinfoFile,
			"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"+
				"40 36 8:2 /fs /mnt/unrelated-fs rw - ext4 /dev/sdb1 rw\n"+
				"41 36 8:2 /work /mnt/unrelated-work rw - ext4 /dev/sdb1 rw\n"+
				"42 36 8:3 /containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/302/fs /mnt/active-302 rw - ext4 /dev/sdc1 rw\n")

		oldAt := timestamppb.New(e.Now.Add(-3 * time.Hour))
		snapA := shaHex('a')
		snapB := shaHex('b')
		snapSrv := &stubSnapServer{
			snaps: []*snapshotsv1.Info{
				{Name: snapA, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
				{Name: snapB, Kind: snapshotsv1.Kind_ACTIVE, CreatedAt: oldAt, UpdatedAt: oldAt},
			},
			mountsByID: map[string][]*ctrtypes.Mount{
				snapA: overlayMountForNum(301),
				snapB: overlayMountForNum(302),
			},
		}
		sock, _ := startStubSnapGRPC(t, snapSrv, nil)
		e.H.Cfg.CtrSocket = sock
		e.H.Cfg.Seams.Ctr = wdeps.Ctr{Client: wdeps.NewCtrClient(sock)}
		t.Cleanup(func() { _ = e.H.Cfg.Seams.Ctr.Client.Close() })

		chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
		}
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)

		snapSrv.mu.Lock()
		removed := append([]string(nil), snapSrv.removed...)
		snapSrv.mu.Unlock()
		if len(removed) != 1 || removed[0] != snapA {
			t.Fatalf("removed=%v want [%s] (single-segment /fs,/work must not stall GC; multi-segment 302/fs must protect snapB)", removed, snapA)
		}
	})
}
