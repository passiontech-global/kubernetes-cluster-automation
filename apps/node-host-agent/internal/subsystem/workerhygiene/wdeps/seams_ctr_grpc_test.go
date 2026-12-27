// seams_ctr_grpc_test.go — tests wdeps.Ctr gRPC-first wiring against an
// in-process unix-socket containerd mock, verifying zero-fork RPC
// paths, CLI fallback on missing/unimplemented sockets, and non-fallback
// on method-level errors.
package wdeps_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	containersv1 "github.com/containerd/containerd/api/services/containers/v1"
	contentv1 "github.com/containerd/containerd/api/services/content/v1"
	imagesv1 "github.com/containerd/containerd/api/services/images/v1"
	leasesv1 "github.com/containerd/containerd/api/services/leases/v1"
	snapshotsv1 "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

type stubCtrImages struct {
	imagesv1.UnimplementedImagesServer
	deleteErr error
	deleted   string
}

func (s *stubCtrImages) List(context.Context, *imagesv1.ListImagesRequest) (*imagesv1.ListImagesResponse, error) {
	return &imagesv1.ListImagesResponse{
		Images: []*imagesv1.Image{{
			Name:   "registry.local/app:v1",
			Target: &types.Descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: "sha256:aaa"},
		}},
	}, nil
}

func (s *stubCtrImages) Delete(_ context.Context, req *imagesv1.DeleteImageRequest) (*emptypb.Empty, error) {
	if s.deleteErr != nil {
		return nil, s.deleteErr
	}
	s.deleted = req.GetName()
	return &emptypb.Empty{}, nil
}

type stubCtrContent struct {
	contentv1.UnimplementedContentServer
	now      time.Time
	aborted  string
	statuses []string
}

func (s *stubCtrContent) Abort(_ context.Context, req *contentv1.AbortRequest) (*emptypb.Empty, error) {
	s.aborted = req.GetRef()
	return &emptypb.Empty{}, nil
}

func (s *stubCtrContent) ListStatuses(context.Context, *contentv1.ListStatusesRequest) (*contentv1.ListStatusesResponse, error) {
	out := make([]*contentv1.Status, 0, len(s.statuses))
	for _, ref := range s.statuses {
		out = append(out, &contentv1.Status{Ref: ref})
	}
	return &contentv1.ListStatusesResponse{Statuses: out}, nil
}

func (s *stubCtrContent) List(_ *contentv1.ListContentRequest, srv contentv1.Content_ListServer) error {
	return srv.Send(&contentv1.ListContentResponse{
		Info: []*contentv1.Info{{
			Digest:    "sha256:blob9",
			CreatedAt: timestamppb.New(s.now.Add(-3 * time.Hour)),
		}},
	})
}

type stubCtrLeases struct {
	leasesv1.UnimplementedLeasesServer
	now         time.Time
	deleted     string
	syncDeleted string
}

func (s *stubCtrLeases) Create(_ context.Context, req *leasesv1.CreateRequest) (*leasesv1.CreateResponse, error) {
	return &leasesv1.CreateResponse{Lease: &leasesv1.Lease{ID: req.GetID()}}, nil
}

func (s *stubCtrLeases) List(context.Context, *leasesv1.ListRequest) (*leasesv1.ListResponse, error) {
	return &leasesv1.ListResponse{
		Leases: []*leasesv1.Lease{{ID: "l1", CreatedAt: timestamppb.New(s.now.Add(-time.Hour))}},
	}, nil
}

func (s *stubCtrLeases) Delete(_ context.Context, req *leasesv1.DeleteRequest) (*emptypb.Empty, error) {
	if req.GetSync() {
		s.syncDeleted = req.GetID()
	} else {
		s.deleted = req.GetID()
	}
	return &emptypb.Empty{}, nil
}

type stubCtrContainers struct {
	containersv1.UnimplementedContainersServer
}

func (s *stubCtrContainers) List(context.Context, *containersv1.ListContainersRequest) (*containersv1.ListContainersResponse, error) {
	return &containersv1.ListContainersResponse{
		Containers: []*containersv1.Container{{
			ID:          "ctr-1",
			Image:       "registry.local/app:v1",
			SnapshotKey: "snap-owned-1",
			Snapshotter: "overlayfs",
			Sandbox:     "sb-1",
		}},
	}, nil
}

type stubCtrSnapshots struct {
	snapshotsv1.UnimplementedSnapshotsServer
	now     time.Time
	removed string
}

func (s *stubCtrSnapshots) List(_ *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	return srv.Send(&snapshotsv1.ListSnapshotsResponse{
		Info: []*snapshotsv1.Info{{
			Name:      "snap1",
			Kind:      snapshotsv1.Kind_ACTIVE,
			CreatedAt: timestamppb.New(s.now.Add(-2 * time.Hour)),
			UpdatedAt: timestamppb.New(s.now.Add(-90 * time.Minute)),
		}},
	})
}

func (s *stubCtrSnapshots) Mounts(_ context.Context, _ *snapshotsv1.MountsRequest) (*snapshotsv1.MountsResponse, error) {
	return &snapshotsv1.MountsResponse{
		Mounts: []*types.Mount{{
			Type:   "overlay",
			Source: "overlay",
			Options: []string{
				"workdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/work",
				"upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs",
				"lowerdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/10/fs",
			},
		}},
	}, nil
}

func (s *stubCtrSnapshots) Remove(_ context.Context, req *snapshotsv1.RemoveSnapshotRequest) (*emptypb.Empty, error) {
	s.removed = req.GetKey()
	return &emptypb.Empty{}, nil
}

func TestCtrGRPCFirstAndCLIFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("grpc_unix_socket_avoids_cli_exec", func(t *testing.T) {
		// Keep unix socket path well under Linux's 108-byte sun_path limit
		// even when TMPDIR is a long directory path.
		sockDir, err := os.MkdirTemp("", "ctrg-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sock := filepath.Join(sockDir, "c.sock")
		var lc net.ListenConfig
		lis, err := lc.Listen(ctx, "unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lis.Close() }()

		imgs := &stubCtrImages{}
		cont := &stubCtrContent{now: now, statuses: []string{"active-ing-1"}}
		leases := &stubCtrLeases{now: now}
		snaps := &stubCtrSnapshots{now: now}
		ctrs := &stubCtrContainers{}
		gs := grpc.NewServer()
		imagesv1.RegisterImagesServer(gs, imgs)
		contentv1.RegisterContentServer(gs, cont)
		leasesv1.RegisterLeasesServer(gs, leases)
		snapshotsv1.RegisterSnapshotsServer(gs, snaps)
		containersv1.RegisterContainersServer(gs, ctrs)
		go func() { _ = gs.Serve(lis) }()
		defer gs.Stop()

		f := testutil.NewFakeExec()
		cfg := wdeps.Config{
			Base: subframe.Base{
				HostExec: hostexec.New(hostexec.Config{HostRoot: "/", RunCmd: f.Run, RunCmdCombined: f.Run}),
				Clock:    timex.NewCell(func() time.Time { return now }),
			},
			CtrSocket: sock,
		}
		cfg.ApplyDefaults()
		defer func() {
			if cfg.Seams.Ctr.Client != nil {
				_ = cfg.Seams.Ctr.Client.Close()
			}
		}()

		if gotImgs, viaGRPC, err := cfg.Seams.Ctr.ImagesWithTransport(ctx); err != nil || !viaGRPC || len(gotImgs) != 1 || gotImgs[0].Ref != "registry.local/app:v1" {
			t.Fatalf("ImagesWithTransport = (%+v, %v, %v)", gotImgs, viaGRPC, err)
		}
		if err := cfg.Seams.Ctr.RmImage(ctx, "registry.local/app:v1"); err != nil || imgs.deleted != "registry.local/app:v1" {
			t.Fatalf("RmImage err=%v deleted=%q", err, imgs.deleted)
		}
		if err := cfg.Seams.Ctr.RmIngest(ctx, "ing-1"); err != nil || cont.aborted != "ing-1" {
			t.Fatalf("RmIngest err=%v aborted=%q", err, cont.aborted)
		}
		if activeIngs, err := cfg.Seams.Ctr.ListActiveIngests(ctx); err != nil || !activeIngs["active-ing-1"] {
			t.Fatalf("ListActiveIngests = (%+v, %v)", activeIngs, err)
		}
		if err := cfg.Seams.Ctr.PruneContent(ctx); err != nil || !strings.HasPrefix(leases.syncDeleted, "nha-gc-sync-") {
			t.Fatalf("PruneContent err=%v syncDeleted=%q", err, leases.syncDeleted)
		}
		if ages, err := cfg.Seams.Ctr.ContentAges(ctx); err != nil || ages["sha256:blob9"] != 3*time.Hour {
			t.Fatalf("ContentAges = (%+v, %v)", ages, err)
		}
		if gotLeases, err := cfg.Seams.Ctr.Leases(ctx); err != nil || len(gotLeases) != 1 || gotLeases[0].ID != "l1" {
			t.Fatalf("Leases = (%+v, %v)", gotLeases, err)
		}
		if err := cfg.Seams.Ctr.RmLease(ctx, "l1"); err != nil || leases.deleted != "l1" {
			t.Fatalf("RmLease err=%v deleted=%q", err, leases.deleted)
		}
		if gotSnaps, viaGRPC, err := cfg.Seams.Ctr.SnapshotsWithTransport(ctx); err != nil || !viaGRPC || len(gotSnaps) != 1 || gotSnaps[0].Kind != "Active" ||
			!gotSnaps[0].CreatedAt.Equal(now.Add(-2*time.Hour)) || !gotSnaps[0].UpdatedAt.Equal(now.Add(-90*time.Minute)) {
			t.Fatalf("SnapshotsWithTransport = (%+v, %v, %v)", gotSnaps, viaGRPC, err)
		}
		if gotCtrs, err := cfg.Seams.Ctr.ContainersStrict(ctx, true); err != nil || len(gotCtrs) != 1 || gotCtrs[0].SnapshotKey != "snap-owned-1" || gotCtrs[0].Image != "registry.local/app:v1" {
			t.Fatalf("ContainersStrict = (%+v, %v)", gotCtrs, err)
		}
		parsedCtrs := wdeps.ParseCtrContainers("CONTAINER IMAGE RUNTIME\n" +
			"c1 docker.io/library/nginx:1.25 io.containerd.runc.v2\n" +
			"c2 - io.containerd.runc.v2\n")
		if len(parsedCtrs) != 2 || parsedCtrs[0].ID != "c1" || parsedCtrs[0].Image != "docker.io/library/nginx:1.25" ||
			parsedCtrs[1].ID != "c2" || parsedCtrs[1].Image != "" {
			t.Fatalf("ParseCtrContainers = %+v", parsedCtrs)
		}
		if bps, err := cfg.Seams.Ctr.SnapshotBackingPathsStrict(ctx, "snap1", true); err != nil || len(bps) != 2 {
			t.Fatalf("SnapshotBackingPathsStrict = (%v, %v)", bps, err)
		}
		if err := cfg.Seams.Ctr.RmSnapshotStrict(ctx, "snap1", true); err != nil || snaps.removed != "snap1" {
			t.Fatalf("RmSnapshotStrict err=%v removed=%q", err, snaps.removed)
		}
		if err := cfg.Seams.Ctr.RmSnapshot(ctx, "--bad-flag"); err == nil {
			t.Fatal("expected RmSnapshot to reject leading '-' flag injection")
		}
		if f.Joined() != "" {
			t.Fatalf("CLI exec unexpectedly called on healthy gRPC socket: %s", f.Joined())
		}

		// Method-level error (NotFound) must NOT fall back to CLI.
		imgs.deleteErr = status.Error(codes.NotFound, "not found")
		if err := cfg.Seams.Ctr.RmImage(ctx, "missing:v1"); err == nil || f.Joined() != "" {
			t.Fatalf("method error fell back or succeeded: err=%v exec=%q", err, f.Joined())
		}
	})

	t.Run("missing_socket_falls_back_to_cli", func(t *testing.T) {
		f := testutil.NewFakeExec()
		f.On("leases ls", "ID CREATED LABELS\nl-cli 2026-12-01 00:00:00 +0000 UTC -\n")
		cfg := wdeps.Config{
			Base:      subframe.Base{HostExec: hostexec.New(hostexec.Config{HostRoot: "/", RunCmd: f.Run, RunCmdCombined: f.Run})},
			CtrSocket: filepath.Join(t.TempDir(), "absent.sock"),
		}
		cfg.ApplyDefaults()
		leases, err := cfg.Seams.Ctr.Leases(ctx)
		if err != nil || len(leases) != 1 || leases[0].ID != "l-cli" {
			t.Fatalf("Leases CLI fallback = (%+v, %v)", leases, err)
		}
		if !strings.Contains(f.Joined(), "k0s ctr --address "+cfg.CtrSocket+" -n k8s.io leases ls") {
			t.Fatalf("CLI argv missing pinned --address: %s", f.Joined())
		}
		if err := cfg.Seams.Ctr.RmSnapshot(ctx, "snap-cli"); err != nil {
			t.Fatalf("RmSnapshot CLI fallback err=%v", err)
		}
		if !strings.Contains(f.Joined(), "k0s ctr --address "+cfg.CtrSocket+" -n k8s.io snapshots rm -- snap-cli") {
			t.Fatalf("RmSnapshot CLI argv missing pinned --address: %s", f.Joined())
		}
		// gRPC-only content.Abort and PruneContent must NOT invoke nonexistent CLI commands.
		before := f.Joined()
		if err := cfg.Seams.Ctr.RmIngest(ctx, "ing-cli"); err == nil {
			t.Fatal("expected RmIngest to fail when gRPC socket is absent (no invalid CLI fallback)")
		}
		if err := cfg.Seams.Ctr.PruneContent(ctx); err == nil {
			t.Fatal("expected PruneContent to fail when gRPC socket is absent (no invalid CLI fallback)")
		}
		if err := cfg.Seams.Ctr.RmSnapshotStrict(ctx, "snap-grpc-only", true); err == nil {
			t.Fatal("expected RmSnapshotStrict(requireGRPC=true) to fail when socket absent")
		}
		if f.Joined() != before {
			t.Fatalf("gRPC-only methods unexpectedly invoked CLI fallback: %s", f.Joined())
		}
	})
}
