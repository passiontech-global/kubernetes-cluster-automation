// ctrclient_test.go — unix-socket gRPC server tests verifying
// containerd-namespace metadata, Images/Content/Leases/Snapshots RPCs,
// and ErrCtrUnavailable classification on missing sockets / Unimplemented.
package wdeps

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeCtrServer struct {
	imagesv1.UnimplementedImagesServer
	contentv1.UnimplementedContentServer
	leasesv1.UnimplementedLeasesServer
	snapshotsv1.UnimplementedSnapshotsServer

	mu           sync.Mutex
	namespaces   []string
	delImage     string
	delContent   string
	abortedRef   string
	createdLease *leasesv1.CreateRequest
	delLease     string
	rmSnap       string
	now          time.Time
}

func (f *fakeCtrServer) recordNS(ctx context.Context) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("containerd-namespace")
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(vals) > 0 {
		f.namespaces = append(f.namespaces, vals[0])
	} else {
		f.namespaces = append(f.namespaces, "")
	}
}

func (f *fakeCtrServer) List(_ context.Context, _ *imagesv1.ListImagesRequest) (*imagesv1.ListImagesResponse, error) {
	return nil, status.Error(codes.Internal, "ambiguous method")
}

type fakeImages struct {
	imagesv1.UnimplementedImagesServer
	s *fakeCtrServer
}

func (fi fakeImages) List(ctx context.Context, _ *imagesv1.ListImagesRequest) (*imagesv1.ListImagesResponse, error) {
	fi.s.recordNS(ctx)
	return &imagesv1.ListImagesResponse{
		Images: []*imagesv1.Image{{
			Name: "docker.io/library/pause:3.9",
			Target: &types.Descriptor{
				MediaType: "application/vnd.oci.image.index.v1+json",
				Digest:    "sha256:1111",
			},
		}},
	}, nil
}

func (fi fakeImages) Delete(ctx context.Context, req *imagesv1.DeleteImageRequest) (*emptypb.Empty, error) {
	fi.s.recordNS(ctx)
	if !req.GetSync() {
		return nil, status.Error(codes.InvalidArgument, "expected sync=true")
	}
	fi.s.mu.Lock()
	fi.s.delImage = req.GetName()
	fi.s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

type fakeContent struct {
	contentv1.UnimplementedContentServer
	s *fakeCtrServer
}

func (fc fakeContent) Delete(ctx context.Context, req *contentv1.DeleteContentRequest) (*emptypb.Empty, error) {
	fc.s.recordNS(ctx)
	fc.s.mu.Lock()
	fc.s.delContent = req.GetDigest()
	fc.s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func (fc fakeContent) Abort(ctx context.Context, req *contentv1.AbortRequest) (*emptypb.Empty, error) {
	fc.s.recordNS(ctx)
	fc.s.mu.Lock()
	fc.s.abortedRef = req.GetRef()
	fc.s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func (fc fakeContent) List(_ *contentv1.ListContentRequest, srv contentv1.Content_ListServer) error {
	fc.s.recordNS(srv.Context())
	return srv.Send(&contentv1.ListContentResponse{
		Info: []*contentv1.Info{{
			Digest:    "sha256:blob1",
			CreatedAt: timestamppb.New(fc.s.now.Add(-48 * time.Hour)),
		}},
	})
}

type fakeLeases struct {
	leasesv1.UnimplementedLeasesServer
	s *fakeCtrServer
}

func (fl fakeLeases) List(ctx context.Context, _ *leasesv1.ListRequest) (*leasesv1.ListResponse, error) {
	fl.s.recordNS(ctx)
	return &leasesv1.ListResponse{
		Leases: []*leasesv1.Lease{
			{
				ID:        "lease-perm",
				CreatedAt: timestamppb.New(fl.s.now.Add(-2 * time.Hour)),
			},
			{
				ID:        "lease-tmp",
				CreatedAt: timestamppb.New(fl.s.now.Add(-time.Minute)),
				Labels:    map[string]string{"containerd.io/gc.expire": "2026-12-01T00:00:00Z"},
			},
		},
	}, nil
}

func (fl fakeLeases) Create(ctx context.Context, req *leasesv1.CreateRequest) (*leasesv1.CreateResponse, error) {
	fl.s.recordNS(ctx)
	fl.s.mu.Lock()
	fl.s.createdLease = req
	fl.s.mu.Unlock()
	return &leasesv1.CreateResponse{Lease: &leasesv1.Lease{ID: req.GetID(), Labels: req.GetLabels()}}, nil
}

func (fl fakeLeases) Delete(ctx context.Context, req *leasesv1.DeleteRequest) (*emptypb.Empty, error) {
	fl.s.recordNS(ctx)
	fl.s.mu.Lock()
	fl.s.delLease = req.GetID()
	fl.s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

type fakeSnapshots struct {
	snapshotsv1.UnimplementedSnapshotsServer
	s *fakeCtrServer
}

func (fs fakeSnapshots) List(req *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	fs.s.recordNS(srv.Context())
	if req.GetSnapshotter() != DefaultCtrSnapshotter {
		return status.Errorf(codes.InvalidArgument, "snapshotter=%q", req.GetSnapshotter())
	}
	return srv.Send(&snapshotsv1.ListSnapshotsResponse{
		Info: []*snapshotsv1.Info{
			{Name: "sha256:base", Kind: snapshotsv1.Kind_COMMITTED},
			{Name: "ctr-1", Parent: "sha256:base", Kind: snapshotsv1.Kind_ACTIVE},
		},
	})
}

func (fs fakeSnapshots) Remove(ctx context.Context, req *snapshotsv1.RemoveSnapshotRequest) (*emptypb.Empty, error) {
	fs.s.recordNS(ctx)
	fs.s.mu.Lock()
	fs.s.rmSnap = req.GetSnapshotter() + ":" + req.GetKey()
	fs.s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func TestCtrClientUnixSocketRPCs(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "containerd.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = lis.Close() }()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	srvState := &fakeCtrServer{now: now}
	gs := grpc.NewServer()
	imagesv1.RegisterImagesServer(gs, fakeImages{s: srvState})
	contentv1.RegisterContentServer(gs, fakeContent{s: srvState})
	leasesv1.RegisterLeasesServer(gs, fakeLeases{s: srvState})
	snapshotsv1.RegisterSnapshotsServer(gs, fakeSnapshots{s: srvState})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	defer func() { _ = c.Close() }()
	ctx := context.Background()

	imgs, err := c.Images(ctx)
	if err != nil || len(imgs) != 1 || imgs[0].Digest != "sha256:1111" {
		t.Fatalf("Images = (%+v, %v)", imgs, err)
	}
	if err := c.RmImage(ctx, "pause:3.9"); err != nil {
		t.Fatalf("RmImage: %v", err)
	}
	if err := c.RmContent(ctx, "sha256:blob1"); err != nil {
		t.Fatalf("RmContent: %v", err)
	}
	if err := c.AbortIngest(ctx, "ingest-ref-1"); err != nil {
		t.Fatalf("AbortIngest: %v", err)
	}
	ages, err := c.ContentAges(ctx, now)
	if err != nil || ages["sha256:blob1"] != 48*time.Hour {
		t.Fatalf("ContentAges = (%+v, %v)", ages, err)
	}
	leases, err := c.Leases(ctx)
	if err != nil || len(leases) != 2 || leases[0].HasGCExp || !leases[1].HasGCExp {
		t.Fatalf("Leases = (%+v, %v)", leases, err)
	}
	if err := c.RmLease(ctx, "lease-perm"); err != nil {
		t.Fatalf("RmLease: %v", err)
	}
	snaps, err := c.Snapshots(ctx)
	if err != nil || len(snaps) != 2 || snaps[0].Kind != "Committed" || snaps[1].Kind != "Active" {
		t.Fatalf("Snapshots = (%+v, %v)", snaps, err)
	}
	if err := c.RmSnapshot(ctx, "ctr-1"); err != nil {
		t.Fatalf("RmSnapshot: %v", err)
	}

	srvState.mu.Lock()
	defer srvState.mu.Unlock()
	if srvState.delImage != "pause:3.9" || srvState.delContent != "sha256:blob1" ||
		srvState.abortedRef != "ingest-ref-1" || srvState.delLease != "lease-perm" ||
		srvState.rmSnap != "overlayfs:ctr-1" {
		t.Fatalf("unexpected server state: %+v", srvState)
	}
	for i, ns := range srvState.namespaces {
		if ns != DefaultCtrNamespace {
			t.Fatalf("rpc[%d] namespace = %q, want %q", i, ns, DefaultCtrNamespace)
		}
	}
}

func TestCtrClientUnavailableAndUnimplemented(t *testing.T) {
	ctx := context.Background()

	// Missing unix socket -> ErrCtrUnavailable.
	missing := NewCtrClient(filepath.Join(t.TempDir(), "missing.sock"))
	if _, err := missing.Leases(ctx); !errors.Is(err, ErrCtrUnavailable) {
		t.Fatalf("missing socket err = %v, want ErrCtrUnavailable", err)
	}

	// Empty gRPC server (no services registered) -> codes.Unimplemented -> ErrCtrUnavailable.
	sock := filepath.Join(t.TempDir(), "unimpl.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = lis.Close() }()
	gs := grpc.NewServer()
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	defer func() { _ = c.Close() }()
	if _, err := c.Images(ctx); !errors.Is(err, ErrCtrUnavailable) {
		t.Fatalf("unimplemented Images err = %v, want ErrCtrUnavailable", err)
	}
}

type hangingImages struct {
	imagesv1.UnimplementedImagesServer
	delay time.Duration
}

func (hi hangingImages) List(ctx context.Context, _ *imagesv1.ListImagesRequest) (*imagesv1.ListImagesResponse, error) {
	select {
	case <-time.After(hi.delay):
		return &imagesv1.ListImagesResponse{}, nil
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	}
}

func TestCtrClientAppliesRPCTimeoutWithLongParentDeadline(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "slow.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = lis.Close() }()

	gs := grpc.NewServer()
	imagesv1.RegisterImagesServer(gs, hangingImages{delay: 5 * time.Second})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	c.timeout = 80 * time.Millisecond
	defer func() { _ = c.Close() }()

	parentCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	start := time.Now()
	_, err = c.Images(parentCtx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected Images RPC to time out under c.timeout")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Images RPC took %v; c.timeout did not bound 15m parent deadline", elapsed)
	}
}

type fakeLargeContainers struct {
	containersv1.UnimplementedContainersServer
	payload string
}

func (f fakeLargeContainers) List(_ context.Context, _ *containersv1.ListContainersRequest) (*containersv1.ListContainersResponse, error) {
	// Return > 4 MiB total response (default gRPC maxCallRecvMsgSize = 4 MiB).
	const count = 6
	items := make([]*containersv1.Container, count)
	for i := range count {
		items[i] = &containersv1.Container{
			ID:     "ctr-large",
			Image:  "ghcr.io/org/app:v1",
			Labels: map[string]string{"pad": f.payload},
		}
	}
	return &containersv1.ListContainersResponse{Containers: items}, nil
}

func TestCtrClientAllowsLargeContainersListAbove4MiB(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "containerd-large.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()

	gs := grpc.NewServer()
	containersv1.RegisterContainersServer(gs, fakeLargeContainers{
		payload: string(make([]byte, 1<<20)), // 6 * 1 MiB > 4 MiB default limit
	})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	defer func() { _ = c.Close() }()
	ctrs, err := c.Containers(t.Context())
	if err != nil {
		t.Fatalf("Containers() failed on >4 MiB payload: %v", err)
	}
	if len(ctrs) != 6 || ctrs[0].Image != "ghcr.io/org/app:v1" {
		t.Fatalf("unexpected containers: len=%d first=%+v", len(ctrs), ctrs[0])
	}
}

type fakeScaleContainers struct {
	containersv1.UnimplementedContainersServer
	pad string
}

func (f fakeScaleContainers) List(_ context.Context, _ *containersv1.ListContainersRequest) (*containersv1.ListContainersResponse, error) {
	const count = 200
	items := make([]*containersv1.Container, count)
	for i := range count {
		items[i] = &containersv1.Container{
			ID:     "ctr-scale",
			Image:  "ghcr.io/org/app:v1",
			Labels: map[string]string{"pad": f.pad},
		}
	}
	return &containersv1.ListContainersResponse{Containers: items}, nil
}

type fakeScaleImages struct {
	imagesv1.UnimplementedImagesServer
	pad string
}

func (f fakeScaleImages) List(_ context.Context, _ *imagesv1.ListImagesRequest) (*imagesv1.ListImagesResponse, error) {
	const count = 3000
	items := make([]*imagesv1.Image, count)
	for i := range count {
		items[i] = &imagesv1.Image{
			Name: "ghcr.io/org/img:v1",
			Target: &types.Descriptor{
				MediaType: "application/vnd.oci.image.index.v1+json",
				Digest:    "sha256:abcd",
			},
			Labels: map[string]string{"pad": f.pad},
		}
	}
	return &imagesv1.ListImagesResponse{Images: items}, nil
}

type fakeScaleSnapshots struct {
	snapshotsv1.UnimplementedSnapshotsServer
}

func (fakeScaleSnapshots) List(_ *snapshotsv1.ListSnapshotsRequest, srv snapshotsv1.Snapshots_ListServer) error {
	const total = 3000
	const batch = 500
	for i := 0; i < total; i += batch {
		infos := make([]*snapshotsv1.Info, batch)
		for j := range batch {
			infos[j] = &snapshotsv1.Info{
				Name: "snap-scale",
				Kind: snapshotsv1.Kind_COMMITTED,
			}
		}
		if err := srv.Send(&snapshotsv1.ListSnapshotsResponse{Info: infos}); err != nil {
			return err
		}
	}
	return nil
}

func TestCtrClientScaleEnvelopeAbove16MiB(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "containerd-scale.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()

	gs := grpc.NewServer()
	containersv1.RegisterContainersServer(gs, fakeScaleContainers{pad: string(make([]byte, 90<<10))}) // 200 * 90 KiB ≈ 18 MiB (>16 MiB)
	imagesv1.RegisterImagesServer(gs, fakeScaleImages{pad: string(make([]byte, 6<<10))})              // 3000 * 6 KiB ≈ 18 MiB (>16 MiB)
	snapshotsv1.RegisterSnapshotsServer(gs, fakeScaleSnapshots{})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	defer func() { _ = c.Close() }()

	ctrs, err := c.Containers(t.Context())
	if err != nil || len(ctrs) != 200 {
		t.Fatalf("Containers() scale = (len=%d, err=%v), want (200, nil)", len(ctrs), err)
	}
	imgs, err := c.Images(t.Context())
	if err != nil || len(imgs) != 3000 {
		t.Fatalf("Images() scale = (len=%d, err=%v), want (3000, nil)", len(imgs), err)
	}
	snaps, err := c.Snapshots(t.Context())
	if err != nil || len(snaps) != 3000 {
		t.Fatalf("Snapshots() scale = (len=%d, err=%v), want (3000, nil)", len(snaps), err)
	}
}

func TestCtrPruneGCExpire(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "gc.sock")
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()

	srvState := &fakeCtrServer{now: time.Now()}
	gs := grpc.NewServer()
	leasesv1.RegisterLeasesServer(gs, fakeLeases{s: srvState})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	c := NewCtrClient(sock)
	defer func() { _ = c.Close() }()

	if err := c.PruneContent(t.Context()); err != nil {
		t.Fatalf("PruneContent: %v", err)
	}
	srvState.mu.Lock()
	req := srvState.createdLease
	delID := srvState.delLease
	srvState.mu.Unlock()
	if req == nil {
		t.Fatal("PruneContent did not call leases.Create")
	}
	if exp := req.GetLabels()["containerd.io/gc.expire"]; exp == "" {
		t.Fatalf("PruneContent lease missing containerd.io/gc.expire label: %+v", req.GetLabels())
	} else if _, perr := time.Parse(time.RFC3339, exp); perr != nil {
		t.Fatalf("invalid containerd.io/gc.expire=%q: %v", exp, perr)
	}
	if delID != req.GetID() {
		t.Fatalf("PruneContent deleted lease %q != created %q", delID, req.GetID())
	}

	// Custom socket ending with /run/k0s/containerd.sock must NOT be stripped by HasSuffix.
	custom := &Ctr{Client: NewCtrClient("/opt/custom/run/k0s/containerd.sock")}
	if got := custom.ctrHostSocket(); got != "/opt/custom/run/k0s/containerd.sock" {
		t.Fatalf("ctrHostSocket() = %q, want /opt/custom/run/k0s/containerd.sock", got)
	}
	// Default host socket (/host/run/k0s/containerd.sock -> /run/k0s/containerd.sock) omits --address.
	def := &Ctr{Client: NewCtrClient("/host/run/k0s/containerd.sock")}
	if got := def.ctrHostSocket(); got != "" {
		t.Fatalf("default ctrHostSocket() = %q, want empty", got)
	}
}
