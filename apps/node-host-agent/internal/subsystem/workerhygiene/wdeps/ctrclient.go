// ctrclient.go — native gRPC client to containerd's Unix socket
// (Images, Content, Leases, Snapshots), scoping every call to the
// configured containerd namespace (default "k8s.io"). Transport and
// Unimplemented failures wrap ErrCtrUnavailable so callers can fall
// back to `k0s ctr` CLI cleanly while keeping method-level errors
// visible. (Moved into wdeps as workerhygiene/wdeps is the sole
// consumer.)
package wdeps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	containersv1 "github.com/containerd/containerd/api/services/containers/v1"
	contentv1 "github.com/containerd/containerd/api/services/content/v1"
	imagesv1 "github.com/containerd/containerd/api/services/images/v1"
	leasesv1 "github.com/containerd/containerd/api/services/leases/v1"
	snapshotsv1 "github.com/containerd/containerd/api/services/snapshots/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// DefaultCtrNamespace is the Kubernetes containerd namespace.
	DefaultCtrNamespace = "k8s.io"
	// DefaultCtrSnapshotter is the k0s default containerd snapshotter.
	DefaultCtrSnapshotter = "overlayfs"
	defaultCtrRPCTimeout  = 15 * time.Second
	// defaultCtrGCSyncTimeout bounds synchronous lease-delete GC passes which
	// can take longer than routine metadata RPCs on a full content store.
	defaultCtrGCSyncTimeout = 60 * time.Second
	// defaultCtrGCLeaseExpire attaches a containerd.io/gc.expire deadline to
	// the temporary GC lease so a crash or RPC timeout can never leak a lease.
	defaultCtrGCLeaseExpire = 5 * time.Minute
	// defaultCtrMaxRecvMsgSize raises gRPC's 4 MiB default so large nodes
	// with hundreds of containers/images don't hit ResourceExhausted.
	defaultCtrMaxRecvMsgSize = 64 << 20
)

// ErrCtrUnavailable marks connection, missing-socket, or unimplemented-RPC
// failures — callers should fall back to `k0s ctr` CLI only when
// errors.Is(err, ErrCtrUnavailable).
var ErrCtrUnavailable = errors.New("ctrclient: containerd gRPC unavailable")

// CtrOption configures a CtrClient beyond the socket path.
type CtrOption func(*CtrClient)

// WithCtrNamespace overrides the containerd-namespace gRPC metadata header.
func WithCtrNamespace(ns string) CtrOption {
	return func(c *CtrClient) {
		if ns != "" {
			c.namespace = ns
		}
	}
}

// WithCtrSnapshotter overrides the snapshotter passed to Snapshots RPCs.
func WithCtrSnapshotter(name string) CtrOption {
	return func(c *CtrClient) {
		if name != "" {
			c.snapshotter = name
		}
	}
}

// CtrClient is a lazy containerd gRPC client bound to a Unix socket.
type CtrClient struct {
	socket      string
	namespace   string
	snapshotter string
	timeout     time.Duration

	mu   sync.Mutex
	conn *grpc.ClientConn
}

// NewCtrClient returns a CtrClient dialing socket lazily on first RPC.
func NewCtrClient(socket string, opts ...CtrOption) *CtrClient {
	c := &CtrClient{
		socket:      socket,
		namespace:   DefaultCtrNamespace,
		snapshotter: DefaultCtrSnapshotter,
		timeout:     defaultCtrRPCTimeout,
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	return c
}

// Close closes the underlying gRPC connection if dialed.
func (c *CtrClient) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *CtrClient) getConn() (*grpc.ClientConn, error) {
	if c == nil || c.socket == "" {
		return nil, fmt.Errorf("%w: empty containerd socket path", ErrCtrUnavailable)
	}
	if _, err := os.Stat(c.socket); err != nil {
		return nil, fmt.Errorf("%w: stat %s: %w", ErrCtrUnavailable, c.socket, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	conn, err := grpc.NewClient("unix://"+c.socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(defaultCtrMaxRecvMsgSize)))
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %w", ErrCtrUnavailable, c.socket, err)
	}
	c.conn = conn
	return conn, nil
}

func (c *CtrClient) dropConn(conn *grpc.ClientConn) {
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *CtrClient) rpcCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return c.rpcCtxWithTimeout(ctx, c.timeout)
}

func (c *CtrClient) rpcCtxWithTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	cancel := func() {}
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	}
	return metadata.AppendToOutgoingContext(ctx, "containerd-namespace", c.namespace), cancel
}

func (c *CtrClient) wrapErr(conn *grpc.ClientConn, op string, err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if ok && (st.Code() == codes.Unavailable || st.Code() == codes.Unimplemented) {
		if st.Code() == codes.Unavailable {
			c.dropConn(conn)
		}
		return fmt.Errorf("%w: %s: %w", ErrCtrUnavailable, op, err)
	}
	return fmt.Errorf("ctrclient %s: %w", op, err)
}

// Images lists all images in the configured containerd namespace.
func (c *CtrClient) Images(ctx context.Context) ([]CtrImage, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	resp, err := imagesv1.NewImagesClient(conn).List(rctx, &imagesv1.ListImagesRequest{})
	if err != nil {
		return nil, c.wrapErr(conn, "images.List", err)
	}
	out := make([]CtrImage, 0, len(resp.GetImages()))
	for _, im := range resp.GetImages() {
		var mt, dig string
		if tgt := im.GetTarget(); tgt != nil {
			mt = tgt.GetMediaType()
			dig = tgt.GetDigest()
		}
		out = append(out, CtrImage{
			Ref:    im.GetName(),
			Type:   mt,
			Digest: dig,
		})
	}
	return out, nil
}

// RmImage deletes one image synchronously in the configured namespace.
func (c *CtrClient) RmImage(ctx context.Context, image string) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	_, err = imagesv1.NewImagesClient(conn).Delete(rctx, &imagesv1.DeleteImageRequest{
		Name: image,
		Sync: true,
	})
	return c.wrapErr(conn, "images.Delete", err)
}

// RmContent deletes one committed content blob by digest.
func (c *CtrClient) RmContent(ctx context.Context, digest string) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	_, err = contentv1.NewContentClient(conn).Delete(rctx, &contentv1.DeleteContentRequest{
		Digest: digest,
	})
	return c.wrapErr(conn, "content.Delete", err)
}

// AbortIngest aborts one active content ingest reference.
func (c *CtrClient) AbortIngest(ctx context.Context, ref string) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	_, err = contentv1.NewContentClient(conn).Abort(rctx, &contentv1.AbortRequest{
		Ref: ref,
	})
	return c.wrapErr(conn, "content.Abort", err)
}

// ListActiveIngests returns the set of active content ingest references
// reported by containerd's Content.ListStatuses RPC.
func (c *CtrClient) ListActiveIngests(ctx context.Context) (map[string]bool, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	resp, err := contentv1.NewContentClient(conn).ListStatuses(rctx, &contentv1.ListStatusesRequest{})
	if err != nil {
		return nil, c.wrapErr(conn, "content.ListStatuses", err)
	}
	active := make(map[string]bool, len(resp.GetStatuses()))
	for _, st := range resp.GetStatuses() {
		if ref := strings.TrimSpace(st.GetRef()); ref != "" {
			active[ref] = true
		}
	}
	return active, nil
}

// PruneContent triggers a synchronous containerd garbage-collection pass
// over gRPC by creating a temporary lease and deleting it with Sync=true.
// (Upstream `ctr` has no `content prune` subcommand; deleting a lease with
// Sync=true is containerd's native synchronous GC trigger.)
func (c *CtrClient) PruneContent(ctx context.Context) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtxWithTimeout(ctx, max(c.timeout, defaultCtrGCSyncTimeout))
	defer cancel()
	lc := leasesv1.NewLeasesClient(conn)
	now := time.Now()
	id := fmt.Sprintf("nha-gc-sync-%d", now.UnixNano())
	expireAt := now.Add(defaultCtrGCLeaseExpire).UTC().Format(time.RFC3339)
	if _, err := lc.Create(rctx, &leasesv1.CreateRequest{
		ID:     id,
		Labels: map[string]string{"containerd.io/gc.expire": expireAt},
	}); err != nil {
		if st, ok := status.FromError(err); !ok || st.Code() != codes.AlreadyExists {
			return c.wrapErr(conn, "leases.Create", err)
		}
	}
	_, err = lc.Delete(rctx, &leasesv1.DeleteRequest{
		ID:   id,
		Sync: true,
	})
	return c.wrapErr(conn, "leases.Delete(sync)", err)
}

// ContentAges streams content store metadata and computes age relative to now.
func (c *CtrClient) ContentAges(ctx context.Context, now time.Time) (map[string]time.Duration, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	stream, err := contentv1.NewContentClient(conn).List(rctx, &contentv1.ListContentRequest{})
	if err != nil {
		return nil, c.wrapErr(conn, "content.List", err)
	}
	ages := make(map[string]time.Duration)
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			return ages, nil
		}
		if rerr != nil {
			return nil, c.wrapErr(conn, "content.List.Recv", rerr)
		}
		for _, info := range msg.GetInfo() {
			dig := info.GetDigest()
			if dig == "" || info.GetCreatedAt() == nil {
				continue
			}
			age := max(now.Sub(info.GetCreatedAt().AsTime()), 0)
			ages[dig] = age
		}
	}
}

// Leases lists all leases in the configured namespace.
func (c *CtrClient) Leases(ctx context.Context) ([]CtrLease, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	resp, err := leasesv1.NewLeasesClient(conn).List(rctx, &leasesv1.ListRequest{})
	if err != nil {
		return nil, c.wrapErr(conn, "leases.List", err)
	}
	out := make([]CtrLease, 0, len(resp.GetLeases()))
	for _, l := range resp.GetLeases() {
		var created time.Time
		if l.GetCreatedAt() != nil {
			created = l.GetCreatedAt().AsTime()
		}
		_, hasGCExp := l.GetLabels()["containerd.io/gc.expire"]
		out = append(out, CtrLease{
			ID:       l.GetID(),
			Created:  created,
			HasGCExp: hasGCExp,
		})
	}
	return out, nil
}

// RmLease deletes one lease by ID.
func (c *CtrClient) RmLease(ctx context.Context, id string) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	_, err = leasesv1.NewLeasesClient(conn).Delete(rctx, &leasesv1.DeleteRequest{
		ID: id,
	})
	return c.wrapErr(conn, "leases.Delete", err)
}

// Snapshots streams snapshot metadata for the configured snapshotter.
func (c *CtrClient) Snapshots(ctx context.Context) ([]CtrSnapshot, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	stream, err := snapshotsv1.NewSnapshotsClient(conn).List(rctx, &snapshotsv1.ListSnapshotsRequest{
		Snapshotter: c.snapshotter,
	})
	if err != nil {
		return nil, c.wrapErr(conn, "snapshots.List", err)
	}
	var out []CtrSnapshot
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			return out, nil
		}
		if rerr != nil {
			return nil, c.wrapErr(conn, "snapshots.List.Recv", rerr)
		}
		for _, info := range msg.GetInfo() {
			var createdAt, updatedAt time.Time
			if info.GetCreatedAt() != nil {
				createdAt = info.GetCreatedAt().AsTime()
			}
			if info.GetUpdatedAt() != nil {
				updatedAt = info.GetUpdatedAt().AsTime()
			}
			out = append(out, CtrSnapshot{
				Key:       info.GetName(),
				Parent:    info.GetParent(),
				Kind:      formatSnapshotKind(info.GetKind()),
				CreatedAt: createdAt,
				UpdatedAt: updatedAt,
			})
		}
	}
}

// Containers lists all container records in the configured namespace so
// snapshot GC can protect SnapshotKey/ID/Sandbox references even for Created
// containers without a running task.
func (c *CtrClient) Containers(ctx context.Context) ([]CtrContainer, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	resp, err := containersv1.NewContainersClient(conn).List(rctx, &containersv1.ListContainersRequest{})
	if err != nil {
		return nil, c.wrapErr(conn, "containers.List", err)
	}
	out := make([]CtrContainer, 0, len(resp.GetContainers()))
	for _, ct := range resp.GetContainers() {
		out = append(out, CtrContainer{
			ID:          ct.GetID(),
			Image:       ct.GetImage(),
			SnapshotKey: ct.GetSnapshotKey(),
			Snapshotter: ct.GetSnapshotter(),
			Sandbox:     ct.GetSandbox(),
		})
	}
	return out, nil
}

// SnapshotMountOptions queries containerd's Snapshots.Mounts RPC for one
// snapshot key and returns its mount options (e.g. upperdir=/.../snapshots/42/fs,
// workdir=/.../snapshots/42/work) so callers can verify backing storage against
// /proc/1/mountinfo.
func (c *CtrClient) SnapshotMountOptions(ctx context.Context, key string) ([]string, error) {
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	resp, err := snapshotsv1.NewSnapshotsClient(conn).Mounts(rctx, &snapshotsv1.MountsRequest{
		Snapshotter: c.snapshotter,
		Key:         key,
	})
	if err != nil {
		return nil, c.wrapErr(conn, "snapshots.Mounts", err)
	}
	var opts []string
	for _, m := range resp.GetMounts() {
		if src := strings.TrimSpace(m.GetSource()); src != "" && strings.HasPrefix(src, "/") {
			opts = append(opts, "source="+src)
		}
		opts = append(opts, m.GetOptions()...)
	}
	return opts, nil
}

// RmSnapshot removes one snapshot key from the configured snapshotter.
func (c *CtrClient) RmSnapshot(ctx context.Context, key string) error {
	conn, err := c.getConn()
	if err != nil {
		return err
	}
	rctx, cancel := c.rpcCtx(ctx)
	defer cancel()
	_, err = snapshotsv1.NewSnapshotsClient(conn).Remove(rctx, &snapshotsv1.RemoveSnapshotRequest{
		Snapshotter: c.snapshotter,
		Key:         key,
	})
	return c.wrapErr(conn, "snapshots.Remove", err)
}

// ProbeSnapshotter probes an external proxy snapshotter Unix socket with a
// bounded gRPC Snapshots.List call. Returns nil when the snapshotter gRPC
// server answers within timeout (including Unimplemented/InvalidArgument,
// which still proves the daemon's event loop is not wedged).
func ProbeSnapshotter(ctx context.Context, socket, snapshotter string, timeout time.Duration) error {
	if socket == "" {
		return fmt.Errorf("%w: empty snapshotter socket path", ErrCtrUnavailable)
	}
	if _, err := os.Stat(socket); err != nil {
		return fmt.Errorf("%w: stat %s: %w", ErrCtrUnavailable, socket, err)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := grpc.NewClient("unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(defaultCtrMaxRecvMsgSize)))
	if err != nil {
		return fmt.Errorf("%w: dial %s: %w", ErrCtrUnavailable, socket, err)
	}
	defer func() { _ = conn.Close() }()
	rctx = metadata.AppendToOutgoingContext(rctx, "containerd-namespace", DefaultCtrNamespace)
	stream, err := snapshotsv1.NewSnapshotsClient(conn).List(rctx, &snapshotsv1.ListSnapshotsRequest{
		Snapshotter: snapshotter,
	})
	if err != nil {
		if st, ok := status.FromError(err); ok && (st.Code() == codes.Unimplemented || st.Code() == codes.InvalidArgument) {
			return nil
		}
		return fmt.Errorf("snapshotter probe %s: %w", socket, err)
	}
	_, rerr := stream.Recv()
	if rerr == nil || errors.Is(rerr, io.EOF) {
		return nil
	}
	if st, ok := status.FromError(rerr); ok && (st.Code() == codes.Unimplemented || st.Code() == codes.InvalidArgument) {
		return nil
	}
	return fmt.Errorf("snapshotter probe %s: %w", socket, rerr)
}

func formatSnapshotKind(k snapshotsv1.Kind) string {
	switch k {
	case snapshotsv1.Kind_ACTIVE:
		return "Active"
	case snapshotsv1.Kind_VIEW:
		return "View"
	case snapshotsv1.Kind_COMMITTED:
		return "Committed"
	default:
		return strings.ToLower(k.String())
	}
}
