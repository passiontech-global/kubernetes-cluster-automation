// Package ctrclient provides a native gRPC client to containerd's Unix
// socket (Images, Content, Leases, Snapshots), scoping every call to the
// configured containerd namespace (default "k8s.io"). Transport and
// Unimplemented failures wrap ErrUnavailable so callers can fall back to
// `k0s ctr` CLI cleanly while keeping method-level errors visible.
package ctrclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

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
	// DefaultNamespace is the Kubernetes containerd namespace.
	DefaultNamespace = "k8s.io"
	// DefaultSnapshotter is the k0s default containerd snapshotter.
	DefaultSnapshotter = "overlayfs"
	defaultRPCTimeout  = 15 * time.Second
)

// ErrUnavailable marks connection, missing-socket, or unimplemented-RPC
// failures — callers should fall back to `k0s ctr` CLI only when
// errors.Is(err, ErrUnavailable).
var ErrUnavailable = errors.New("ctrclient: containerd gRPC unavailable")

// Lease mirrors one row of `ctr -n <ns> leases ls`.
type Lease struct {
	ID       string
	Created  time.Time
	HasGCExp bool
}

// Image mirrors one row of `ctr -n <ns> images ls`.
type Image struct {
	Name      string
	MediaType string
	Digest    string
}

// Snapshot mirrors one row of `ctr -n <ns> snapshots ls`.
type Snapshot struct {
	Key    string
	Parent string
	Kind   string
}

// Option configures a Client beyond the socket path.
type Option func(*Client)

// WithNamespace overrides the containerd-namespace gRPC metadata header.
func WithNamespace(ns string) Option {
	return func(c *Client) {
		if ns != "" {
			c.namespace = ns
		}
	}
}

// WithSnapshotter overrides the snapshotter passed to Snapshots RPCs.
func WithSnapshotter(name string) Option {
	return func(c *Client) {
		if name != "" {
			c.snapshotter = name
		}
	}
}

// Client is a lazy containerd gRPC client bound to a Unix socket.
type Client struct {
	socket      string
	namespace   string
	snapshotter string
	timeout     time.Duration

	mu   sync.Mutex
	conn *grpc.ClientConn
}

// New returns a Client dialing socket lazily on first RPC.
func New(socket string, opts ...Option) *Client {
	c := &Client{
		socket:      socket,
		namespace:   DefaultNamespace,
		snapshotter: DefaultSnapshotter,
		timeout:     defaultRPCTimeout,
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	return c
}

// Close closes the underlying gRPC connection if dialed.
func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *Client) getConn() (*grpc.ClientConn, error) {
	if c == nil || c.socket == "" {
		return nil, fmt.Errorf("%w: empty containerd socket path", ErrUnavailable)
	}
	if _, err := os.Stat(c.socket); err != nil {
		return nil, fmt.Errorf("%w: stat %s: %w", ErrUnavailable, c.socket, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	conn, err := grpc.NewClient("unix://"+c.socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %w", ErrUnavailable, c.socket, err)
	}
	c.conn = conn
	return conn, nil
}

func (c *Client) dropConn(conn *grpc.ClientConn) {
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Client) rpcCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	cancel := func() {}
	if _, has := ctx.Deadline(); !has && c.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
	}
	return metadata.AppendToOutgoingContext(ctx, "containerd-namespace", c.namespace), cancel
}

func (c *Client) wrapErr(conn *grpc.ClientConn, op string, err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if ok && (st.Code() == codes.Unavailable || st.Code() == codes.Unimplemented) {
		if st.Code() == codes.Unavailable {
			c.dropConn(conn)
		}
		return fmt.Errorf("%w: %s: %w", ErrUnavailable, op, err)
	}
	return fmt.Errorf("ctrclient %s: %w", op, err)
}

// Images lists all images in the configured containerd namespace.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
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
	out := make([]Image, 0, len(resp.GetImages()))
	for _, im := range resp.GetImages() {
		var mt, dig string
		if tgt := im.GetTarget(); tgt != nil {
			mt = tgt.GetMediaType()
			dig = tgt.GetDigest()
		}
		out = append(out, Image{
			Name:      im.GetName(),
			MediaType: mt,
			Digest:    dig,
		})
	}
	return out, nil
}

// RmImage deletes one image synchronously in the configured namespace.
func (c *Client) RmImage(ctx context.Context, image string) error {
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
func (c *Client) RmContent(ctx context.Context, digest string) error {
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
func (c *Client) AbortIngest(ctx context.Context, ref string) error {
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

// ContentAges streams content store metadata and computes age relative to now.
func (c *Client) ContentAges(ctx context.Context, now time.Time) (map[string]time.Duration, error) {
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
func (c *Client) Leases(ctx context.Context) ([]Lease, error) {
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
	out := make([]Lease, 0, len(resp.GetLeases()))
	for _, l := range resp.GetLeases() {
		var created time.Time
		if l.GetCreatedAt() != nil {
			created = l.GetCreatedAt().AsTime()
		}
		_, hasGCExp := l.GetLabels()["containerd.io/gc.expire"]
		out = append(out, Lease{
			ID:       l.GetID(),
			Created:  created,
			HasGCExp: hasGCExp,
		})
	}
	return out, nil
}

// RmLease deletes one lease by ID.
func (c *Client) RmLease(ctx context.Context, id string) error {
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
func (c *Client) Snapshots(ctx context.Context) ([]Snapshot, error) {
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
	var out []Snapshot
	for {
		msg, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			return out, nil
		}
		if rerr != nil {
			return nil, c.wrapErr(conn, "snapshots.List.Recv", rerr)
		}
		for _, info := range msg.GetInfo() {
			out = append(out, Snapshot{
				Key:    info.GetName(),
				Parent: info.GetParent(),
				Kind:   formatSnapshotKind(info.GetKind()),
			})
		}
	}
}

// RmSnapshot removes one snapshot key from the configured snapshotter.
func (c *Client) RmSnapshot(ctx context.Context, key string) error {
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
		return fmt.Errorf("%w: empty snapshotter socket path", ErrUnavailable)
	}
	if _, err := os.Stat(socket); err != nil {
		return fmt.Errorf("%w: stat %s: %w", ErrUnavailable, socket, err)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := grpc.NewClient("unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("%w: dial %s: %w", ErrUnavailable, socket, err)
	}
	defer func() { _ = conn.Close() }()
	rctx = metadata.AppendToOutgoingContext(rctx, "containerd-namespace", DefaultNamespace)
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
