// seams_ctr — the Ctr containerd exec group of the Seams test-seam surface, split out of
// seams.go (which keeps the Seams aggregate + applyDefaults
// orchestration).
package wdeps

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

// Ctr holds the containerd seam: production operations try the native
// containerd gRPC socket (Client, scoped to k8s.io) first and fall back
// to the Exec / ExecOut `k0s ctr` CLI seams only when gRPC is
// unavailable (missing socket, dial failure, Unimplemented). Tests
// overriding Exec / ExecOut stay on their stubs automatically.
type Ctr struct {
	// Exec runs one argv through the systemd exec wrapper — a
	// full-argv passthrough (argv[0] is the binary name, the
	// Systemd.Exec name+args shape). nil → Systemd.Exec default; a
	// nil Systemd client errors the same "no systemd client wired".
	// Seam.
	Exec func(ctx context.Context, argv ...string) error
	// ExecOut is Exec for the `k0s ctr` READS that need stdout back
	// (lease listing) — the same transport, output returned. nil →
	// Systemd.Exec default. Seam.
	ExecOut func(ctx context.Context, argv ...string) (string, error)
	// Client is the native containerd gRPC client wired from Cfg.CtrSocket
	// when ApplyDefaults runs (nil-safe).
	Client *CtrClient
	// Optional test seams for gRPC-only content/GC operations that have no
	// valid upstream `ctr` CLI equivalent (Content.Abort, Content.ListStatuses,
	// synchronous lease-delete GC). Nil in production -> uses Client gRPC.
	RmIngestFn          func(ctx context.Context, ref string) error
	ListActiveIngestsFn func(ctx context.Context) (map[string]bool, error)
	PruneContentFn      func(ctx context.Context) error

	clock             func() time.Time
	defaultExecPC     uintptr
	defaultOutPC      uintptr
	clientFromDefault bool
	fallbackWarnOnce  *sync.Once
}

func (s *Ctr) grpcClient() *CtrClient {
	if s.Client == nil {
		return nil
	}
	if !s.clientFromDefault {
		return s.Client
	}
	if s.Exec == nil || s.ExecOut == nil {
		return nil
	}
	if reflect.ValueOf(s.Exec).Pointer() != s.defaultExecPC ||
		reflect.ValueOf(s.ExecOut).Pointer() != s.defaultOutPC {
		return nil
	}
	return s.Client
}

// Available reports whether containerd is queryable without hitting a
// missing socket dial warning (either via an existing gRPC socket or an
// explicitly stubbed ExecOut test seam).
func (s *Ctr) Available() bool {
	if c := s.grpcClient(); c != nil {
		if c.socket == "" {
			return false
		}
		_, err := os.Stat(c.socket)
		return err == nil
	}
	return s.ExecOut != nil
}

func (s *Ctr) shouldFallback(err error) bool {
	if !errors.Is(err, ErrCtrUnavailable) {
		return false
	}
	if s.fallbackWarnOnce != nil {
		s.fallbackWarnOnce.Do(func() {
			logx.For("wdeps").Warn("ctr: containerd gRPC unavailable — falling back to k0s ctr CLI",
				"error", err)
		})
	}
	return true
}

// RmImage removes one image from the k8s.io containerd namespace —
// gRPC Images.Delete first with `k0s ctr [--address <sock>] -n k8s.io images rm --sync -- <image>` fallback.
// Rejects empty or leading-'-' image refs to block flag injection.
func (s *Ctr) RmImage(ctx context.Context, image string) error {
	if image == "" || strings.HasPrefix(image, "-") {
		return errors.New("wdeps: invalid image ref for ctr images rm")
	}
	if c := s.grpcClient(); c != nil {
		err := c.RmImage(ctx, image)
		if err == nil || !s.shouldFallback(err) {
			return err
		}
	}
	return s.Exec(ctx, s.ctrCLIArgvFlag("--namespace", "images", "rm", "--sync", "--", image)...)
}

// RmIngest aborts one stale ingest ref over containerd's Content.Abort gRPC
// RPC (upstream `ctr` has no `content ingest rm` subcommand).
// Rejects empty, leading-'-', or control-newline refs to block injection.
func (s *Ctr) RmIngest(ctx context.Context, ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
		return errors.New("wdeps: invalid ingest ref for ctr content abort")
	}
	if s.RmIngestFn != nil {
		return s.RmIngestFn(ctx, ref)
	}
	if c := s.grpcClient(); c != nil {
		return c.AbortIngest(ctx, ref)
	}
	return fmt.Errorf("%w: content.Abort requires containerd gRPC socket", ErrCtrUnavailable)
}

// ListActiveIngests returns active ingest references from containerd's
// Content.ListStatuses gRPC RPC so callers can verify an ingest is truly
// absent before touching any on-disk ingest directory.
func (s *Ctr) ListActiveIngests(ctx context.Context) (map[string]bool, error) {
	if s.ListActiveIngestsFn != nil {
		return s.ListActiveIngestsFn(ctx)
	}
	if c := s.grpcClient(); c != nil {
		return c.ListActiveIngests(ctx)
	}
	return nil, fmt.Errorf("%w: content.ListStatuses requires containerd gRPC socket", ErrCtrUnavailable)
}

// PruneContent triggers a synchronous containerd content GC pass over gRPC
// (temporary lease create + synchronous delete; upstream `ctr` has no
// `content prune` subcommand). It only fires while /var/lib/k0s sits above
// the high watermark, on the last-content-gc 6h budget.
func (s *Ctr) PruneContent(ctx context.Context) error {
	if s.PruneContentFn != nil {
		return s.PruneContentFn(ctx)
	}
	if c := s.grpcClient(); c != nil {
		return c.PruneContent(ctx)
	}
	return fmt.Errorf("%w: content GC prune requires containerd gRPC socket", ErrCtrUnavailable)
}

// TasksExec runs a command inside containerID in the k8s.io containerd
// namespace using `k0s ctr [--address <sock>] -n k8s.io tasks exec --exec-id <execID> <containerID> <cmdArgs...>`.
// Uses the Exec seam so unit tests inspect argv cleanly without real containerd.
func (s *Ctr) TasksExec(ctx context.Context, execID, containerID string, cmdArgs ...string) error {
	if execID == "" || strings.HasPrefix(execID, "-") || hasControlChars(execID) {
		return errors.New("wdeps: invalid exec-id for ctr tasks exec")
	}
	if containerID == "" || strings.HasPrefix(containerID, "-") || hasControlChars(containerID) {
		return errors.New("wdeps: invalid container ID for ctr tasks exec")
	}
	if len(cmdArgs) == 0 {
		return errors.New("wdeps: empty command args for ctr tasks exec")
	}
	for _, a := range cmdArgs {
		if a == "" || hasControlChars(a) {
			return errors.New("wdeps: invalid command arg for ctr tasks exec")
		}
	}
	args := make([]string, 0, 4+len(cmdArgs))
	args = append(args, "tasks", "exec", "--exec-id", execID, containerID)
	args = append(args, cmdArgs...)
	return s.Exec(ctx, s.ctrCLIArgv(args...)...)
}

// CtrLease is one `k0s ctr -n k8s.io leases ls` row — the lease id,
// its created-at stamp and whether it carries a gc.expire label
// (containerd's own "may GC after T" annotation — a lease WITHOUT
// the label is orphaned forever unless a caller deletes it).
type CtrLease struct {
	ID       string
	Created  time.Time
	HasGCExp bool
}

// Leases lists the containerd leases — gRPC Leases.List first with
// `k0s ctr -n k8s.io leases ls` + ParseCtrLeases fallback.
func (s *Ctr) Leases(ctx context.Context) ([]CtrLease, error) {
	if c := s.grpcClient(); c != nil {
		out, err := c.Leases(ctx)
		if err == nil {
			return out, nil
		}
		if !s.shouldFallback(err) {
			return nil, err
		}
	}
	out, err := s.ExecOut(ctx, s.ctrCLIArgv("leases", "ls")...)
	if err != nil {
		return nil, err
	}
	return ParseCtrLeases(out), nil
}

// RmLease removes one lease — gRPC Leases.Delete first with
// `k0s ctr [--address <sock>] -n k8s.io leases rm -- <id>` fallback.
// Rejects empty, leading-'-', or control-char ids to block flag/arg injection.
func (s *Ctr) RmLease(ctx context.Context, id string) error {
	if id == "" || strings.HasPrefix(id, "-") || hasControlChars(id) {
		return errors.New("wdeps: invalid lease id for ctr leases rm")
	}
	if c := s.grpcClient(); c != nil {
		err := c.RmLease(ctx, id)
		if err == nil || !s.shouldFallback(err) {
			return err
		}
	}
	return s.Exec(ctx, s.ctrCLIArgv("leases", "rm", "--", id)...)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// CtrContainer is one container record from containerd's Containers.List
// (or `k0s ctr -n k8s.io containers ls` fallback).
type CtrContainer struct {
	ID          string
	Image       string
	SnapshotKey string
	Snapshotter string
	Sandbox     string
}

// CtrSnapshot is one `k0s ctr -n k8s.io snapshots ls` (or gRPC Snapshots.List) row.
// CreatedAt and UpdatedAt are populated via gRPC and zero on the CLI fallback.
type CtrSnapshot struct {
	Key       string
	Parent    string
	Kind      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

const defaultK0sHostCtrSocket = "/run/k0s/containerd.sock"

func (s *Ctr) ctrHostSocket() string {
	if s.Client == nil || s.Client.socket == "" {
		return ""
	}
	sock := strings.TrimSpace(fsx.HostSidePath(s.Client.socket))
	if sock == "" || sock == defaultK0sHostCtrSocket ||
		strings.HasPrefix(sock, "-") || hasControlChars(sock) {
		return ""
	}
	return sock
}

// CtrCLIArgv builds `k0s ctr [--address <sock>] -n k8s.io <args...>` for CLI
// subcommands operating inside the Kubernetes containerd namespace.
func (s *Ctr) CtrCLIArgv(args ...string) []string {
	return s.ctrCLIArgvFlag("-n", args...)
}

// CtrCLIArgvGlobal builds `k0s ctr [--address <sock>] <args...>` for global
// containerd CLI subcommands (such as `deprecations list`) that do not take
// a namespace flag.
func (s *Ctr) CtrCLIArgvGlobal(args ...string) []string {
	argv := make([]string, 0, len(args)+4)
	argv = append(argv, "k0s", "ctr")
	if sock := s.ctrHostSocket(); sock != "" {
		argv = append(argv, "--address", sock)
	}
	argv = append(argv, args...)
	return argv
}

func (s *Ctr) ctrCLIArgv(args ...string) []string {
	return s.CtrCLIArgv(args...)
}

func (s *Ctr) ctrCLIArgvFlag(nsFlag string, args ...string) []string {
	argv := make([]string, 0, len(args)+6)
	argv = append(argv, "k0s", "ctr")
	if sock := s.ctrHostSocket(); sock != "" {
		argv = append(argv, "--address", sock)
	}
	argv = append(argv, nsFlag, DefaultCtrNamespace)
	argv = append(argv, args...)
	return argv
}

// SnapshotsWithTransport lists containerd snapshots and reports whether the
// result came from gRPC (viaGRPC=true) or the `k0s ctr` CLI fallback so
// destructive callers can pin subsequent container/mount/remove calls to the
// exact same endpoint without cross-transport drift.
func (s *Ctr) SnapshotsWithTransport(ctx context.Context) (snaps []CtrSnapshot, viaGRPC bool, err error) {
	if c := s.grpcClient(); c != nil {
		out, gerr := c.Snapshots(ctx)
		if gerr == nil {
			return out, true, nil
		}
		if !s.shouldFallback(gerr) {
			return nil, true, gerr
		}
	}
	out, cerr := s.ExecOut(ctx, s.ctrCLIArgv("snapshots", "ls")...)
	if cerr != nil {
		return nil, false, cerr
	}
	return ParseCtrSnapshots(out), false, nil
}

// Snapshots lists containerd snapshots — gRPC Snapshots.List first with
// `k0s ctr -n k8s.io snapshots ls` + ParseCtrSnapshots fallback.
func (s *Ctr) Snapshots(ctx context.Context) ([]CtrSnapshot, error) {
	snaps, _, err := s.SnapshotsWithTransport(ctx)
	return snaps, err
}

// ContainersStrict lists containerd container records pinned to the caller's
// transport: when requireGRPC is true it queries gRPC only (never falling back
// to CLI on transport loss); when false it queries `k0s ctr containers ls`
// pinned with --address when configured.
func (s *Ctr) ContainersStrict(ctx context.Context, requireGRPC bool) ([]CtrContainer, error) {
	if requireGRPC {
		c := s.grpcClient()
		if c == nil {
			return nil, ErrCtrUnavailable
		}
		return c.Containers(ctx)
	}
	out, err := s.ExecOut(ctx, s.ctrCLIArgv("containers", "ls")...)
	if err != nil {
		return nil, err
	}
	return ParseCtrContainers(out), nil
}

// ParseCtrContainers parses `ctr containers ls` table output (`CONTAINER IMAGE RUNTIME`).
func ParseCtrContainers(out string) []CtrContainer {
	var outList []CtrContainer
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 1 || f[0] == "CONTAINER" {
			continue
		}
		var image string
		if len(f) >= 2 && f[1] != "-" {
			image = f[1]
		}
		outList = append(outList, CtrContainer{ID: f[0], Image: image})
	}
	return outList
}

// SnapshotBackingPathsStrict resolves the overlayfs backing paths (upperdir /
// workdir / source) for one snapshot key pinned to the caller's transport.
func (s *Ctr) SnapshotBackingPathsStrict(ctx context.Context, key string, requireGRPC bool) ([]string, error) {
	if err := validateSnapshotKey(key); err != nil {
		return nil, err
	}
	if requireGRPC {
		c := s.grpcClient()
		if c == nil {
			return nil, ErrCtrUnavailable
		}
		opts, err := c.SnapshotMountOptions(ctx, key)
		if err != nil {
			return nil, err
		}
		return ExtractSnapshotBackingPaths(opts), nil
	}
	out, err := s.ExecOut(ctx, s.ctrCLIArgv("snapshots", "mounts", "/dev/null", key)...)
	if err != nil {
		return nil, err
	}
	return ExtractSnapshotBackingPathsFromCLI(out), nil
}

// ExtractSnapshotBackingPaths pulls backing upperdir/workdir/source paths from
// containerd Mount options (excluding lowerdir, which names shared committed
// image layers rather than the active snapshot's own writable backing dir).
func ExtractSnapshotBackingPaths(opts []string) []string {
	var paths []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || !strings.HasPrefix(p, "/") || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}
	for _, opt := range opts {
		for part := range strings.SplitSeq(opt, ",") {
			part = strings.TrimSpace(part)
			switch {
			case strings.HasPrefix(part, "upperdir="):
				add(strings.TrimPrefix(part, "upperdir="))
			case strings.HasPrefix(part, "workdir="):
				add(strings.TrimPrefix(part, "workdir="))
			case strings.HasPrefix(part, "source="):
				add(strings.TrimPrefix(part, "source="))
			}
		}
	}
	return paths
}

// ExtractSnapshotBackingPathsFromCLI parses `ctr snapshots mounts` stdout
// (e.g. `mount -t overlay overlay -o workdir=...,upperdir=...,lowerdir=... /dev/null`
// or `mount -t bind /var/lib/k0s/.../snapshots/<N>/fs /dev/null -o rw,rbind`)
// and returns the writable backing paths (upperdir/workdir/source).
func ExtractSnapshotBackingPathsFromCLI(out string) []string {
	var opts []string
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		for _, tok := range fields {
			tok = strings.Trim(tok, `"'`)
			if strings.Contains(tok, "upperdir=") || strings.Contains(tok, "workdir=") {
				opts = append(opts, tok)
			}
		}
		if fields[0] == "mount" {
			isBind := false
			var positional []string
			for i := 1; i < len(fields); i++ {
				tok := strings.Trim(fields[i], `"'`)
				switch tok {
				case "-t":
					if i+1 < len(fields) {
						i++
						if strings.Trim(fields[i], `"'`) == "bind" {
							isBind = true
						}
					}
				case "-o":
					if i+1 < len(fields) {
						i++
					}
				default:
					if strings.HasPrefix(tok, "-") {
						continue
					}
					positional = append(positional, tok)
				}
			}
			if isBind && len(positional) >= 2 {
				src := positional[0]
				if strings.HasPrefix(src, "/") && src != "/dev/null" {
					opts = append(opts, "source="+src)
				}
			}
		}
	}
	return ExtractSnapshotBackingPaths(opts)
}

func validateSnapshotKey(key string) error {
	if key == "" || strings.HasPrefix(key, "-") || hasControlChars(key) || strings.ContainsAny(key, " \t") {
		return errors.New("wdeps: invalid snapshot key for ctr snapshots")
	}
	return nil
}

// RmSnapshotStrict removes one snapshot key pinned strictly to the caller's
// transport: when requireGRPC is true it NEVER falls back to the `k0s ctr` CLI
// on transport loss, preventing split-endpoint removal.
func (s *Ctr) RmSnapshotStrict(ctx context.Context, key string, requireGRPC bool) error {
	if err := validateSnapshotKey(key); err != nil {
		return err
	}
	if requireGRPC {
		c := s.grpcClient()
		if c == nil {
			return ErrCtrUnavailable
		}
		return c.RmSnapshot(ctx, key)
	}
	return s.Exec(ctx, s.ctrCLIArgv("snapshots", "rm", "--", key)...)
}

// RmSnapshot removes one snapshot key from the k8s.io containerd namespace —
// gRPC Snapshots.Remove first with `k0s ctr [--address <sock>] -n k8s.io
// snapshots rm -- <key>` fallback. Rejects empty, leading-'-', whitespace, or
// control-char keys to block flag/arg injection.
func (s *Ctr) RmSnapshot(ctx context.Context, key string) error {
	if err := validateSnapshotKey(key); err != nil {
		return err
	}
	if c := s.grpcClient(); c != nil {
		err := c.RmSnapshot(ctx, key)
		if err == nil || !s.shouldFallback(err) {
			return err
		}
	}
	return s.Exec(ctx, s.ctrCLIArgv("snapshots", "rm", "--", key)...)
}

// ParseCtrSnapshots parses `ctr snapshots ls` table output: a header
// row (`KEY PARENT KIND`) followed by snapshot rows. Rows with only
// 2 fields (`KEY KIND`, empty parent) and rows with `PARENT == "-"`
// yield Parent == "".
func ParseCtrSnapshots(out string) []CtrSnapshot {
	var snaps []CtrSnapshot
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || (f[0] == "KEY" && f[len(f)-1] == "KIND") {
			continue
		}
		var s CtrSnapshot
		s.Key = f[0]
		if len(f) == 2 {
			s.Kind = f[1]
		} else {
			if f[1] != "-" {
				s.Parent = f[1]
			}
			s.Kind = f[2]
		}
		snaps = append(snaps, s)
	}
	return snaps
}

// ParseCtrLeases parses `ctr leases ls` table output: a header row,
// then one lease per line — "ID CREATED-AT-STAMP LABELS" where the
// stamp is Go's time.String form ("2006-01-02 15:04:05.999999999
// +0000 UTC") and LABELS is the trailing key=value blob (possibly
// empty). Unparseable rows are skipped — a garbled line is never
// lease evidence.
func ParseCtrLeases(out string) []CtrLease {
	var leases []CtrLease
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "ID") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		var l CtrLease
		l.ID = f[0]
		l.HasGCExp = strings.Contains(line, "containerd.io/gc.expire")
		// The created-at stamp is the first "YYYY-MM-DD" field plus
		// the time field that follows it; preserve numeric +/-HHMM
		// timezone offsets when present instead of coercing local wall
		// times to UTC.
		for i := 1; i+1 < len(f); i++ {
			if len(f[i]) != 10 || f[i][4] != '-' || f[i][7] != '-' {
				continue
			}
			timeStr := f[i+1]
			if i+2 < len(f) && len(f[i+2]) >= 5 && (f[i+2][0] == '+' || f[i+2][0] == '-') {
				if t, err := time.Parse("2006-01-02 15:04:05 -0700", f[i]+" "+timeStr+" "+f[i+2]); err == nil {
					l.Created = t
					break
				}
			}
			ts := f[i] + " " + timeStr
			if j := strings.IndexAny(ts, "+"); j > 0 {
				ts = strings.TrimSpace(ts[:j])
			}
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", ts, time.UTC); err == nil {
				l.Created = t
			}
			break
		}
		leases = append(leases, l)
	}
	return leases
}

// CtrImage is one `k0s ctr -n k8s.io images ls` row.
type CtrImage struct {
	Ref    string
	Type   string
	Digest string
}

// ImagesWithTransport lists images in the k8s.io containerd namespace and
// reports whether the result came from gRPC (viaGRPC=true) or the `k0s ctr`
// CLI fallback so callers can pin subsequent reads (e.g. ContainersStrict)
// to the same transport without cross-transport drift.
func (s *Ctr) ImagesWithTransport(ctx context.Context) (imgs []CtrImage, viaGRPC bool, err error) {
	if c := s.grpcClient(); c != nil {
		out, gerr := c.Images(ctx)
		if gerr == nil {
			return out, true, nil
		}
		if !s.shouldFallback(gerr) {
			return nil, true, gerr
		}
	}
	out, cerr := s.ExecOut(ctx, s.ctrCLIArgv("images", "ls")...)
	if cerr != nil {
		return nil, false, cerr
	}
	return ParseCtrImages(out), false, nil
}

// Images lists images in the k8s.io containerd namespace — gRPC Images.List
// first with `k0s ctr -n k8s.io images ls` + ParseCtrImages fallback.
func (s *Ctr) Images(ctx context.Context) ([]CtrImage, error) {
	imgs, _, err := s.ImagesWithTransport(ctx)
	return imgs, err
}

// ParseCtrImages parses `ctr images ls` table output (`REF TYPE DIGEST SIZE PLATFORMS LABELS`).
func ParseCtrImages(out string) []CtrImage {
	var imgs []CtrImage
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || (f[0] == "REF" && f[1] == "TYPE") {
			continue
		}
		imgs = append(imgs, CtrImage{
			Ref:    f[0],
			Type:   f[1],
			Digest: f[2],
		})
	}
	return imgs
}

// ContentAges queries content age per digest — gRPC Content.List first with
// `k0s ctr -n k8s.io content ls` + ParseCtrContentAges fallback.
func (s *Ctr) ContentAges(ctx context.Context) (map[string]time.Duration, error) {
	if c := s.grpcClient(); c != nil {
		now := time.Now()
		if s.clock != nil {
			now = s.clock()
		}
		ages, err := c.ContentAges(ctx, now)
		if err == nil || !s.shouldFallback(err) {
			return ages, err
		}
	}
	out, err := s.ExecOut(ctx, s.ctrCLIArgv("content", "ls")...)
	if err != nil {
		return nil, err
	}
	return ParseCtrContentAges(out), nil
}

// ParseCtrContentAges parses `ctr content ls` table output (`DIGEST SIZE AGE LABELS`)
// into a map from digest (`sha256:...`) to parsed age. Unparseable rows are omitted.
func ParseCtrContentAges(out string) map[string]time.Duration {
	ages := make(map[string]time.Duration)
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[0] == "DIGEST" || !strings.Contains(f[0], ":") {
			continue
		}
		// f[0] = DIGEST, f[1] = SIZE, f[2..len-1] = AGE + LABELS (optional).
		// Drop trailing LABELS field when >= 4 tokens and last token looks like k=v or "-".
		ageFields := f[2:]
		if len(ageFields) > 1 {
			last := ageFields[len(ageFields)-1]
			if last == "-" || strings.Contains(last, "=") {
				ageFields = ageFields[:len(ageFields)-1]
			}
		}
		if d, ok := parseHumanAge(strings.Join(ageFields, " ")); ok {
			ages[f[0]] = d
		}
	}
	return ages
}

func parseHumanAge(s string) (time.Duration, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, true
	}
	switch s {
	case "less than a second", "now":
		return 0, true
	case "about a minute", "a minute":
		return time.Minute, true
	case "about an hour", "an hour":
		return time.Hour, true
	case "a day":
		return 24 * time.Hour, true
	}
	f := strings.Fields(s)
	if len(f) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n < 0 {
		return 0, false
	}
	u := f[1]
	switch {
	case strings.HasPrefix(u, "second"):
		return time.Duration(n) * time.Second, true
	case strings.HasPrefix(u, "minute"):
		return time.Duration(n) * time.Minute, true
	case strings.HasPrefix(u, "hour"):
		return time.Duration(n) * time.Hour, true
	case strings.HasPrefix(u, "day"):
		return time.Duration(n) * 24 * time.Hour, true
	case strings.HasPrefix(u, "week"):
		return time.Duration(n) * 7 * 24 * time.Hour, true
	case strings.HasPrefix(u, "month"):
		return time.Duration(n) * 30 * 24 * time.Hour, true
	case strings.HasPrefix(u, "year"):
		return time.Duration(n) * 365 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func (s *Ctr) applyDefaults(c *Config) {
	if s.fallbackWarnOnce == nil {
		s.fallbackWarnOnce = &sync.Once{}
	}
	if c.Clock != nil {
		s.clock = c.Clock.Now
	}
	if s.Exec == nil {
		hx := c.HostExec
		s.Exec = func(ctx context.Context, argv ...string) error {
			if hx == nil {
				return errors.New("no hostexec runner wired")
			}
			_, err := hx.Exec(ctx, hostexec.NSAll, argv[0], argv[1:]...)
			return err
		}
		s.defaultExecPC = reflect.ValueOf(s.Exec).Pointer()
	}
	if s.ExecOut == nil {
		hx := c.HostExec
		s.ExecOut = func(ctx context.Context, argv ...string) (string, error) {
			if hx == nil {
				return "", errors.New("no hostexec runner wired")
			}
			return hx.Exec(ctx, hostexec.NSAll, argv[0], argv[1:]...)
		}
		s.defaultOutPC = reflect.ValueOf(s.ExecOut).Pointer()
	}
	if s.Client == nil && c.CtrSocket != "" {
		s.Client = NewCtrClient(c.CtrSocket)
		s.clientFromDefault = true
	}
}

// applyDefaults fills the Cilium group's production implementation —
// just the UnixGet socket GET now; the WG/service-map reads are the
// derived methods on the group (they read s.UnixGet at CALL time so
// a test re-stub of the socket GET still reaches them).
