// seams_ctr — the Ctr containerd exec group of the Seams test-seam surface, split out of
// seams.go (which keeps the Seams aggregate + applyDefaults
// orchestration).
package wdeps

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Ctr holds the ONE containerd content seam — the exec every `k0s
// ctr` mutation (image removal, stale ingest ref GC,
// watermark-gated content prune) shares through the systemd exec
// wrapper. The named methods below build each command's argv, so
// call sites keep their readable names and tests stub exactly one
// func.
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
}

// RmImage removes one image from the k8s.io containerd namespace —
// the corrupted-layer remedy (37), `k0s ctr --namespace k8s.io
// images rm --sync -- <image>` over the Exec seam. Rejects empty or
// leading-'-' image refs to block flag injection.
func (s *Ctr) RmImage(ctx context.Context, image string) error {
	if image == "" || strings.HasPrefix(image, "-") {
		return errors.New("wdeps: invalid image ref for ctr images rm")
	}
	return s.Exec(ctx,
		"k0s", "ctr", "--namespace", "k8s.io", "images", "rm", "--sync", "--", image)
}

// RmIngest removes one stale ingest ref — `k0s ctr -n k8s.io
// content ingest rm -- <ref>` over the Exec seam (A3). Rejects empty,
// leading-'-', or control-newline refs to block flag/arg injection.
func (s *Ctr) RmIngest(ctx context.Context, ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
		return errors.New("wdeps: invalid ingest ref for ctr content ingest rm")
	}
	return s.Exec(ctx,
		"k0s", "ctr", "-n", "k8s.io", "content", "ingest", "rm", "--", ref)
}

// PruneContent runs the store-wide content GC — `k0s ctr -n k8s.io
// content prune` over the Exec seam. It only fires while
// /var/lib/k0s sits above the high watermark, on the
// last-content-gc 6h budget.
func (s *Ctr) PruneContent(ctx context.Context) error {
	return s.Exec(ctx,
		"k0s", "ctr", "-n", "k8s.io", "content", "prune")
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

// Leases lists the containerd leases — `k0s ctr -n k8s.io leases ls`
// over the ExecOut seam, ParseCtrLeases'd. The orphan-lease reaper's
// derived read: stubbing the one exec covers the parser for real.
func (s *Ctr) Leases(ctx context.Context) ([]CtrLease, error) {
	out, err := s.ExecOut(ctx,
		"k0s", "ctr", "-n", "k8s.io", "leases", "ls")
	if err != nil {
		return nil, err
	}
	return ParseCtrLeases(out), nil
}

// RmLease removes one lease — `k0s ctr -n k8s.io leases rm -- <id>`
// over the Exec seam (no output needed).
func (s *Ctr) RmLease(ctx context.Context, id string) error {
	return s.Exec(ctx,
		"k0s", "ctr", "-n", "k8s.io", "leases", "rm", "--", id)
}

// CtrSnapshot is one `k0s ctr -n k8s.io snapshots ls` row.
type CtrSnapshot struct {
	Key    string
	Parent string
	Kind   string
}

// Snapshots lists containerd snapshots — `k0s ctr -n k8s.io snapshots ls`
// over the ExecOut seam, ParseCtrSnapshots'd.
func (s *Ctr) Snapshots(ctx context.Context) ([]CtrSnapshot, error) {
	out, err := s.ExecOut(ctx,
		"k0s", "ctr", "-n", "k8s.io", "snapshots", "ls")
	if err != nil {
		return nil, err
	}
	return ParseCtrSnapshots(out), nil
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

// Images lists images in the k8s.io containerd namespace via `k0s ctr -n k8s.io images ls`.
func (s *Ctr) Images(ctx context.Context) ([]CtrImage, error) {
	out, err := s.ExecOut(ctx,
		"k0s", "ctr", "-n", "k8s.io", "images", "ls")
	if err != nil {
		return nil, err
	}
	return ParseCtrImages(out), nil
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

// ContentAges queries `k0s ctr -n k8s.io content ls` and parses AGE per digest.
func (s *Ctr) ContentAges(ctx context.Context) (map[string]time.Duration, error) {
	out, err := s.ExecOut(ctx,
		"k0s", "ctr", "-n", "k8s.io", "content", "ls")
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
	if s.Exec == nil {
		sd := c.Systemd
		s.Exec = func(ctx context.Context, argv ...string) error {
			if sd == nil {
				return errors.New("no systemd client wired")
			}
			_, err := sd.Exec(ctx, argv[0], argv[1:]...)
			return err
		}
	}
	if s.ExecOut == nil {
		sd := c.Systemd
		s.ExecOut = func(ctx context.Context, argv ...string) (string, error) {
			if sd == nil {
				return "", errors.New("no systemd client wired")
			}
			return sd.Exec(ctx, argv[0], argv[1:]...)
		}
	}
}

// applyDefaults fills the Cilium group's production implementation —
// just the UnixGet socket GET now; the WG/service-map reads are the
// derived methods on the group (they read s.UnixGet at CALL time so
// a test re-stub of the socket GET still reaches them).
