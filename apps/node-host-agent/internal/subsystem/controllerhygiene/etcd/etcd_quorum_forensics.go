package etcd

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const (
	etcdQuorumForensicSnapInterval = time.Hour
	etcdQuorumForensicKeep         = 2
	etcdPeerDialTimeout            = 800 * time.Millisecond
)

func quorumForensicSnapshots(dir string) []string {
	m, err := filepath.Glob(filepath.Join(dir, "quorum-forensic-*.db"))
	if err != nil {
		return nil
	}
	ts := func(p string) int64 {
		base := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "quorum-forensic-"), ".db")
		v, _ := strconv.ParseInt(base, 10, 64)
		return v
	}
	slices.SortFunc(m, func(a, b string) int { return cmp.Compare(ts(b), ts(a)) })
	return m
}

func pruneQuorumForensic(dir string) {
	if tmps, err := filepath.Glob(filepath.Join(dir, "quorum-forensic-*.db.tmp")); err == nil {
		for _, f := range tmps {
			_ = os.Remove(f)
		}
	}
	snaps := quorumForensicSnapshots(dir)
	for i := etcdQuorumForensicKeep; i < len(snaps); i++ {
		_ = os.Remove(snaps[i])
	}
}

// captureAndEscalateQuorumForensics captures a bounded read-only local
// forensic snapshot (rate-limited once per hour) and collects the cluster peer
// :2380 TCP/RTT + per-member RaftIndex/Revision matrix before escalating.
// Caller must NOT hold c.qt.mu.
func (c *GuardCheck) captureAndEscalateQuorumForensics(
	ctx context.Context, enterReason string, st etcdStatusInfo, localReadable bool,
) {
	snapNote := "skipped (local endpoint unreadable)"
	if localReadable {
		snapNote = c.saveQuorumForensicSnapshot(ctx, st.dbSize)
	}

	var highestSummary string
	var bundle *httpx.ForensicBundle
	if c.d.Cfg.Escalate != nil && c.d.Cfg.Escalate.Enabled() {
		now := c.d.Cfg.Clock.Now()
		bundle = escalate.CaptureForensics(ctx, "EtcdQuorumDegraded", c.d.Cfg.NodeName, c.d.Cfg.NodeName, now,
			func(fctx context.Context, fb *httpx.ForensicBundle) {
				fb.AddSnippet("trigger", escalate.RedactMultiline(enterReason))
				fb.AddSnippet("snapshot", escalate.RedactMultiline(snapNote))
				matrix, best := c.collectEtcdPeerMatrix(fctx, st)
				highestSummary = best
				if matrix != "" {
					fb.AddSnippet("peer-matrix", escalate.RedactMultiline(matrix))
				}
				if highestSummary != "" {
					fb.AddSnippet("highest-survivor", escalate.RedactMultiline(highestSummary))
				}
			})
	} else {
		_, highestSummary = c.collectEtcdPeerMatrixBestEffort(ctx, st)
	}

	summary := enterReason
	if highestSummary != "" {
		summary = fmt.Sprintf("%s; %s", summary, highestSummary)
	}
	if c.d.Cfg.Escalate != nil && c.d.Cfg.Escalate.Enabled() {
		c.d.EscalateLatchWithForensics(
			"EtcdQuorumDegraded",
			logx.TruncateUTF8(summary, 512),
			"Inspect highest_survivor revision/RaftIndex and forensic snapshot before human quorum recovery; NEVER run --force-new-cluster automatically.",
			bundle,
		)
	}
}

func (c *GuardCheck) collectEtcdPeerMatrixBestEffort(ctx context.Context, st etcdStatusInfo) (string, string) {
	fctx, cancel := context.WithTimeout(ctx, escalate.DefaultCaptureTimeout)
	defer cancel()
	return c.collectEtcdPeerMatrix(fctx, st)
}

// saveQuorumForensicSnapshot takes ONE rate-limited read-only local
// `etcdctl snapshot save` (verified with `snapshot status -w json`).
func (c *GuardCheck) saveQuorumForensicSnapshot(ctx context.Context, dbSize int64) string {
	d := c.d
	if d.Cfg.EtcdBackupDir == "" || d.Cfg.EtcdctlFn == nil {
		return "skipped (backup dir or etcdctl unconfigured)"
	}
	if !d.State.RateOK(cdeps.FileRateEtcdQuorumForensicSnap, etcdQuorumForensicSnapInterval) {
		prev := quorumForensicSnapshots(d.Cfg.EtcdBackupDir)
		if len(prev) > 0 {
			return fmt.Sprintf("rate-limited (latest=%s)", prev[0])
		}
		return "rate-limited"
	}
	if err := os.MkdirAll(d.Cfg.EtcdBackupDir, 0o700); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf("etcd-quorum: forensic snapshot dir %s: %v", d.Cfg.EtcdBackupDir, err))
		return fmt.Sprintf("error: mkdir %v", err)
	}
	if err := os.Chmod(d.Cfg.EtcdBackupDir, 0o700); err != nil {
		return fmt.Sprintf("error: chmod %v", err)
	}
	// Sweep orphaned quorum-forensic-*.db.tmp partials from previously crashed
	// saves BEFORE statfs so leftover partials cannot deadlock headroom checks.
	if tmps, gerr := filepath.Glob(filepath.Join(d.Cfg.EtcdBackupDir, "quorum-forensic-*.db.tmp")); gerr == nil {
		for _, f := range tmps {
			_ = os.Remove(f)
		}
	}
	freeB, totalB, ferr := d.Cfg.StatFSFn(d.Cfg.EtcdBackupDir)
	if ferr != nil {
		return fmt.Sprintf("error: statfs %v", ferr)
	}
	need := int64(float64(totalB) * etcdPremaintMinFreeRatio)
	if dbSize > 0 {
		if dbSize > math.MaxInt64/2 {
			need = math.MaxInt64
		} else {
			need = max(dbSize*2, etcdPremaintMinFreeBytes)
		}
	}
	if freeB < need {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcd-quorum: backup fs low on space (free=%d need=%d) — forensic snapshot skipped",
			freeB, need))
		return fmt.Sprintf("skipped (low disk space free=%d need=%d)", freeB, need)
	}

	name := filepath.Join(d.Cfg.EtcdBackupDir, fmt.Sprintf("quorum-forensic-%d.db", d.Cfg.Clock.Now().Unix()))
	tmpName := name + ".tmp"
	_ = os.Remove(tmpName)
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmpName)
		}
	}()

	snapCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := d.Cfg.EtcdctlFn(snapCtx, "snapshot", "save", tmpName); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf("etcd-quorum: forensic snapshot save: %v", err))
		return fmt.Sprintf("error: snapshot save: %v", err)
	}
	fi, serr := os.Stat(tmpName)
	if serr != nil || fi.Size() == 0 {
		return "error: snapshot file missing or empty"
	}
	statusOut, verr := d.Cfg.EtcdctlFn(snapCtx, "snapshot", "status", tmpName, "-w", "json")
	if verr != nil {
		return fmt.Sprintf("error: snapshot status: %v", verr)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf("etcd-quorum: forensic snapshot chmod: %v", err))
		return fmt.Sprintf("error: snapshot chmod: %v", err)
	}
	if err := os.Rename(tmpName, name); err != nil {
		return fmt.Sprintf("error: snapshot rename: %v", err)
	}
	published = true
	d.State.RateSpend(cdeps.FileRateEtcdQuorumForensicSnap)
	pruneQuorumForensic(d.Cfg.EtcdBackupDir)
	d.State.AppendLog("ACTION: etcd-quorum forensic snapshot saved to " + name)

	var meta struct {
		Revision int64 `json:"revision"`
		TotalKey int64 `json:"totalKey"`
	}
	_ = json.Unmarshal(statusOut, &meta)
	if meta.Revision > 0 {
		return fmt.Sprintf("saved %s bytes=%d revision=%d keys=%d", name, fi.Size(), meta.Revision, meta.TotalKey)
	}
	return fmt.Sprintf("saved %s bytes=%d", name, fi.Size())
}

type peerMatrixRow struct {
	MemberID   uint64
	Name       string
	PeerAddr   string
	RTT        time.Duration
	Reachable  bool
	DialErr    string
	Revision   int64
	RaftIndex  uint64
	IsLearner  bool
	Endpoint   string
	HasStatus  bool
	StatusText string
}

func (c *GuardCheck) collectEtcdPeerMatrix(ctx context.Context, localSt etcdStatusInfo) (matrix, highest string) {
	if c.d.Cfg.EtcdctlFn == nil {
		return "", ""
	}
	members, merr := c.etcdMembers(ctx)
	statuses, serr := c.etcdClusterStatus(ctx)

	statusByID := make(map[uint64]etcdmaint.EndpointStatus, len(statuses))
	for _, s := range statuses {
		statusByID[s.MemberID] = s
	}

	var rows []peerMatrixRow
	if merr == nil && len(members) > 0 {
		for _, m := range members {
			row := peerMatrixRow{
				MemberID:  m.ID,
				Name:      m.Name,
				IsLearner: m.IsLearner,
			}
			if st, ok := statusByID[m.ID]; ok {
				row.HasStatus = true
				row.Revision = st.Revision
				row.RaftIndex = st.RaftIndex
				row.IsLearner = st.IsLearner
				row.Endpoint = st.Endpoint
			} else if localSt.memberID != 0 && m.ID == localSt.memberID {
				row.HasStatus = true
				row.Revision = localSt.revision
				row.RaftIndex = localSt.raftIndex
				row.Endpoint = "local"
			}
			if len(m.PeerURLs) > 0 {
				row.PeerAddr = peerDialAddr(m.PeerURLs[0])
				if row.PeerAddr != "" {
					rtt, err := c.dialPeer2380(ctx, row.PeerAddr)
					if err == nil {
						row.Reachable = true
						row.RTT = rtt
					} else {
						row.DialErr = err.Error()
					}
				}
			}
			rows = append(rows, row)
		}
	} else {
		for _, s := range statuses {
			rows = append(rows, peerMatrixRow{
				MemberID:  s.MemberID,
				Endpoint:  s.Endpoint,
				Revision:  s.Revision,
				RaftIndex: s.RaftIndex,
				IsLearner: s.IsLearner,
				HasStatus: true,
				Reachable: true,
			})
		}
	}

	if len(rows) == 0 {
		var notes []string
		if merr != nil {
			notes = append(notes, "member_list="+merr.Error())
		}
		if serr != nil {
			notes = append(notes, "cluster_status="+serr.Error())
		}
		return strings.Join(notes, "; "), ""
	}

	var lines []string
	if merr != nil {
		lines = append(lines, "member_list_err="+merr.Error())
	}
	if serr != nil {
		lines = append(lines, "cluster_status_err="+serr.Error())
	}
	var best *peerMatrixRow
	for i := range rows {
		r := &rows[i]
		dialState := "no_peer_url"
		if r.PeerAddr != "" {
			if r.Reachable {
				dialState = fmt.Sprintf("tcp_rtt=%s", r.RTT.Round(time.Microsecond))
			} else {
				dialState = "tcp_err=" + r.DialErr
			}
		}
		lines = append(lines, fmt.Sprintf(
			"id=%x name=%s learner=%v peer=%s %s has_status=%v rev=%d raft_index=%d ep=%s",
			r.MemberID, r.Name, r.IsLearner, r.PeerAddr, dialState, r.HasStatus, r.Revision, r.RaftIndex, r.Endpoint,
		))
		if r.HasStatus && !r.IsLearner && (best == nil || betterSurvivor(*r, *best)) {
			best = r
		}
	}
	if best == nil {
		for i := range rows {
			r := &rows[i]
			if r.HasStatus && (best == nil || betterSurvivor(*r, *best)) {
				best = r
			}
		}
	}
	if best != nil {
		label := best.Name
		if label == "" {
			label = strconv.FormatUint(best.MemberID, 16)
		}
		highest = fmt.Sprintf("highest_survivor=%s id=%x rev=%d raft_index=%d peer=%s",
			label, best.MemberID, best.Revision, best.RaftIndex, best.PeerAddr)
	}
	return strings.Join(lines, "\n"), highest
}

func betterSurvivor(cand, cur peerMatrixRow) bool {
	if cand.Revision != cur.Revision {
		return cand.Revision > cur.Revision
	}
	if cand.RaftIndex != cur.RaftIndex {
		return cand.RaftIndex > cur.RaftIndex
	}
	return cand.Reachable && !cur.Reachable
}

func peerDialAddr(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		host, port, serr := httpx.SplitHostPortIPv6Safe(rawURL, "2380")
		if serr != nil || host == "" {
			return ""
		}
		return net.JoinHostPort(host, port)
	}
	host, port, err := httpx.SplitHostPortIPv6Safe(u.Host, "2380")
	if err != nil || host == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func (c *GuardCheck) dialPeer2380(ctx context.Context, addr string) (time.Duration, error) {
	if c.d.Cfg.PeerDialFn != nil {
		return c.d.Cfg.PeerDialFn(ctx, addr)
	}
	dctx, cancel := context.WithTimeout(ctx, etcdPeerDialTimeout)
	defer cancel()
	start := time.Now()
	conn, err := (&net.Dialer{Timeout: etcdPeerDialTimeout}).DialContext(dctx, "tcp", addr)
	rtt := time.Since(start)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return rtt, nil
}
