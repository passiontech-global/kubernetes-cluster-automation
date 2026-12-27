// etcd_quorum.go — Wave-3 #8: embedded etcd CORRUPT alarm rescue block,
// stuck learner detection, leader-change storm, and WAL fsync p99 guard.
package etcd

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	etcdQuorumPromFile             = "node-agent-etcd-quorum.prom"
	etcdQuorumConfirmCycles        = 3
	etcdLeaderChangeWindow         = 10 * time.Minute
	etcdLeaderChangeStormMin       = 3
	etcdCompactionPauseWarnSec     = 0.5
	etcdCompactionConfirmCycles    = 2
	etcdCompactionLagStallDuration = 15 * time.Minute
	logKeyEtcdMVCCCompactionSlow   = "etcd-mvcc-compaction-pause"
	logKeyEtcdMVCCCompactionLag    = "etcd-mvcc-compaction-lag"
)

var (
	reFsyncBucket         = regexp.MustCompile(`^etcd_disk_wal_fsync_duration_seconds_bucket\{[^}]*le="([^"]+)"[^}]*\}\s+([0-9eE.+\-]+)`)
	reCompactionBucketMs  = regexp.MustCompile(`^etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket\{[^}]*le="([^"]+)"[^}]*\}\s+([0-9eE.+\-]+)`)
	reCompactionBucketSec = regexp.MustCompile(`^etcd_mvcc_db_compaction_pause_duration_seconds_bucket\{[^}]*le="([^"]+)"[^}]*\}\s+([0-9eE.+\-]+)`)
	reCompactionKeysDebug = regexp.MustCompile(`^etcd_debugging_mvcc_db_compaction_keys_total(?:\{[^}]*\})?\s+([0-9eE.+\-]+)`)
	reCompactionKeys      = regexp.MustCompile(`^etcd_mvcc_db_compaction_keys_total(?:\{[^}]*\})?\s+([0-9eE.+\-]+)`)
	reLeaderChg           = regexp.MustCompile(`^etcd_server_leader_changes_seen_total(?:\{[^}]*\})?\s+([0-9eE.+\-]+)`)
)

type leaderChangeEvent struct {
	at    time.Time
	delta float64
}

type quorumTracker struct {
	mu sync.Mutex

	hasPrevLeader bool
	prevLeader    uint64

	hasPrevChanges bool
	prevChanges    float64
	changeEvents   []leaderChangeEvent

	hasPrevBuckets bool
	prevBuckets    map[float64]float64
	prevTotal      float64
	lastFsyncP99   float64
	fsyncMeasured  bool

	// Wave 19 (#3): observe-only embedded etcd MVCC compaction pause p99.
	hasPrevCompactBuckets bool
	prevCompactBuckets    map[float64]float64
	prevCompactTotal      float64
	lastCompactP99        float64
	compactMeasured       bool
	compactHighStreak     int

	// Wave 3 P1 #2: observe-only MVCC compaction keys lag/stall tracker.
	hasPrevCompactKeys bool
	prevCompactKeys    float64
	prevCompactRev     int64
	compactLastAdvance time.Time
	compactRevAdvanced bool
	compactLagStalled  bool

	fsyncHighStreak int
	cleanStreak     int
	// corruptArmed is sticky within the process: once a CORRUPT alarm was
	// observed (or the last alarm read was inconclusive while armed), any
	// compact/defrag/alarm-disarm remediation stays absolutely blocked so
	// BoltDB/WAL evidence cannot be destroyed. Cleared only by a conclusive
	// alarm read showing no CORRUPT entry.
	corruptArmed bool
}

// corruptBlocked reports the sticky CORRUPT state under the tracker lock —
// the etcdguard remediation gate reads this after evalQuorumAndMetrics.
func (c *GuardCheck) corruptBlocked() bool {
	c.qt.mu.Lock()
	defer c.qt.mu.Unlock()
	return c.qt.corruptArmed
}

// walFsyncP99 returns the last measured WAL fsync p99 duration in seconds.
func (c *GuardCheck) walFsyncP99() (float64, bool) {
	c.qt.mu.Lock()
	defer c.qt.mu.Unlock()
	return c.qt.lastFsyncP99, c.qt.fsyncMeasured
}

func (c *GuardCheck) evalQuorumAndMetrics(ctx context.Context, st etcdStatusInfo,
	corrupt, alarmReadOK bool) {
	now := c.d.Cfg.Clock.Now()

	var (
		fsyncP99        float64
		fsyncMeasured   bool
		compactP99      float64
		compactMeasured bool
		compactKeys     float64
		hasCompactKeys  bool
		metricsErr      bool
		leaderMetric    float64
		hasLeaderChg    bool
	)
	if !corrupt && alarmReadOK && c.d.Cfg.EtcdMetricsFn != nil &&
		c.d.Cfg.EtcdGuard.MetricsURL != "" {
		if body, err := c.d.Cfg.EtcdMetricsFn(ctx, c.d.Cfg.EtcdGuard.MetricsURL); err != nil {
			metricsErr = true
		} else {
			buckets, total := parseFsyncBuckets(body)
			if len(buckets) > 0 {
				fsyncP99, fsyncMeasured = c.qt.computeFsyncP99(buckets, total)
			}
			cbuckets, ctotal := parseCompactionBuckets(body)
			if len(cbuckets) > 0 {
				compactP99, compactMeasured = c.qt.computeCompactionP99(cbuckets, ctotal)
			}
			if ck, ok := parseCompactionKeysTotal(body); ok {
				compactKeys = ck
				hasCompactKeys = true
			}
			if lc, ok := parseLeaderChanges(body); ok {
				leaderMetric = lc
				hasLeaderChg = true
			}
		}
	}

	c.qt.mu.Lock()

	if fsyncMeasured {
		c.qt.fsyncMeasured = true
		c.qt.lastFsyncP99 = fsyncP99
		c.d.EtcdWALFsyncP99.Set(fsyncP99)
	} else if !c.qt.fsyncMeasured {
		// No measurement has ever landed — advertise -1 ("unknown") rather
		// than a misleading 0s that dashboards read as a healthy fsync.
		c.d.EtcdWALFsyncP99.Set(-1)
	}

	if compactMeasured {
		c.qt.compactMeasured = true
		c.qt.lastCompactP99 = compactP99
		if c.d.EtcdMVCCCompactionPauseSec != nil {
			c.d.EtcdMVCCCompactionPauseSec.Set(compactP99)
		}
		if compactP99 > etcdCompactionPauseWarnSec {
			c.qt.compactHighStreak++
			if c.qt.compactHighStreak >= etcdCompactionConfirmCycles {
				c.d.State.SuspectLog(logKeyEtcdMVCCCompactionSlow, fmt.Sprintf(
					"suspect: embedded etcd MVCC compaction pause spike p99=%.3fs>%.3fs (%dx; observe-only)",
					compactP99, etcdCompactionPauseWarnSec, c.qt.compactHighStreak),
					c.d.Cfg.SuspectLogCadence)
			}
		} else {
			c.qt.compactHighStreak = 0
		}
	} else if !c.qt.compactMeasured && c.d.EtcdMVCCCompactionPauseSec != nil {
		c.d.EtcdMVCCCompactionPauseSec.Set(-1)
	}

	// Wave 3 P1 #2: observe-only MVCC compaction keys stall detection gated on
	// wall-clock time since last compaction_keys_total advance (>=15m, 3x the
	// default 5m --etcd-compaction-interval) while etcd revisions advance.
	if hasCompactKeys {
		if !c.qt.hasPrevCompactKeys || compactKeys < c.qt.prevCompactKeys || st.revision < c.qt.prevCompactRev {
			c.qt.hasPrevCompactKeys = true
			c.qt.prevCompactKeys = compactKeys
			c.qt.prevCompactRev = st.revision
			c.qt.compactLastAdvance = now
			c.qt.compactRevAdvanced = false
		} else if compactKeys > c.qt.prevCompactKeys {
			c.qt.prevCompactKeys = compactKeys
			c.qt.prevCompactRev = st.revision
			c.qt.compactLastAdvance = now
			c.qt.compactRevAdvanced = false
		} else if st.revision > c.qt.prevCompactRev {
			c.qt.prevCompactRev = st.revision
			if !c.qt.compactRevAdvanced {
				c.qt.compactLastAdvance = now
			}
			c.qt.compactRevAdvanced = true
		}
		stalledFor := now.Sub(c.qt.compactLastAdvance)
		c.qt.compactLagStalled = c.qt.compactRevAdvanced && stalledFor >= etcdCompactionLagStallDuration
		if c.d.EtcdMVCCCompactionStall != nil {
			if c.qt.compactLagStalled {
				c.d.EtcdMVCCCompactionStall.Set(1)
			} else {
				c.d.EtcdMVCCCompactionStall.Set(0)
			}
		}
		if c.qt.compactLagStalled {
			c.d.State.SuspectLog(logKeyEtcdMVCCCompactionLag, fmt.Sprintf(
				"suspect: embedded etcd MVCC compaction stalled (compaction_keys_total=%.0f unchanged for %s while revision=%d advanced; observe-only)",
				compactKeys, stalledFor.Truncate(time.Second), st.revision),
				c.d.Cfg.SuspectLogCadence)
		}
	}

	// A conclusive alarm read updates the sticky armed state; an
	// inconclusive one leaves it untouched (fail closed).
	if alarmReadOK {
		c.qt.corruptArmed = corrupt
	}
	corruptNow := corrupt || c.qt.corruptArmed

	// Track stuck learner via persisted first-seen-etcd-learner marker.
	stuckLearner := false
	if st.isLearner {
		_, confirmed := c.d.State.ConfirmMarker(cdeps.FileFirstSeenEtcdLearner,
			c.d.Cfg.EtcdGuard.LearnerMaxAge)
		stuckLearner = confirmed
	} else {
		c.d.State.ClearBudget(cdeps.FileFirstSeenEtcdLearner)
	}

	// Track leader loss and Status.Leader transitions. proto3 JSON omits
	// scalar zero fields, so a missing "leader" decodes to 0 (= no leader)
	// with the plain uint64 — a nil-able pointer would hide exactly that.
	lostLeader := st.leader == 0
	var statusDelta float64
	if st.leader != 0 {
		if c.qt.hasPrevLeader && st.leader != c.qt.prevLeader {
			statusDelta = 1
		}
		c.qt.prevLeader = st.leader
		c.qt.hasPrevLeader = true
	}

	var metricDelta float64
	if hasLeaderChg {
		if c.qt.hasPrevChanges && leaderMetric >= c.qt.prevChanges {
			metricDelta = leaderMetric - c.qt.prevChanges
		}
		c.qt.prevChanges = leaderMetric
		c.qt.hasPrevChanges = true
	}

	if d := math.Max(statusDelta, metricDelta); d > 0 {
		c.qt.changeEvents = append(c.qt.changeEvents, leaderChangeEvent{at: now, delta: d})
	}
	cutoff := now.Add(-etcdLeaderChangeWindow)
	kept := c.qt.changeEvents[:0]
	var changesInWindow float64
	for _, ev := range c.qt.changeEvents {
		if !ev.at.Before(cutoff) {
			kept = append(kept, ev)
			changesInWindow += ev.delta
		}
	}
	c.qt.changeEvents = kept
	leaderStorm := changesInWindow >= etcdLeaderChangeStormMin

	fsyncHigh := fsyncMeasured && fsyncP99 > c.d.Cfg.EtcdGuard.FsyncP99MaxSeconds
	if fsyncHigh {
		c.qt.fsyncHighStreak++
	} else if !metricsErr {
		c.qt.fsyncHighStreak = 0
	}
	fsyncStorm := fsyncHigh && c.qt.fsyncHighStreak >= etcdQuorumConfirmCycles

	var enterReason string
	switch {
	case corruptNow:
		enterReason = "corrupt-alarm"
	case stuckLearner:
		enterReason = fmt.Sprintf("stuck-learner>=%s", c.d.Cfg.EtcdGuard.LearnerMaxAge)
	case lostLeader:
		enterReason = "no-leader"
	case leaderStorm:
		enterReason = fmt.Sprintf("leader-changes=%.0f/10m", changesInWindow)
	case fsyncStorm:
		enterReason = fmt.Sprintf("wal-fsync-p99=%.3fs>%.3fs(%dx)",
			fsyncP99, c.d.Cfg.EtcdGuard.FsyncP99MaxSeconds, c.qt.fsyncHighStreak)
	}

	var escalateReason string
	anyDegradedSignal := corruptNow || stuckLearner || lostLeader || leaderStorm || fsyncHigh
	if enterReason != "" {
		c.qt.cleanStreak = 0
		wasActive := c.d.State.Exists(cdeps.StateEtcdQuorumDegraded)
		c.d.State.Enter(cdeps.StateEtcdQuorumDegraded, enterReason)
		if !wasActive {
			escalateReason = enterReason
		}
	} else if !alarmReadOK || metricsErr {
		// An inconclusive alarm or /metrics read can never be the evidence
		// that CLEARS the degraded latch — no cleanStreak advance, no exit.
		c.qt.cleanStreak = 0
	} else if !anyDegradedSignal {
		c.qt.cleanStreak++
		if c.qt.cleanStreak >= etcdQuorumConfirmCycles {
			c.d.StateExit(cdeps.StateEtcdQuorumDegraded)
		}
	} else {
		// Transient fsyncHigh (< 3 cycles) resets cleanStreak without entering yet.
		c.qt.cleanStreak = 0
	}

	c.emitQuorumTextfile(st.isLearner, corruptNow, alarmReadOK,
		c.qt.fsyncMeasured, c.qt.lastFsyncP99,
		c.qt.compactMeasured, c.qt.lastCompactP99,
		c.qt.hasPrevCompactKeys, c.qt.compactLagStalled)
	c.qt.mu.Unlock()

	if escalateReason != "" {
		localReadable := alarmReadOK || st.memberID != 0 || st.leader != 0
		c.captureAndEscalateQuorumForensics(ctx, escalateReason, st, localReadable)
	}
}

func (c *GuardCheck) emitQuorumTextfile(isLearner, corrupt, alarmReadOK,
	fsyncMeasured bool, fsyncP99 float64,
	compactMeasured bool, compactP99 float64,
	compactKeysSeen, compactLagStalled bool) {
	var b promfile.Builder
	corruptHelp := "1 while the embedded etcd carries a CORRUPT alarm (embedded-etcd controllers only)."
	if alarmReadOK {
		v := 0.0
		if corrupt {
			v = 1
		}
		b.Gauge("node_host_agent_controllerhygiene_etcd_corrupt_alarm", corruptHelp, v)
	} else {
		b.Header("node_host_agent_controllerhygiene_etcd_corrupt_alarm", corruptHelp)
	}
	learnerHelp := "1 while the local embedded etcd member reports isLearner=true."
	learnerVal := 0.0
	if isLearner {
		learnerVal = 1
	}
	b.Gauge("node_host_agent_controllerhygiene_etcd_is_learner", learnerHelp, learnerVal)
	fsyncHelp := "Estimated p99 WAL fsync duration from embedded etcd /metrics."
	if fsyncMeasured {
		b.Gauge("node_host_agent_controllerhygiene_etcd_wal_fsync_p99_seconds", fsyncHelp, fsyncP99)
	} else {
		b.Header("node_host_agent_controllerhygiene_etcd_wal_fsync_p99_seconds", fsyncHelp)
	}
	compactHelp := "Estimated p99 MVCC DB compaction pause duration from embedded etcd /metrics (observe-only)."
	if compactMeasured {
		b.Gauge("node_host_agent_etcd_mvcc_compaction_pause_seconds", compactHelp, compactP99)
	} else {
		b.Header("node_host_agent_etcd_mvcc_compaction_pause_seconds", compactHelp)
	}
	stallHelp := "1 when embedded-etcd MVCC compaction keys counter has stalled for >=15m while revisions advanced (observe-only)."
	if compactKeysSeen {
		v := 0.0
		if compactLagStalled {
			v = 1
		}
		b.Gauge("node_host_agent_etcd_mvcc_compaction_lag_stalled", stallHelp, v)
	} else {
		b.Header("node_host_agent_etcd_mvcc_compaction_lag_stalled", stallHelp)
	}
	c.d.WriteTextfileProm(etcdQuorumPromFile, b.String())
}

type histBucket struct {
	le    float64
	count float64
}

func parseFsyncBuckets(body string) (map[float64]float64, float64) {
	return parseHistogramBucketsScaled(body, reFsyncBucket, 1)
}

// parseCompactionBuckets parses real etcd's millisecond compaction pause
// histogram (converting le from ms to seconds) and also accepts the
// forward-compatible seconds histogram when present.
func parseCompactionBuckets(body string) (map[float64]float64, float64) {
	if buckets, total := parseHistogramBucketsScaled(body, reCompactionBucketMs, 1000.0); len(buckets) > 0 {
		return buckets, total
	}
	return parseHistogramBucketsScaled(body, reCompactionBucketSec, 1)
}

func parseHistogramBucketsScaled(body string, re *regexp.Regexp, leDivisor float64) (map[float64]float64, float64) {
	buckets := make(map[float64]float64)
	var total float64
	for rest := body; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		line = strings.TrimSpace(line)
		m := re.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		var le float64
		if m[1] == "+Inf" {
			le = math.Inf(1)
		} else {
			v, err := strconv.ParseFloat(m[1], 64)
			if err != nil {
				continue
			}
			le = v / leDivisor
		}
		cnt, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		buckets[le] = cnt
		if math.IsInf(le, 1) {
			total = cnt
		}
	}
	return buckets, total
}

func parseCompactionKeysTotal(body string) (float64, bool) {
	for _, re := range []*regexp.Regexp{reCompactionKeysDebug, reCompactionKeys} {
		for rest := body; rest != ""; {
			line, after, _ := strings.Cut(rest, "\n")
			rest = after
			line = strings.TrimSpace(line)
			if m := re.FindStringSubmatch(line); len(m) == 2 {
				if v, err := strconv.ParseFloat(m[1], 64); err == nil &&
					!math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
					return v, true
				}
			}
		}
	}
	return 0, false
}

func parseLeaderChanges(body string) (float64, bool) {
	for rest := body; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		line = strings.TrimSpace(line)
		m := reLeaderChg.FindStringSubmatch(line)
		if len(m) == 2 {
			v, err := strconv.ParseFloat(m[1], 64)
			if err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func (qt *quorumTracker) computeFsyncP99(cur map[float64]float64, curTotal float64) (float64, bool) {
	qt.mu.Lock()
	defer qt.mu.Unlock()

	if curTotal <= 0 {
		return 0, false
	}
	// First observation or etcd counter reset: record baseline only so we never
	// score lifetime cumulative buckets at boot.
	if !qt.hasPrevBuckets || curTotal < qt.prevTotal {
		qt.prevBuckets = cur
		qt.prevTotal = curTotal
		qt.hasPrevBuckets = true
		return 0, false
	}
	deltaTotal := curTotal - qt.prevTotal
	if deltaTotal == 0 {
		// Zero new WAL fsync samples in this interval (idle etcd / NOHZ):
		// keep the last measured value for the gauge but report "not a new
		// measurement" so a stale high reading cannot re-arm fsyncHighStreak
		// and wedge the degraded latch forever.
		qt.prevBuckets, qt.prevTotal = cur, curTotal
		return qt.lastFsyncP99, false
	}

	effective := make([]histBucket, 0, len(cur))
	for le, c := range cur {
		d := c - qt.prevBuckets[le]
		if d < 0 {
			d = 0
		}
		effective = append(effective, histBucket{le: le, count: d})
	}
	qt.prevBuckets, qt.prevTotal = cur, curTotal
	sort.Slice(effective, func(i, j int) bool {
		return effective[i].le < effective[j].le
	})
	return histogramQuantile(0.99, effective, deltaTotal), true
}

func (qt *quorumTracker) computeCompactionP99(cur map[float64]float64, curTotal float64) (float64, bool) {
	qt.mu.Lock()
	defer qt.mu.Unlock()

	if curTotal < 0 {
		return 0, false
	}
	if curTotal == 0 {
		if qt.hasPrevCompactBuckets && qt.prevCompactTotal > 0 {
			// Counter reset after etcd restart: re-baseline at 0 and clear streak.
			qt.prevCompactBuckets = cur
			qt.prevCompactTotal = 0
			qt.compactHighStreak = 0
		}
		return 0, false
	}
	if !qt.hasPrevCompactBuckets || curTotal < qt.prevCompactTotal {
		qt.prevCompactBuckets = cur
		qt.prevCompactTotal = curTotal
		qt.hasPrevCompactBuckets = true
		qt.compactHighStreak = 0
		return 0, false
	}
	deltaTotal := curTotal - qt.prevCompactTotal
	if deltaTotal == 0 {
		qt.prevCompactBuckets, qt.prevCompactTotal = cur, curTotal
		return qt.lastCompactP99, false
	}
	effective := make([]histBucket, 0, len(cur))
	for le, c := range cur {
		d := c - qt.prevCompactBuckets[le]
		if d < 0 {
			d = 0
		}
		effective = append(effective, histBucket{le: le, count: d})
	}
	qt.prevCompactBuckets, qt.prevCompactTotal = cur, curTotal
	sort.Slice(effective, func(i, j int) bool {
		return effective[i].le < effective[j].le
	})
	return histogramQuantile(0.99, effective, deltaTotal), true
}

func histogramQuantile(q float64, buckets []histBucket, total float64) float64 {
	if len(buckets) == 0 || total <= 0 {
		return 0
	}
	rank := q * total
	for i, b := range buckets {
		if b.count < rank {
			continue
		}
		if math.IsInf(b.le, 1) {
			if i > 0 {
				return buckets[i-1].le
			}
			return 0
		}
		if i == 0 {
			if b.count == 0 {
				return 0
			}
			return b.le * (rank / b.count)
		}
		prev := buckets[i-1]
		if b.count == prev.count {
			return prev.le
		}
		frac := (rank - prev.count) / (b.count - prev.count)
		return prev.le + frac*(b.le-prev.le)
	}
	return 0
}
