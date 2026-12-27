// etcdguard.go — embedded-etcd quota self-defence:
//
//	The cicd cluster runs k0s embedded etcd; it once hit the
//	backend quota (mvcc: database space exceeded — runbook
//	k0s-etcd-rescue-runbook.md) while the remedy (eventpurge +
//	compact + defrag + alarm disarm) sat behind manual CLI
//	commands. The guard automates that: every cycle on hosts
//	whose K0sDir carries bin/etcdctl + pki/etcd/ca.crt (kine
//	hosts have neither and no-op silently) it reads
//	`endpoint status -w json` — plus `alarm list` while under
//	the size trigger — and exports the db-size / nospace gauges.
//	A NOSPACE alarm or dbSize >= EtcdDBSizeLimit spends the
//	last-etcd-guard budget (EtcdGuardMinRun, 1h) on eventpurge.Run
//	+ etcdmaint.Run with OnlineOnly, all inside a bounded ctx —
//	the offline defrag stops k0scontroller and is NEVER a
//	background action. The pre-maintenance snapshot machinery the
//	remediation gates on lives in etcdguard_snap.go.
package etcd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/eventpurge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

// GuardCheck is the embedded-etcd quota self-defence as a
// Check — eventpurge+rescue cadence lives in the last-etcd-guard
// budget; HA leader-last deferral tracks consecutive cycles in memory.
type GuardCheck struct {
	d                 *cdeps.Deps
	qt                quorumTracker
	lt                learnerTracker
	haMu              sync.Mutex
	leaderDeferCycles int
}

// Name returns the check label / log context.
func (c *GuardCheck) Name() string { return cdeps.CheckEtcd }

// Run executes one etcdguard cycle.
func (c *GuardCheck) Run(ctx context.Context) {
	if _, err := os.Stat(filepath.Join(c.d.Cfg.K0sDir, "bin", "etcdctl")); err != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "no_etcdctl").Inc()
		return
	}
	if _, err := os.Stat(filepath.Join(c.d.Cfg.K0sDir,
		"pki", "etcd", "ca.crt")); err != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "no_etcd_pki").Inc()
		return
	}
	// backup-health: the snapshot verifier rides this embedded-etcd
	// gate — a controller with no local etcd has no snapshot
	// dirs to verify.
	c.VerifySnapshots()
	c.VerifyScheduledBackups(ctx)

	st, err := c.etcdStatus(ctx)
	if err != nil {
		// etcd unreachable — nothing measurable; the wedge/feeder
		// guards own the control-plane-down story.
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: endpoint status failed (endpoint=%s): %v — quota check skipped",
			c.d.Cfg.EtcdGuard.Endpoint, err))
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "status_error").Inc()
		return
	}
	c.d.EtcdDBSize.Set(float64(st.dbSize))
	c.d.EtcdDBUse.Set(float64(st.dbUse))
	fragRatio := 0.0
	if st.dbSize > 0 && st.dbUse >= 0 && st.dbSize >= st.dbUse {
		fragRatio = float64(st.dbSize-st.dbUse) / float64(st.dbSize)
	}
	if c.d.EtcdDBFragmentationRatio != nil {
		c.d.EtcdDBFragmentationRatio.Set(fragRatio)
	}
	const (
		etcdObserveFragRatioMin = 0.50
		etcdObserveFragSizeMin  = int64(512) << 20
	)
	if fragRatio > etcdObserveFragRatioMin && st.dbSize > etcdObserveFragSizeMin {
		c.d.State.SuspectLog("etcd-boltdb-fragmentation", fmt.Sprintf(
			"suspect: embedded etcd BoltDB fragmentation high db_size=%dMiB in_use=%dMiB frag_ratio=%.2f (>0.50 and >512MiB; observe-only warning)",
			st.dbSize>>20, st.dbUse>>20, fragRatio), c.d.Cfg.SuspectLogCadence)
	}
	if st.isLearner {
		c.d.EtcdIsLearner.Set(1)
	} else {
		c.d.EtcdIsLearner.Set(0)
	}

	// Wave-3 #8: read `alarm list` BEFORE any compact/defrag decision (even
	// when dbSize >= DBSizeLimit) so a CORRUPT alarm absolutely blocks
	// eventpurge + etcdmaint and preserves BoltDB/WAL evidence.
	nospace, corrupt, aerr := c.etcdAlarms(ctx)
	if aerr != nil {
		// A failed alarm read must not hide a real alarm —
		// treat the size signal as authoritative this cycle,
		// surface the error once in the log, and LEAVE the
		// gauge at its last value.
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: alarm list failed: %v", aerr))
	} else {
		if nospace {
			c.d.EtcdNospace.Set(1)
		} else {
			c.d.EtcdNospace.Set(0)
		}
		if corrupt {
			c.d.EtcdCorrupt.Set(1)
		} else {
			c.d.EtcdCorrupt.Set(0)
		}
	}

	c.evalQuorumAndMetrics(ctx, st, corrupt, aerr == nil)
	if !nospace && st.dbSize < c.d.Cfg.EtcdGuard.DBSizeLimit {
		c.d.State.ClearBudget(cdeps.FileFirstSeenEtcdNospace)
	}
	if corrupt {
		c.d.State.AppendLog(
			"ACTION: etcdguard CORRUPT alarm armed — blocking eventpurge + etcdmaint to preserve BoltDB/WAL evidence")
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "corrupt_alarm").Inc()
		return
	}
	if aerr == nil && !c.corruptBlocked() && !nospace {
		c.maybeRemoveDeadLearner(ctx, st)
	}

	var reason string
	switch {
	case nospace:
		reason = "nospace-alarm"
	case st.dbSize >= c.d.Cfg.EtcdGuard.DBSizeLimit:
		reason = fmt.Sprintf("dbSize=%d>=%d", st.dbSize, c.d.Cfg.EtcdGuard.DBSizeLimit)
	default:
		c.maybeFragDefrag(ctx, st, aerr)
		return
	}

	// ABSOLUTE block: eventpurge + etcdmaint issue `alarm disarm` and
	// `defrag` — if the alarm list could not be read this cycle (or a
	// CORRUPT alarm was ever seen), running them would destroy the exact
	// BoltDB/WAL evidence we cannot verify. No remediation, ever.
	if aerr != nil || c.corruptBlocked() {
		c.d.State.AppendLog(
			"ACTION: etcdguard alarm state unverifiable/CORRUPT — blocking eventpurge + etcdmaint to preserve BoltDB/WAL evidence")
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "alarm_blocked").Inc()
		return
	}

	if !c.d.State.RateOK(cdeps.FileRateEtcdGuard,
		c.d.Cfg.EtcdGuard.MinRun) {
		c.d.State.SuspectLog(cdeps.CheckEtcd, fmt.Sprintf(
			"etcdguard: %s but in guard cooldown (<%dm), skip",
			reason, int(c.d.Cfg.EtcdGuard.MinRun.Minutes())),
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "cooldown").Inc()
		return
	}
	if c.d.HoldEmergencyHeal(ctx) {
		c.d.State.SuspectLog(cdeps.CheckEtcd+"-hold", fmt.Sprintf(
			"suspect: etcdguard %s — cluster maintenance in progress — holding emergency rescue",
			reason), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "maint_hold").Inc()
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "maint_hold").Inc()
		return
	}
	var (
		haLeaseHeld    bool
		haMoveFollower uint64
	)
	if nospace {
		if !c.waitNospaceHAStagger(ctx, st) {
			return
		}
	} else {
		// H-07: In HA clusters, serialize proactive dbSize >= DBSizeLimit
		// rescues through the kube-system/node-host-agent-etcd-defrag Lease
		// (+ renew loop + move-leader) so all 3 controllers never defrag
		// simultaneously and drop Raft quorum. Fall back to memberID stagger
		// only when Lease acquisition fails (e.g. degraded apiserver).
		members, merr := c.etcdMembers(ctx)
		if merr != nil || len(members) == 0 {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: member list failed — blocking proactive size-limit rescue (fail-closed): %v", merr))
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_preflight_error").Inc()
			return
		}
		if len(members) > 1 {
			healthyFollowerID, ok, why := c.checkHAClusterHealthyForDefrag(ctx, st, members)
			if !ok {
				c.d.State.AppendLogWarn("etcdguard: blocking HA proactive size-limit rescue: " + why)
				c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy").Inc()
				return
			}
			if st.memberID != 0 && st.memberID == st.leader {
				haMoveFollower = healthyFollowerID
				if haMoveFollower == 0 {
					c.d.State.AppendLogWarn("etcdguard: blocking HA leader proactive size-limit rescue — no healthy follower available for move-leader")
					c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy").Inc()
					return
				}
			}
			if _, ok := c.checkPreMaintSnapshotHeadroom(st.dbSize); !ok {
				c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error").Inc()
				return
			}
			held, msg, label := c.acquireDefragLease(ctx)
			switch {
			case held:
				c.d.State.ClearBudget(cdeps.FileFirstSeenEtcdNospace)
				haLeaseHeld = true
			case label == "defrag_lease_busy":
				if msg != "" {
					c.d.State.AppendLog(msg)
				}
				c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, label).Inc()
				return
			default:
				if msg != "" {
					c.d.State.AppendLogWarn(msg + " — falling back to HA memberID stagger")
				}
				if !c.waitHAStaggerWithMembers(st, members) {
					return
				}
			}
		} else {
			c.d.State.ClearBudget(cdeps.FileFirstSeenEtcdNospace)
		}
	}
	out := &guardLogWriter{d: c.d}

	// The whole remediation runs under a bounded ctx: eventpurge is
	// unbounded pagination + delete work against a possibly
	// degraded apiserver and the rescue is ~12 sequential etcdctl
	// calls — on the process-lifetime ctx either could stall this
	// (synchronous) cycle for hours. Both steps are idempotent and
	// the rate budget is spent once preflight snapshot+move-leader
	// pass, so exhausting the deadline only defers the remainder to
	// the next EtcdGuardMinRun window.
	gctx, gcancel := context.WithTimeout(ctx, cdeps.DefaultEtcdGuardBudget)
	rescueAttempted := false
	if haLeaseHeld {
		stopRenewer := c.startDefragLeaseRenewer(ctx, gctx, gcancel)
		defer func() {
			stopRenewer(rescueAttempted)
			gcancel()
		}()
	} else {
		defer gcancel()
	}

	// Pre-maintenance snapshot: the online compact+defrag rewrites
	// the backend db — without a verified fresh snapshot in
	// EtcdBackupDir a defrag fault is unrecoverable on a
	// single-member etcd. Rate-limited to once per hour; a failed
	// save or an invalid snapshot aborts the whole remediation
	// WITHOUT burning the 1h FileRateEtcdGuard budget (so the 5m
	// snapshot-failure backoff works). Run BEFORE move-leader so a
	// failed snapshot never transfers leadership needlessly.
	if !c.savePreMaintSnapshot(gctx, st.dbSize) {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error").Inc()
		return
	}
	if haMoveFollower != 0 {
		if !c.moveLeaderBeforeDefrag(gctx, st, haMoveFollower) {
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "move_leader_failed").Inc()
			return
		}
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: etcdguard %s — evpurge stale events + ONLINE-ONLY "+
			"etcd rescue (offline defrag forbidden)", reason))
	// Spend the 1h cooldown after pre-maintenance snapshot (and any
	// required HA move-leader) succeed, immediately before the
	// destructive compact+defrag+evpurge steps.
	c.d.State.RateSpend(cdeps.FileRateEtcdGuard)
	rescueAttempted = true

	var remediated bool
	if nospace {
		// Under NOSPACE, etcd rejects all apiserver DELETE mutations until
		// compact+defrag+alarm-disarm relieves the quota (C-01). Run
		// EtcdRescueFn first to disarm NOSPACE, then run bounded evpurge
		// and a follow-up online compact+defrag for the purged revisions.
		// ErrOfflineDefragRequired means NOSPACE was disarmed and the write
		// canary succeeded even though BoltDB remains bloated — still run
		// evpurge + follow-up rescue so event storms do not immediately
		// re-trip NOSPACE.
		rerr := c.runEtcdRescue(gctx, out)
		remediated = rerr == nil
		if (rerr == nil || errors.Is(rerr, etcdmaint.ErrOfflineDefragRequired)) && gctx.Err() == nil {
			if perr := c.runEvpurgeBounded(gctx, out); perr == nil && gctx.Err() == nil {
				if rerr2 := c.runEtcdRescue(gctx, out); rerr2 == nil {
					remediated = true
				}
			}
		}
	} else {
		_ = c.runEvpurgeBounded(gctx, out)
		// A dead gctx here means evpurge (or a cancelled parent) ate
		// the whole budget — spawn no further calls that can only fail;
		// the rescue is idempotent and retries in the next window.
		if gctx.Err() == nil {
			remediated = c.runEtcdRescue(gctx, out) == nil
		}
	}
	if errors.Is(gctx.Err(), context.DeadlineExceeded) {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: run budget (%s) exhausted — remaining steps "+
				"deferred to the next %s window",
			cdeps.DefaultEtcdGuardBudget, c.d.Cfg.EtcdGuard.MinRun))
	}
	c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "evpurge_rescue").Inc()
	if remediated {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok").Inc()
	} else {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "remediate_error").Inc()
	}
}

// maybeFragDefrag handles the non-emergency fragmentation-ratio path:
// when dbSize >= DefragMinSizeMiB (0 = disabled), dbInUse > 0, and the
// unused fraction (dbSize-dbInUse)/dbSize >= DefragFragRatio, run
// ONLINE-ONLY compact+defrag under the dedicated last-etcd-frag-defrag
// cooldown (default 6h), gated by the same CORRUPT/alarm safety check
// and pre-maintenance snapshot requirement as the emergency path.
func (c *GuardCheck) maybeFragDefrag(ctx context.Context, st etcdStatusInfo, aerr error) {
	minBytes := c.d.Cfg.EtcdGuard.DefragMinSizeMiB << 20
	if minBytes <= 0 || st.dbSize < minBytes || st.dbUse <= 0 || st.dbSize < st.dbUse {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok").Inc()
		return
	}
	fragRatio := float64(st.dbSize-st.dbUse) / float64(st.dbSize)
	if fragRatio < c.d.Cfg.EtcdGuard.DefragFragRatio {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok").Inc()
		return
	}
	if aerr != nil || c.corruptBlocked() {
		c.d.State.AppendLog(
			"ACTION: etcdguard alarm state unverifiable/CORRUPT — blocking frag defrag to preserve BoltDB/WAL evidence")
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "alarm_blocked").Inc()
		return
	}
	if !c.d.State.RateOK(cdeps.FileRateEtcdFragDefrag, c.d.Cfg.EtcdGuard.DefragCooldown) {
		c.d.State.SuspectLog(cdeps.CheckEtcd+"-frag", fmt.Sprintf(
			"etcdguard: frag defrag needed (db_size=%dMiB in_use=%dMiB frag_ratio=%.2f) but in cooldown (<%s), skip",
			st.dbSize>>20, st.dbUse>>20, fragRatio, c.d.Cfg.EtcdGuard.DefragCooldown),
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "frag_cooldown").Inc()
		return
	}
	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog(cdeps.CheckEtcd+"-frag-hold", fmt.Sprintf(
			"suspect: etcdguard frag defrag (db_size=%dMiB in_use=%dMiB frag_ratio=%.2f) — cluster maintenance in progress — holding defrag",
			st.dbSize>>20, st.dbUse>>20, fragRatio),
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "frag_maint_hold").Inc()
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "maint_hold").Inc()
		return
	}

	if p99, measured := c.walFsyncP99(); measured && p99 > etcdDefragMaxWALFsyncP99Sec {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: blocking proactive frag defrag — WAL fsync p99=%.3fs > %.3fs",
			p99, etcdDefragMaxWALFsyncP99Sec))
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "fsync_high").Inc()
		return
	}

	members, merr := c.etcdMembers(ctx)
	if merr != nil || len(members) == 0 {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: member list failed — blocking proactive frag defrag (fail-closed): %v", merr))
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_preflight_error").Inc()
		return
	}

	haMode := len(members) > 1
	var healthyFollowerID uint64
	if haMode {
		var ok bool
		var why string
		healthyFollowerID, ok, why = c.checkHAClusterHealthyForDefrag(ctx, st, members)
		if !ok {
			c.d.State.AppendLogWarn("etcdguard: blocking HA proactive frag defrag: " + why)
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy").Inc()
			return
		}
		if st.memberID != 0 && st.memberID == st.leader && healthyFollowerID == 0 {
			c.d.State.AppendLogWarn("etcdguard: blocking HA leader proactive frag defrag — no healthy follower available for move-leader")
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy").Inc()
			return
		}
		if st.memberID != 0 && st.memberID == st.leader {
			deferred, cycleNum := c.bumpLeaderDeferCycle()
			if deferred {
				c.d.State.AppendLog(fmt.Sprintf(
					"etcdguard: deferring proactive frag defrag on etcd leader member=%s (cycle %d/%d) so followers defrag first",
					etcdmaint.FormatMemberID(st.memberID), cycleNum, etcdLeaderDeferCycles))
				c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "leader_defer").Inc()
				return
			}
		} else {
			c.resetLeaderDeferCycle()
		}
		if _, ok := c.checkPreMaintSnapshotHeadroom(st.dbSize); !ok {
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error").Inc()
			return
		}
		held, reason, label := c.acquireDefragLease(ctx)
		if !held {
			if reason != "" {
				c.d.State.AppendLog(reason)
			}
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, label).Inc()
			return
		}
	} else {
		c.resetLeaderDeferCycle()
	}

	gctx, gcancel := context.WithTimeout(ctx, cdeps.DefaultEtcdGuardBudget)
	rescueAttempted := false
	if haMode {
		stopRenewer := c.startDefragLeaseRenewer(ctx, gctx, gcancel)
		defer func() {
			stopRenewer(rescueAttempted)
			gcancel()
		}()
	} else {
		defer gcancel()
	}

	if !c.savePreMaintSnapshot(gctx, st.dbSize) {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "snapshot_error").Inc()
		return
	}
	if haMode && st.memberID != 0 && st.memberID == st.leader {
		if !c.moveLeaderBeforeDefrag(gctx, st, healthyFollowerID) {
			c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "move_leader_failed").Inc()
			return
		}
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: etcdguard frag defrag — db_size=%dMiB in_use=%dMiB frag_ratio=%.2f (>=%.2f) — ONLINE-ONLY compact+defrag",
		st.dbSize>>20, st.dbUse>>20, fragRatio, c.d.Cfg.EtcdGuard.DefragFragRatio))
	c.d.State.RateSpend(cdeps.FileRateEtcdFragDefrag)
	c.resetLeaderDeferCycle()
	rescueAttempted = true
	out := &guardLogWriter{d: c.d}
	rerr := c.d.Cfg.EtcdRescueFn(gctx, etcdmaint.Config{
		K0sDir:      c.d.Cfg.K0sDir,
		Endpoint:    c.d.Cfg.EtcdGuard.Endpoint,
		OnlineOnly:  true,
		CallTimeout: cdeps.DefaultEtcdGuardCallTimeout,
	}, out)
	out.flush()
	if rerr != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: frag defrag incomplete: %v", rerr))
	}
	c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "frag_defrag").Inc()
	if rerr == nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "ok").Inc()
	} else {
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "remediate_error").Inc()
	}
}

// VerifySnapshots is the backup-health embedded-etcd backup check: the
// newest snapshot under the configured dir (or the two k0s
// defaults — <K0sDir>/etcd/snapshots and EtcdBackupDir, the
// host-root-joined /var/backups/etcd) must
// exist and be non-empty. Its age lands on
// node_host_agent_controllerhygiene_etcd_snapshot_age_seconds; a
// missing or empty snapshot is a suspect-log, never an action —
// snapshot creation belongs to the backup tooling, the agent only
// verifies the pipeline still runs.
func (c *GuardCheck) VerifySnapshots() {
	dirs := []string{
		filepath.Join(c.d.Cfg.K0sDir, "etcd", "snapshots"),
		c.d.Cfg.EtcdBackupDir,
	}
	if c.d.Cfg.EtcdSnapshotDir != "" {
		dirs = []string{c.d.Cfg.EtcdSnapshotDir}
	}
	var newest string
	var newestMT time.Time
	var newestSize int64
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range ents {
			name := ent.Name()
			if ent.IsDir() || strings.HasPrefix(name, ".") ||
				strings.HasSuffix(name, ".tmp") ||
				strings.HasPrefix(name, "premaint-") ||
				strings.HasPrefix(name, "quorum-forensic-") {
				continue
			}
			fi, err := ent.Info()
			if err != nil || !fi.ModTime().After(newestMT) {
				continue
			}
			newest = filepath.Join(dir, ent.Name())
			newestMT = fi.ModTime()
			newestSize = fi.Size()
		}
	}
	if newest == "" {
		c.d.State.SuspectLog(cdeps.CheckEtcd,
			"suspect: no etcd snapshot found under "+strings.Join(dirs, ", ")+
				" — etcd snapshot pipeline may be down (backup-health)",
			c.d.Cfg.SuspectLogCadence)
		return
	}
	age := c.d.Cfg.Clock.Now().Sub(newestMT)
	c.d.EtcdSnapAge.Set(age.Seconds())
	if newestSize == 0 {
		c.d.State.SuspectLog(cdeps.CheckEtcd, fmt.Sprintf(
			"suspect: newest etcd snapshot %s is empty (0 bytes) — restore path would fail",
			newest), c.d.Cfg.SuspectLogCadence)
	}
}

type etcdStatusInfo struct {
	memberID uint64
	dbSize   int64
	dbUse    int64
	// proto3 JSON omits scalar zero fields: leader=0 (no leader) arrives
	// with the field ABSENT, so decoding into a plain uint64 is essential —
	// a *uint64 would decode nil and hide leader loss.
	leader    uint64
	isLearner bool
	revision  int64
	raftIndex uint64
}

// etcdStatus fetches `endpoint status -w json` and returns the member ID +
// db file size + in-use size + leader + isLearner of element[0].
func (c *GuardCheck) etcdStatus(ctx context.Context) (etcdStatusInfo, error) {
	b, err := c.d.Cfg.EtcdctlFn(ctx, "endpoint", "status", "-w", "json")
	if err != nil {
		return etcdStatusInfo{}, err
	}
	st, err := etcdmaint.ParseStatusJSON(b)
	if err != nil {
		return etcdStatusInfo{}, err
	}
	return etcdStatusInfo{
		memberID:  st.MemberID,
		dbSize:    st.DBSize,
		dbUse:     st.DBSizeInUse,
		leader:    st.Leader,
		isLearner: st.IsLearner,
		revision:  st.Revision,
		raftIndex: st.RaftIndex,
	}, nil
}

// etcdAlarms reports whether `alarm list` carries NOSPACE or CORRUPT entries.
func (c *GuardCheck) etcdAlarms(ctx context.Context) (nospace, corrupt bool, err error) {
	b, err := c.d.Cfg.EtcdctlFn(ctx, "alarm", "list")
	if err != nil {
		return false, false, err
	}
	s := string(b)
	return strings.Contains(s, "NOSPACE"), strings.Contains(s, "CORRUPT"), nil
}

const maxEvpurgeSubBudget = 2 * time.Minute

func (c *GuardCheck) runEvpurgeBounded(gctx context.Context, out *guardLogWriter) error {
	subBudget := maxEvpurgeSubBudget
	if dl, ok := gctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return gctx.Err()
		}
		if third := rem / 3; third > 0 && third < subBudget {
			subBudget = third
		}
	}
	pctx, pcancel := context.WithTimeout(gctx, subBudget)
	defer pcancel()
	perr := c.d.Cfg.EvpurgeRunFn(pctx, eventpurge.Config{
		Client:   c.d.EnsureClient(),
		API:      "https://" + c.d.Cfg.Hub.SelfEndpoint,
		CAFile:   c.d.Cfg.AdminCA,
		CertFile: c.d.Cfg.AdminCert,
		KeyFile:  c.d.Cfg.AdminKey,
	}, c.d.Cfg.Clock.Now().Add(-cdeps.EventStaleAge), out)
	out.flush()
	if perr != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: evpurge failed: %v", perr))
	}
	return perr
}

func (c *GuardCheck) runEtcdRescue(gctx context.Context, out *guardLogWriter) error {
	rerr := c.d.Cfg.EtcdRescueFn(gctx, etcdmaint.Config{
		K0sDir:      c.d.Cfg.K0sDir,
		Endpoint:    c.d.Cfg.EtcdGuard.Endpoint,
		OnlineOnly:  true,
		CallTimeout: cdeps.DefaultEtcdGuardCallTimeout,
	}, out)
	out.flush()
	if rerr != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: rescue incomplete: %v", rerr))
	}
	return rerr
}

// guardLogWriter adapts the eventpurge/etcdmaint io.Writer output to
// the watchdog log — each completed line lands as its own timestamped
// appendLog entry (the "<rfc3339> <msg>" filelog contract), prefixed
// so the sub-command output is attributable in the NPD tail.
type guardLogWriter struct {
	d   *cdeps.Deps
	buf []byte
}

func (w *guardLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	off := 0
	for {
		i := bytes.IndexByte(w.buf[off:], '\n')
		if i < 0 {
			break
		}
		if line := bytes.TrimSpace(w.buf[off : off+i]); len(line) > 0 {
			w.d.State.AppendLog("etcdguard: " + string(line))
		}
		off += i + 1
	}
	if off > 0 {
		rem := copy(w.buf, w.buf[off:])
		w.buf = w.buf[:rem]
	}
	return len(p), nil
}

// flush emits any trailing partial line — called after each sub-run
// so a stream ending without '\n' still reaches the log.
func (w *guardLogWriter) flush() {
	if line := bytes.TrimSpace(w.buf); len(line) > 0 {
		w.d.State.AppendLog("etcdguard: " + string(line))
	}
	w.buf = w.buf[:0]
}
