// etcd_learner_remove.go — O2H-3 opt-in dead etcd learner removal (default false).
//
// Safety guardrails enforced unconditionally:
//  1. Opt-in gate DeadLearnerRemoveEnabled MUST be true (compiled default false).
//  2. Applies only when embedded etcd is healthy enough to elect a leader and
//     local node is NOT a learner (and no CORRUPT alarm is armed).
//  3. Voting quorum MUST be 100% healthy: EVERY voting member (IsLearner == false)
//     must report healthy via `etcdctl endpoint health --cluster -w json`.
//  4. Target MUST have IsLearner == true (NEVER touch any voting member).
//  5. Target learner MUST be unreachable OR zero-Raft-progress sustained > 1h
//     via persisted FirstSeen markers (cleared immediately on recovery/progress).
//  6. Must pass HoldLocalAction(ctx), ctx.Err() == nil, per-member 1h cooldown,
//     and remove at most 1 dead learner per cycle.
package etcd

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	deadLearnerMinAge         = time.Hour
	deadLearnerRemoveCooldown = time.Hour
	deadLearnerMarkerPrefix   = "first-seen-dead-etcd-learner-"
	deadLearnerCooldownPrefix = "last-etcd-learner-remove-"
)

type learnerTracker struct {
	mu          sync.Mutex
	lastApplied map[uint64]uint64
	trackedIDs  map[uint64]struct{}
}

func deadLearnerMarkerKey(id uint64) string {
	return deadLearnerMarkerPrefix + etcdmaint.FormatMemberID(id)
}

func deadLearnerCooldownKey(id uint64) string {
	return deadLearnerCooldownPrefix + etcdmaint.FormatMemberID(id)
}

func (c *GuardCheck) maybeRemoveDeadLearner(ctx context.Context, st etcdStatusInfo) {
	if !c.d.Cfg.EtcdGuard.DeadLearnerRemoveEnabled {
		return
	}
	if ctx.Err() != nil || c.d.Cfg.EtcdctlFn == nil {
		return
	}
	if c.corruptBlocked() {
		return
	}
	if st.isLearner || st.leader == 0 {
		return
	}

	mOut, err := c.d.Cfg.EtcdctlFn(ctx, "member", "list", "-w", "json")
	if err != nil {
		return
	}
	members, err := etcdmaint.ParseMemberListJSON(mOut)
	if err != nil || len(members) == 0 {
		return
	}

	hOut, hErr := c.d.Cfg.EtcdctlFn(ctx, "endpoint", "health", "--cluster", "-w", "json")
	if ctx.Err() != nil {
		return
	}
	// Real etcdctl endpoint health exits non-zero whenever ANY member
	// (including a dead learner) is unhealthy; keep parsing non-empty
	// JSON output and fail closed on parse errors or missing/unhealthy voters.
	trimmedHealth := bytes.TrimSpace(hOut)
	if len(trimmedHealth) == 0 {
		if hErr != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf("suspect: etcdguard endpoint health failed: %v", hErr))
		}
		return
	}
	healthRows, err := etcdmaint.ParseEndpointHealthJSON(trimmedHealth)
	if err != nil || len(healthRows) == 0 {
		if hErr != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf("suspect: etcdguard endpoint health failed (%v): parse=%v", hErr, err))
		}
		return
	}

	healthByURL := make(map[string]bool, len(healthRows))
	for _, hr := range healthRows {
		healthByURL[normalizeEtcdEndpoint(hr.Endpoint)] = hr.Health
	}

	var voters, learners []etcdmaint.MemberInfo
	presentIDs := make(map[uint64]struct{}, len(members))
	for _, m := range members {
		presentIDs[m.ID] = struct{}{}
		if m.IsLearner {
			learners = append(learners, m)
		} else {
			voters = append(voters, m)
		}
	}
	c.pruneStaleLearnerMarkers(presentIDs)

	if len(voters) == 0 || len(learners) == 0 {
		return
	}
	// Voting quorum MUST be 100% healthy (every voting member reachable & healthy).
	for _, v := range voters {
		if !memberHealthy(v, healthByURL) {
			c.d.State.SuspectLog("etcd-dead-learner-quorum",
				fmt.Sprintf("suspect: etcd dead-learner removal blocked — voting member %s (%s) unhealthy (<100%% voting quorum)",
					v.Name, etcdmaint.FormatMemberID(v.ID)),
				c.d.Cfg.SuspectLogCadence)
			return
		}
	}

	// Best-effort cluster status for RaftAppliedIndex zero-progress detection.
	statusByID := c.fetchClusterStatusByID(ctx)
	var leaderApplied uint64
	if ls, ok := statusByID[st.leader]; ok {
		leaderApplied = ls.RaftIndex
		if ls.RaftAppliedIndex > leaderApplied {
			leaderApplied = ls.RaftAppliedIndex
		}
	}

	// Sort learners deterministically by hex ID.
	slices.SortFunc(learners, func(a, b etcdmaint.MemberInfo) int {
		return strings.Compare(etcdmaint.FormatMemberID(a.ID), etcdmaint.FormatMemberID(b.ID))
	})

	for _, m := range learners {
		// Invariant guard: NEVER touch any voting member.
		if !m.IsLearner {
			continue
		}
		markerKey := deadLearnerMarkerKey(m.ID)
		mark, removable := c.isLearnerDeadOrStalled(m, healthByURL, statusByID, leaderApplied)
		if !mark {
			c.d.State.ClearBudget(markerKey)
			continue
		}

		// Require sustained dead/stalled observation strictly > 1h
		// (ConfirmMarker truncates minAge to whole Unix seconds).
		_, confirmed := c.d.State.ConfirmMarker(markerKey, deadLearnerMinAge+time.Second)
		if !confirmed || !removable {
			continue
		}

		if err := ctx.Err(); err != nil {
			return
		}
		if c.d.HoldLocalAction(ctx) {
			c.d.State.SuspectLog("etcd-dead-learner-hold",
				"suspect: etcd dead-learner removal held — cluster maintenance in progress",
				c.d.Cfg.SuspectLogCadence)
			return
		}
		cooldownKey := deadLearnerCooldownKey(m.ID)
		if !c.d.State.RateOK(cooldownKey, deadLearnerRemoveCooldown) {
			continue
		}

		hexID := etcdmaint.FormatMemberID(m.ID)
		if _, err := c.d.Cfg.EtcdctlFn(ctx, "member", "remove", hexID); err != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: etcdguard member remove %s (%s) failed: %v", m.Name, hexID, err))
			return
		}
		c.d.State.RateSpend(cooldownKey)
		c.d.State.ClearBudget(markerKey)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: etcdguard removed dead learner %s (%s) after >1h unreachable/zero Raft progress",
			m.Name, hexID))
		c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "remove_dead_learner").Inc()
		return // Remove at most 1 dead learner per cycle.
	}
}

func (c *GuardCheck) fetchClusterStatusByID(ctx context.Context) map[uint64]etcdmaint.EndpointStatus {
	out, sErr := c.d.Cfg.EtcdctlFn(ctx, "endpoint", "status", "--cluster", "-w", "json")
	if ctx.Err() != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 || (sErr != nil && trimmed[0] != '[' && trimmed[0] != '{') {
		return nil
	}
	rows, err := etcdmaint.ParseClusterStatusJSON(trimmed)
	if err != nil {
		return nil
	}
	m := make(map[uint64]etcdmaint.EndpointStatus, len(rows))
	for _, r := range rows {
		if r.MemberID != 0 {
			m[r.MemberID] = r
		}
	}
	return m
}

func (c *GuardCheck) isLearnerDeadOrStalled(
	m etcdmaint.MemberInfo,
	healthByURL map[string]bool,
	statusByID map[uint64]etcdmaint.EndpointStatus,
	leaderIndex uint64,
) (mark, removable bool) {
	if !memberHealthy(m, healthByURL) {
		c.lt.mu.Lock()
		if c.lt.lastApplied != nil {
			delete(c.lt.lastApplied, m.ID)
		}
		c.lt.mu.Unlock()
		return true, true
	}
	// Reachable learner: check whether it is lagging behind the leader AND
	// made zero RaftAppliedIndex progress since the previous cycle.
	cur, ok := statusByID[m.ID]
	if !ok {
		return false, false
	}

	c.lt.mu.Lock()
	defer c.lt.mu.Unlock()
	if c.lt.lastApplied == nil {
		c.lt.lastApplied = make(map[uint64]uint64)
	}
	if c.lt.trackedIDs == nil {
		c.lt.trackedIDs = make(map[uint64]struct{})
	}
	c.lt.trackedIDs[m.ID] = struct{}{}

	prev, seenPrev := c.lt.lastApplied[m.ID]
	c.lt.lastApplied[m.ID] = cur.RaftAppliedIndex

	if !seenPrev {
		// Baseline observation (first sight, recovery from unreachable, or
		// first cycle after agent restart): start/retain the marker if lagging,
		// but NEVER trigger removal until a subsequent cycle confirms zero
		// RaftAppliedIndex progress.
		return leaderIndex > cur.RaftAppliedIndex, false
	}
	// Zero progress while still lagging behind the leader.
	stalled := leaderIndex > cur.RaftAppliedIndex && cur.RaftAppliedIndex <= prev
	return stalled, stalled
}

func (c *GuardCheck) pruneStaleLearnerMarkers(present map[uint64]struct{}) {
	presentHex := make(map[string]struct{}, len(present))
	for id := range present {
		presentHex[etcdmaint.FormatMemberID(id)] = struct{}{}
	}
	c.d.State.PruneMarkers(deadLearnerMarkerPrefix, func(id string) bool {
		_, ok := presentHex[id]
		return ok
	})

	c.lt.mu.Lock()
	defer c.lt.mu.Unlock()
	for id := range c.lt.trackedIDs {
		if _, ok := present[id]; !ok {
			delete(c.lt.trackedIDs, id)
			delete(c.lt.lastApplied, id)
		}
	}
}

func memberHealthy(m etcdmaint.MemberInfo, healthByURL map[string]bool) bool {
	if len(m.ClientURLs) == 0 {
		return false
	}
	healthyCount := 0
	for _, u := range m.ClientURLs {
		h, seen := healthByURL[normalizeEtcdEndpoint(u)]
		if seen && !h {
			return false
		}
		if seen && h {
			healthyCount++
		}
	}
	return healthyCount > 0
}

func normalizeEtcdEndpoint(ep string) string {
	return strings.TrimRight(strings.TrimSpace(ep), "/")
}
