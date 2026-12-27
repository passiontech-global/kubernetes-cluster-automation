// cp_freeze.go — ControlPlaneFreezeGate (P01): observes control-plane
// nodes (EtcdQuorumDegraded, NotReady majority, CondKMSv2Unhealthy,
// ApiserverWatchCacheWedged) and external etcd quorum/leader-loss trips on
// PartitionGuard with hysteresis clearing so worker-level destructive heals
// freeze automatically during control-plane degradation.
package heal

import (
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// ReasonCPQuorumDegraded is the PartitionGuard reason when any control-plane
	// node asserts a fresh EtcdQuorumDegraded=True condition.
	ReasonCPQuorumDegraded = "control_plane_quorum_degraded"
	// ReasonCPMajorityUnready is the PartitionGuard reason when >=ceil(N_cp/2)
	// control-plane nodes are NotReady or assert KMSv2/watch-cache wedge latches.
	ReasonCPMajorityUnready = "control_plane_majority_unready"

	cpCondHeartbeatMaxAge = 10 * time.Minute
	cpClearRequiredSweeps = 2
	cpClearMinDuration    = 3 * time.Minute
	defaultCPTripTTL      = 15 * time.Minute
)

type cpTripEntry struct {
	reason      string
	trippedAt   time.Time
	expiresAt   time.Time
	cleanStreak int
	cleanSince  time.Time
}

func isFreshCPCondition(c *corev1.NodeCondition, maxAge time.Duration, now time.Time) bool {
	if c == nil || c.Status != corev1.ConditionTrue {
		return false
	}
	if !c.LastHeartbeatTime.IsZero() {
		return now.Sub(c.LastHeartbeatTime.Time) <= maxAge &&
			!c.LastHeartbeatTime.Time.After(now.Add(time.Minute))
	}
	if !c.LastTransitionTime.IsZero() {
		return now.Sub(c.LastTransitionTime.Time) <= maxAge &&
			!c.LastTransitionTime.Time.After(now.Add(time.Minute))
	}
	return false
}

// ObserveControlPlaneNodes evaluates control-plane nodes independently of
// worker-node partition thresholds, tripping or hysteresis-clearing the
// control-plane freeze gate on g.
func (g *PartitionGuard) ObserveControlPlaneNodes(nodes []corev1.Node, now time.Time) {
	if g == nil {
		return
	}
	if now.IsZero() {
		now = g.nowTime()
	}

	g.obsMu.Lock()
	defer g.obsMu.Unlock()

	g.mu.Lock()
	if !g.cfg.Enabled || g.cfg.DisableControlPlaneFreeze {
		g.clearCPNodeStateLocked()
		clear(g.cpTrips)
		sig := g.recomputeFreezeLocked(now)
		hook := g.hook
		g.mu.Unlock()
		if sig != nil && hook != nil {
			hook(*sig)
		}
		return
	}

	g.observeControlPlaneNodesLocked(nodes, now)
	sig := g.recomputeFreezeLocked(now)
	hook := g.hook
	g.mu.Unlock()

	if sig != nil && hook != nil {
		hook(*sig)
	}
}

func (g *PartitionGuard) observeControlPlaneNodesLocked(nodes []corev1.Node, now time.Time) {
	if g.cfg.DisableControlPlaneFreeze {
		g.clearCPNodeStateLocked()
		return
	}

	totalCP := 0
	etcdDegraded := 0
	unreadyOrWedged := 0

	for i := range nodes {
		n := &nodes[i]
		if !kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		totalCP++

		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.EtcdQuorumDegraded)); isFreshCPCondition(c, cpCondHeartbeatMaxAge, now) {
			etcdDegraded++
		}

		kmsBad := isFreshCPCondition(kube.NodeCondition(n, corev1.NodeConditionType(nodecond.CondKMSv2Unhealthy)), cpCondHeartbeatMaxAge, now)
		wcBad := isFreshCPCondition(kube.NodeCondition(n, corev1.NodeConditionType(nodecond.ApiserverWatchCacheWedged)), cpCondHeartbeatMaxAge, now)
		if !kube.NodeReady(n) || kmsBad || wcBad {
			unreadyOrWedged++
		}
	}

	g.cpTotal = totalCP
	majority := (totalCP + 1) / 2

	switch {
	case totalCP > 0 && etcdDegraded > 0:
		g.cpNodeFrozen = true
		g.cpNodeReason = ReasonCPQuorumDegraded
		g.cpNodeAffected = etcdDegraded
		g.cpNodeCleanStreak = 0
		g.cpNodeCleanSince = time.Time{}
	case totalCP > 0 && unreadyOrWedged >= majority:
		g.cpNodeFrozen = true
		g.cpNodeReason = ReasonCPMajorityUnready
		g.cpNodeAffected = unreadyOrWedged
		g.cpNodeCleanStreak = 0
		g.cpNodeCleanSince = time.Time{}
	default:
		if g.cpNodeFrozen {
			if totalCP == 0 {
				g.clearCPNodeStateLocked()
				return
			}
			if g.cpNodeCleanStreak == 0 {
				g.cpNodeCleanStreak = 1
				g.cpNodeCleanSince = now
			} else {
				g.cpNodeCleanStreak++
			}
			if g.cpNodeCleanStreak >= cpClearRequiredSweeps && now.Sub(g.cpNodeCleanSince) >= cpClearMinDuration {
				g.clearCPNodeStateLocked()
			}
		}
	}
}

func (g *PartitionGuard) clearCPNodeStateLocked() {
	g.cpNodeFrozen = false
	g.cpNodeReason = ""
	g.cpNodeAffected = 0
	g.cpNodeCleanStreak = 0
	g.cpNodeCleanSince = time.Time{}
}

// TripControlPlane immediately freezes destructive heals on g for reason until
// ttl expires or ClearControlPlane clears it with hysteresis.
func (g *PartitionGuard) TripControlPlane(reason string, ttl time.Duration, now time.Time) {
	if g == nil {
		return
	}
	if reason == "" {
		reason = ReasonCPQuorumDegraded
	}
	if now.IsZero() {
		now = g.nowTime()
	}
	if ttl <= 0 {
		ttl = defaultCPTripTTL
	}

	g.obsMu.Lock()
	defer g.obsMu.Unlock()

	g.mu.Lock()
	if !g.cfg.Enabled || g.cfg.DisableControlPlaneFreeze {
		g.mu.Unlock()
		return
	}
	if g.cpTrips == nil {
		g.cpTrips = make(map[string]*cpTripEntry)
	}
	g.cpTrips[reason] = &cpTripEntry{
		reason:    reason,
		trippedAt: now,
		expiresAt: now.Add(ttl),
	}
	sig := g.recomputeFreezeLocked(now)
	hook := g.hook
	g.mu.Unlock()

	if sig != nil && hook != nil {
		hook(*sig)
	}
}

// ClearControlPlane records a clean observation for an external CP freeze
// reason, clearing it once >=2 consecutive clean sweeps spanning >=3m occur.
func (g *PartitionGuard) ClearControlPlane(reason string, now time.Time) {
	if g == nil {
		return
	}
	if reason == "" {
		reason = ReasonCPQuorumDegraded
	}
	if now.IsZero() {
		now = g.nowTime()
	}

	g.obsMu.Lock()
	defer g.obsMu.Unlock()

	g.mu.Lock()
	if g.cpTrips == nil {
		g.mu.Unlock()
		return
	}
	entry := g.cpTrips[reason]
	if entry == nil {
		g.mu.Unlock()
		return
	}
	if entry.cleanStreak == 0 {
		entry.cleanStreak = 1
		entry.cleanSince = now
	} else {
		entry.cleanStreak++
	}
	if entry.cleanStreak >= cpClearRequiredSweeps && now.Sub(entry.cleanSince) >= cpClearMinDuration {
		delete(g.cpTrips, reason)
	}
	sig := g.recomputeFreezeLocked(now)
	hook := g.hook
	g.mu.Unlock()

	if sig != nil && hook != nil {
		hook(*sig)
	}
}

func (g *PartitionGuard) pruneExpiredCPTripsLocked(now time.Time) {
	for k, e := range g.cpTrips {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			delete(g.cpTrips, k)
		}
	}
}

// SnapshotCPTrips returns active unexpired external CP freeze trips sorted by
// reason for ADR-108 cross-process safety verdict persistence.
func (g *PartitionGuard) SnapshotCPTrips(now time.Time) []PersistedCPTrip {
	if g == nil {
		return nil
	}
	if now.IsZero() {
		now = g.nowTime()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.cfg.Enabled || g.cfg.DisableControlPlaneFreeze || len(g.cpTrips) == 0 {
		return nil
	}
	g.pruneExpiredCPTripsLocked(now)
	if len(g.cpTrips) == 0 {
		return nil
	}
	keys := make([]string, 0, len(g.cpTrips))
	for k := range g.cpTrips {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]PersistedCPTrip, 0, len(keys))
	for _, k := range keys {
		e := g.cpTrips[k]
		if e == nil {
			continue
		}
		out = append(out, PersistedCPTrip{
			Reason:    e.reason,
			TrippedAt: e.trippedAt.UTC().UnixNano(),
			ExpiresAt: e.expiresAt.UTC().UnixNano(),
		})
	}
	return out
}

// SyncExternalCPTrips replaces g's active external CP trips with the remote
// auditor snapshot (dropping expired entries) and recomputes freeze state.
func (g *PartitionGuard) SyncExternalCPTrips(trips []PersistedCPTrip, now time.Time) {
	if g == nil {
		return
	}
	if now.IsZero() {
		now = g.nowTime()
	}
	g.obsMu.Lock()
	defer g.obsMu.Unlock()

	g.mu.Lock()
	if !g.cfg.Enabled || g.cfg.DisableControlPlaneFreeze {
		g.mu.Unlock()
		return
	}
	next := make(map[string]*cpTripEntry, len(trips))
	for _, t := range trips {
		if t.Reason == "" || t.ExpiresAt <= 0 {
			continue
		}
		exp := time.Unix(0, t.ExpiresAt).UTC()
		if !now.Before(exp) {
			continue
		}
		tripAt := now
		if t.TrippedAt > 0 {
			tripAt = time.Unix(0, t.TrippedAt).UTC()
		}
		next[t.Reason] = &cpTripEntry{
			reason:    t.Reason,
			trippedAt: tripAt,
			expiresAt: exp,
		}
	}
	g.cpTrips = next
	sig := g.recomputeFreezeLocked(now)
	hook := g.hook
	g.mu.Unlock()

	if sig != nil && hook != nil {
		hook(*sig)
	}
}

func (g *PartitionGuard) recomputeFreezeLocked(now time.Time) *PartitionGuardSignal {
	g.pruneExpiredCPTripsLocked(now)

	wantFrozen := false
	wantReason := ""
	affected := 0
	total := 0
	ratio := 0.0

	switch {
	case !g.cfg.Enabled:
		wantFrozen = false
		wantReason = "disabled"
	case !g.cfg.DisableControlPlaneFreeze && g.cpNodeFrozen:
		wantFrozen = true
		wantReason = g.cpNodeReason
		affected = g.cpNodeAffected
		total = max(1, g.cpTotal)
		ratio = float64(affected) / float64(total)
	case !g.cfg.DisableControlPlaneFreeze && len(g.cpTrips) > 0:
		keys := make([]string, 0, len(g.cpTrips))
		for k := range g.cpTrips {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		wantFrozen = true
		wantReason = keys[0]
		affected = 1
		total = max(1, g.cpTotal)
		ratio = float64(affected) / float64(total)
	case g.workerFrozen:
		wantFrozen = true
		wantReason = g.workerReason
		affected = g.workerAffected
		total = g.workerTotal
		if total > 0 {
			ratio = float64(affected) / float64(total)
		}
	}

	prevFrozen := g.frozen
	prevReason := g.reason

	if !wantFrozen {
		if !prevFrozen {
			return nil
		}
		g.frozen = false
		g.reason = ""
		sigReason := prevReason
		if !g.cfg.Enabled {
			sigReason = "disabled"
		} else if g.workerClearReason != "" {
			sigReason = g.workerClearReason
			g.workerClearReason = ""
		}
		return &PartitionGuardSignal{
			Frozen:   false,
			Reason:   sigReason,
			Ratio:    g.workerClearRatio,
			Affected: g.workerClearAffected,
			Total:    g.workerTotal,
		}
	}

	g.workerClearReason = ""
	if !prevFrozen || prevReason != wantReason {
		g.frozen = true
		g.reason = wantReason
		return &PartitionGuardSignal{
			Frozen:   true,
			Reason:   wantReason,
			Ratio:    ratio,
			Affected: affected,
			Total:    total,
		}
	}
	return nil
}

// ObserveControlPlaneNodes feeds a node snapshot into p's control-plane freeze gate.
func (p *Policy) ObserveControlPlaneNodes(nodes []corev1.Node, now time.Time) {
	if g := p.partition.Load(); g != nil {
		g.ObserveControlPlaneNodes(nodes, now)
	}
}

// TripControlPlane trips the control-plane freeze gate on p's PartitionGuard.
func (p *Policy) TripControlPlane(reason string, ttl time.Duration, now time.Time) {
	if g := p.partition.Load(); g != nil {
		g.TripControlPlane(reason, ttl, now)
	}
}

// ClearControlPlane records a clean control-plane observation on p's PartitionGuard.
func (p *Policy) ClearControlPlane(reason string, now time.Time) {
	if g := p.partition.Load(); g != nil {
		g.ClearControlPlane(reason, now)
	}
}

// ObserveControlPlaneNodes feeds a node snapshot into DefaultPolicy()'s control-plane freeze gate.
func ObserveControlPlaneNodes(nodes []corev1.Node, now time.Time) {
	defaultPolicy.ObserveControlPlaneNodes(nodes, now)
}

// TripControlPlane trips DefaultPolicy()'s control-plane freeze gate.
func TripControlPlane(reason string, ttl time.Duration, now time.Time) {
	defaultPolicy.TripControlPlane(reason, ttl, now)
}

// ClearControlPlane records a clean observation on DefaultPolicy()'s control-plane freeze gate.
func ClearControlPlane(reason string, now time.Time) {
	defaultPolicy.ClearControlPlane(reason, now)
}
