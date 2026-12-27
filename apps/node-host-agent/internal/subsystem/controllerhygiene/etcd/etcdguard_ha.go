// etcdguard_ha.go — Wave-4 P0-3 HA safety controls for embedded etcd:
//  1. 100% voting-member health & learner-lag pre-flight before proactive defrag
//  2. kube-system/node-host-agent-etcd-defrag Lease serialization lock (5m TTL + 2m settle gap)
//  3. Leader-last 2-cycle deferral + graceful `move-leader` transfer
//  4. Emergency NOSPACE recovery deterministic sorted memberID slot staggering (idx * 90s)
package etcd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	etcdDefragLeaseNamespace     = "kube-system"
	etcdDefragLeaseName          = "node-host-agent-etcd-defrag"
	etcdDefragLeaseTTL           = 5 * time.Minute
	etcdDefragLeaseTTLSeconds    = int32(300)
	etcdDefragLeaseRenewInterval = etcdDefragLeaseTTL / 5
	etcdDefragSettleGap          = 2 * time.Minute
	etcdDefragLeaseStateAnno     = "node-host-agent/defrag-state"
	etcdDefragLeaseFinishedAnno  = "node-host-agent/defrag-finished-at"
	etcdDefragLeaseCallTimeout   = 10 * time.Second

	etcdLeaderDeferCycles       = 2
	etcdNospaceSlotWidth        = 90 * time.Second
	etcdLearnerLagMaxIndex      = uint64(100)
	etcdLearnerLagMaxRev        = int64(100)
	etcdDefragMaxWALFsyncP99Sec = 0.05
	etcdMoveLeaderVerifyPolls   = 3
	etcdMoveLeaderVerifyStep    = 200 * time.Millisecond
)

func (c *GuardCheck) etcdMembers(ctx context.Context) ([]etcdmaint.MemberInfo, error) {
	b, err := c.d.Cfg.EtcdctlFn(ctx, "member", "list", "-w", "json")
	if err != nil {
		return nil, err
	}
	return etcdmaint.ParseMemberListJSON(b)
}

func (c *GuardCheck) etcdClusterHealth(ctx context.Context) ([]etcdmaint.EndpointHealth, error) {
	b, err := c.d.Cfg.EtcdctlFn(ctx, "endpoint", "health", "--cluster", "-w", "json")
	// Real etcdctl exits non-zero whenever ANY member is unhealthy while still
	// printing the full per-endpoint JSON array on stdout (matching
	// etcd_learner_remove.go). Parse non-empty stdout JSON even on non-zero exit.
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("endpoint health --cluster returned empty output")
	}
	entries, perr := etcdmaint.ParseEndpointHealthJSON(trimmed)
	if perr != nil {
		if err != nil {
			return nil, fmt.Errorf("%w (parse: %w)", err, perr)
		}
		return nil, perr
	}
	if len(entries) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("endpoint health --cluster returned zero entries")
	}
	return entries, nil
}

func (c *GuardCheck) etcdClusterStatus(ctx context.Context) ([]etcdmaint.EndpointStatus, error) {
	b, err := c.d.Cfg.EtcdctlFn(ctx, "endpoint", "status", "--cluster", "-w", "json")
	if err != nil {
		return nil, err
	}
	return etcdmaint.ParseClusterStatusJSON(b)
}

func normalizeEndpointURL(u string) string {
	return strings.TrimRight(strings.TrimSpace(u), "/")
}

func (c *GuardCheck) checkHAClusterHealthyForDefrag(
	ctx context.Context, st etcdStatusInfo, members []etcdmaint.MemberInfo,
) (healthyFollowerID uint64, ok bool, reason string) {
	if st.leader == 0 {
		return 0, false, "cluster has no leader"
	}
	if st.isLearner {
		return 0, false, "local member is a learner"
	}
	if p99, measured := c.walFsyncP99(); measured && p99 > etcdDefragMaxWALFsyncP99Sec {
		return 0, false, fmt.Sprintf("WAL fsync p99=%.3fs > %.3fs", p99, etcdDefragMaxWALFsyncP99Sec)
	}
	healthEntries, err := c.etcdClusterHealth(ctx)
	if err != nil {
		return 0, false, fmt.Sprintf("endpoint health --cluster failed: %v", err)
	}
	healthByURL := make(map[string]etcdmaint.EndpointHealth, len(healthEntries))
	for _, h := range healthEntries {
		if !h.Health {
			return 0, false, fmt.Sprintf("member endpoint %s unhealthy (%s)", h.Endpoint, h.Error)
		}
		healthByURL[normalizeEndpointURL(h.Endpoint)] = h
	}

	hasLearner := false
	for _, m := range members {
		if len(m.ClientURLs) == 0 {
			return 0, false, fmt.Sprintf("member %s (%s) has no clientURLs",
				etcdmaint.FormatMemberID(m.ID), m.Name)
		}
		memberHealthy := false
		for _, cu := range m.ClientURLs {
			if h, exists := healthByURL[normalizeEndpointURL(cu)]; exists && h.Health {
				memberHealthy = true
				break
			}
		}
		if !memberHealthy {
			return 0, false, fmt.Sprintf("member %s (%s) missing healthy endpoint check",
				etcdmaint.FormatMemberID(m.ID), m.Name)
		}
		if m.IsLearner {
			hasLearner = true
			continue
		}
		if m.ID != st.memberID && healthyFollowerID == 0 {
			healthyFollowerID = m.ID
		}
	}

	if hasLearner {
		if why := c.checkLearnersCaughtUp(ctx, st, members); why != "" {
			return 0, false, why
		}
	}
	return healthyFollowerID, true, ""
}

func (c *GuardCheck) checkLearnersCaughtUp(
	ctx context.Context, st etcdStatusInfo, members []etcdmaint.MemberInfo,
) string {
	statuses, err := c.etcdClusterStatus(ctx)
	if err != nil {
		return fmt.Sprintf("endpoint status --cluster failed with learner present: %v", err)
	}
	byID := make(map[uint64]etcdmaint.EndpointStatus, len(statuses))
	var leaderRev int64
	for _, s := range statuses {
		if s.MemberID != 0 {
			byID[s.MemberID] = s
		}
		if s.MemberID == st.leader || (!s.IsLearner && s.Revision > leaderRev) {
			leaderRev = s.Revision
		}
	}
	for _, m := range members {
		if !m.IsLearner {
			continue
		}
		ls, found := byID[m.ID]
		if !found {
			return fmt.Sprintf("learner %s status unavailable", etcdmaint.FormatMemberID(m.ID))
		}
		if ls.RaftIndex > ls.RaftAppliedIndex &&
			ls.RaftIndex-ls.RaftAppliedIndex > etcdLearnerLagMaxIndex {
			return fmt.Sprintf("learner %s raft lag=%d (>%d)",
				etcdmaint.FormatMemberID(m.ID), ls.RaftIndex-ls.RaftAppliedIndex, etcdLearnerLagMaxIndex)
		}
		if leaderRev > 0 && (ls.Revision == 0 || leaderRev-ls.Revision > etcdLearnerLagMaxRev) {
			return fmt.Sprintf("learner %s revision lag=%d (>%d)",
				etcdmaint.FormatMemberID(m.ID), leaderRev-ls.Revision, etcdLearnerLagMaxRev)
		}
	}
	return ""
}

func (c *GuardCheck) bumpLeaderDeferCycle() (shouldDefer bool, count int) {
	c.haMu.Lock()
	defer c.haMu.Unlock()
	c.leaderDeferCycles++
	if c.leaderDeferCycles <= etcdLeaderDeferCycles {
		return true, c.leaderDeferCycles
	}
	return false, c.leaderDeferCycles
}

func (c *GuardCheck) resetLeaderDeferCycle() {
	c.haMu.Lock()
	c.leaderDeferCycles = 0
	c.haMu.Unlock()
}

func (c *GuardCheck) acquireDefragLease(ctx context.Context) (acquired bool, msg, cycleLabel string) {
	nodeName := strings.TrimSpace(c.d.Cfg.NodeName)
	if nodeName == "" {
		return false, "etcdguard: HA proactive frag defrag blocked (fail-closed) — NodeName empty", "lease_error"
	}
	cs, err := c.d.EnsureKubeClient()
	if err != nil {
		return false, fmt.Sprintf("etcdguard: HA proactive frag defrag blocked (fail-closed) — kubernetes client unavailable: %v", err), "lease_error"
	}

	lctx, cancel := context.WithTimeout(ctx, etcdDefragLeaseCallTimeout)
	defer cancel()
	leases := cs.CoordinationV1().Leases(etcdDefragLeaseNamespace)
	now := c.d.Cfg.Clock.Now()
	nowMT := metav1.NewMicroTime(now)

	existing, gerr := leases.Get(lctx, etcdDefragLeaseName, metav1.GetOptions{})
	if gerr != nil {
		if !apierrors.IsNotFound(gerr) {
			return false, fmt.Sprintf("etcdguard: get defrag Lease failed (fail-closed): %v", gerr), "lease_error"
		}
		fresh := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      etcdDefragLeaseName,
				Namespace: etcdDefragLeaseNamespace,
				Annotations: map[string]string{
					etcdDefragLeaseStateAnno: "active",
				},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To(nodeName),
				LeaseDurationSeconds: ptr.To(etcdDefragLeaseTTLSeconds),
				AcquireTime:          &nowMT,
				RenewTime:            &nowMT,
			},
		}
		if _, cerr := leases.Create(lctx, fresh, metav1.CreateOptions{}); cerr != nil {
			if apierrors.IsAlreadyExists(cerr) || apierrors.IsConflict(cerr) {
				return false, "etcdguard: HA defrag Lease contended on create — deferring", "defrag_lease_busy"
			}
			return false, fmt.Sprintf("etcdguard: create defrag Lease failed (fail-closed): %v", cerr), "lease_error"
		}
		return true, "", ""
	}

	if why, busy := checkLeaseBusy(existing, nodeName, now); busy {
		return false, why, "defrag_lease_busy"
	}

	updated := existing.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	prevHolder := ptr.Deref(existing.Spec.HolderIdentity, "")
	if prevHolder != "" && prevHolder != nodeName {
		transitions := ptr.Deref(existing.Spec.LeaseTransitions, 0) + 1
		updated.Spec.LeaseTransitions = &transitions
	}
	if prevHolder != nodeName || updated.Spec.AcquireTime == nil {
		updated.Spec.AcquireTime = &nowMT
	}
	updated.Spec.HolderIdentity = ptr.To(nodeName)
	updated.Spec.LeaseDurationSeconds = ptr.To(etcdDefragLeaseTTLSeconds)
	updated.Spec.RenewTime = &nowMT
	updated.Annotations[etcdDefragLeaseStateAnno] = "active"
	delete(updated.Annotations, etcdDefragLeaseFinishedAnno)

	if _, uerr := leases.Update(lctx, updated, metav1.UpdateOptions{}); uerr != nil {
		if apierrors.IsConflict(uerr) {
			return false, "etcdguard: HA defrag Lease contended on update — deferring", "defrag_lease_busy"
		}
		return false, fmt.Sprintf("etcdguard: update defrag Lease failed (fail-closed): %v", uerr), "lease_error"
	}
	return true, "", ""
}

func checkLeaseBusy(lease *coordinationv1.Lease, nodeName string, now time.Time) (string, bool) {
	if lease == nil {
		return "", false
	}
	annos := lease.Annotations
	if finishedRaw := annos[etcdDefragLeaseFinishedAnno]; finishedRaw != "" {
		if finishedAt, err := time.Parse(time.RFC3339Nano, finishedRaw); err == nil {
			if rem := finishedAt.Add(etcdDefragSettleGap).Sub(now); rem > 0 {
				return fmt.Sprintf("etcdguard: HA defrag Lease in 2m post-defrag settle gap (%s remaining)", rem.Round(time.Second)), true
			}
		}
	}
	if annos[etcdDefragLeaseStateAnno] == "settling" && lease.Spec.RenewTime != nil {
		if rem := lease.Spec.RenewTime.Add(etcdDefragSettleGap).Sub(now); rem > 0 {
			return fmt.Sprintf("etcdguard: HA defrag Lease in 2m post-defrag settle gap (%s remaining)", rem.Round(time.Second)), true
		}
	}

	holder := ptr.Deref(lease.Spec.HolderIdentity, "")
	if holder == "" || holder == nodeName {
		return "", false
	}
	ttl := etcdDefragLeaseTTL
	if durSec := ptr.Deref(lease.Spec.LeaseDurationSeconds, 0); durSec > 0 {
		ttl = time.Duration(durSec) * time.Second
	}
	var ref time.Time
	switch {
	case lease.Spec.RenewTime != nil:
		ref = lease.Spec.RenewTime.Time
	case lease.Spec.AcquireTime != nil:
		ref = lease.Spec.AcquireTime.Time
	}
	if !ref.IsZero() && now.Before(ref.Add(ttl)) {
		return fmt.Sprintf("etcdguard: HA defrag Lease currently held by %q (%s remaining)",
			holder, ref.Add(ttl).Sub(now).Round(time.Second)), true
	}
	return "", false
}

func (c *GuardCheck) releaseDefragLease(ctx context.Context, enforceSettle bool) {
	nodeName := strings.TrimSpace(c.d.Cfg.NodeName)
	if nodeName == "" {
		return
	}
	cs, err := c.d.EnsureKubeClient()
	if err != nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), etcdDefragLeaseCallTimeout)
	defer cancel()
	leases := cs.CoordinationV1().Leases(etcdDefragLeaseNamespace)
	existing, err := leases.Get(rctx, etcdDefragLeaseName, metav1.GetOptions{})
	if err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: get defrag Lease for release failed: %v", err))
		return
	}
	if ptr.Deref(existing.Spec.HolderIdentity, "") != nodeName ||
		existing.Annotations[etcdDefragLeaseStateAnno] != "active" {
		return
	}
	now := c.d.Cfg.Clock.Now()
	nowMT := metav1.NewMicroTime(now)
	updated := existing.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Spec.HolderIdentity = ptr.To("")
	updated.Spec.RenewTime = &nowMT
	if enforceSettle {
		updated.Annotations[etcdDefragLeaseStateAnno] = "settling"
		updated.Annotations[etcdDefragLeaseFinishedAnno] = now.UTC().Format(time.RFC3339Nano)
	} else {
		updated.Annotations[etcdDefragLeaseStateAnno] = "idle"
		delete(updated.Annotations, etcdDefragLeaseFinishedAnno)
	}
	if _, uerr := leases.Update(rctx, updated, metav1.UpdateOptions{}); uerr != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: release defrag Lease failed: %v", uerr))
	}
}

// renewDefragLeaseLoop periodically refreshes Spec.RenewTime while this node
// still actively holds the HA defrag Lease (HolderIdentity == nodeName and
// defrag-state == "active"). Losing ownership cancels gcancel so the in-flight
// local defrag aborts immediately. Exiting closes done so callers join before
// calling releaseDefragLease.
func (c *GuardCheck) renewDefragLeaseLoop(
	rctx context.Context,
	gcancel context.CancelFunc,
	done chan struct{},
	cs kubernetes.Interface,
	nodeName string,
	interval time.Duration,
) {
	defer close(done)
	if interval <= 0 {
		interval = etcdDefragLeaseRenewInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	lastRenewOK := c.d.Cfg.Clock.Now()
	for {
		select {
		case <-rctx.Done():
			return
		case <-ticker.C:
			attemptAt := c.d.Cfg.Clock.Now()
			lost, err := c.renewDefragLeaseOnce(rctx, cs, nodeName)
			if rctx.Err() != nil {
				return
			}
			if lost {
				c.d.State.AppendLogWarn("etcdguard: HA defrag Lease ownership lost — cancelling local defrag")
				gcancel()
				return
			}
			if err != nil {
				if elapsed := c.d.Cfg.Clock.Now().Sub(lastRenewOK); elapsed >= etcdDefragLeaseTTL-interval {
					c.d.State.AppendLogWarn(fmt.Sprintf(
						"etcdguard: HA defrag Lease renewal failed past safe TTL margin (%s >= %s) — cancelling local defrag: %v",
						elapsed.Round(time.Second), (etcdDefragLeaseTTL - interval).Round(time.Second), err))
					gcancel()
					return
				}
				c.d.State.AppendLogWarn(fmt.Sprintf("etcdguard: renew defrag Lease failed (retrying): %v", err))
				continue
			}
			lastRenewOK = attemptAt
		}
	}
}

func (c *GuardCheck) renewDefragLeaseOnce(
	ctx context.Context,
	cs kubernetes.Interface,
	nodeName string,
) (lost bool, err error) {
	if nodeName == "" {
		return true, nil
	}
	leases := cs.CoordinationV1().Leases(etcdDefragLeaseNamespace)
	const maxRetries = 3
	for range maxRetries {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		lctx, cancel := context.WithTimeout(ctx, etcdDefragLeaseCallTimeout)
		existing, gerr := leases.Get(lctx, etcdDefragLeaseName, metav1.GetOptions{})
		if gerr != nil {
			cancel()
			if apierrors.IsNotFound(gerr) {
				return true, nil
			}
			return false, gerr
		}
		if ptr.Deref(existing.Spec.HolderIdentity, "") != nodeName ||
			existing.Annotations[etcdDefragLeaseStateAnno] != "active" {
			cancel()
			return true, nil
		}
		nowMT := metav1.NewMicroTime(c.d.Cfg.Clock.Now())
		updated := existing.DeepCopy()
		updated.Spec.RenewTime = &nowMT
		updated.Spec.LeaseDurationSeconds = ptr.To(etcdDefragLeaseTTLSeconds)
		_, uerr := leases.Update(lctx, updated, metav1.UpdateOptions{})
		cancel()
		if uerr == nil {
			return false, nil
		}
		if apierrors.IsNotFound(uerr) {
			return true, nil
		}
		if apierrors.IsConflict(uerr) {
			continue
		}
		return false, uerr
	}
	return false, errors.New("renew defrag Lease: conflict retries exhausted")
}

// startDefragLeaseRenewer spawns the HA defrag Lease renewal loop and returns a
// deterministic cleanup function that stops and joins the renewal goroutine
// before releasing the Lease.
func (c *GuardCheck) startDefragLeaseRenewer(
	ctx, gctx context.Context, gcancel context.CancelFunc,
) func(rescueAttempted bool) {
	rctx, rcancel := context.WithCancel(gctx)
	renewDone := make(chan struct{})
	nodeName := strings.TrimSpace(c.d.Cfg.NodeName)
	interval := c.d.Cfg.EtcdGuard.DefragLeaseRenewInterval
	if cs, cerr := c.d.EnsureKubeClient(); cerr != nil {
		close(renewDone)
	} else {
		go c.renewDefragLeaseLoop(rctx, gcancel, renewDone, cs, nodeName, interval)
	}
	return func(rescueAttempted bool) {
		// Deterministically stop and join renewal before releasing the Lease.
		rcancel()
		<-renewDone
		c.releaseDefragLease(ctx, rescueAttempted)
	}
}

// moveLeaderBeforeDefrag transfers Raft leadership to followerID and confirms
// via `endpoint status` that the local member is no longer the Raft leader
// before allowing proactive online defrag on the former leader. Returns false
// (hard-abort) if move-leader fails or leadership transfer is not confirmed.
func (c *GuardCheck) moveLeaderBeforeDefrag(ctx context.Context, st etcdStatusInfo, followerID uint64) bool {
	if st.memberID == 0 || st.memberID != st.leader {
		return true
	}
	if followerID == 0 {
		c.d.State.AppendLogWarn("etcdguard: blocking leader defrag — no healthy follower target for move-leader")
		return false
	}
	followerHex := etcdmaint.FormatMemberID(followerID)
	if _, err := c.d.Cfg.EtcdctlFn(ctx, "move-leader", followerHex); err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: move-leader -> %s failed — aborting leader online defrag: %v", followerHex, err))
		return false
	}
	for attempt := range etcdMoveLeaderVerifyPolls {
		if ctx.Err() != nil {
			return false
		}
		if st2, serr := c.etcdStatus(ctx); serr == nil && st2.leader != 0 && st2.leader != st.memberID {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: etcdguard move-leader -> %s confirmed (new leader=%s) before leader online defrag",
				followerHex, etcdmaint.FormatMemberID(st2.leader)))
			c.d.Actions.WithLabelValues(cdeps.CheckEtcd, "move_leader").Inc()
			return true
		}
		if attempt+1 < etcdMoveLeaderVerifyPolls && c.d.Cfg.SleepFn != nil {
			c.d.Cfg.SleepFn(etcdMoveLeaderVerifyStep)
		}
	}
	c.d.State.AppendLogWarn(fmt.Sprintf(
		"etcdguard: move-leader -> %s not confirmed via endpoint status (local member %s still leader) — aborting leader online defrag",
		followerHex, etcdmaint.FormatMemberID(st.memberID)))
	return false
}

// pickHealthyFollowerForMoveLeader returns the ID of a confirmed-healthy
// voting follower, failing CLOSED (0) on any cluster health read error or when
// no peer is explicitly confirmed healthy.
func (c *GuardCheck) pickHealthyFollowerForMoveLeader(
	ctx context.Context, st etcdStatusInfo, members []etcdmaint.MemberInfo,
) uint64 {
	if st.memberID == 0 || st.memberID != st.leader {
		return 0
	}
	healthEntries, err := c.etcdClusterHealth(ctx)
	if err != nil || len(healthEntries) == 0 {
		return 0
	}
	healthByURL := make(map[string]etcdmaint.EndpointHealth, len(healthEntries))
	for _, h := range healthEntries {
		healthByURL[normalizeEndpointURL(h.Endpoint)] = h
	}
	for _, m := range members {
		if m.IsLearner || m.ID == st.memberID {
			continue
		}
		for _, cu := range m.ClientURLs {
			if h, ok := healthByURL[normalizeEndpointURL(cu)]; ok && h.Health {
				return m.ID
			}
		}
	}
	return 0
}

// waitNospaceHAStagger returns true if this member's deterministic sorted
// memberID slot (idx * 90s) is ready for NOSPACE recovery. Never calls K8s
// apiserver because Lease writes fail while etcd holds NOSPACE.
func (c *GuardCheck) waitNospaceHAStagger(ctx context.Context, st etcdStatusInfo) bool {
	if st.memberID == 0 {
		return true
	}
	members, err := c.etcdMembers(ctx)
	if err != nil || len(members) <= 1 {
		return true
	}
	return c.waitHAStaggerWithMembers(st, members)
}

func (c *GuardCheck) waitHAStaggerWithMembers(st etcdStatusInfo, members []etcdmaint.MemberInfo) bool {
	if st.memberID == 0 || len(members) <= 1 {
		return true
	}
	sorted := slices.Clone(members)
	slices.SortFunc(sorted, func(a, b etcdmaint.MemberInfo) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	slotIdx := -1
	for i, m := range sorted {
		if m.ID == st.memberID {
			slotIdx = i
			break
		}
	}
	if slotIdx <= 0 {
		return true
	}
	delay := time.Duration(slotIdx) * etcdNospaceSlotWidth
	if _, ready := c.d.State.ConfirmMarker(cdeps.FileFirstSeenEtcdNospace, delay); !ready {
		c.d.State.SuspectLog(cdeps.CheckEtcd+"-nospace-stagger", fmt.Sprintf(
			"etcdguard: NOSPACE HA stagger deferring member=%s slot=%d/%d (wait %s)",
			etcdmaint.FormatMemberID(st.memberID), slotIdx, len(sorted), delay),
			etcdNospaceSlotWidth)
		c.d.Cycles.WithLabelValues(cdeps.CheckEtcd, "nospace_stagger").Inc()
		return false
	}
	c.d.State.ClearBudget(cdeps.FileFirstSeenEtcdNospace)
	return true
}
