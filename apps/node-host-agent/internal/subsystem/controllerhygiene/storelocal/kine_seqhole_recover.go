// kine_seqhole_recover.go — W17-P0-3: Opt-in Lease-serialized
// k0scontroller recovery when KineSequenceHoleBurnStorm pairs with
// ApiserverWatchCacheWedged (k3s-io/kine#754).
//
// Default behavior (NODE_HOST_AGENT_KINE_SEQHOLE_RECOVER_ENABLED=false) is
// strictly observe-only: structured suspect log, Warning Event, and S4
// escalation.
//
// When explicitly opted in (RecoverEnabled == true) AND both
// ApiserverWatchCacheWedged (state-apiserver-cache-wedged) and
// KineSequenceHoleBurnStorm are active:
//  1. Enforce 30m per-node cooldown (last-kine-seqhole-recover).
//  2. Enforce HoldLocalAction maintenance hold (fail-closed).
//  3. Require >= 2 healthy API backends (fail-closed on unreadable endpoints
//     or single-controller topology).
//  4. Serialize k0scontroller restart 1-at-a-time via K8s Lease
//     kube-system/node-host-agent-kine-seqhole-recover (5m TTL + 2m settle gap,
//     mirroring etcdguard_ha.go).
package storelocal

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	kineSeqHoleLeaseNamespace    = "kube-system"
	kineSeqHoleLeaseName         = "node-host-agent-kine-seqhole-recover"
	kineSeqHoleLeaseTTL          = 5 * time.Minute
	kineSeqHoleLeaseTTLSeconds   = int32(300)
	kineSeqHoleLeaseSettleGap    = 2 * time.Minute
	kineSeqHoleLeaseStateAnno    = "node-host-agent/seqhole-recover-state"
	kineSeqHoleLeaseFinishedAnno = "node-host-agent/seqhole-recover-finished-at"
	kineSeqHoleCallTimeout       = 10 * time.Second

	kineSeqHoleEventMaxAge       = 15 * time.Minute
	kineSeqHoleReasonStorm       = "KineSequenceHoleBurnStorm"
	kineSeqHoleReasonObserve     = "KineSequenceHoleBurnStormObserved"
	kineSeqHoleActionObserve     = "KineSequenceHoleObserve"
	kineSeqHoleReasonRecover     = "KineSequenceHoleRecovery"
	kineSeqHoleObserveBudgetFile = "last-kine-seqhole-observe-event"
	kineSeqHoleLogKey            = "kine-seqhole-recover"
	kineSeqHoleEventPageLimit    = 100
	kineSeqHoleEventMaxPages     = 5
)

func (c *TTLCheck) checkKineSeqHoleRecovery(ctx context.Context) {
	if c == nil || c.d == nil || ctx.Err() != nil {
		return
	}
	// Fast path: only evaluate KineSequenceHoleBurnStorm pairing when the
	// local apiserver watch-cache is actively wedged (zero extra API calls
	// on healthy cycles).
	if !c.d.State.Exists(cdeps.StateCacheWedged) {
		return
	}
	storm, stormDetail := c.kineSeqHoleBurnStormActive(ctx)
	if !storm {
		return
	}

	if !c.d.Cfg.KineSeqHole.RecoverEnabled {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-observe", fmt.Sprintf(
			"suspect: %s paired with ApiserverWatchCacheWedged (%s) — observe-only (opt-in recovery disabled)",
			kineSeqHoleReasonStorm, stormDetail),
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_observe").Inc()
		if c.d.State.RateTrySpend(kineSeqHoleObserveBudgetFile, c.d.Cfg.SuspectLogCadence) {
			if cs, err := c.d.EnsureKubeClient(); err == nil {
				// Use a distinct observe Reason (not KineSequenceHoleBurnStorm)
				// so observe-only events never fill the storm query window and
				// blind storm recovery.
				c.emitSeqHoleWarningEvent(ctx, cs, kineSeqHoleReasonObserve, kineSeqHoleActionObserve, fmt.Sprintf(
					"KineSequenceHoleBurnStorm paired with ApiserverWatchCacheWedged on %s (%s); opt-in Lease-serialized recovery disabled (observe-only).",
					c.d.Cfg.NodeName, stormDetail))
			}
			c.d.EscalateLatch(
				kineSeqHoleReasonStorm,
				fmt.Sprintf("KineSequenceHoleBurnStorm + ApiserverWatchCacheWedged on %s (%s)", c.d.Cfg.NodeName, stormDetail),
				"Verify Kine PostgreSQL sequence-hole burn rate and enable opt-in Lease-serialized recovery or bounce wedged k0scontroller 1-at-a-time.",
			)
		}
		return
	}

	cooldown := c.d.Cfg.KineSeqHole.Cooldown
	if cooldown <= 0 {
		cooldown = cdeps.DefaultKineSeqHoleRecoverCooldown
	}
	if !c.d.State.RateOK(cdeps.FileRateKineSeqHoleRecover, cooldown) ||
		!c.d.State.RateOK(cdeps.FileRateRestart, cooldown) {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-cooldown", fmt.Sprintf(
			"suspect: %s + ApiserverWatchCacheWedged but in per-node restart/recovery cooldown (<%dm), skip",
			kineSeqHoleReasonStorm, int(cooldown.Minutes())), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_cooldown").Inc()
		return
	}

	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-hold", fmt.Sprintf(
			"suspect: %s + ApiserverWatchCacheWedged — HoldLocalAction maintenance hold active, skipping controller restart",
			kineSeqHoleReasonStorm), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_maint_hold").Inc()
		return
	}

	if c.d.SingleController() {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-quorum", fmt.Sprintf(
			"suspect: %s + ApiserverWatchCacheWedged blocked on single-controller topology (require >=2 healthy API backends)",
			kineSeqHoleReasonStorm), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_quorum_hold").Inc()
		return
	}

	ready, ok := c.readyAPIBackendsCount(ctx)
	if !ok || ready < 2 {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-quorum", fmt.Sprintf(
			"suspect: %s + ApiserverWatchCacheWedged blocked — healthy API backends=%d (ok=%v), require >=2",
			kineSeqHoleReasonStorm, ready, ok), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_quorum_hold").Inc()
		return
	}

	nodeName := strings.TrimSpace(c.d.Cfg.NodeName)
	if nodeName == "" {
		c.d.State.AppendLogWarn("kine-seqhole: recovery blocked (fail-closed) — NodeName empty")
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_lease_error").Inc()
		return
	}
	cs, err := c.d.EnsureKubeClient()
	if err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"kine-seqhole: recovery blocked (fail-closed) — kubernetes client unavailable: %v", err))
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_lease_error").Inc()
		return
	}

	held, msg, label := c.acquireSeqHoleLease(ctx, cs, nodeName)
	if !held {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-lease", msg, c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, label).Inc()
		return
	}

	enforceSettle := false
	defer func() {
		c.releaseSeqHoleLease(ctx, cs, nodeName, enforceSettle)
	}()

	if ctx.Err() != nil {
		return
	}
	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog(kineSeqHoleLogKey+"-hold", fmt.Sprintf(
			"suspect: %s + ApiserverWatchCacheWedged — HoldLocalAction maintenance hold active, releasing Lease",
			kineSeqHoleReasonStorm), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_maint_hold").Inc()
		return
	}
	if !c.d.State.RateOK(cdeps.FileRateKineSeqHoleRecover, cooldown) ||
		!c.d.State.RateTrySpend(cdeps.FileRateRestart, cooldown) {
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_cooldown").Inc()
		return
	}
	c.d.State.RateSpend(cdeps.FileRateKineSeqHoleRecover)

	// Enforce the 2m post-restart settle gap once Restart is initiated:
	// a timeout or D-Bus error mid-restart can still leave k0scontroller
	// restarting, so peers must not bounce concurrently.
	enforceSettle = true
	if err := c.d.Restart(ctx, c.d.Cfg.RestartUnit); err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"kine-seqhole: restart %s failed: %v", c.d.Cfg.RestartUnit, err))
		c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_restart_fail").Inc()
		return
	}
	summary := fmt.Sprintf(
		"ACTION: restarting %s - %s + ApiserverWatchCacheWedged (lease-serialized, ready_backends=%d, %s)",
		c.d.Cfg.RestartUnit, kineSeqHoleReasonStorm, ready, stormDetail)
	c.d.State.AppendLog(summary)
	c.d.Actions.WithLabelValues(cdeps.CheckKineTTL, "seqhole_restart_controller").Inc()
	c.emitSeqHoleWarningEvent(ctx, cs, kineSeqHoleReasonRecover, kineSeqHoleReasonRecover, summary)
	c.d.EscalateLatch(
		kineSeqHoleReasonRecover,
		summary,
		"Lease-serialized k0scontroller bounce triggered for KineSequenceHoleBurnStorm + ApiserverWatchCacheWedged; verify watch stream recovery and remaining HA controllers.",
	)
}

func (c *TTLCheck) kineSeqHoleBurnStormActive(ctx context.Context) (bool, string) {
	if c.d.ReadState(cdeps.FileKineSeqHoleBurnStorm) != "" || c.d.State.Exists(cdeps.FileKineSeqHoleBurnStorm) {
		return true, "local-watchdog-marker"
	}
	if guardDir := strings.TrimSpace(c.d.Cfg.KineSeqHole.GuardStateDir); guardDir != "" {
		p := filepath.Join(guardDir, latchdefs.LatchFilePrefix+cdeps.FileKineSeqHoleBurnStorm)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return true, "local-kinedb-guard-latch"
		}
	}
	cs, err := c.d.EnsureKubeClient()
	if err != nil {
		return false, ""
	}
	ectx, cancel := context.WithTimeout(ctx, kineSeqHoleCallTimeout)
	defer cancel()
	now := c.d.Cfg.Clock.Now()
	// Query EventsV1 only (not both EventsV1 and CoreV1) with bounded
	// pagination so older storm events cannot hide a fresh one behind a
	// tiny Limit.
	for _, ns := range []string{"default", "kube-system", "node-ops"} {
		cont := ""
		for range kineSeqHoleEventMaxPages {
			opts := metav1.ListOptions{
				FieldSelector: "reason=" + kineSeqHoleReasonStorm,
				Limit:         kineSeqHoleEventPageLimit,
				Continue:      cont,
			}
			evs, lerr := cs.EventsV1().Events(ns).List(ectx, opts)
			if lerr != nil {
				break
			}
			for i := range evs.Items {
				ev := &evs.Items[i]
				if ev.Reason != kineSeqHoleReasonStorm || ev.Type != corev1.EventTypeWarning || ev.Action == kineSeqHoleActionObserve {
					continue
				}
				ts := seqHoleEventTimestamp(ev)
				if isFreshSeqHoleTimestamp(ts, now) {
					return true, fmt.Sprintf("k8s-eventsv1:%s/%s", ns, ev.Name)
				}
			}
			if evs.Continue == "" {
				break
			}
			cont = evs.Continue
		}
	}
	return false, ""
}

func seqHoleEventTimestamp(ev *eventsv1.Event) time.Time {
	var newest time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (newest.IsZero() || t.After(newest)) {
			newest = t
		}
	}
	if ev.Series != nil {
		consider(ev.Series.LastObservedTime.Time)
	}
	consider(ev.DeprecatedLastTimestamp.Time)
	consider(ev.EventTime.Time)
	consider(ev.CreationTimestamp.Time)
	return newest
}

func isFreshSeqHoleTimestamp(ts, now time.Time) bool {
	if ts.IsZero() {
		return false
	}
	if ts.After(now.Add(time.Minute)) {
		return false
	}
	return now.Sub(ts) <= kineSeqHoleEventMaxAge
}

func (c *TTLCheck) readyAPIBackendsCount(ctx context.Context) (int, bool) {
	if ready, ok := c.d.APIServerReadyEndpoints(ctx); ok {
		return ready, true
	}
	cs, err := c.d.EnsureKubeClient()
	if err != nil {
		return 0, false
	}
	ectx, cancel := context.WithTimeout(ctx, kineSeqHoleCallTimeout)
	defer cancel()
	ep, err := cs.CoreV1().Endpoints("default").Get(ectx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return 0, false
	}
	seen := make(map[string]struct{})
	for _, sub := range ep.Subsets {
		for _, addr := range sub.Addresses {
			if addr.IP != "" {
				seen[addr.IP] = struct{}{}
			}
		}
	}
	return len(seen), true
}

func (c *TTLCheck) acquireSeqHoleLease(
	ctx context.Context, cs kubernetes.Interface, nodeName string,
) (acquired bool, msg, actionLabel string) {
	lctx, cancel := context.WithTimeout(ctx, kineSeqHoleCallTimeout)
	defer cancel()
	leases := cs.CoordinationV1().Leases(kineSeqHoleLeaseNamespace)
	now := c.d.Cfg.Clock.Now()
	nowMT := metav1.NewMicroTime(now)

	existing, gerr := leases.Get(lctx, kineSeqHoleLeaseName, metav1.GetOptions{})
	if gerr != nil {
		if !apierrors.IsNotFound(gerr) {
			return false, fmt.Sprintf("kine-seqhole: get Lease failed (fail-closed): %v", gerr), "seqhole_lease_error"
		}
		fresh := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      kineSeqHoleLeaseName,
				Namespace: kineSeqHoleLeaseNamespace,
				Annotations: map[string]string{
					kineSeqHoleLeaseStateAnno: "active",
				},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To(nodeName),
				LeaseDurationSeconds: ptr.To(kineSeqHoleLeaseTTLSeconds),
				AcquireTime:          &nowMT,
				RenewTime:            &nowMT,
			},
		}
		if _, cerr := leases.Create(lctx, fresh, metav1.CreateOptions{}); cerr != nil {
			if apierrors.IsAlreadyExists(cerr) || apierrors.IsConflict(cerr) {
				return false, "kine-seqhole: Lease contended on create — deferring", "seqhole_lease_busy"
			}
			return false, fmt.Sprintf("kine-seqhole: create Lease failed (fail-closed): %v", cerr), "seqhole_lease_error"
		}
		return true, "", ""
	}

	if why, busy := checkSeqHoleLeaseBusy(existing, nodeName, now); busy {
		return false, why, "seqhole_lease_busy"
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
	updated.Spec.LeaseDurationSeconds = ptr.To(kineSeqHoleLeaseTTLSeconds)
	updated.Spec.RenewTime = &nowMT
	updated.Annotations[kineSeqHoleLeaseStateAnno] = "active"
	delete(updated.Annotations, kineSeqHoleLeaseFinishedAnno)

	if _, uerr := leases.Update(lctx, updated, metav1.UpdateOptions{}); uerr != nil {
		if apierrors.IsConflict(uerr) {
			return false, "kine-seqhole: Lease contended on update — deferring", "seqhole_lease_busy"
		}
		return false, fmt.Sprintf("kine-seqhole: update Lease failed (fail-closed): %v", uerr), "seqhole_lease_error"
	}
	return true, "", ""
}

func checkSeqHoleLeaseBusy(lease *coordinationv1.Lease, nodeName string, now time.Time) (string, bool) {
	if lease == nil {
		return "", false
	}
	annos := lease.Annotations
	if finishedRaw := annos[kineSeqHoleLeaseFinishedAnno]; finishedRaw != "" {
		if finishedAt, err := time.Parse(time.RFC3339Nano, finishedRaw); err == nil {
			if rem := finishedAt.Add(kineSeqHoleLeaseSettleGap).Sub(now); rem > 0 {
				return fmt.Sprintf("kine-seqhole: Lease in 2m post-restart settle gap (%s remaining)", rem.Round(time.Second)), true
			}
		}
	}
	if annos[kineSeqHoleLeaseStateAnno] == "settling" && lease.Spec.RenewTime != nil {
		if rem := lease.Spec.RenewTime.Add(kineSeqHoleLeaseSettleGap).Sub(now); rem > 0 {
			return fmt.Sprintf("kine-seqhole: Lease in 2m post-restart settle gap (%s remaining)", rem.Round(time.Second)), true
		}
	}

	holder := ptr.Deref(lease.Spec.HolderIdentity, "")
	if holder == "" || holder == nodeName {
		return "", false
	}
	ttl := kineSeqHoleLeaseTTL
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
		return fmt.Sprintf("kine-seqhole: Lease currently held by %q (%s remaining)",
			holder, ref.Add(ttl).Sub(now).Round(time.Second)), true
	}
	return "", false
}

func (c *TTLCheck) releaseSeqHoleLease(
	ctx context.Context, cs kubernetes.Interface, nodeName string, enforceSettle bool,
) {
	if nodeName == "" || cs == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), kineSeqHoleCallTimeout)
	defer cancel()
	leases := cs.CoordinationV1().Leases(kineSeqHoleLeaseNamespace)
	existing, err := leases.Get(rctx, kineSeqHoleLeaseName, metav1.GetOptions{})
	if err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("kine-seqhole: get Lease for release failed: %v", err))
		return
	}
	if ptr.Deref(existing.Spec.HolderIdentity, "") != nodeName ||
		existing.Annotations[kineSeqHoleLeaseStateAnno] != "active" {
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
		updated.Annotations[kineSeqHoleLeaseStateAnno] = "settling"
		updated.Annotations[kineSeqHoleLeaseFinishedAnno] = now.UTC().Format(time.RFC3339Nano)
	} else {
		updated.Annotations[kineSeqHoleLeaseStateAnno] = "idle"
		delete(updated.Annotations, kineSeqHoleLeaseFinishedAnno)
	}
	if _, uerr := leases.Update(rctx, updated, metav1.UpdateOptions{}); uerr != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("kine-seqhole: release Lease failed: %v", uerr))
	}
}

func (c *TTLCheck) emitSeqHoleWarningEvent(ctx context.Context, cs kubernetes.Interface, reason, action, note string) {
	if cs == nil {
		return
	}
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), kineSeqHoleCallTimeout)
	defer cancel()
	now := c.d.Cfg.Clock.Now()
	nodeName := strings.TrimSpace(c.d.Cfg.NodeName)
	if nodeName == "" {
		nodeName = "unknown"
	}
	if action == "" {
		action = reason
	}
	const maxNote = 1024
	if len(note) > maxNote {
		note = note[:maxNote]
	}
	ev := &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s.%s.%x", nodeName, strings.ToLower(reason), now.UnixNano()),
			Namespace: "default",
		},
		EventTime:           metav1.NewMicroTime(now),
		Reason:              reason,
		Note:                note,
		Type:                corev1.EventTypeWarning,
		ReportingController: "node-host-agent",
		ReportingInstance:   nodeName,
		Action:              action,
		Regarding: corev1.ObjectReference{
			Kind: "Node",
			Name: nodeName,
		},
	}
	if _, err := cs.EventsV1().Events("default").Create(ectx, ev, metav1.CreateOptions{}); err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf("kine-seqhole: warning event create failed: %v", err))
	}
}
