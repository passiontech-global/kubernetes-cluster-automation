// lease.go — the coordination.k8s.io Lease holder gate: the acquire/
// renew loop type and the renew bookkeeping Cycle re-checks before
// every target.
package hubsync

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordclient "k8s.io/client-go/kubernetes/typed/coordination/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// lease is a minimal coordinationv1 Lease acquire/renew loop —
// deliberately not client-go's leaderelection package: hubsync needs
// only "am I the holder" gating, not callback-driven leader lifecycle.
// Conventions follow client-go: LeaseDurationSeconds advertises how
// long a dead holder's claim is honoured, RenewTime is the last
// holder heartbeat, LeaseTransitions counts handoffs.
type lease struct {
	leases   coordclient.LeaseInterface
	name     string
	identity string
	duration time.Duration
	now      timex.Clock

	mu              sync.Mutex
	opMu            sync.Mutex // serializes lease API read-modify-write against breaker annotation updates
	observedHolder  string
	observedRenew   time.Time
	observedDur     time.Duration
	peerDeadline    time.Time
	observedLastNow time.Time
}

// leaseOpTimeout bounds every single Lease API call. Without it a
// hung apiserver TCP connection (conntrack-blackhole, apiserver
// wedge) parks renew on the bare supervisor ctx — s.held stays true
// while the real Lease lapses and a second pod takes over, leaving
// two holders converging the same targets (split-brain).
const leaseOpTimeout = 10 * time.Second

// leaseGet/leaseCreate/leaseUpdate run one Lease call under
// leaseOpTimeout — a cancelled parent ctx still passes through.
func (l *lease) leaseGet(ctx context.Context) (*coordv1.Lease, error) {
	octx, cancel := context.WithTimeout(ctx, leaseOpTimeout)
	defer cancel()
	return l.leases.Get(octx, l.name, metav1.GetOptions{})
}

func (l *lease) leaseCreate(ctx context.Context, lease *coordv1.Lease) error {
	octx, cancel := context.WithTimeout(ctx, leaseOpTimeout)
	defer cancel()
	_, err := l.leases.Create(octx, lease, metav1.CreateOptions{})
	return err
}

func (l *lease) leaseUpdate(ctx context.Context, lease *coordv1.Lease) error {
	octx, cancel := context.WithTimeout(ctx, leaseOpTimeout)
	defer cancel()
	_, err := l.leases.Update(octx, lease, metav1.UpdateOptions{})
	return err
}

func (l *lease) clearObservation() {
	l.mu.Lock()
	l.observedHolder = ""
	l.observedRenew = time.Time{}
	l.observedDur = 0
	l.peerDeadline = time.Time{}
	l.observedLastNow = time.Time{}
	l.mu.Unlock()
}

func (l *lease) peerExpired(holder string, cur *coordv1.Lease, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur.Spec.RenewTime == nil || cur.Spec.LeaseDurationSeconds == nil {
		l.observedHolder = holder
		l.observedRenew = time.Time{}
		l.observedDur = 0
		l.peerDeadline = time.Time{}
		l.observedLastNow = now
		return true
	}
	dur := time.Duration(*cur.Spec.LeaseDurationSeconds) * time.Second
	if dur < 0 {
		dur = 0
	}
	curRenew := cur.Spec.RenewTime.Time
	if !l.observedLastNow.IsZero() && now.Before(l.observedLastNow) {
		// Wall-only clock stepped backward: shift peerDeadline back so a
		// dead peer's remaining window does not stretch.
		l.peerDeadline = l.peerDeadline.Add(-l.observedLastNow.Sub(now))
	}
	switch {
	case holder != l.observedHolder || l.observedRenew.IsZero():
		rem := curRenew.Add(dur).Sub(now)
		if rem < 0 {
			rem = 0
		} else if rem > dur {
			rem = dur
		}
		l.observedHolder = holder
		l.observedRenew = curRenew
		l.observedDur = dur
		l.peerDeadline = now.Add(rem)
	case curRenew.After(l.observedRenew):
		// Peer actively renewed since last observation — grant full local dur
		// regardless of wall-clock skew between nodes.
		l.observedRenew = curRenew
		l.observedDur = dur
		l.peerDeadline = now.Add(dur)
	case curRenew.Before(l.observedRenew):
		rem := curRenew.Add(dur).Sub(now)
		if rem < 0 {
			rem = 0
		} else if rem > dur {
			rem = dur
		}
		l.observedRenew = curRenew
		l.observedDur = dur
		l.peerDeadline = now.Add(rem)
	default:
		if dur != l.observedDur {
			l.peerDeadline = l.peerDeadline.Add(dur - l.observedDur)
			l.observedDur = dur
		}
	}
	l.observedLastNow = now
	return !now.Before(l.peerDeadline)
}

// renew performs one acquire/renew step and reports whether the
// caller holds the lease after it, plus the moment the claim lapses
// (captured BEFORE the API call with monotonic readings intact so API
// latency and NTP steps cannot extend our local hold past the server's
// RenewTime + dur). API errors and Update conflicts are logged by the
// caller and simply yield "not held" — the next RenewInterval tick retries.
func (l *lease) renew(ctx context.Context) (bool, time.Time, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	reqStart := l.now()
	durSec := int32(l.duration.Round(time.Second).Seconds())
	if durSec <= 0 {
		durSec = 1
	}
	dur := time.Duration(durSec) * time.Second
	// Preserve Go monotonic readings from reqStart (do NOT derive from mt.Time).
	expiresAt := reqStart.Add(dur)

	cur, err := l.leaseGet(ctx)
	switch {
	case apierrors.IsNotFound(err):
		l.clearObservation()
		mt := metav1.NewMicroTime(reqStart)
		err = l.leaseCreate(ctx, &coordv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: l.name},
			Spec: coordv1.LeaseSpec{
				HolderIdentity:       &l.identity,
				LeaseDurationSeconds: &durSec,
				AcquireTime:          &mt,
				RenewTime:            &mt,
			},
		})
		if err != nil {
			// Another pod won the create race — we're not the holder.
			return false, time.Time{}, err
		}
		return true, expiresAt, nil
	case err != nil:
		return false, time.Time{}, err
	}

	holder := ""
	if cur.Spec.HolderIdentity != nil {
		holder = *cur.Spec.HolderIdentity
	}
	expired := true
	if holder != "" && holder != l.identity {
		expired = l.peerExpired(holder, cur, reqStart)
	} else {
		l.clearObservation()
	}

	mt := metav1.NewMicroTime(reqStart)
	switch {
	case holder == l.identity:
		// Heartbeat — also adopt a changed configured duration,
		// which would otherwise only take effect on takeover.
		cur.Spec.RenewTime = &mt
		if cur.Spec.LeaseDurationSeconds == nil ||
			*cur.Spec.LeaseDurationSeconds != durSec {
			cur.Spec.LeaseDurationSeconds = &durSec
		}
		if err := l.leaseUpdate(ctx, cur); err != nil {
			return false, time.Time{}, fmt.Errorf("renew lease: %w", err)
		}
		return true, expiresAt, nil
	case expired || holder == "":
		// Take over a dead/absent holder — optimistic concurrency on
		// resourceVersion arbitrates simultaneous takeovers.
		trans := int32(1)
		if cur.Spec.LeaseTransitions != nil {
			trans = *cur.Spec.LeaseTransitions + 1
		}
		cur.Spec.HolderIdentity = &l.identity
		cur.Spec.LeaseDurationSeconds = &durSec
		cur.Spec.AcquireTime = &mt
		cur.Spec.RenewTime = &mt
		cur.Spec.LeaseTransitions = &trans
		if err := l.leaseUpdate(ctx, cur); err != nil {
			return false, time.Time{}, fmt.Errorf("acquire lease: %w", err)
		}
		l.clearObservation()
		return true, expiresAt, nil
	default:
		return false, time.Time{}, nil
	}
}

// leaseLoop is the dedicated lease heartbeater (BUG-H3): acquire or
// renew every RenewInterval on its own goroutine, decoupled from
// Cycle, so a slow WAN sync can't drop the 60s lease. A fresh hold
// kicks an immediate converge through cycleCh.
func (s *Syncer) leaseLoop(ctx context.Context) {
	defer s.leaseArmed.Store(false)
	defer func() {
		// Same single-flight reasoning as the feeder panic-recovery
		// in controllerhygiene — a defect here must not kill the
		// daemon, and a dead renewer fails safe (the lease lapses
		// rather than two pods holding it).
		if r := recover(); r != nil {
			s.cfg.Log.Error("hubsync: lease loop panicked — heartbeats stop, lease will lapse",
				"panic", r, "stack", string(debug.Stack()))
		}
	}()
	for {
		if s.ensureKey() && s.renewLease(ctx) && s.freshHold() {
			select {
			case s.cycleCh <- struct{}{}:
			default:
			}
		}
		t := time.NewTimer(s.cfg.RenewInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			s.closeBastions()
			return
		case <-t.C:
		}
	}
}

// leaseHeld reports whether we still own the converge singleton —
// the flag must be set AND the claim must not have lapsed. The
// expiry half is what actually prevents split-brain: `held` is only
// refreshed by renewLease, so a stalled renewer (dead apiserver conn
// before the op timeouts, a panicked loop) leaves it true forever —
// while the real Lease lapses and a second pod takes over. Cycle
// re-checks this before EVERY target, not just at cycle start.
func (s *Syncer) leaseHeld() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.held {
		return false
	}
	now := s.cfg.Clock.Now()
	if !s.leaseLastNow.IsZero() {
		if now.Before(s.leaseLastNow) {
			// Wall-only fake clock stepped backward: shift expiry back by the
			// jump so the remaining local hold never expands.
			s.leaseExpiresAt = s.leaseExpiresAt.Add(-s.leaseLastNow.Sub(now))
		}
		s.leaseLastNow = now
	}
	return now.Before(s.leaseExpiresAt)
}

// freshHold reports whether the lease is held but no cycle ran yet
// since acquisition — the "converge immediately" trigger.
func (s *Syncer) freshHold() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held && !s.syncedWhileHeld
}

// markSynced records that a cycle ran while holding the lease.
func (s *Syncer) markSynced() {
	s.mu.Lock()
	s.syncedWhileHeld = true
	s.mu.Unlock()
}

// renewLease wraps lease.renew: keeps s.held state + the claim's
// expiry, clears the synced-once latch on loss, logs transient errors.
func (s *Syncer) renewLease(ctx context.Context) bool {
	held, expiresAt, err := s.lease.renew(ctx)
	if err != nil {
		s.cfg.Log.Warn("hubsync: lease renew failed — retrying next tick",
			"lease", s.cfg.LeaseNamespace+"/"+s.cfg.LeaseName, "error", err)
	}
	s.mu.Lock()
	if !s.held && held {
		s.cfg.Log.Info("hubsync: lease acquired",
			"lease", s.cfg.LeaseNamespace+"/"+s.cfg.LeaseName)
	}
	if s.held && !held {
		s.cfg.Log.Warn("hubsync: lost lease",
			"lease", s.cfg.LeaseNamespace+"/"+s.cfg.LeaseName)
	}
	if !held {
		s.syncedWhileHeld = false
		s.leaseExpiresAt = time.Time{}
		s.leaseLastNow = time.Time{}
		// Any !held — genuine loss OR a renew error (we can't
		// distinguish; leaseHeld() treats both as not-held) —
		// kills the in-flight converge, not just the next target.
		if s.cycleCancel != nil {
			s.cycleCancel()
			s.cycleCancel = nil
		}
	} else {
		s.leaseExpiresAt = expiresAt
		s.leaseLastNow = s.cfg.Clock.Now()
	}
	s.held = held
	s.mu.Unlock()
	if !held {
		s.closeBastions()
	}
	return held
}
