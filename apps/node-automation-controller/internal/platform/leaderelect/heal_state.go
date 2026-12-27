// heal_state.go — sibling coordination.k8s.io/v1 Lease persistence for
// heal.Budget and heal.TargetBreaker. Uses a dedicated sibling Lease
// (default "node-automation-controller-heal-state") rather than the
// active leader-election Lease so persistence writes never 409-collide
// with client-go's 5s renew loop.
package leaderelect

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	// DefaultHealStateLeaseName is the default sibling Lease name in
	// leaderNS used to persist heal.Budget and heal.TargetBreaker state.
	DefaultHealStateLeaseName = "node-automation-controller-heal-state"
	// DefaultHealerStateLeaseName is the mode-scoped sibling Lease name for
	// ADR-108 -mode=healer so it never collides with -mode=all or auditor.
	DefaultHealerStateLeaseName = "node-ops-healer-heal-state"

	defaultHealStateDebounce = 2 * time.Second
	healStateMaxBackoff      = 30 * time.Second
	healStateAPITimeout      = 5 * time.Second
	healStateShutdownTimeout = 3 * time.Second
)

// DefaultHealStateLeaseNameForMode derives the default heal-state Lease name
// for the given execution mode ("all", "healer", "auditor"). Auditor mode
// returns "" because read-only auditor replicas never write heal-state.
func DefaultHealStateLeaseNameForMode(mode string) string {
	switch mode {
	case "auditor":
		return ""
	case "healer":
		return DefaultHealerStateLeaseName
	default:
		return DefaultHealStateLeaseName
	}
}

// HealStateStore persists and hydrates heal.Policy's Budget and
// TargetBreaker windows via a dedicated sibling Lease annotation.
// Implements manager.Runnable (leader-elected) with debounced flush on
// state change, flush on shutdown, one-shot hydrate on boot/acquire,
// and graceful in-RAM fallback on 403 Forbidden.
type HealStateStore struct {
	CS        kubernetes.Interface
	Namespace string
	LeaseName string
	Policy    *heal.Policy
	Debounce  time.Duration
	Now       timex.Clock
	Log       logr.Logger

	// LeaseStolen, LeaderLeaseName, and LeaderIdentity guard shutdown Flush
	// against overwriting a newly elected leader's persisted state after
	// leadership loss.
	LeaseStolen     *atomic.Bool
	LeaderLeaseName string
	LeaderIdentity  string

	marshalStateFn func(time.Time) ([]byte, error) // test seam for marshal failure dirty-restore

	hydrateMu sync.Mutex
	mu        sync.Mutex
	dirty     bool
	hydrated  bool
	notifyCh  chan struct{}

	disabled atomic.Bool
}

// NewHealStateStore constructs a HealStateStore. If leaseName equals the
// active leader-election Lease name (DefaultLeaseName), persistence is
// refused (disabled) to avoid 409 conflicts with client-go's renew loop.
func NewHealStateStore(cs kubernetes.Interface, namespace, leaseName string, policy *heal.Policy, log logr.Logger) *HealStateStore {
	return NewHealStateStoreWithLeaderLease(cs, namespace, leaseName, DefaultLeaseName, policy, log)
}

// NewHealStateStoreWithLeaderLease constructs a HealStateStore and refuses
// persistence when leaseName collides with either DefaultLeaseName or the
// configured leaderLeaseName (e.g. mode-suffixed effLeaderID).
func NewHealStateStoreWithLeaderLease(cs kubernetes.Interface, namespace, leaseName, leaderLeaseName string, policy *heal.Policy, log logr.Logger) *HealStateStore {
	if namespace == "" {
		namespace = DefaultNamespace
	}
	if policy == nil {
		policy = heal.DefaultPolicy()
	}
	s := &HealStateStore{
		CS:              cs,
		Namespace:       namespace,
		LeaseName:       leaseName,
		LeaderLeaseName: leaderLeaseName,
		Policy:          policy,
		Debounce:        defaultHealStateDebounce,
		Log:             log,
		notifyCh:        make(chan struct{}, 1),
	}
	collidesLeader := leaseName != "" && (leaseName == DefaultLeaseName || (leaderLeaseName != "" && leaseName == leaderLeaseName))
	if leaseName == "" || collidesLeader {
		if collidesLeader {
			log.Info("WARN: heal-state Lease name matches leader-election Lease — refusing to share Lease, using in-RAM state only",
				"lease", leaseName, "leaderLease", leaderLeaseName)
		}
		s.disabled.Store(true)
	} else {
		// Install the change hook pre-start so mutations occurring between
		// construction and Start/Hydrate still mark dirty for later merge+flush.
		policy.SetStateChangeHook(s.MarkDirty)
	}
	return s
}

func (s *HealStateStore) now() time.Time {
	return s.Now.Now()
}

func (s *HealStateStore) isDisabled() bool {
	if s == nil || s.disabled.Load() || s.LeaseName == "" || s.CS == nil || s.Policy == nil {
		return true
	}
	if s.LeaseName == DefaultLeaseName || (s.LeaderLeaseName != "" && s.LeaseName == s.LeaderLeaseName) {
		return true
	}
	return false
}

func (s *HealStateStore) disableOnForbidden(op string, err error) {
	if !s.disabled.Swap(true) {
		s.Log.Info("WARN: RBAC forbids accessing heal-state Lease — falling back to in-RAM heal state",
			"op", op, "namespace", s.Namespace, "lease", s.LeaseName, "error", err)
	}
}

func (s *HealStateStore) ensureNotifyCh() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notifyCh == nil {
		s.notifyCh = make(chan struct{}, 1)
	}
	return s.notifyCh
}

// Hydrate performs a one-shot read of the sibling Lease annotation and
// merges non-expired remote Budget/TargetBreaker entries into Policy.
func (s *HealStateStore) Hydrate(ctx context.Context) error {
	if s.isDisabled() {
		return nil
	}
	s.hydrateMu.Lock()
	defer s.hydrateMu.Unlock()

	if s.isHydrated() || s.isDisabled() {
		return nil
	}

	rctx, cancel := context.WithTimeout(ctx, healStateAPITimeout)
	defer cancel()
	lease, err := s.CS.CoordinationV1().Leases(s.Namespace).Get(rctx, s.LeaseName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			s.markHydrated()
			return nil
		}
		if apierrors.IsForbidden(err) {
			s.disableOnForbidden("get", err)
			return nil
		}
		return err
	}
	if lease.Annotations != nil {
		if raw := lease.Annotations[kube.AnnoHealState]; raw != "" {
			if herr := s.Policy.HydrateState([]byte(raw), s.now()); herr != nil {
				s.Log.Info("WARN: ignoring unreadable heal-state Lease annotation",
					"namespace", s.Namespace, "lease", s.LeaseName, "error", herr)
			}
		}
	}
	s.markHydrated()
	return nil
}

func (s *HealStateStore) isHydrated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hydrated
}

func (s *HealStateStore) isDirty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dirty
}

func (s *HealStateStore) markHydrated() {
	s.mu.Lock()
	s.hydrated = true
	s.mu.Unlock()
}

// MarkDirty flags pending heal-state changes for the debounced flusher.
func (s *HealStateStore) MarkDirty() {
	if s.isDisabled() {
		return
	}
	s.mu.Lock()
	s.dirty = true
	if s.notifyCh == nil {
		s.notifyCh = make(chan struct{}, 1)
	}
	ch := s.notifyCh
	s.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *HealStateStore) leaseStolen() bool {
	return s.LeaseStolen != nil && s.LeaseStolen.Load()
}

// Flush immediately persists pending heal-state changes to the sibling Lease.
// If initial Hydrate has not yet succeeded, Flush attempts Hydrate first so it
// merges remote state into RAM and never overwrites persisted windows blind.
func (s *HealStateStore) Flush(ctx context.Context) error {
	if s.isDisabled() {
		return nil
	}
	if s.leaseStolen() {
		s.Log.Info("WARN: skipping heal-state Lease flush after leadership loss",
			"namespace", s.Namespace, "lease", s.LeaseName)
		return nil
	}
	if !s.isHydrated() {
		if err := s.Hydrate(ctx); err != nil {
			return err
		}
		if s.isDisabled() {
			return nil
		}
		if !s.isHydrated() {
			return errors.New("heal-state Lease not yet hydrated")
		}
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.dirty = false
	s.mu.Unlock()

	marshal := s.Policy.MarshalState
	if s.marshalStateFn != nil {
		marshal = s.marshalStateFn
	}
	data, err := marshal(s.now())
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return err
	}
	if s.leaseStolen() {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		s.Log.Info("WARN: skipping heal-state Lease flush after leadership loss",
			"namespace", s.Namespace, "lease", s.LeaseName)
		return nil
	}
	if owned, lerr := s.checkLeaderLeaseOwnership(ctx); lerr != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return lerr
	} else if !owned {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		s.Log.Info("WARN: skipping heal-state Lease flush — leader Lease no longer held by this instance",
			"namespace", s.Namespace, "lease", s.LeaseName, "identity", s.LeaderIdentity)
		return nil
	}

	wctx, cancel := context.WithTimeout(ctx, healStateAPITimeout)
	defer cancel()
	if err := s.writeLeaseAnnotation(wctx, string(data)); err != nil {
		// Re-mark dirty so the next debounce or shutdown retries.
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *HealStateStore) writeLeaseAnnotation(ctx context.Context, payload string) error {
	leases := s.CS.CoordinationV1().Leases(s.Namespace)
	cur, err := leases.Get(ctx, s.LeaseName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsForbidden(err) {
			s.disableOnForbidden("get", err)
			return nil
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		created := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      s.LeaseName,
				Namespace: s.Namespace,
				Annotations: map[string]string{
					kube.AnnoHealState: payload,
				},
			},
		}
		if s.leaseStolen() {
			return nil
		}
		_, cerr := leases.Create(ctx, created, metav1.CreateOptions{})
		if cerr == nil {
			return nil
		}
		if apierrors.IsForbidden(cerr) {
			s.disableOnForbidden("create", cerr)
			return nil
		}
		if !apierrors.IsAlreadyExists(cerr) {
			return cerr
		}
		cur, err = leases.Get(ctx, s.LeaseName, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsForbidden(err) {
				s.disableOnForbidden("get", err)
				return nil
			}
			return err
		}
	}

	updated := cur.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = make(map[string]string, 1)
	}
	updated.Annotations[kube.AnnoHealState] = payload
	if s.leaseStolen() {
		return nil
	}
	if _, uerr := leases.Update(ctx, updated, metav1.UpdateOptions{}); uerr != nil {
		if apierrors.IsForbidden(uerr) {
			s.disableOnForbidden("update", uerr)
			return nil
		}
		if apierrors.IsConflict(uerr) {
			fresh, gerr := leases.Get(ctx, s.LeaseName, metav1.GetOptions{})
			if gerr != nil {
				if apierrors.IsForbidden(gerr) {
					s.disableOnForbidden("get", gerr)
					return nil
				}
				return gerr
			}
			if s.leaseStolen() {
				return nil
			}
			// Re-hydrate remote state before re-marshaling on 409 Conflict so
			// concurrent writes from another leader/failover are merged rather
			// than overwritten blind.
			mergedPayload := payload
			if fresh.Annotations != nil {
				if remoteRaw := fresh.Annotations[kube.AnnoHealState]; remoteRaw != "" {
					if herr := s.Policy.HydrateState([]byte(remoteRaw), s.now()); herr != nil {
						s.Log.Info("WARN: ignoring unreadable remote heal-state during 409 merge",
							"namespace", s.Namespace, "lease", s.LeaseName, "error", herr)
					} else {
						marshal := s.Policy.MarshalState
						if s.marshalStateFn != nil {
							marshal = s.marshalStateFn
						}
						if redata, merr := marshal(s.now()); merr == nil {
							mergedPayload = string(redata)
						}
					}
				}
			}
			retryLease := fresh.DeepCopy()
			if retryLease.Annotations == nil {
				retryLease.Annotations = make(map[string]string, 1)
			}
			retryLease.Annotations[kube.AnnoHealState] = mergedPayload
			if _, rerr := leases.Update(ctx, retryLease, metav1.UpdateOptions{}); rerr != nil {
				if apierrors.IsForbidden(rerr) {
					s.disableOnForbidden("update", rerr)
					return nil
				}
				return rerr
			}
			return nil
		}
		return uerr
	}
	return nil
}

func (s *HealStateStore) checkLeaderLeaseOwnership(ctx context.Context) (bool, error) {
	if s.LeaderIdentity == "" {
		return true, nil
	}
	leaseName := cmp.Or(s.LeaderLeaseName, DefaultLeaseName)
	gctx, cancel := context.WithTimeout(ctx, healStateShutdownTimeout)
	defer cancel()
	lease, err := s.CS.CoordinationV1().Leases(s.Namespace).Get(gctx, leaseName, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	if lease == nil || lease.Spec.HolderIdentity == nil {
		return false, nil
	}
	return *lease.Spec.HolderIdentity == s.LeaderIdentity, nil
}

func (s *HealStateStore) stillOwnsLeaderLease(ctx context.Context) bool {
	owned, err := s.checkLeaderLeaseOwnership(ctx)
	return err == nil && owned
}

// NeedLeaderElection returns true so only the active leader writes to
// the heal-state Lease and standbys hydrate upon acquiring leadership.
func (s *HealStateStore) NeedLeaderElection() bool { return true }

// Start hydrates persisted state on leader acquire (retrying with bounded
// backoff on transient failure), hooks Policy changes for debounced flushes
// (re-arming with bounded backoff on flush failure), and performs a final
// bounded flush on graceful shutdown (skipped when leadership was lost).
func (s *HealStateStore) Start(ctx context.Context) error {
	if s.isDisabled() {
		<-ctx.Done()
		return nil
	}
	s.Policy.SetStateChangeHook(s.MarkDirty)
	defer s.Policy.SetStateChangeHook(nil)

	debounce := s.Debounce
	if debounce <= 0 {
		debounce = defaultHealStateDebounce
	}
	maxBackoff := max(debounce, healStateMaxBackoff)
	backoff := debounce

	ch := s.ensureNotifyCh()
	var timer *time.Timer
	var timerC <-chan time.Time
	armTimer := func(d time.Duration) {
		if timer != nil {
			return
		}
		timer = time.NewTimer(d)
		timerC = timer.C
	}
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}

	if err := s.Hydrate(ctx); err != nil {
		s.Log.Info("WARN: initial heal-state Lease hydration failed — retrying with backoff before flushing",
			"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
		if ctx.Err() == nil && !s.isDisabled() {
			armTimer(backoff)
			backoff = min(backoff*2, maxBackoff)
		}
	} else if s.isDirty() && ctx.Err() == nil && !s.isDisabled() {
		// Mutations occurred pre-start before Start entered its loop: schedule flush.
		armTimer(debounce)
	}

	for {
		select {
		case <-ctx.Done():
			stopTimer()
			if s.LeaseStolen != nil && s.LeaseStolen.Load() {
				s.Log.Info("WARN: skipping shutdown heal-state Lease flush after leadership loss",
					"namespace", s.Namespace, "lease", s.LeaseName)
				return nil
			}
			sctx, cancel := context.WithTimeout(context.Background(), healStateShutdownTimeout)
			defer cancel()
			if !s.stillOwnsLeaderLease(sctx) {
				s.Log.Info("WARN: skipping shutdown heal-state Lease flush — leader Lease no longer held by this instance",
					"namespace", s.Namespace, "lease", s.LeaseName, "identity", s.LeaderIdentity)
				return nil
			}
			if err := s.Flush(sctx); err != nil {
				s.Log.Info("WARN: shutdown heal-state Lease flush failed",
					"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
			}
			return nil
		case <-ch:
			armTimer(debounce)
		case <-timerC:
			timer = nil
			timerC = nil
			if !s.isHydrated() {
				if err := s.Hydrate(ctx); err != nil {
					s.Log.Info("WARN: heal-state Lease hydration retry failed",
						"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
					if ctx.Err() == nil && !s.isDisabled() {
						armTimer(backoff)
						backoff = min(backoff*2, maxBackoff)
					}
					continue
				}
				backoff = debounce
				if !s.isDirty() {
					continue
				}
			}
			if err := s.Flush(ctx); err != nil {
				s.Log.Info("WARN: debounced heal-state Lease flush failed — scheduling retry",
					"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
				if ctx.Err() == nil && !s.isDisabled() {
					armTimer(backoff)
					backoff = min(backoff*2, maxBackoff)
				}
			} else {
				backoff = debounce
			}
		}
	}
}
