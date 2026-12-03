// heal_state.go — sibling coordination.k8s.io/v1 Lease persistence for
// heal.Budget and heal.TargetBreaker. Uses a dedicated sibling Lease
// (default "node-automation-controller-heal-state") rather than the
// active leader-election Lease so persistence writes never 409-collide
// with client-go's 5s renew loop.
package leaderelect

import (
	"context"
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

	defaultHealStateDebounce = 2 * time.Second
	healStateAPITimeout      = 5 * time.Second
	healStateShutdownTimeout = 3 * time.Second
)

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

	mu       sync.Mutex
	dirty    bool
	hydrated bool
	notifyCh chan struct{}

	disabled atomic.Bool
}

// NewHealStateStore constructs a HealStateStore. If leaseName equals the
// active leader-election Lease name (DefaultLeaseName), persistence is
// refused (disabled) to avoid 409 conflicts with client-go's renew loop.
func NewHealStateStore(cs kubernetes.Interface, namespace, leaseName string, policy *heal.Policy, log logr.Logger) *HealStateStore {
	if namespace == "" {
		namespace = DefaultNamespace
	}
	if policy == nil {
		policy = heal.DefaultPolicy()
	}
	s := &HealStateStore{
		CS:        cs,
		Namespace: namespace,
		LeaseName: leaseName,
		Policy:    policy,
		Debounce:  defaultHealStateDebounce,
		Log:       log,
		notifyCh:  make(chan struct{}, 1),
	}
	if leaseName == "" || leaseName == DefaultLeaseName {
		if leaseName == DefaultLeaseName {
			log.Info("WARN: heal-state Lease name matches leader-election Lease — refusing to share Lease, using in-RAM state only",
				"lease", leaseName)
		}
		s.disabled.Store(true)
	}
	return s
}

func (s *HealStateStore) now() time.Time {
	return s.Now.Now()
}

func (s *HealStateStore) isDisabled() bool {
	return s == nil || s.disabled.Load() || s.LeaseName == "" || s.CS == nil || s.Policy == nil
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
// restores non-expired Budget/TargetBreaker entries into Policy.
func (s *HealStateStore) Hydrate(ctx context.Context) error {
	if s.isDisabled() {
		return nil
	}
	s.mu.Lock()
	if s.hydrated {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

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
	s.markHydrated()
	if lease.Annotations == nil {
		return nil
	}
	raw := lease.Annotations[kube.AnnoHealState]
	if raw == "" {
		return nil
	}
	return s.Policy.HydrateState([]byte(raw), s.now())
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

// Flush immediately persists pending heal-state changes to the sibling Lease.
func (s *HealStateStore) Flush(ctx context.Context) error {
	if s.isDisabled() {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.dirty = false
	s.mu.Unlock()

	data, err := s.Policy.MarshalState(s.now())
	if err != nil {
		return err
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
			retryLease := fresh.DeepCopy()
			if retryLease.Annotations == nil {
				retryLease.Annotations = make(map[string]string, 1)
			}
			retryLease.Annotations[kube.AnnoHealState] = payload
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

// NeedLeaderElection returns true so only the active leader writes to
// the heal-state Lease and standbys hydrate upon acquiring leadership.
func (s *HealStateStore) NeedLeaderElection() bool { return true }

// Start hydrates persisted state on leader acquire, hooks Policy changes
// for debounced flushes, and performs a final bounded flush on shutdown.
func (s *HealStateStore) Start(ctx context.Context) error {
	if s.isDisabled() {
		<-ctx.Done()
		return nil
	}
	if err := s.Hydrate(ctx); err != nil {
		s.Log.Info("WARN: initial heal-state Lease hydration failed — continuing with in-RAM state",
			"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
	}
	s.Policy.SetStateChangeHook(s.MarkDirty)
	defer s.Policy.SetStateChangeHook(nil)

	debounce := s.Debounce
	if debounce <= 0 {
		debounce = defaultHealStateDebounce
	}
	ch := s.ensureNotifyCh()
	var timer *time.Timer
	var timerC <-chan time.Time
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

	for {
		select {
		case <-ctx.Done():
			stopTimer()
			sctx, cancel := context.WithTimeout(context.Background(), healStateShutdownTimeout)
			if err := s.Flush(sctx); err != nil {
				s.Log.Info("WARN: shutdown heal-state Lease flush failed",
					"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
			}
			cancel()
			return nil
		case <-ch:
			if timer == nil {
				timer = time.NewTimer(debounce)
				timerC = timer.C
			}
		case <-timerC:
			timer = nil
			timerC = nil
			if err := s.Flush(ctx); err != nil {
				s.Log.Info("WARN: debounced heal-state Lease flush failed",
					"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
			}
		}
	}
}
