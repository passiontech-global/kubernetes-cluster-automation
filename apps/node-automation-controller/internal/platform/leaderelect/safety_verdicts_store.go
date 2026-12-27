// safety_verdicts_store.go — ADR-108 cross-process safety verdicts Lease
// synchronization runnable:
//   - Writer (-mode=auditor, leader-elected): periodically publishes the 4
//     safety gate verdicts (StatefulQuorumGate, RegistryAuthFreeze, external
//     etcd ControlPlaneFreeze trips, and RecoveryPacer storm signals) onto a
//     dedicated sibling Lease annotation (kube.AnnoSafetyVerdicts).
//   - Reader (-mode=healer, non-leader-gated so standbys stay warm too):
//     hydrates the sibling Lease on boot and every 15s; on missing/unreadable/
//     stale Lease, Policy's RequireCrossProcessSafety fails all 4 gates closed.
package leaderelect

import (
	"context"
	"errors"
	"fmt"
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
	// DefaultSafetyVerdictsLeaseName is the default sibling Lease name carrying
	// cross-process ADR-108 safety verdicts from auditor to healer.
	DefaultSafetyVerdictsLeaseName = "node-automation-controller-safety-verdicts"
	// DefaultAuditorLeaderElectionID / DefaultHealerLeaderElectionID are the
	// default leader-election Lease IDs for ADR-108 split mode.
	DefaultAuditorLeaderElectionID = "node-ops-auditor.passiontech.dev"
	DefaultHealerLeaderElectionID  = "node-ops-healer.passiontech.dev"

	defaultSafetyVerdictSyncInterval = 15 * time.Second
	safetyVerdictAPITimeout          = 5 * time.Second
)

// SafetyVerdictMode selects whether SafetyVerdictStore writes (auditor) or
// reads (healer) the shared safety-verdicts Lease.
type SafetyVerdictMode string

const (
	SafetyVerdictModeWriter SafetyVerdictMode = "writer"
	SafetyVerdictModeReader SafetyVerdictMode = "reader"
)

// SafetyVerdictStore syncs ADR-108 cross-process safety verdicts via a sibling
// coordination.k8s.io/v1 Lease.
type SafetyVerdictStore struct {
	CS             kubernetes.Interface
	Namespace      string
	LeaseName      string
	Mode           SafetyVerdictMode
	Policy         *heal.Policy
	Interval       time.Duration
	Now            timex.Clock
	Log            logr.Logger
	LocalStormsFn  func() []string
	LeaseStolen    *atomic.Bool
	ReservedLeases []string // leader / heal-state lease names forbidden from collision

	disabled atomic.Bool
}

// ValidateSafetyVerdictsLeaseName checks that leaseName is non-empty and does
// not collide with DefaultLeaseName, the default split-mode leader election
// Leases (auditor/healer), or any caller-supplied reserved Lease name
// (leader election Lease, heal-state Lease).
func ValidateSafetyVerdictsLeaseName(leaseName string, reservedLeases ...string) error {
	if leaseName == "" {
		return errors.New("safety-verdicts Lease name must not be empty")
	}
	for _, builtin := range []string{DefaultLeaseName, DefaultAuditorLeaderElectionID, DefaultHealerLeaderElectionID} {
		if leaseName == builtin {
			return fmt.Errorf("safety-verdicts Lease %q collides with reserved Lease %q", leaseName, builtin)
		}
	}
	for _, r := range reservedLeases {
		if r != "" && leaseName == r {
			return fmt.Errorf("safety-verdicts Lease %q collides with reserved Lease %q", leaseName, r)
		}
	}
	return nil
}

// NewSafetyVerdictStore constructs a SafetyVerdictStore, disabling persistence
// if leaseName is empty or collides with any reserved Lease name.
func NewSafetyVerdictStore(
	cs kubernetes.Interface,
	namespace, leaseName string,
	mode SafetyVerdictMode,
	policy *heal.Policy,
	log logr.Logger,
	reservedLeases ...string,
) *SafetyVerdictStore {
	if namespace == "" {
		namespace = DefaultNamespace
	}
	if policy == nil {
		policy = heal.DefaultPolicy()
	}
	s := &SafetyVerdictStore{
		CS:             cs,
		Namespace:      namespace,
		LeaseName:      leaseName,
		Mode:           mode,
		Policy:         policy,
		Interval:       defaultSafetyVerdictSyncInterval,
		Log:            log,
		LocalStormsFn:  heal.LocalActiveStormSignals,
		ReservedLeases: reservedLeases,
	}
	if err := ValidateSafetyVerdictsLeaseName(leaseName, reservedLeases...); err != nil {
		if leaseName != "" {
			log.Info("WARN: safety-verdicts Lease collides with reserved Lease — refusing to share Lease",
				"lease", leaseName, "error", err)
		}
		s.disabled.Store(true)
		return s
	}
	return s
}

// NeedLeaderElection returns true for the writer (-mode=auditor) so only the
// active auditor leader writes verdicts, and false for the reader (-mode=healer)
// so every healer replica keeps fresh safety verdicts hydrated immediately.
func (s *SafetyVerdictStore) NeedLeaderElection() bool {
	return s != nil && s.Mode == SafetyVerdictModeWriter
}

func (s *SafetyVerdictStore) isDisabled() bool {
	return s == nil || s.disabled.Load() || s.CS == nil || s.Policy == nil || s.LeaseName == ""
}

func (s *SafetyVerdictStore) leaseStolen() bool {
	return s.LeaseStolen != nil && s.LeaseStolen.Load()
}

// SyncOnce executes a single write (auditor) or read (healer) sync pass.
func (s *SafetyVerdictStore) SyncOnce(ctx context.Context) error {
	if s.isDisabled() {
		return nil
	}
	if s.Mode == SafetyVerdictModeWriter {
		return s.writeOnce(ctx)
	}
	return s.readOnce(ctx)
}

func (s *SafetyVerdictStore) writeOnce(ctx context.Context) error {
	if s.leaseStolen() {
		return nil
	}
	now := s.Now.Now()
	var storms []string
	if s.LocalStormsFn != nil {
		storms = s.LocalStormsFn()
	}
	raw, err := s.Policy.MarshalSafetyVerdicts(now, storms)
	if err != nil {
		return err
	}
	payload := string(raw)

	wctx, cancel := context.WithTimeout(ctx, safetyVerdictAPITimeout)
	defer cancel()
	leases := s.CS.CoordinationV1().Leases(s.Namespace)
	cur, err := leases.Get(wctx, s.LeaseName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsForbidden(err) {
			s.Log.Info("WARN: RBAC forbids reading safety-verdicts Lease",
				"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
			return nil
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		if s.leaseStolen() {
			return nil
		}
		created := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      s.LeaseName,
				Namespace: s.Namespace,
				Annotations: map[string]string{
					kube.AnnoSafetyVerdicts: payload,
				},
			},
		}
		_, cerr := leases.Create(wctx, created, metav1.CreateOptions{})
		if cerr == nil {
			return nil
		}
		if apierrors.IsForbidden(cerr) {
			s.Log.Info("WARN: RBAC forbids creating safety-verdicts Lease",
				"namespace", s.Namespace, "lease", s.LeaseName, "error", cerr)
			return nil
		}
		if !apierrors.IsAlreadyExists(cerr) {
			return cerr
		}
		cur, err = leases.Get(wctx, s.LeaseName, metav1.GetOptions{})
		if err != nil {
			return err
		}
	}

	updated := cur.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = make(map[string]string, 1)
	}
	updated.Annotations[kube.AnnoSafetyVerdicts] = payload
	if s.leaseStolen() {
		return nil
	}
	if _, uerr := leases.Update(wctx, updated, metav1.UpdateOptions{}); uerr != nil {
		if apierrors.IsForbidden(uerr) {
			s.Log.Info("WARN: RBAC forbids updating safety-verdicts Lease",
				"namespace", s.Namespace, "lease", s.LeaseName, "error", uerr)
			return nil
		}
		if apierrors.IsConflict(uerr) {
			fresh, gerr := leases.Get(wctx, s.LeaseName, metav1.GetOptions{})
			if gerr != nil {
				return gerr
			}
			if s.leaseStolen() {
				return nil
			}
			retryLease := fresh.DeepCopy()
			if retryLease.Annotations == nil {
				retryLease.Annotations = make(map[string]string, 1)
			}
			retryLease.Annotations[kube.AnnoSafetyVerdicts] = payload
			_, rerr := leases.Update(wctx, retryLease, metav1.UpdateOptions{})
			return rerr
		}
		return uerr
	}
	return nil
}

func (s *SafetyVerdictStore) readOnce(ctx context.Context) error {
	now := s.Now.Now()
	rctx, cancel := context.WithTimeout(ctx, safetyVerdictAPITimeout)
	defer cancel()
	lease, err := s.CS.CoordinationV1().Leases(s.Namespace).Get(rctx, s.LeaseName, metav1.GetOptions{})
	if err != nil {
		s.Policy.MarkCrossProcessSafetyUnreadable(now)
		s.Log.Info("WARN: failed to read cross-process safety-verdicts Lease — healer safety gates will fail closed once stale",
			"namespace", s.Namespace, "lease", s.LeaseName, "error", err)
		return err
	}
	raw := ""
	if lease.Annotations != nil {
		raw = lease.Annotations[kube.AnnoSafetyVerdicts]
	}
	if raw == "" {
		s.Policy.MarkCrossProcessSafetyUnreadable(now)
		return nil
	}
	if herr := s.Policy.HydrateSafetyVerdicts([]byte(raw), now); herr != nil {
		s.Policy.MarkCrossProcessSafetyUnreadable(now)
		s.Log.Info("WARN: ignoring unreadable safety-verdicts Lease annotation",
			"namespace", s.Namespace, "lease", s.LeaseName, "error", herr)
		return herr
	}
	return nil
}

// Start runs the periodic safety-verdicts sync loop until ctx is canceled.
func (s *SafetyVerdictStore) Start(ctx context.Context) error {
	if s.isDisabled() {
		<-ctx.Done()
		return nil
	}
	interval := s.Interval
	if interval <= 0 {
		interval = defaultSafetyVerdictSyncInterval
	}
	if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
		s.Log.V(1).Info("initial safety-verdicts sync returned error", "mode", s.Mode, "error", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if s.Mode == SafetyVerdictModeWriter && !s.leaseStolen() {
				sctx, scancel := context.WithTimeout(context.Background(), healStateShutdownTimeout)
				_ = s.writeOnce(sctx)
				scancel()
			}
			return nil
		case <-ticker.C:
			if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				s.Log.V(1).Info("periodic safety-verdicts sync returned error", "mode", s.Mode, "error", err)
			}
		}
	}
}
