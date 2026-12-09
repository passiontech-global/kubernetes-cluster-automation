// freeze.go — L1 emergency freeze kill-switch reader (W17-P0-4):
// evaluates and caches the canonical ConfigMap node-ops/node-automation-freeze
// for callers whose Kubernetes client holds ConfigMap RBAC (e.g. hubsync),
// complementing the node-annotation AnnoClusterMaintenanceUntil read in Coord.
package nodecoord

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// FreezeConfigMapName is the canonical emergency freeze ConfigMap name.
	FreezeConfigMapName = "node-automation-freeze"

	// DefaultFreezeNamespace is the canonical emergency freeze namespace.
	DefaultFreezeNamespace = "node-ops"

	freezeCacheTTL         = 30 * time.Second
	freezeErrorTTL         = 5 * time.Second
	freezeErrorPreserveTTL = 5 * time.Minute
)

// FreezeState describes the evaluated node-automation-freeze ConfigMap state.
type FreezeState struct {
	Active    bool
	Reason    string
	ExpiresAt time.Time
	HasExpiry bool
}

// EvaluateFreezeConfigMap evaluates a node-automation-freeze ConfigMap at now.
// Active iff data["freeze"] == "true" (case-insensitive trimmed) AND
// (data["expiresAt"] is empty OR valid RFC3339/RFC3339Nano in the future).
// Expired or malformed expiresAt values fail open as inactive.
func EvaluateFreezeConfigMap(cm *corev1.ConfigMap, now time.Time) (FreezeState, error) {
	if cm == nil {
		return FreezeState{}, nil
	}
	if !strings.EqualFold(strings.TrimSpace(cm.Data["freeze"]), "true") {
		return FreezeState{}, nil
	}
	reason := strings.TrimSpace(cm.Data["reason"])
	rawExp := strings.TrimSpace(cm.Data["expiresAt"])
	if rawExp == "" {
		return FreezeState{
			Active: true,
			Reason: reason,
		}, nil
	}
	exp, err := time.Parse(time.RFC3339Nano, rawExp)
	if err != nil {
		return FreezeState{}, fmt.Errorf("nodecoord: malformed freeze expiresAt %q: %w", rawExp, err)
	}
	if !exp.After(now) {
		return FreezeState{}, nil
	}
	return FreezeState{
		Active:    true,
		Reason:    reason,
		ExpiresAt: exp.UTC(),
		HasExpiry: true,
	}, nil
}

// FreezeWatcher caches reads of node-ops/node-automation-freeze with a 30s
// TTL. It fails open on 404/403 (missing ConfigMap or unprivileged agent)
// and preserves the last known active freeze briefly (5m) on transient errors.
type FreezeWatcher struct {
	Client    kubernetes.Interface
	Namespace string
	Now       func() time.Time

	mu         sync.Mutex
	flightMu   sync.Mutex
	at         time.Time
	hasCached  bool
	lastGoodAt time.Time
	state      FreezeState
	lastErr    error
}

func (w *FreezeWatcher) now() time.Time {
	if w != nil && w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *FreezeWatcher) namespace() string {
	if w != nil && w.Namespace != "" {
		return w.Namespace
	}
	return DefaultFreezeNamespace
}

// State returns the current freeze state (30s cached).
func (w *FreezeWatcher) State(ctx context.Context) (FreezeState, error) {
	if w == nil || w.Client == nil {
		return FreezeState{}, nil
	}
	now := w.now()

	w.mu.Lock()
	if st, err, ok := w.cachedLocked(now); ok {
		w.mu.Unlock()
		return st, err
	}
	w.mu.Unlock()

	w.flightMu.Lock()
	defer w.flightMu.Unlock()

	now = w.now()
	w.mu.Lock()
	if st, err, ok := w.cachedLocked(now); ok {
		w.mu.Unlock()
		return st, err
	}
	w.mu.Unlock()

	gctx, cancel := context.WithTimeout(ctx, StampTimeout)
	defer cancel()
	cm, err := w.Client.CoreV1().ConfigMaps(w.namespace()).Get(gctx, FreezeConfigMapName, metav1.GetOptions{})

	now = w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case err == nil:
		st, parseErr := EvaluateFreezeConfigMap(cm, now)
		w.state = st
		w.at = now
		rErr := parseErr
		w.lastGoodAt = now
		w.hasCached = true
		w.lastErr = nil
		return st, rErr
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err):
		w.state = FreezeState{}
		w.at = now
		w.lastGoodAt = now
		w.hasCached = true
		w.lastErr = nil
		return FreezeState{}, nil
	default:
		w.at = now
		w.lastErr = err
		if w.hasCached && !now.Before(w.lastGoodAt) && now.Sub(w.lastGoodAt) < freezeErrorPreserveTTL {
			return w.activeAtLocked(now), err
		}
		return FreezeState{}, err
	}
}

func (w *FreezeWatcher) cachedLocked(now time.Time) (FreezeState, error, bool) {
	if !w.hasCached || now.Before(w.at) {
		return FreezeState{}, nil, false
	}
	ttl := freezeCacheTTL
	if w.lastErr != nil {
		ttl = freezeErrorTTL
	}
	if now.Sub(w.at) >= ttl {
		return FreezeState{}, nil, false
	}
	return w.activeAtLocked(now), w.lastErr, true
}

func (w *FreezeWatcher) activeAtLocked(now time.Time) FreezeState {
	st := w.state
	if st.Active && st.HasExpiry && !st.ExpiresAt.After(now) {
		return FreezeState{}
	}
	return st
}
