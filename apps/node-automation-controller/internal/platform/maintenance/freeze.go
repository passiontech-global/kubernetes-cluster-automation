// freeze.go — emergency freeze kill-switch reader (W17-P0-4): reads
// the canonical ConfigMap node-ops/node-automation-freeze (or configured
// POD_NAMESPACE) with a 30s cache, failing open on 404 and preserving the
// last known state briefly on transient errors so an apiserver flap cannot
// silently lift an active emergency freeze.
package maintenance

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// FreezeConfigMapName is the canonical ConfigMap name that halts
	// L1 + L3 automation when data["freeze"] == "true".
	FreezeConfigMapName = "node-automation-freeze"

	// DefaultFreezeNamespace is the default namespace for the freeze
	// ConfigMap when POD_NAMESPACE is unset.
	DefaultFreezeNamespace = "node-ops"

	freezeCacheTTL         = 30 * time.Second
	freezeErrorTTL         = 5 * time.Second
	freezeErrorPreserveTTL = 5 * time.Minute
	freezeGetTimeout       = 5 * time.Second
	freezeRollingTTL       = 10 * time.Minute
	// freezeRefreshFloor skips re-patching nodes whose freeze stamp still
	// reaches past now+5m so 30s stamper ticks do not rewrite every node
	// every cycle during an active freeze.
	freezeRefreshFloor = 5 * time.Minute
)

// FreezeState describes the evaluated emergency freeze ConfigMap state.
type FreezeState struct {
	Active    bool
	Reason    string
	ExpiresAt time.Time
	HasExpiry bool
}

// FormatFreezeWhy formats the Scope.Why string for an active emergency freeze.
func FormatFreezeWhy(reason string) string {
	return "emergency-freeze:" + cmp.Or(strings.TrimSpace(reason), "active")
}

// EvaluateFreezeConfigMap evaluates node-automation-freeze ConfigMap data at now.
// Active iff data["freeze"] == "true" (case-insensitive trimmed) AND
// (data["expiresAt"] is empty OR valid RFC3339/RFC3339Nano in the future).
// Expired or malformed expiresAt values return Active=false so a forgotten
// or typo'd kill-switch never permanently wedges the cluster; malformed values
// also return a non-nil error for diagnostic logging without failing Scope.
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
		return FreezeState{}, fmt.Errorf("malformed expiresAt %q: %w", rawExp, err)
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

// FreezeReader caches reads of node-automation-freeze for 30s and preserves
// the last known state briefly on transient API errors. Zero value is ready.
type FreezeReader struct {
	Namespace string // empty -> DefaultFreezeNamespace

	mu         sync.Mutex
	flightMu   sync.Mutex
	at         time.Time
	hasCached  bool
	lastGoodAt time.Time
	state      FreezeState
	lastErr    error
}

func (r *FreezeReader) ns(override string) string {
	if override != "" {
		return override
	}
	if r != nil && r.Namespace != "" {
		return r.Namespace
	}
	return DefaultFreezeNamespace
}

// Read returns the cached freeze state (refreshing on a 30s TTL, or 5s after
// a transient error). A 404 fails open (not frozen); a transient error
// preserves the last known state for up to freezeErrorPreserveTTL (5m)
// while still honoring expiresAt expiry.
func (r *FreezeReader) Read(ctx context.Context, cs kubernetes.Interface, namespace string, now time.Time) (FreezeState, error) {
	return r.read(ctx, cs, namespace, now, true)
}

// ReadFresh bypasses the 30s cache to read the live ConfigMap (used by the 30s
// maintenancestamper pass) while still preserving the last known state briefly
// on transient errors.
func (r *FreezeReader) ReadFresh(ctx context.Context, cs kubernetes.Interface, namespace string, now time.Time) (FreezeState, error) {
	return r.read(ctx, cs, namespace, now, false)
}

func (r *FreezeReader) read(ctx context.Context, cs kubernetes.Interface, namespace string, now time.Time, useCache bool) (FreezeState, error) {
	if cs == nil {
		return FreezeState{}, nil
	}
	if r == nil {
		r = &FreezeReader{}
	}
	if now.IsZero() {
		now = time.Now()
	}

	if useCache {
		r.mu.Lock()
		if st, err, ok := r.cachedLocked(now); ok {
			r.mu.Unlock()
			return st, err
		}
		r.mu.Unlock()
	}

	// Serialize live ConfigMap GETs so concurrent Scope waiters share one read.
	r.flightMu.Lock()
	defer r.flightMu.Unlock()

	if useCache {
		r.mu.Lock()
		if st, err, ok := r.cachedLocked(now); ok {
			r.mu.Unlock()
			return st, err
		}
		r.mu.Unlock()
	}

	ns := r.ns(namespace)
	gctx, cancel := context.WithTimeout(ctx, freezeGetTimeout)
	defer cancel()
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(gctx, FreezeConfigMapName, metav1.GetOptions{})

	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case err == nil:
		st, parseErr := EvaluateFreezeConfigMap(cm, now)
		if parseErr != nil {
			logf.FromContext(ctx).Info("WARN: ignoring node-automation-freeze ConfigMap with malformed expiresAt",
				"namespace", ns, "name", FreezeConfigMapName, "error", parseErr)
		}
		r.state = st
		r.at = now
		r.lastGoodAt = now
		r.hasCached = true
		r.lastErr = nil
		return st, nil
	case apierrors.IsNotFound(err):
		r.state = FreezeState{}
		r.at = now
		r.lastGoodAt = now
		r.hasCached = true
		r.lastErr = nil
		return FreezeState{}, nil
	default:
		r.at = now
		r.lastErr = err
		if r.hasCached && !now.Before(r.lastGoodAt) && now.Sub(r.lastGoodAt) < freezeErrorPreserveTTL {
			st := r.activeAtLocked(now)
			return st, err
		}
		return FreezeState{}, err
	}
}

func (r *FreezeReader) cachedLocked(now time.Time) (FreezeState, error, bool) {
	if !r.hasCached || now.Before(r.at) {
		return FreezeState{}, nil, false
	}
	ttl := freezeCacheTTL
	if r.lastErr != nil {
		ttl = freezeErrorTTL
	}
	if now.Sub(r.at) >= ttl {
		return FreezeState{}, nil, false
	}
	return r.activeAtLocked(now), r.lastErr, true
}

func (r *FreezeReader) activeAtLocked(now time.Time) FreezeState {
	st := r.state
	if st.Active && st.HasExpiry && !st.ExpiresAt.After(now) {
		return FreezeState{}
	}
	return st
}
