// registry_freeze.go — P06 cluster-wide 401/403 registry-auth drain/bounce
// freeze state on heal.Policy: when >=2 workloads across >=2 namespaces fail
// image pulls with 401/403 against the same registry, non-emergency pod
// evictions/bounces for pods pulling from that registry are deferred so cached
// running pods stay alive until credentials recover or TTL expires.
package heal

import (
	"context"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

type skipRegistryFreezeCtxKey struct{}

// WithSkipRegistryAuthFreeze marks ctx so emergency safety heals (e.g.
// webhook circuit-breakers, node fencing) bypass the cluster-wide 401/403
// registry-auth drain/bounce freeze.
func WithSkipRegistryAuthFreeze(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, skipRegistryFreezeCtxKey{}, true)
}

// SkipRegistryAuthFreezeFromContext reports whether ctx is exempt from the
// cluster-wide 401/403 registry-auth freeze.
func SkipRegistryAuthFreezeFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	skip, _ := ctx.Value(skipRegistryFreezeCtxKey{}).(bool)
	return skip
}

// DefaultRegistryAuthFreezeTTL bounds how long a SetRegistryAuthDegraded
// freeze remains active without a refreshing sweep.
const DefaultRegistryAuthFreezeTTL = 15 * time.Minute

type registryFreezeState struct {
	disabled bool
	ttl      time.Duration
	degraded map[string]time.Time // normalized registry -> expiresAt
}

// ConfigureRegistryAuthFreeze enables or disables the cluster-wide 401/403
// registry-auth freeze on p and optionally overrides its TTL (default 15m).
// Disabling immediately clears any active degraded registry entries.
func (p *Policy) ConfigureRegistryAuthFreeze(enabled bool, ttl ...time.Duration) {
	if p == nil {
		return
	}
	p.registryFreezeMu.Lock()
	defer p.registryFreezeMu.Unlock()

	cur := p.registryFreeze.Load()
	nextTTL := DefaultRegistryAuthFreezeTTL
	if cur != nil && cur.ttl > 0 {
		nextTTL = cur.ttl
	}
	if len(ttl) > 0 && ttl[0] > 0 {
		nextTTL = ttl[0]
	}
	if !enabled {
		p.registryFreeze.Store(&registryFreezeState{
			disabled: true,
			ttl:      nextTTL,
		})
		return
	}
	var existing map[string]time.Time
	if cur != nil && !cur.disabled && len(cur.degraded) > 0 {
		existing = make(map[string]time.Time, len(cur.degraded))
		for k, v := range cur.degraded {
			existing[k] = v
		}
	}
	p.registryFreeze.Store(&registryFreezeState{
		disabled: false,
		ttl:      nextTTL,
		degraded: existing,
	})
}

// RegistryAuthFreezeEnabled reports whether p's registry-auth freeze is active
// (default true on a zero-value Policy).
func (p *Policy) RegistryAuthFreezeEnabled() bool {
	if p == nil {
		return false
	}
	st := p.registryFreeze.Load()
	return st == nil || !st.disabled
}

// SetRegistryAuthDegraded replaces the active set of auth-degraded registries
// on p at now (refreshing their TTL). Passing an empty slice clears all
// degraded registries immediately (calm sweep recovery).
func (p *Policy) SetRegistryAuthDegraded(registries []string, now time.Time) {
	if p == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.registryFreezeMu.Lock()
	defer p.registryFreezeMu.Unlock()

	cur := p.registryFreeze.Load()
	ttl := DefaultRegistryAuthFreezeTTL
	if cur != nil && cur.ttl > 0 {
		ttl = cur.ttl
	}
	if cur != nil && cur.disabled {
		p.registryFreeze.Store(&registryFreezeState{
			disabled: true,
			ttl:      ttl,
		})
		return
	}
	if len(registries) == 0 {
		p.registryFreeze.Store(&registryFreezeState{
			disabled: false,
			ttl:      ttl,
		})
		return
	}

	expiresAt := now.Add(ttl)
	next := make(map[string]time.Time, len(registries))
	for _, r := range registries {
		if norm := normalizeRegistryName(r); norm != "" {
			next[norm] = expiresAt
		}
	}
	p.registryFreeze.Store(&registryFreezeState{
		disabled: false,
		ttl:      ttl,
		degraded: next,
	})
}

// IsRegistryAuthDegraded reports whether registry is currently marked
// auth-degraded on p at now.
func (p *Policy) IsRegistryAuthDegraded(registry string, now time.Time) bool {
	if p == nil {
		return false
	}
	norm := normalizeRegistryName(registry)
	if norm == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	st := p.registryFreeze.Load()
	if st == nil || st.disabled || len(st.degraded) == 0 {
		return false
	}
	exp, ok := st.degraded[norm]
	return ok && now.Before(exp)
}

// DegradedRegistries returns the sorted list of currently active auth-degraded
// registries on p at now.
func (p *Policy) DegradedRegistries(now time.Time) []string {
	if p == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	st := p.registryFreeze.Load()
	if st == nil || st.disabled || len(st.degraded) == 0 {
		return nil
	}
	var out []string
	for reg, exp := range st.degraded {
		if now.Before(exp) {
			out = append(out, reg)
		}
	}
	slices.Sort(out)
	return out
}

// RegistryFreezeBlocksPod reports whether non-emergency evictions or bounces of
// pod should be deferred at now because one or more of its container images
// pull from a currently auth-degraded registry (or because -mode=healer lacks
// fresh cross-process safety verdicts from auditor).
func (p *Policy) RegistryFreezeBlocksPod(pod *corev1.Pod, now time.Time) bool {
	if p == nil || pod == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !p.IsCrossProcessSafetyFresh(now) {
		return true
	}
	st := p.registryFreeze.Load()
	if st == nil || st.disabled || len(st.degraded) == 0 {
		return false
	}

	imageBlocked := func(image string) bool {
		reg := kube.NormalizedRegistryHost(image)
		if reg == "" {
			return false
		}
		exp, ok := st.degraded[reg]
		return ok && now.Before(exp)
	}

	for i := range pod.Spec.Containers {
		if imageBlocked(pod.Spec.Containers[i].Image) {
			return true
		}
	}
	for i := range pod.Spec.InitContainers {
		if imageBlocked(pod.Spec.InitContainers[i].Image) {
			return true
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		if imageBlocked(pod.Spec.EphemeralContainers[i].Image) {
			return true
		}
	}
	return false
}

func (p *Policy) snapshotDegradedRegistries(now time.Time) map[string]int64 {
	if p == nil {
		return nil
	}
	st := p.registryFreeze.Load()
	if st == nil || st.disabled || len(st.degraded) == 0 {
		return nil
	}
	out := make(map[string]int64, len(st.degraded))
	for reg, exp := range st.degraded {
		if now.Before(exp) {
			out[reg] = exp.UTC().UnixNano()
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *Policy) hydrateDegradedRegistries(degraded map[string]int64, now time.Time) {
	if p == nil {
		return
	}
	p.registryFreezeMu.Lock()
	defer p.registryFreezeMu.Unlock()

	cur := p.registryFreeze.Load()
	ttl := DefaultRegistryAuthFreezeTTL
	if cur != nil && cur.ttl > 0 {
		ttl = cur.ttl
	}
	if cur != nil && cur.disabled {
		return
	}
	if len(degraded) == 0 {
		p.registryFreeze.Store(&registryFreezeState{
			disabled: false,
			ttl:      ttl,
		})
		return
	}
	next := make(map[string]time.Time, len(degraded))
	for reg, expNS := range degraded {
		norm := normalizeRegistryName(reg)
		if norm == "" || expNS <= 0 {
			continue
		}
		exp := time.Unix(0, expNS).UTC()
		if now.Before(exp) {
			next[norm] = exp
		}
	}
	p.registryFreeze.Store(&registryFreezeState{
		disabled: false,
		ttl:      ttl,
		degraded: next,
	})
}

func normalizeRegistryName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	switch s {
	case "index.docker.io", "registry-1.docker.io":
		return "docker.io"
	default:
		return s
	}
}
