// probe_cache.go — TTL-cached layer-2 FQDN probe target resolution and
// bounded DNS freshness probing for coredns-stale-watchdog.
// Split from coredns_watchdog.go.
package corednswatchdog

import (
	"context"
	"slices"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// probeFQDN returns the cached probe target while it is inside the
// TTL, else re-picks one (probeFQDNUncached — the Service/EndpointSlice
// lists) and caches it. An empty result is never cached: an
// inconclusive pick must re-list on the next sweep instead of
// latching "no target" for 10 minutes.
func (w *coreDNSWatchdog) probeFQDN(ctx context.Context) (string, map[string]bool) {
	fqdn, want, _ := w.probeFQDNState(ctx)
	return fqdn, want
}

// probeFQDNState is probeFQDN plus whether the returned target came
// from the TTL cache — the cycle needs that to distrust a cached
// want-set when the probe run fails (see invalidateFQDNCache).
func (w *coreDNSWatchdog) probeFQDNState(ctx context.Context) (string, map[string]bool, bool) {
	w.fqdnMu.Lock()
	fqdn, want, at := w.cachedFQDN, w.cachedWant, w.cachedAt
	ns, name, fresh := w.cachedNS, w.cachedName, w.cachedFresh
	w.fqdnMu.Unlock()
	expired := true
	if !at.IsZero() {
		age := w.now.Now().Sub(at)
		expired = age < 0 || age >= corednsFQDNCacheTTL
	}
	if fqdn != "" && !expired {
		return fqdn, want, true
	}
	// TTL expired (or the entry was invalidated mid-cycle): refresh
	// the SAME target's want-set through targeted reads when either the
	// <10m freshness window (fresh=true) still holds or a headless
	// fallback was invalidated inside its unexpired 10m TTL. Preserving
	// cachedAt on mid-cycle non-fresh refreshes prevents invalidation from
	// extending a stale fallback's TTL indefinitely.
	invalidated := fqdn == ""
	if ns != "" && (fresh || (invalidated && !expired)) {
		if fqdn, want, ok := w.refreshProbeTarget(ctx, ns, name, fresh); ok {
			nextAt := at
			if fresh || expired {
				nextAt = w.now.Now()
			}
			w.fqdnMu.Lock()
			w.cachedFQDN, w.cachedWant, w.cachedAt = fqdn, want, nextAt
			w.fqdnMu.Unlock()
			return fqdn, want, false
		}
	}
	fqdn, want, ns, name, fresh = w.probeFQDNUncached(ctx)
	if fqdn == "" {
		w.fqdnMu.Lock()
		w.cachedFQDN, w.cachedWant, w.cachedAt = "", nil, time.Time{}
		w.cachedNS, w.cachedName, w.cachedFresh = "", "", false
		w.fqdnMu.Unlock()
		return "", nil, false
	}
	w.fqdnMu.Lock()
	w.cachedFQDN, w.cachedWant, w.cachedAt = fqdn, want, w.now.Now()
	w.cachedNS, w.cachedName, w.cachedFresh = ns, name, fresh
	w.fqdnMu.Unlock()
	return fqdn, want, false
}

// invalidateFQDNCache drops the cached probe target mid-cycle. The
// cached want-set is a pick-time snapshot of the target's endpoint
// IPs: CoreDNS pods that roll inside the 10m TTL come back on NEW
// IPs, healthy replicas answer from the new set, and the stale
// want-set then marks every one of them failed — two such cycles
// would delete healthy pods. A failed probe run against a CACHED
// target clears the cache and re-probes once against a freshly-picked
// target (fresh EndpointSlice read → fresh want-set) before any
// verdict lands.
func (w *coreDNSWatchdog) invalidateFQDNCache() {
	w.fqdnMu.Lock()
	// The want-set is what's distrusted — the target's identity and
	// pick timestamp (cachedAt) are not. Keeping ns/name/fresh/cachedAt
	// lets the next probeFQDNState refresh a fresh=true or unexpired
	// headless fallback target's want-set through targeted reads instead
	// of paying a cluster-wide re-pick or resetting the fallback TTL; a
	// ClusterIP fallback or aged-out target falls through to the full pick.
	w.cachedFQDN, w.cachedWant = "", nil
	w.fqdnMu.Unlock()
}

// dnsProbeResults is one layer-2 pool probe's per-pod outcome. The
// cached-target re-probe (layer 2 in run) may run the pool twice in
// one cycle; verdicts — streak resets and hits — are applied exactly
// once, from the FINAL results, in run's deterministic pass, so the
// discarded cached run leaves no ledger evidence.
type dnsProbeResults struct {
	names    []string       // probe order, sorted
	fresh    map[string]int // pod -> answer count, fresh answers only
	failed   []string       // sorted — transport error or off-set answer
	answered int
}

// dnsLayerProbe dials fqdn on every probeable pod through the bounded
// worker pool and classifies each answer against wantIPs. Pods
// already proven stale by layer 1 and pods without a podIP never
// reach the pool (their DNS fn must never fire). Each dial can hold a
// multi-second timeout on UDP+TCP, so the pool bounds the sweep
// wall-clock without unbounded fan-out. It writes NOTHING to the
// streak ledgers — classification only; run concludes.
func (w *coreDNSWatchdog) dnsLayerProbe(ctx context.Context, podIP map[string]string, stale map[string]bool, fqdn string, wantIPs map[string]bool) dnsProbeResults {
	log := logf.FromContext(ctx)
	log.Info("dns: probing each coredns pod", "fqdn", fqdn, "wantIPs", len(wantIPs))
	names := make([]string, 0, len(podIP))
	for name := range podIP {
		if stale[name] || podIP[name] == "" {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	type dnsVerdict struct {
		ips []string
		err error
	}
	results := make([]dnsVerdict, len(names))
	boundedForEach(ctx, names, func(i int) {
		results[i].ips, results[i].err = w.dnsFn(ctx, podIP[names[i]], fqdn)
	})
	res := dnsProbeResults{names: names, fresh: make(map[string]int, len(names))}
	for i, name := range names {
		if err := results[i].err; err == nil && dnsAnswerFresh(results[i].ips, wantIPs) {
			res.answered++
			res.fresh[name] = len(results[i].ips)
		} else {
			res.failed = append(res.failed, name)
		}
	}
	return res
}
