// topology.go — k0smotron hosted-child apiserver PromQL gating and shared
// security allowlist / kmc-* protection predicates for webhookguard breakers.
package guardstate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	apiMetricsCacheTTL       = 30 * time.Minute
	apiMetricsProbeQuery     = "count(apiserver_request_total)"
	apiMetricsQueryTimeout   = 10 * time.Second
	SecurityCriticalAnnoKey  = "passiontech.dev/security-critical"
	KyvernoCriticalNameError = "security allowlisted policy"
)

// DefaultSecurityPolicyAllowlist lists critical cluster security policy names
// that webhookguard must never downgrade even under external outage signals.
var DefaultSecurityPolicyAllowlist = map[string]bool{
	"disallow-privileged-containers": true,
	"disallow-host-namespaces":       true,
	"disallow-host-path":             true,
	"disallow-privilege-escalation":  true,
	"require-run-as-nonroot":         true,
	"psa-restricted":                 true,
	"psa-baseline":                   true,
	"verify-system-images":           true,
	"verify-control-plane-images":    true,
}

type apiMetricsCache struct {
	mu        sync.Mutex
	sf        singleflight.Group
	set       bool
	has       bool
	endpoint  string
	expiresAt time.Time
}

func (g *Guard) ensureAPIMetricsCache() *apiMetricsCache {
	if c := g.apiMetrics.Load(); c != nil {
		return c
	}
	nc := &apiMetricsCache{}
	if g.apiMetrics.CompareAndSwap(nil, nc) {
		return nc
	}
	return g.apiMetrics.Load()
}

// ClusterTopology returns the detected 2D cluster control-plane topology,
// reusing g.Topology's 15m TTL cache when wired.
func (g *Guard) ClusterTopology(ctx context.Context) kube.ClusterTopology {
	if g == nil {
		res, _ := kube.DetectClusterTopology(ctx, kube.TopologyOpts{})
		return res
	}
	opts := kube.TopologyOpts{
		CS:         g.CS,
		Dyn:        g.Dyn,
		NodeReader: g.NodeReader,
	}
	if g.Topology != nil {
		return g.Topology.TopologyWithOpts(ctx, opts)
	}
	res, _ := kube.DetectClusterTopology(ctx, opts)
	return res
}

// HasAPIServerMetrics reports whether Prometheus exposes apiserver_* series
// via a 30m TTL singleflight-cached probe. When PromEndpoint is cleanly
// unconfigured (!PromUnreachable), it returns (false, nil).
func (g *Guard) HasAPIServerMetrics(ctx context.Context) (bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	if g == nil || g.PromEndpoint == "" {
		if g != nil && g.PromUnreachable {
			return false, errors.New("prometheus endpoint temporarily unreachable")
		}
		return false, nil
	}
	nowFn := g.Now.Now
	now := nowFn()

	cache := g.ensureAPIMetricsCache()
	cache.mu.Lock()
	if cache.set && cache.endpoint == g.PromEndpoint && now.Before(cache.expiresAt) {
		has := cache.has
		cache.mu.Unlock()
		return has, nil
	}
	cache.mu.Unlock()

	type probeRes struct{ has bool }
	endpoint := g.PromEndpoint
	v, qerr, _ := cache.sf.Do(endpoint, func() (any, error) {
		nowInner := nowFn()
		cache.mu.Lock()
		if cache.set && cache.endpoint == endpoint && nowInner.Before(cache.expiresAt) {
			has := cache.has
			cache.mu.Unlock()
			return probeRes{has: has}, nil
		}
		cache.mu.Unlock()

		base := ctx
		if base == nil {
			base = context.Background()
		}
		probeCtx, cancel := context.WithTimeout(context.WithoutCancel(base), apiMetricsQueryTimeout)
		defer cancel()

		samples, err := g.PromClient.InstantQuery(probeCtx, endpoint, apiMetricsProbeQuery)
		if err != nil {
			return nil, err
		}
		has := len(samples) > 0 && samples[0].Value > 0

		cache.mu.Lock()
		cache.set = true
		cache.has = has
		cache.endpoint = endpoint
		cache.expiresAt = nowInner.Add(apiMetricsCacheTTL)
		cache.mu.Unlock()
		return probeRes{has: has}, nil
	})
	if qerr != nil {
		return false, qerr
	}
	res, ok := v.(probeRes)
	if !ok {
		return false, nil
	}
	return res.has, nil
}

// ShouldRunAPIServerPromQL reports whether apiserver_admission_webhook_* PromQL
// queries should run in this cluster topology. Self-hosted clusters return
// (true, nil); hosted-k0smotron child clusters gate on HasAPIServerMetrics so
// missing control-plane scrapes degrade cleanly to posture-audit-only.
func (g *Guard) ShouldRunAPIServerPromQL(ctx context.Context) (bool, error) {
	if !g.ClusterTopology(ctx).IsHostedControlPlane() {
		return true, nil
	}
	return g.HasAPIServerMetrics(ctx)
}

// IsSecurityAllowlistedObject reports whether obj matches any critical
// security opt-out annotation (AnnoWebhookNeverFailOpen or
// passiontech.dev/security-critical=true) or key in extraAllowlist or
// DefaultSecurityPolicyAllowlist.
func IsSecurityAllowlistedObject(ctx context.Context, extraAllowlist map[string]bool, obj metav1.Object, keys ...string) bool {
	if obj != nil {
		annos := kube.EffectiveAnnos(ctx, obj)
		if annos[kube.AnnoWebhookNeverFailOpen] == "true" || annos[SecurityCriticalAnnoKey] == "true" {
			return true
		}
	}
	for _, k := range keys {
		if k == "" {
			continue
		}
		if DefaultSecurityPolicyAllowlist[k] || (extraAllowlist != nil && extraAllowlist[k]) {
			return true
		}
	}
	return false
}

// IsProtectedMutatingWebhook reports whether an overlapping IfNeeded webhook
// is protected from reinvocationPolicy mutation by security allowlist,
// AnnoWebhookNeverFailOpen, k0smotron/CAPI CRD exclusivity, or kmc-* tenancy.
func IsProtectedMutatingWebhook(ctx context.Context, snap *Snapshot, entry IfNeededWebhookEntry, cfgObj metav1.Object) bool {
	var extraAllow map[string]bool
	if snap != nil && snap.G != nil {
		extraAllow = snap.G.SecurityAllowlist
	}
	if IsSecurityAllowlistedObject(ctx, extraAllow, cfgObj,
		entry.CfgName,
		KindMutating+"/"+entry.CfgName,
		entry.CfgName+"/"+entry.HookName,
		entry.HookName,
	) {
		return true
	}
	if IsK0smotronOrCAPICRDOnlyRules(entry.Rules) {
		return true
	}
	if entry.SvcNS == "k0smotron" || entry.SvcNS == "capi-system" ||
		strings.HasPrefix(entry.CfgName, "kmc-") || strings.HasPrefix(entry.SvcNS, "kmc-") {
		return true
	}
	if entry.SvcNS != "" && isK0smotronTenantNamespace(snap, entry.SvcNS) {
		return true
	}
	return false
}
