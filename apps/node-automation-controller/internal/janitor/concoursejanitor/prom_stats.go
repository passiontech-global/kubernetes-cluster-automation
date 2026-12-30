// prom_stats.go — Prometheus/VictoriaMetrics instant-query reader for
// node-host-agent's Concourse PVC disk usage gauges
// (node_host_agent_concourse_baggageclaim_bytes and
// node_host_agent_concourse_trash_bytes). Lets concourse-workdir-janitor
// measure actual Concourse baggageclaim disk usage per node without
// conflating Garage/CNPG/Loki PVC growth, and defer baseline-nodefs-gib
// stamping while .trash-* async deletion is still draining.
package concoursejanitor

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	cjPromQueryTimeout = 8 * time.Second
	cjPromFallbackURL  = "http://kube-prometheus-stack-prometheus.prometheus-operator.svc:9090/-/healthy"

	cjMetricBaggageclaimBytes = "node_host_agent_concourse_baggageclaim_bytes"
	cjMetricSharedCacheBytes  = "node_host_agent_concourse_shared_cache_bytes"
	cjMetricTrashBytes        = "node_host_agent_concourse_trash_bytes"
)

// concourseMetricsReader reads node-host-agent Concourse disk gauges for a node.
type concourseMetricsReader interface {
	BaggageclaimBytes(ctx context.Context, node string) (bytes int64, ok bool, err error)
	SharedCacheBytes(ctx context.Context, node string) (bytes int64, ok bool, err error)
	TrashBytes(ctx context.Context, node string) (bytes int64, ok bool, err error)
}

type cjPromMetrics struct {
	endpoint       string
	client         promq.Client
	ok             bool
	autoDetect     bool
	obsBackendMode promq.ObsBackendMode
	resolver       *promq.EndpointResolver
	mu             sync.Mutex
}

// newConcoursePromMetrics resolves the Prometheus/VictoriaMetrics
// endpoint once at Setup (honoring HEALTH_PROMETHEUS_QUERY_URL,
// HEALTH_HTTP_CONTENT_URL, and NODE_AUTOMATION_OBS_BACKEND) via
// promq.EndpointResolver (B6: absent backend never falls back to default).
func newConcoursePromMetrics() *cjPromMetrics {
	resolver := promq.NewEndpointResolverFromEnv(cjPromFallbackURL)
	if !resolver.AutoDetect && resolver.ExplicitEndpoint == "" {
		return &cjPromMetrics{}
	}
	return &cjPromMetrics{
		endpoint:       resolver.ExplicitEndpoint,
		client:         promq.Client{Timeout: cjPromQueryTimeout},
		ok:             true,
		autoDetect:     resolver.AutoDetect,
		obsBackendMode: resolver.Mode,
		resolver:       resolver,
	}
}

func (m *cjPromMetrics) BaggageclaimBytes(ctx context.Context, node string) (int64, bool, error) {
	return m.queryNodeGaugeMax(ctx, cjMetricBaggageclaimBytes, node)
}

func (m *cjPromMetrics) SharedCacheBytes(ctx context.Context, node string) (int64, bool, error) {
	return m.queryNodeGaugeMax(ctx, cjMetricSharedCacheBytes, node)
}

func (m *cjPromMetrics) TrashBytes(ctx context.Context, node string) (int64, bool, error) {
	return m.queryNodeGaugeMax(ctx, cjMetricTrashBytes, node)
}

func (m *cjPromMetrics) queryNodeGaugeMax(ctx context.Context, metric, node string) (int64, bool, error) {
	if m == nil || !m.ok || node == "" {
		return 0, false, nil
	}
	endpoint := m.endpoint
	if m.autoDetect {
		m.mu.Lock()
		if m.resolver == nil {
			m.resolver = &promq.EndpointResolver{
				AutoDetect: true,
				Mode:       m.obsBackendMode,
			}
		}
		r := m.resolver
		m.mu.Unlock()
		ep, detected := r.Resolve(ctx, m.client.HTTP)
		if !detected || ep == "" {
			return 0, false, nil
		}
		endpoint = ep
	}
	if endpoint == "" {
		return 0, false, nil
	}
	escapedNode := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(node)
	query := fmt.Sprintf(`%s{node="%s"}`, metric, escapedNode)
	samples, err := m.client.InstantQuery(ctx, endpoint, query)
	if err != nil && m.autoDetect && m.resolver != nil && promq.IsGatewayError(err) {
		if altEp, fallbackOK := m.resolver.ResolveExcluding(ctx, m.client.HTTP, endpoint); fallbackOK && altEp != "" && altEp != endpoint {
			samples, err = m.client.InstantQuery(ctx, altEp, query)
		}
	}
	if err != nil {
		return 0, false, err
	}
	var maxBytes int64
	found := false
	for _, s := range samples {
		if s.Value < 0 {
			continue
		}
		v := int64(s.Value)
		if !found || v > maxBytes {
			maxBytes = v
			found = true
		}
	}
	return maxBytes, found, nil
}
