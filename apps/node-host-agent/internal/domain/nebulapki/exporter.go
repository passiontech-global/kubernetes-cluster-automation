// exporter.go — always-on Prometheus exporter for nebula-cert-rotator-status
// ConfigMap on :9120/metrics (plus /healthz and /readyz).
package nebulapki

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
)

// ExporterConfig configures the nebula-cert-metrics HTTP server.
type ExporterConfig struct {
	ListenAddr      string
	Namespace       string
	StatusConfigMap string
	RefreshInterval time.Duration
	Kube            kubernetes.Interface
	Now             func() time.Time
}

// ExporterConfigFromEnv reads exporter settings from standard env vars.
func ExporterConfigFromEnv() ExporterConfig {
	env := kubeutil.CMExporterConfigFromEnv("9120", defaultRotateNamespace, defaultStatusConfigMap)
	return ExporterConfig{
		ListenAddr:      env.ListenAddr,
		Namespace:       env.Namespace,
		StatusConfigMap: env.StatusConfigMap,
		RefreshInterval: env.RefreshInterval,
	}
}

// RenderRotateMetrics renders dynamic Nebula cert expiry Prometheus metrics.
func RenderRotateMetrics(statusData map[string]string, now time.Time) string {
	nowUnix := now.Unix()
	lines := []string{
		"# HELP nebula_cert_expiry_seconds Remaining validity seconds for each dynamic Nebula node certificate.",
		"# TYPE nebula_cert_expiry_seconds gauge",
	}
	caPresent := 0
	var lastSuccess int64

	if len(statusData) > 0 {
		if v, err := strconv.Atoi(strings.TrimSpace(statusData["ca_present"])); err == nil && v == 1 {
			caPresent = 1
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(statusData["last_success_timestamp"]), 64); err == nil {
			lastSuccess = int64(f)
		}
		rawNodes := statusData["node_not_after_json"]
		if rawNodes == "" {
			rawNodes = "{}"
		}
		var notAfterMap map[string]float64
		if json.Unmarshal([]byte(rawNodes), &notAfterMap) == nil && len(notAfterMap) > 0 {
			nodes := make([]string, 0, len(notAfterMap))
			for k := range notAfterMap {
				nodes = append(nodes, k)
			}
			sort.Strings(nodes)
			for _, node := range nodes {
				notAfter := int64(notAfterMap[node])
				remaining := max(int64(0), notAfter-nowUnix)
				safeNode := promfile.EscapeLabelValue(node)
				lines = append(lines, fmt.Sprintf(`nebula_cert_expiry_seconds{node="%s"} %d`, safeNode, remaining))
			}
		}
	}

	lines = append(lines,
		"# HELP nebula_cert_rotator_last_success_timestamp_seconds Unix timestamp of last successful nebula-cert-rotator run.",
		"# TYPE nebula_cert_rotator_last_success_timestamp_seconds gauge",
		fmt.Sprintf("nebula_cert_rotator_last_success_timestamp_seconds %d", lastSuccess),
		"# HELP nebula_cert_rotator_ca_present Whether Secret/nebula-ca was present on the last rotator run (1=present, 0=absent).",
		"# TYPE nebula_cert_rotator_ca_present gauge",
		fmt.Sprintf("nebula_cert_rotator_ca_present %d", caPresent),
	)
	return strings.Join(lines, "\n") + "\n"
}

// MetricsHandler serves /healthz, /readyz, and /metrics for nebula-rotate.
type MetricsHandler struct {
	now  func() time.Time
	mu   sync.RWMutex
	data map[string]string
	base *kubeutil.CMExporter
}

// NewMetricsHandler constructs a MetricsHandler.
func NewMetricsHandler(cfg ExporterConfig) *MetricsHandler {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	h := &MetricsHandler{now: nowFn}
	h.base = kubeutil.NewCMExporter(kubeutil.CMExporterConfig{
		Name:              "nebula-rotate exporter",
		DefaultListenAddr: "0.0.0.0:9120",
		ListenAddr:        cfg.ListenAddr,
		Namespace:         cfg.Namespace,
		StatusConfigMap:   cfg.StatusConfigMap,
		RefreshInterval:   cfg.RefreshInterval,
		Kube:              cfg.Kube,
		OnData:            h.Update,
		OnAbsent:          func() { h.Update(nil) },
		Render:            h.render,
	})
	return h
}

// RefreshOnce fetches the rotator status ConfigMap.
func (h *MetricsHandler) RefreshOnce(ctx context.Context) error {
	return h.base.RefreshOnce(ctx)
}

// Update sets the cached ConfigMap data directly (useful in tests).
func (h *MetricsHandler) Update(data map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = data
}

func (h *MetricsHandler) render() string {
	h.mu.RLock()
	data := h.data
	h.mu.RUnlock()
	return RenderRotateMetrics(data, h.now().UTC())
}

// ServeMux returns the HTTP mux for /healthz, /readyz, and /metrics.
func (h *MetricsHandler) ServeMux() *http.ServeMux { return h.base.ServeMux() }

// RunExporter starts the nebula-cert-metrics server and refreshes until ctx is cancelled.
func RunExporter(ctx context.Context, cfg ExporterConfig) error {
	return NewMetricsHandler(cfg).base.Run(ctx)
}
