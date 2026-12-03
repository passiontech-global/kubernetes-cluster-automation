// exporter.go — always-on Prometheus exporter for nebula-cert-rotator-status
// ConfigMap on :9120/metrics (plus /healthz and /readyz).
package nebulapki

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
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
	port := strings.TrimSpace(os.Getenv("METRICS_PORT"))
	if port == "" {
		port = "9120"
	}
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = defaultRotateNamespace
	}
	cm := strings.TrimSpace(os.Getenv("STATUS_CONFIGMAP"))
	if cm == "" {
		cm = defaultStatusConfigMap
	}
	refresh := 30 * time.Second
	if raw := strings.TrimSpace(os.Getenv("REFRESH_INTERVAL_SECONDS")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			refresh = time.Duration(secs) * time.Second
		}
	}
	return ExporterConfig{
		ListenAddr:      "0.0.0.0:" + port,
		Namespace:       ns,
		StatusConfigMap: cm,
		RefreshInterval: refresh,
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
				safeNode := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(node)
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
	cfg  ExporterConfig
	mu   sync.RWMutex
	data map[string]string
}

// NewMetricsHandler constructs a MetricsHandler.
func NewMetricsHandler(cfg ExporterConfig) *MetricsHandler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &MetricsHandler{cfg: cfg}
}

// RefreshOnce fetches the rotator status ConfigMap.
func (h *MetricsHandler) RefreshOnce(ctx context.Context) error {
	cs := h.cfg.Kube
	if cs == nil {
		var err error
		cs, err = kubeutil.InClusterOrKubeconfigClient(5 * time.Second)
		if err != nil {
			return err
		}
		h.cfg.Kube = cs
	}
	cm, err := kubeutil.GetConfigMap(ctx, cs, h.cfg.Namespace, h.cfg.StatusConfigMap)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cm == nil {
		h.data = nil
	} else {
		h.data = cm.Data
	}
	return nil
}

// Update sets the cached ConfigMap data directly (useful in tests).
func (h *MetricsHandler) Update(data map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = data
}

// ServeMux returns the HTTP mux for /healthz, /readyz, and /metrics.
func (h *MetricsHandler) ServeMux() *http.ServeMux {
	mux := http.NewServeMux()
	okFn := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	}
	mux.HandleFunc("/healthz", okFn)
	mux.HandleFunc("/readyz", okFn)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		h.mu.RLock()
		data := h.data
		h.mu.RUnlock()
		body := RenderRotateMetrics(data, h.cfg.Now().UTC())
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(body))
	})
	return mux
}

// RunExporter starts the nebula-cert-metrics server and refreshes until ctx is cancelled.
func RunExporter(ctx context.Context, cfg ExporterConfig) error {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:9120"
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	h := NewMetricsHandler(cfg)
	_ = h.RefreshOnce(ctx)

	srv, err := httpx.New(cfg.ListenAddr, h.ServeMux(), httpx.Opts{})
	if err != nil {
		return fmt.Errorf("nebula-rotate exporter listen %s: %w", cfg.ListenAddr, err)
	}
	serveCh := srv.Serve()

	ticker := time.NewTicker(cfg.RefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
			defer cancel()
			_ = srv.Shutdown(sctx)
			return nil
		case err := <-serveCh:
			return err
		case <-ticker.C:
			_ = h.RefreshOnce(ctx)
		}
	}
}
