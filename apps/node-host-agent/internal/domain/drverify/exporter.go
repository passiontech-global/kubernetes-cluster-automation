// exporter.go — always-on Prometheus exporter for dr-restore-verifier-status
// ConfigMap on :9119/metrics (plus /healthz and /readyz).
package drverify

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
)

const (
	metricVerified = "passiontech_dr_restore_verified_timestamp_seconds"
	metricLastOK   = "passiontech_dr_restore_last_ok_timestamp_seconds"
	metricR2Age    = "passiontech_dr_restore_r2_age_decrypted"
)

var targets = []string{"kine", "etcd", "databasus"}

// ExporterConfig configures the dr-restore-verifier metrics server.
type ExporterConfig struct {
	ListenAddr      string
	Namespace       string
	StatusConfigMap string
	RefreshInterval time.Duration
	Kube            kubernetes.Interface
}

// ExporterConfigFromEnv reads exporter settings from standard env vars.
func ExporterConfigFromEnv() ExporterConfig {
	env := kubeutil.CMExporterConfigFromEnv("9119", defaultNamespace, defaultStatusConfigMap)
	return ExporterConfig{
		ListenAddr:      env.ListenAddr,
		Namespace:       env.Namespace,
		StatusConfigMap: env.StatusConfigMap,
		RefreshInterval: env.RefreshInterval,
	}
}

func safeInt64(s string, def int64) int64 { return kubeutil.SafeInt64(s, def) }

func parseLabels(lblStr string) map[string]string {
	out := map[string]string{}
	for part := range strings.SplitSeq(lblStr, ",") {
		if k, v, ok := strings.Cut(part, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out
}

// RenderFromConfigMapData formats Prometheus metrics from ConfigMap data and
// updates lastOK in place so last_ok survives across subsequent failed/missing runs.
func RenderFromConfigMapData(data map[string]string, lastOK map[string]int64) string {
	for _, tgt := range targets {
		if v := safeInt64(data["last_ok_"+tgt], 0); v > lastOK[tgt] {
			lastOK[tgt] = v
		}
	}
	r2AgeDecrypted := 0
	if safeInt64(data["r2_age_decrypted"], 0) == 1 {
		r2AgeDecrypted = 1
	}

	seen := map[string]bool{}
	states := map[string]string{}
	var out []string
	skipHelpType := false
	for line := range strings.SplitSeq(strings.TrimSpace(data["metrics"]), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if strings.Contains(line, metricLastOK) || strings.Contains(line, metricR2Age) {
				skipHelpType = true
				continue
			}
			skipHelpType = false
			out = append(out, line)
			continue
		}
		if skipHelpType || strings.HasPrefix(line, metricLastOK) || strings.HasPrefix(line, metricR2Age) {
			if open := strings.IndexByte(line, '{'); open >= 0 {
				if closeIdx := strings.IndexByte(line[open:], '}'); closeIdx > 0 {
					lbls := parseLabels(line[open+1 : open+closeIdx])
					tgt := lbls["target"]
					fields := strings.Fields(line)
					if len(fields) > 0 {
						val := safeInt64(fields[len(fields)-1], 0)
						if strings.HasPrefix(line, metricLastOK) {
							if _, ok := lastOK[tgt]; ok && val > lastOK[tgt] {
								lastOK[tgt] = val
							}
						} else if strings.HasPrefix(line, metricR2Age) && val == 1 {
							r2AgeDecrypted = 1
						}
					}
				}
			}
			continue
		}
		out = append(out, line)
		if open := strings.IndexByte(line, '{'); open >= 0 {
			if closeIdx := strings.IndexByte(line[open:], '}'); closeIdx > 0 {
				lbls := parseLabels(line[open+1 : open+closeIdx])
				tgt := lbls["target"]
				if tgt != "" {
					seen[tgt] = true
					if st := lbls["state"]; st != "" {
						states[tgt] = st
					}
					if _, ok := lastOK[tgt]; ok && lbls["state"] == "ok" {
						fields := strings.Fields(line)
						if len(fields) > 0 {
							if val := safeInt64(fields[len(fields)-1], 0); val > lastOK[tgt] {
								lastOK[tgt] = val
							}
						}
					}
				}
			}
		}
	}

	for _, tgt := range targets {
		if !seen[tgt] {
			out = append(out, fmt.Sprintf(`%s{target="%s",state="missing"} 0`, metricVerified, tgt))
		}
	}
	out = append(out,
		fmt.Sprintf("# HELP %s Unix timestamp of last successful DR restore verification per target (0 = never succeeded).", metricLastOK),
		fmt.Sprintf("# TYPE %s gauge", metricLastOK),
	)
	for _, tgt := range targets {
		if states[tgt] == "skipped" && lastOK[tgt] == 0 {
			continue
		}
		out = append(out, fmt.Sprintf(`%s{target="%s"} %d`, metricLastOK, tgt, lastOK[tgt]))
	}
	out = append(out,
		fmt.Sprintf("# HELP %s Whether the latest R2 .age backup was decrypted and restored into scratch Postgres (1=yes, 0=header-only/skipped/failed).", metricR2Age),
		fmt.Sprintf("# TYPE %s gauge", metricR2Age),
		fmt.Sprintf(`%s{target="kine"} %d`, metricR2Age, r2AgeDecrypted),
		fmt.Sprintf("passiontech_dr_restore_verify_status_updated_timestamp_seconds %d", safeInt64(data["updated"], 0)),
	)
	return strings.Join(out, "\n") + "\n"
}

// FallbackBody formats the cold-start metrics response when no CM exists yet.
func FallbackBody(reason string, lastOK map[string]int64) string {
	lines := []string{"# fallback: " + reason}
	for _, tgt := range targets {
		lines = append(lines, fmt.Sprintf(`%s{target="%s",state="missing"} 0`, metricVerified, tgt))
	}
	lines = append(lines,
		fmt.Sprintf("# HELP %s Unix timestamp of last successful DR restore verification per target (0 = never succeeded).", metricLastOK),
		fmt.Sprintf("# TYPE %s gauge", metricLastOK),
	)
	for _, tgt := range targets {
		lines = append(lines, fmt.Sprintf(`%s{target="%s"} %d`, metricLastOK, tgt, lastOK[tgt]))
	}
	lines = append(lines,
		fmt.Sprintf("# HELP %s Whether the latest R2 .age backup was decrypted and restored into scratch Postgres (1=yes, 0=header-only/skipped/failed).", metricR2Age),
		fmt.Sprintf("# TYPE %s gauge", metricR2Age),
		metricR2Age+`{target="kine"} 0`,
		"passiontech_dr_restore_verify_status_updated_timestamp_seconds 0",
	)
	return strings.Join(lines, "\n") + "\n"
}

// MetricsHandler maintains a cached ConfigMap snapshot and serves /healthz, /readyz, and /metrics.
type MetricsHandler struct {
	mu     sync.RWMutex
	body   string
	hasCM  bool
	lastOK map[string]int64
	base   *kubeutil.CMExporter
}

// NewMetricsHandler constructs a MetricsHandler.
func NewMetricsHandler(cfg ExporterConfig) *MetricsHandler {
	h := &MetricsHandler{
		lastOK: map[string]int64{"kine": 0, "etcd": 0, "databasus": 0},
	}
	h.base = kubeutil.NewCMExporter(kubeutil.CMExporterConfig{
		Name:              "dr-verify exporter",
		DefaultListenAddr: "0.0.0.0:9119",
		ListenAddr:        cfg.ListenAddr,
		Namespace:         cfg.Namespace,
		StatusConfigMap:   cfg.StatusConfigMap,
		RefreshInterval:   cfg.RefreshInterval,
		Kube:              cfg.Kube,
		OnData:            h.Update,
		Render:            h.render,
	})
	return h
}

// RefreshOnce reads the status ConfigMap and updates the cached body.
func (h *MetricsHandler) RefreshOnce(ctx context.Context) error {
	return h.base.RefreshOnce(ctx)
}

// Update renders and caches metrics from data.
func (h *MetricsHandler) Update(data map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.body = RenderFromConfigMapData(data, h.lastOK)
	h.hasCM = true
}

func (h *MetricsHandler) render() string {
	h.mu.RLock()
	hasCM := h.hasCM
	body := h.body
	lastOKCopy := map[string]int64{
		"kine":      h.lastOK["kine"],
		"etcd":      h.lastOK["etcd"],
		"databasus": h.lastOK["databasus"],
	}
	h.mu.RUnlock()
	if !hasCM {
		return FallbackBody("CM chua co / initial refresh pending", lastOKCopy)
	}
	return body
}

// ServeMux returns the HTTP mux for /healthz, /readyz, and /metrics.
func (h *MetricsHandler) ServeMux() *http.ServeMux { return h.base.ServeMux() }

// RunExporter starts the HTTP metrics server and refreshes until ctx is cancelled.
func RunExporter(ctx context.Context, cfg ExporterConfig) error {
	return NewMetricsHandler(cfg).base.Run(ctx)
}
