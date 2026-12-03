// exporter.go — always-on Prometheus exporter for dr-restore-verifier-status
// ConfigMap on :9119/metrics (plus /healthz and /readyz).
package drverify

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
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
	port := strings.TrimSpace(os.Getenv("METRICS_PORT"))
	if port == "" {
		port = "9119"
	}
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = defaultNamespace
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

func safeInt64(s string, def int64) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f)
	}
	return def
}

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
	cfg    ExporterConfig
	mu     sync.RWMutex
	body   string
	hasCM  bool
	lastOK map[string]int64
}

// NewMetricsHandler constructs a MetricsHandler.
func NewMetricsHandler(cfg ExporterConfig) *MetricsHandler {
	return &MetricsHandler{
		cfg:    cfg,
		lastOK: map[string]int64{"kine": 0, "etcd": 0, "databasus": 0},
	}
}

// RefreshOnce reads the status ConfigMap and updates the cached body.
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
	if cm == nil {
		return nil
	}
	h.Update(cm.Data)
	return nil
}

// Update renders and caches metrics from data.
func (h *MetricsHandler) Update(data map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.body = RenderFromConfigMapData(data, h.lastOK)
	h.hasCM = true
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
		hasCM := h.hasCM
		body := h.body
		lastOKCopy := map[string]int64{
			"kine":      h.lastOK["kine"],
			"etcd":      h.lastOK["etcd"],
			"databasus": h.lastOK["databasus"],
		}
		h.mu.RUnlock()
		if !hasCM {
			body = FallbackBody("CM chua co / initial refresh pending", lastOKCopy)
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(body))
	})
	return mux
}

// RunExporter starts the HTTP metrics server and refreshes until ctx is cancelled.
func RunExporter(ctx context.Context, cfg ExporterConfig) error {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:9119"
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 30 * time.Second
	}
	h := NewMetricsHandler(cfg)
	_ = h.RefreshOnce(ctx)

	srv, err := httpx.New(cfg.ListenAddr, h.ServeMux(), httpx.Opts{})
	if err != nil {
		return fmt.Errorf("dr-verify exporter listen %s: %w", cfg.ListenAddr, err)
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
