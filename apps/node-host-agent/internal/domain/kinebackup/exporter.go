// exporter.go — always-on Prometheus exporter for kine-r2-backup-status
// ConfigMap on :9120/metrics (plus /healthz and /readyz).
package kinebackup

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
)

// ExporterConfig configures the kine-r2-backup metrics server.
type ExporterConfig struct {
	ListenAddr      string
	Namespace       string
	StatusConfigMap string
	DefaultCluster  string
	DefaultMode     string
	RefreshInterval time.Duration
	Kube            kubernetes.Interface
}

// ExporterConfigFromEnv reads exporter settings from standard env vars.
func ExporterConfigFromEnv() ExporterConfig {
	env := kubeutil.CMExporterConfigFromEnv("9120", defaultNamespace, defaultStatusConfigMap)
	cluster := strings.TrimSpace(os.Getenv("CLUSTER_NAME"))
	if cluster == "" {
		cluster = "unknown"
	}
	mode := strings.TrimSpace(os.Getenv("KINE_BACKUP_MODE"))
	if mode == "" {
		mode = "always"
	}
	return ExporterConfig{
		ListenAddr:      env.ListenAddr,
		Namespace:       env.Namespace,
		StatusConfigMap: env.StatusConfigMap,
		DefaultCluster:  cluster,
		DefaultMode:     mode,
		RefreshInterval: env.RefreshInterval,
	}
}

func escapePromLabel(val string) string   { return promfile.EscapeLabelValue(val) }
func safeInt64(s string, def int64) int64 { return kubeutil.SafeInt64(s, def) }

// RenderMetrics formats the kine-r2-backup Prometheus exposition body.
func RenderMetrics(
	statusData map[string]string,
	defaultCluster, defaultMode string,
	preservedLastSuccessTS, preservedRetainedCount int64,
) string {
	if defaultCluster == "" {
		defaultCluster = "unknown"
	}
	if defaultMode == "" {
		defaultMode = "always"
	}

	var (
		cluster           = escapePromLabel(defaultCluster)
		mode              = escapePromLabel(defaultMode)
		state             = "missing"
		enabled           = 0
		lastSuccessTS     = max(0, preservedLastSuccessTS)
		lastRunTS         int64
		lastRunOK         = 1
		sizeBytes         int64
		durationSeconds   int64
		fallbackTriggered = 0
		pruneOK           = 1
		retainedCount     = max(0, preservedRetainedCount)
		prunedCount       int64
	)

	if len(statusData) > 0 {
		if v := strings.TrimSpace(statusData["cluster"]); v != "" {
			cluster = escapePromLabel(v)
		}
		if v := strings.TrimSpace(statusData["mode"]); v != "" {
			mode = escapePromLabel(v)
		}
		if v := strings.TrimSpace(statusData["state"]); v != "" {
			state = escapePromLabel(v)
		} else {
			state = "unknown"
		}
		if safeInt64(statusData["enabled"], 0) == 1 {
			enabled = 1
		}
		lastSuccessTS = safeInt64(statusData["last_success_ts"], 0)
		if lastSuccessTS <= 0 && preservedLastSuccessTS > 0 {
			lastSuccessTS = preservedLastSuccessTS
		}
		lastRunTS = safeInt64(statusData["last_run_ts"], 0)
		if safeInt64(statusData["last_run_ok"], 0) == 1 {
			lastRunOK = 1
		} else {
			lastRunOK = 0
		}
		sizeBytes = max(0, safeInt64(statusData["size_bytes"], 0))
		durationSeconds = max(0, safeInt64(statusData["duration_seconds"], 0))
		if safeInt64(statusData["fallback_triggered"], 0) == 1 {
			fallbackTriggered = 1
		}
		if safeInt64(statusData["prune_ok"], 1) == 1 {
			pruneOK = 1
		} else {
			pruneOK = 0
		}
		retainedCount = max(0, safeInt64(statusData["retained_count"], preservedRetainedCount))
		if pruneOK == 0 && retainedCount <= 0 && preservedRetainedCount > 0 {
			retainedCount = preservedRetainedCount
		}
		prunedCount = max(0, safeInt64(statusData["pruned_count"], 0))
	}

	lines := []string{
		"# HELP passiontech_kine_r2_backup_enabled Whether Kine R2 backup is enabled and configured (1=enabled, 0=skipped).",
		"# TYPE passiontech_kine_r2_backup_enabled gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_enabled{cluster="%s"} %d`, cluster, enabled),
		"# HELP passiontech_kine_r2_backup_last_success_timestamp_seconds Unix timestamp of last successful Kine R2 backup upload.",
		"# TYPE passiontech_kine_r2_backup_last_success_timestamp_seconds gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_last_success_timestamp_seconds{cluster="%s",mode="%s"} %d`, cluster, mode, lastSuccessTS),
		"# HELP passiontech_kine_r2_backup_last_run_timestamp_seconds Unix timestamp of last Kine R2 backup CronJob run.",
		"# TYPE passiontech_kine_r2_backup_last_run_timestamp_seconds gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_last_run_timestamp_seconds{cluster="%s",state="%s",mode="%s"} %d`, cluster, state, mode, lastRunTS),
		"# HELP passiontech_kine_r2_backup_last_run_ok Whether the last Kine R2 backup run succeeded (1=ok/skipped_fresh/skipped, 0=failed).",
		"# TYPE passiontech_kine_r2_backup_last_run_ok gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_last_run_ok{cluster="%s"} %d`, cluster, lastRunOK),
		"# HELP passiontech_kine_r2_backup_size_bytes Size in bytes of the latest Kine R2 backup object.",
		"# TYPE passiontech_kine_r2_backup_size_bytes gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_size_bytes{cluster="%s"} %d`, cluster, sizeBytes),
		"# HELP passiontech_kine_r2_backup_duration_seconds Duration in seconds of the last Kine R2 backup run.",
		"# TYPE passiontech_kine_r2_backup_duration_seconds gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_duration_seconds{cluster="%s"} %d`, cluster, durationSeconds),
		"# HELP passiontech_kine_r2_backup_fallback_triggered Whether the last run triggered an emergency fallback dump (1=triggered, 0=no).",
		"# TYPE passiontech_kine_r2_backup_fallback_triggered gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_fallback_triggered{cluster="%s"} %d`, cluster, fallbackTriggered),
		"# HELP passiontech_kine_r2_backup_prune_ok Whether R2 retention pruning succeeded or was skipped (1=ok/skipped, 0=failed).",
		"# TYPE passiontech_kine_r2_backup_prune_ok gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_prune_ok{cluster="%s"} %d`, cluster, pruneOK),
		"# HELP passiontech_kine_r2_backup_retained_count Number of valid Kine R2 backup objects retained for this cluster.",
		"# TYPE passiontech_kine_r2_backup_retained_count gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_retained_count{cluster="%s"} %d`, cluster, retainedCount),
		"# HELP passiontech_kine_r2_backup_pruned_count Number of expired Kine R2 backup objects deleted in the last run.",
		"# TYPE passiontech_kine_r2_backup_pruned_count gauge",
		fmt.Sprintf(`passiontech_kine_r2_backup_pruned_count{cluster="%s"} %d`, cluster, prunedCount),
	}
	return strings.Join(lines, "\n") + "\n"
}

// MetricsHandler maintains a cached ConfigMap snapshot and serves
// /healthz, /readyz, and /metrics.
type MetricsHandler struct {
	defaultCluster string
	defaultMode    string
	mu             sync.RWMutex
	data           map[string]string
	lastSuccessTS  int64
	retainedCount  int64
	base           *kubeutil.CMExporter
}

// NewMetricsHandler constructs a MetricsHandler.
func NewMetricsHandler(cfg ExporterConfig) *MetricsHandler {
	h := &MetricsHandler{
		defaultCluster: cfg.DefaultCluster,
		defaultMode:    cfg.DefaultMode,
	}
	h.base = kubeutil.NewCMExporter(kubeutil.CMExporterConfig{
		Name:              "kine-backup exporter",
		DefaultListenAddr: "0.0.0.0:9120",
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

// RefreshOnce fetches the status ConfigMap and updates the preserved cache.
func (h *MetricsHandler) RefreshOnce(ctx context.Context) error {
	return h.base.RefreshOnce(ctx)
}

// Update records a ConfigMap data snapshot.
func (h *MetricsHandler) Update(data map[string]string) {
	ls := safeInt64(data["last_success_ts"], 0)
	rc := safeInt64(data["retained_count"], -1)
	po := safeInt64(data["prune_ok"], 1)

	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = data
	if ls > 0 {
		h.lastSuccessTS = ls
	}
	if po == 1 && rc >= 0 {
		h.retainedCount = rc
	}
}

func (h *MetricsHandler) render() string {
	h.mu.RLock()
	data := h.data
	ls := h.lastSuccessTS
	rc := h.retainedCount
	h.mu.RUnlock()
	return RenderMetrics(data, h.defaultCluster, h.defaultMode, ls, rc)
}

// ServeMux returns the HTTP mux for /healthz, /readyz, and /metrics.
func (h *MetricsHandler) ServeMux() *http.ServeMux { return h.base.ServeMux() }

// RunExporter starts the HTTP metrics server and refreshes until ctx is cancelled.
func RunExporter(ctx context.Context, cfg ExporterConfig) error {
	return NewMetricsHandler(cfg).base.Run(ctx)
}
