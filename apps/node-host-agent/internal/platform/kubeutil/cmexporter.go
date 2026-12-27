// cmexporter.go — shared ConfigMap-backed Prometheus HTTP exporter lifecycle
// (/healthz, /readyz, /metrics, ConfigMap polling, graceful httpx shutdown)
// shared by drverify, kinebackup, and nebulapki.
package kubeutil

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

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const defaultCMRefreshInterval = 30 * time.Second

// CMExporterEnv carries the common ConfigMap-exporter settings parsed from
// METRICS_PORT, POD_NAMESPACE, STATUS_CONFIGMAP, and REFRESH_INTERVAL_SECONDS.
type CMExporterEnv struct {
	ListenAddr      string
	Namespace       string
	StatusConfigMap string
	RefreshInterval time.Duration
}

// CMExporterConfigFromEnv reads standard exporter env vars with caller defaults.
func CMExporterConfigFromEnv(defaultPort, defaultNS, defaultCM string) CMExporterEnv {
	port := strings.TrimSpace(os.Getenv("METRICS_PORT"))
	if port == "" {
		port = defaultPort
	}
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = defaultNS
	}
	cm := strings.TrimSpace(os.Getenv("STATUS_CONFIGMAP"))
	if cm == "" {
		cm = defaultCM
	}
	refresh := defaultCMRefreshInterval
	if raw := strings.TrimSpace(os.Getenv("REFRESH_INTERVAL_SECONDS")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			refresh = time.Duration(secs) * time.Second
		}
	}
	return CMExporterEnv{
		ListenAddr:      "0.0.0.0:" + port,
		Namespace:       ns,
		StatusConfigMap: cm,
		RefreshInterval: refresh,
	}
}

// SafeInt64 parses an integer or float ConfigMap field, returning def when
// blank or unparseable.
func SafeInt64(s string, def int64) int64 {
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

// CMExporterConfig wires one domain exporter into the shared ConfigMap HTTP loop.
type CMExporterConfig struct {
	Name              string
	DefaultListenAddr string
	ListenAddr        string
	Namespace         string
	StatusConfigMap   string
	RefreshInterval   time.Duration
	Kube              kubernetes.Interface
	OnData            func(data map[string]string)
	OnAbsent          func()
	Render            func() string
}

// CMExporter owns the Kubernetes client lazy-init, periodic ConfigMap polling,
// HTTP handlers (/healthz, /readyz, /metrics), and shutdown loop.
type CMExporter struct {
	cfg    CMExporterConfig
	kubeMu sync.Mutex
}

// NewCMExporter returns a CMExporter configured with cfg.
func NewCMExporter(cfg CMExporterConfig) *CMExporter {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = cfg.DefaultListenAddr
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = defaultCMRefreshInterval
	}
	if cfg.Name == "" {
		cfg.Name = "configmap exporter"
	}
	return &CMExporter{cfg: cfg}
}

func (e *CMExporter) client() (kubernetes.Interface, error) {
	e.kubeMu.Lock()
	defer e.kubeMu.Unlock()
	if e.cfg.Kube != nil {
		return e.cfg.Kube, nil
	}
	cs, err := InClusterOrKubeconfigClient(5 * time.Second)
	if err != nil {
		return nil, err
	}
	e.cfg.Kube = cs
	return cs, nil
}

// RefreshOnce reads the configured status ConfigMap and invokes OnData/OnAbsent.
func (e *CMExporter) RefreshOnce(ctx context.Context) error {
	cs, err := e.client()
	if err != nil {
		return err
	}
	cm, err := GetConfigMap(ctx, cs, e.cfg.Namespace, e.cfg.StatusConfigMap)
	if err != nil {
		return err
	}
	if cm == nil {
		if e.cfg.OnAbsent != nil {
			e.cfg.OnAbsent()
		}
		return nil
	}
	if e.cfg.OnData != nil {
		e.cfg.OnData(cm.Data)
	}
	return nil
}

// ServeMux builds the /healthz, /readyz, and /metrics handlers.
func (e *CMExporter) ServeMux() *http.ServeMux {
	mux := http.NewServeMux()
	okFn := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	}
	mux.HandleFunc("/healthz", okFn)
	mux.HandleFunc("/readyz", okFn)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		body := ""
		if e.cfg.Render != nil {
			body = e.cfg.Render()
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(body))
	})
	return mux
}

// Run starts the HTTP metrics server, polls until ctx cancels, and shuts down.
func (e *CMExporter) Run(ctx context.Context) error {
	if err := e.RefreshOnce(ctx); err != nil {
		logx.For("kubeutil").Warn("cmexporter: initial refresh failed",
			"name", e.cfg.Name, "namespace", e.cfg.Namespace, "configmap", e.cfg.StatusConfigMap, "error", err)
	}

	srv, err := httpx.New(e.cfg.ListenAddr, e.ServeMux(), httpx.Opts{})
	if err != nil {
		return fmt.Errorf("%s listen %s: %w", e.cfg.Name, e.cfg.ListenAddr, err)
	}
	serveCh := srv.Serve()

	ticker := time.NewTicker(e.cfg.RefreshInterval)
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
			if err := e.RefreshOnce(ctx); err != nil {
				logx.For("kubeutil").Warn("cmexporter: periodic refresh failed",
					"name", e.cfg.Name, "namespace", e.cfg.Namespace, "configmap", e.cfg.StatusConfigMap, "error", err)
			}
		}
	}
}
