package hostmetrics

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func gatherCollector(t *testing.T, c *Collector) ([]*dto.MetricFamily, error) {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	return reg.Gather()
}

func TestKubeletPostureMissingAndUnreadableFailOpen(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)

	// Missing kubelet config: 0 posture drift metrics emitted (fail-open).
	mfs, err := gatherCollector(t, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_kubelet_config_posture_drift" && len(mf.GetMetric()) > 0 {
			t.Fatalf("expected 0 metrics when kubelet config absent, got %+v", mf.GetMetric())
		}
	}

	// Unreadable/malformed YAML: fail-open cleanly.
	kcfg := filepath.Join(cfg.HostRoot, "run", "k0s", "kubelet", "config.yaml")
	cfg.KubeletConfigPaths = []string{kcfg}
	testutil.WriteFile(t, kcfg, ":::not: [valid yaml\n")
	c2 := New(cfg)
	mfs2, err := gatherCollector(t, c2)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs2 {
		if mf.GetName() == "node_host_agent_kubelet_config_posture_drift" && len(mf.GetMetric()) > 0 {
			t.Fatalf("expected 0 metrics on malformed kubelet config, got %+v", mf.GetMetric())
		}
	}
}

func TestKubeletPostureDetectsAllRiskyFieldsAndCleanPasses(t *testing.T) {
	cfg, _ := fixture(t)
	kcfg := filepath.Join(cfg.HostRoot, "run", "k0s", "kubelet", "config.yaml")
	cfg.KubeletConfigPaths = []string{kcfg}
	testutil.WriteFile(t, kcfg, `
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
evictionHard:
  memory.available: "50Mi"
  nodefs.available: "5%"
podPidsLimit: -1
`)
	c := New(cfg)
	expected := []struct {
		reason string
		key    string
	}{
		{"missing_kube_reserved", "kubeReserved"},
		{"missing_system_reserved", "systemReserved"},
		{"unsafe_eviction_memory", "evictionHard.memory.available"},
		{"unsafe_eviction_nodefs", "evictionHard.nodefs.available"},
		{"unsafe_pod_pids_limit", "podPidsLimit"},
	}
	for _, want := range expected {
		v, ok := metricValue(t, c, "node_host_agent_kubelet_config_posture_drift", map[string]string{
			"node":   "node-a",
			"reason": want.reason,
			"key":    want.key,
		})
		if !ok || v != 1 {
			t.Fatalf("missing finding %+v: v=%v ok=%v", want, v, ok)
		}
	}

	// Now write a safe posture config -> 0 findings emitted.
	testutil.WriteFile(t, kcfg, `
kubeReserved:
  memory: 512Mi
systemReserved:
  memory: 512Mi
evictionHard:
  memory.available: "256Mi"
  nodefs.available: "15%"
podPidsLimit: 4096
`)
	cClean := New(cfg)
	mfs, err := gatherCollector(t, cClean)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_kubelet_config_posture_drift" && len(mf.GetMetric()) > 0 {
			t.Fatalf("expected 0 posture drift findings on healthy config, got %+v", mf.GetMetric())
		}
	}
}

func TestKubeletPostureDefaultOnAndEnvDisable(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.KubeletPostureMode != envx.ModeOn {
		t.Fatalf("KubeletPostureMode=%v want ModeOn", cfg.KubeletPostureMode)
	}
	t.Setenv(envnames.EnvKubeletPostureEnabled, "false")
	cfgOff := ConfigFromEnv(EnvDeps{})
	if cfgOff.KubeletPostureMode != envx.ModeOff {
		t.Fatalf("KubeletPostureMode=%v want ModeOff", cfgOff.KubeletPostureMode)
	}
	_ = os.ErrNotExist
}

func TestKubeletConfigYAMLStatCacheHitAndInvalidation(t *testing.T) {
	cfg, _ := fixture(t)
	kcfg := filepath.Join(cfg.HostRoot, "run", "k0s", "kubelet", "config.yaml")
	testutil.WriteFile(t, kcfg, "podPidsLimit: -1\n")
	info, err := os.Stat(kcfg)
	if err != nil {
		t.Fatal(err)
	}

	c := New(cfg)
	m1, err := c.readKubeletConfigYAML(kcfg)
	if err != nil || fmtFloatOrInt(m1["podPidsLimit"]) != -1 {
		t.Fatalf("initial readKubeletConfigYAML = (%v, %v), want podPidsLimit=-1", m1, err)
	}

	// Same-inode, same-size, preserved-mtime overwrite -> stat cache hit returns -1.
	f, err := os.OpenFile(kcfg, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("podPidsLimit: 99\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kcfg, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	m2, err := c.readKubeletConfigYAML(kcfg)
	if err != nil || fmtFloatOrInt(m2["podPidsLimit"]) != -1 {
		t.Fatalf("expected stat cache hit returning podPidsLimit=-1, got (%v, %v)", m2, err)
	}

	// Real update changing size & mtime invalidates cache and picks up 4096.
	testutil.WriteFile(t, kcfg, "podPidsLimit: 4096\n")
	m3, err := c.readKubeletConfigYAML(kcfg)
	if err != nil || fmtFloatOrInt(m3["podPidsLimit"]) != 4096 {
		t.Fatalf("expected cache invalidation returning podPidsLimit=4096, got (%v, %v)", m3, err)
	}
}

func fmtFloatOrInt(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

func TestKubeletPostureNumericYAMLReservations(t *testing.T) {
	cfg, _ := fixture(t)
	kcfg := filepath.Join(cfg.HostRoot, "run", "k0s", "kubelet", "config.yaml")
	cfg.KubeletConfigPaths = []string{kcfg}
	testutil.WriteFile(t, kcfg, `
kubeReserved:
  cpu: 1
  memory: 536870912
systemReserved:
  cpu: 0.5
evictionHard:
  memory.available: "256Mi"
  nodefs.available: "15%"
podPidsLimit: 4096
`)
	c := New(cfg)
	mfs, err := gatherCollector(t, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_kubelet_config_posture_drift" && len(mf.GetMetric()) > 0 {
			t.Fatalf("unexpected posture drift on numeric YAML reservations: %+v", mf.GetMetric())
		}
	}

	// Zero / negative numeric reservations still trigger missing findings.
	testutil.WriteFile(t, kcfg, `
kubeReserved:
  cpu: 0
systemReserved:
  cpu: -0.5
evictionHard:
  memory.available: "256Mi"
  nodefs.available: "15%"
podPidsLimit: 4096
`)
	cZero := New(cfg)
	for _, want := range []struct{ reason, key string }{
		{"missing_kube_reserved", "kubeReserved"},
		{"missing_system_reserved", "systemReserved"},
	} {
		v, ok := metricValue(t, cZero, "node_host_agent_kubelet_config_posture_drift", map[string]string{
			"node":   "node-a",
			"reason": want.reason,
			"key":    want.key,
		})
		if !ok || v != 1 {
			t.Fatalf("expected %+v for zero/negative numeric reservation, got v=%v ok=%v", want, v, ok)
		}
	}
}
