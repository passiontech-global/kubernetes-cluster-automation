// collect_kubelet_posture.go — P0-2 host-agent companion kubelet config
// posture metrics (detect-only, DefaultOn=true).
//
// Reads the local kubelet config YAML (respecting HostRoot via ConfinedHostPath,
// failing open cleanly when missing or unreadable) and emits read-only posture
// drift gauges for missing/unsafe:
//   - kubeReserved
//   - systemReserved
//   - evictionHard["memory.available"] (<100Mi)
//   - evictionHard["nodefs.available"] (<10%)
//   - podPidsLimit (<=0 or unset)
//
// Strictly zero mutation.
package hostmetrics

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/k0sconfig"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type kubeletYAMLResult struct {
	parsed map[string]any
	err    error
}

// readKubeletConfigYAML reads and YAML-parses a kubelet config file through
// Collector.kubeletCfg keyed by FD stat (dev, ino, size, mtime_nsec) so
// repeated /metrics scrapes skip disk reads and YAML unmarshaling when unchanged.
func (c *Collector) readKubeletConfigYAML(resolved string) (map[string]any, error) {
	ent, err := c.kubeletCfg.Get(resolved, nil, func(data []byte) (kubeletYAMLResult, bool, error) {
		if int64(len(data)) > k0sconfig.MaxConfigBytes {
			return kubeletYAMLResult{err: fmt.Errorf("file %s exceeds %d bytes", resolved, k0sconfig.MaxConfigBytes)}, true, nil
		}
		var parsed map[string]any
		if uerr := yaml.Unmarshal(data, &parsed); uerr != nil {
			//nolint:nilerr // cache parse failure per stat key so broken YAML isn't re-parsed on every scrape
			return kubeletYAMLResult{err: uerr}, true, nil
		}
		return kubeletYAMLResult{parsed: parsed}, true, nil
	})
	if err != nil {
		return nil, err
	}
	if ent.err != nil {
		return nil, ent.err
	}
	return ent.parsed, nil
}

const (
	minEvictionMemoryBytes = 100 << 20 // 100 MiB
	minEvictionNodeFSFloat = 10.0      // 10%
)

var extraKubeletPostureConfigPaths = []string{
	"/var/lib/kubelet/config.yaml",
	"/etc/kubernetes/kubelet/config.yaml",
}

var descKubeletPostureDrift = prometheus.NewDesc(
	"node_host_agent_kubelet_config_posture_drift",
	"Kubelet config posture risk finding (1 = drift; omitted when clean or config absent).",
	[]string{"node", "reason", "key"}, nil)

type kubeletPostureFinding struct {
	Reason string
	Key    string
}

func (c *Collector) collectKubeletPosture(ch chan<- prometheus.Metric) {
	if c.cfg.KubeletPostureMode == envx.ModeOff {
		return
	}
	parsed, ok := c.readFirstKubeletConfig()
	if !ok {
		return
	}
	findings := auditKubeletPostureMap(parsed)
	for _, f := range findings {
		emitConstMetric(ch, descKubeletPostureDrift,
			prometheus.GaugeValue, 1, c.cfg.NodeName, f.Reason, f.Key)
	}
}

func (c *Collector) readFirstKubeletConfig() (map[string]any, bool) {
	paths := make([]string, 0, len(c.cfg.KubeletConfigPaths)+len(extraKubeletPostureConfigPaths))
	paths = append(paths, c.cfg.KubeletConfigPaths...)
	for _, p := range extraKubeletPostureConfigPaths {
		paths = append(paths, filepath.Join(c.cfg.HostRoot, p))
	}
	for _, p := range paths {
		resolved, err := procfs.ResolveConfinedHostPath(c.cfg.HostRoot, p)
		if err != nil {
			continue
		}
		parsed, err := c.readKubeletConfigYAML(resolved)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			// Fail open cleanly on unreadable/unparseable config.
			return nil, false
		}
		return parsed, true
	}
	return nil, false
}

func auditKubeletPostureMap(m map[string]any) []kubeletPostureFinding {
	if m == nil {
		return nil
	}
	var out []kubeletPostureFinding
	add := func(reason, key string) {
		out = append(out, kubeletPostureFinding{Reason: reason, Key: key})
	}

	if !hasPositiveReservation(m["kubeReserved"]) {
		add("missing_kube_reserved", "kubeReserved")
	}
	if !hasPositiveReservation(m["systemReserved"]) {
		add("missing_system_reserved", "systemReserved")
	}

	evict, _ := m["evictionHard"].(map[string]any)
	memStr, hasMem := evict["memory.available"].(string)
	if !hasMem || strings.TrimSpace(memStr) == "" {
		add("missing_eviction_memory", "evictionHard.memory.available")
	} else if unsafeEvictionMemory(memStr) {
		add("unsafe_eviction_memory", "evictionHard.memory.available")
	}

	nodefsStr, hasNodeFS := evict["nodefs.available"].(string)
	if !hasNodeFS || strings.TrimSpace(nodefsStr) == "" {
		add("missing_eviction_nodefs", "evictionHard.nodefs.available")
	} else if unsafeEvictionNodeFS(nodefsStr) {
		add("unsafe_eviction_nodefs", "evictionHard.nodefs.available")
	}

	if pidsLimit, ok := asInt64(m["podPidsLimit"]); !ok || pidsLimit <= 0 {
		add("unsafe_pod_pids_limit", "podPidsLimit")
	}

	slices.SortFunc(out, func(a, b kubeletPostureFinding) int {
		if cmp := strings.Compare(a.Reason, b.Reason); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

func hasPositiveReservation(v any) bool {
	mp, ok := v.(map[string]any)
	if !ok || len(mp) == 0 {
		return false
	}
	for _, raw := range mp {
		switch val := raw.(type) {
		case string:
			q, err := resource.ParseQuantity(strings.TrimSpace(val))
			if err == nil && q.Sign() > 0 {
				return true
			}
		case int:
			if val > 0 {
				return true
			}
		case int64:
			if val > 0 {
				return true
			}
		case uint64:
			if val > 0 {
				return true
			}
		case float64:
			if !math.IsNaN(val) && !math.IsInf(val, 0) && val > 0 {
				return true
			}
		}
	}
	return false
}

func unsafeEvictionMemory(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "%") {
		pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		return err != nil || pct <= 0
	}
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return true
	}
	return q.Value() < minEvictionMemoryBytes
}

func unsafeEvictionNodeFS(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "%") {
		pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		return err != nil || pct < minEvictionNodeFSFloat
	}
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return true
	}
	return q.Value() <= 0
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		return int64(x), true
	default:
		return 0, false
	}
}
