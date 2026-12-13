// kubelet_max_images.go — observe-only audit of kubelet's
// --node-status-max-images setting via live /proc/<pid>/cmdline and cached
// kubelet config YAML (zero subprocess overhead). Flags -1 (unlimited) or >50
// with a rate-limited warning log, textfile gauge, and deduped Warning Event,
// and NEVER restarts kubelet.
package kubelet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	kubeletMaxImagesLimit         = 50
	kubeletMaxImagesPromFile      = "node-agent-kubelet-max-images.prom"
	kubeletMaxImagesWarnCadence   = 30 * time.Minute
	kubeletMaxImagesEventBudget   = "last-kubelet-max-images-event"
	kubeletMaxImagesEventCooldown = time.Hour
	kubeletMaxImagesEventReason   = "KubeletNodeStatusMaxImagesExcessive"
)

var kubeletConfigAllowedPrefixes = []string{
	"/run/k0s/",
	"/var/lib/k0s/",
	"/etc/k0s/",
	"/etc/kubernetes/",
	"/etc/kubelet/",
}

var kubeletConfigCandidates = []string{
	"/run/k0s/kubelet/config.yaml",
	"/var/lib/k0s/kubelet/config.yaml",
	"/run/k0s/kubelet-config.yaml",
	"/var/lib/k0s/kubelet-config.yaml",
}

type cachedKubeletMaxImages struct {
	found bool
	value int
}

type kubeletConfigMaxImages struct {
	NodeStatusMaxImages *int `yaml:"nodeStatusMaxImages"`
}

func kubeletCfgPathAllowed(p string) bool {
	if p == "" || strings.ContainsRune(p, 0) || !strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return false
		}
	}
	cleaned := filepath.Clean(p)
	for _, prefix := range kubeletConfigAllowedPrefixes {
		if strings.HasPrefix(cleaned, prefix) && len(cleaned) > len(prefix) {
			return true
		}
	}
	return false
}

func resolveHostPath(hostRoot, hostPath string) string {
	cleaned := filepath.Clean(hostPath)
	if hostRoot == "" || hostRoot == "/" {
		return cleaned
	}
	return filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/"))
}

func parseKubeletCmdlineFlags(argv []string) (maxImages int, hasMaxImages bool, cfgPath string) {
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case strings.HasPrefix(arg, "--node-status-max-images="):
			raw := strings.TrimPrefix(arg, "--node-status-max-images=")
			if v, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
				maxImages = v
				hasMaxImages = true
			}
		case arg == "--node-status-max-images" && i+1 < len(argv):
			i++
			if v, err := strconv.Atoi(strings.TrimSpace(argv[i])); err == nil {
				maxImages = v
				hasMaxImages = true
			}
		case strings.HasPrefix(arg, "--config="):
			cfgPath = strings.TrimSpace(strings.TrimPrefix(arg, "--config="))
		case arg == "--config" && i+1 < len(argv):
			i++
			cfgPath = strings.TrimSpace(argv[i])
		}
	}
	return maxImages, hasMaxImages, cfgPath
}

func (c *CertCheck) inspectLiveKubeletCmdline(e *wdeps.CycleEnv) (maxImages int, hasMaxImages bool, cfgPath string) {
	pids, ok := c.d.CyclePIDs(e)
	if !ok || len(pids) == 0 {
		return 0, false, ""
	}
	var stats map[int]procfs.Stat
	if e != nil && e.StatsOnce != nil {
		stats = e.StatsOnce()
	}
	sorted := slices.Clone(pids)
	slices.Sort(sorted)

	fallbackPID := 0
	var fallbackArgv []string

	for _, pid := range sorted {
		var (
			st      procfs.Stat
			hasStat bool
		)
		if stats != nil {
			st, hasStat = stats[pid]
		} else {
			st, hasStat = c.d.Proc.Stat(pid)
		}
		if hasStat && st.HasComm && st.Comm != "kubelet" {
			continue
		}
		if ruid, _, uerr := c.d.Proc.StatusUIDs(pid); uerr == nil && ruid != 0 {
			continue
		}
		if cg, cerr := os.ReadFile(c.d.Proc.File(pid, "cgroup")); cerr == nil {
			if strings.Contains(string(cg), "kubepods") {
				continue
			}
		}
		argv := c.d.Proc.CmdlineIfUnblocked(pid, st, hasStat)
		if len(argv) == 0 {
			continue
		}
		if !hasStat && filepath.Base(argv[0]) != "kubelet" {
			continue
		}
		if cg, cerr := os.ReadFile(c.d.Proc.File(pid, "cgroup")); cerr == nil {
			s := string(cg)
			if strings.Contains(s, "k0sworker.service") || strings.Contains(s, "k0scontroller.service") {
				return parseKubeletCmdlineFlags(argv)
			}
		}
		if fallbackPID == 0 {
			fallbackPID = pid
			fallbackArgv = argv
		}
	}
	if fallbackPID != 0 {
		return parseKubeletCmdlineFlags(fallbackArgv)
	}
	return 0, false, ""
}

func (c *CertCheck) readConfigMaxImages(cfgPath string) (int, string, bool) {
	var candidates []string
	if cfgPath != "" && kubeletCfgPathAllowed(cfgPath) {
		candidates = append(candidates, cfgPath)
	}
	candidates = append(candidates, kubeletConfigCandidates...)

	for _, cand := range candidates {
		resolved := resolveHostPath(c.d.Cfg.HostRoot, cand)
		ent, err := c.kubeletCfgCache.Get(resolved, nil, func(data []byte) (cachedKubeletMaxImages, bool, error) {
			var parsed kubeletConfigMaxImages
			if uerr := yaml.Unmarshal(data, &parsed); uerr != nil {
				return cachedKubeletMaxImages{}, false, uerr
			}
			if parsed.NodeStatusMaxImages == nil {
				return cachedKubeletMaxImages{}, true, nil
			}
			return cachedKubeletMaxImages{found: true, value: *parsed.NodeStatusMaxImages}, true, nil
		})
		if err == nil && ent.found {
			return ent.value, cand, true
		}
	}
	return 0, "", false
}

// auditNodeStatusMaxImages inspects kubelet's live /proc cmdline and config
// file (zero subprocess overhead) and emits observe-only warnings, textfile
// metrics, and a deduped Warning Event when --node-status-max-images is -1
// (unlimited) or >50. Never restarts kubelet.
func (c *CertCheck) auditNodeStatusMaxImages(ctx context.Context, e *wdeps.CycleEnv) {
	val, hasCmd, cfgPath := c.inspectLiveKubeletCmdline(e)
	source := "cmdline"
	found := hasCmd
	if !found {
		if cfgVal, usedPath, ok := c.readConfigMaxImages(cfgPath); ok {
			val = cfgVal
			found = true
			source = "config:" + usedPath
		}
	}

	exceeded := found && (val == -1 || val > kubeletMaxImagesLimit)
	exceededNum := 0
	if exceeded {
		exceededNum = 1
	}
	metricVal := 0
	if found {
		metricVal = val
	}

	if dir := c.d.PromTextfileDir(); dir != "" {
		var b promfile.Builder
		b.Gauge("node_agent_kubelet_node_status_max_images",
			"Configured kubelet --node-status-max-images value (-1 = unlimited, 0 = unset).",
			float64(metricVal))
		b.Gauge("node_agent_kubelet_node_status_max_images_exceeded",
			"1 while kubelet --node-status-max-images is -1 (unlimited) or >50 (Node.status bloat risk).",
			float64(exceededNum))
		_ = promfile.WriteLogged(dir, kubeletMaxImagesPromFile, []byte(b.String()), func(_, name string, err error) {
			c.d.State.SuspectLog("kubelet-max-images-prom",
				fmt.Sprintf("suspect: write %s failed: %v", name, err),
				kubeletMaxImagesWarnCadence)
		})
	}

	if !exceeded {
		return
	}

	note := fmt.Sprintf(
		"kubelet --node-status-max-images=%d (%s) exceeds safe bound (<=%d, not -1); Node.status.images bloat risk (observe-only)",
		val, source, kubeletMaxImagesLimit,
	)
	c.d.State.SuspectLog("kubelet-max-images", "suspect: "+note, kubeletMaxImagesWarnCadence)
	if c.d.Cfg.Client != nil && c.d.State.RateTrySpend(kubeletMaxImagesEventBudget, kubeletMaxImagesEventCooldown) {
		logger().Warn("workerhygiene: "+note, "node", c.d.Cfg.NodeName, "value", val, "source", source)
		now := c.d.Cfg.Seams.Host.Clock.Now()
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.kubelet-max-images.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    kubeletMaxImagesEventReason,
			Note:      note,
			When:      now,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       c.d.Cfg.NodeName,
			},
			Owner: "node " + c.d.Cfg.NodeName,
		})
	}
}
