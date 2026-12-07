// port_overlap_audit.go — G9 observe-only audit detecting non-default
// --service-node-port-range overlap against kernel ip_local_port_range /
// ip_local_reserved_ports and Cilium BPF SNAT port ranges.
//
// Strictly observe-only: sets node_host_agent_hostconfig_nodeport_overlap (0/1)
// and logs a structured warning on overlap; never mutates sysctls and never
// counts a group cycle error.
//
// CRITICAL k0smotron guard: /etc/k0s/k0s.yaml exists ONLY on embedded/local
// k0s controllers, NOT on k0smotron child worker nodes — reading k0s.yaml
// is strictly gated on c.controller().
package hostconfig

import (
	json "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	defaultServiceNodePortRange = "30000-32767"
	maxPortAuditConfigBytes     = 1 << 20
)

type portRange struct {
	start int
	end   int
}

func (r portRange) valid() bool {
	return r.start >= 1 && r.end <= 65535 && r.start <= r.end
}

func (r portRange) overlaps(o portRange) (portRange, bool) {
	if !r.valid() || !o.valid() {
		return portRange{}, false
	}
	s := max(r.start, o.start)
	e := min(r.end, o.end)
	if s > e {
		return portRange{}, false
	}
	return portRange{start: s, end: e}, true
}

func (r portRange) string() string {
	return fmt.Sprintf("%d-%d", r.start, r.end)
}

func (c *cyc) setPortOverlapMetric(v float64) {
	if c.r != nil && c.r.portOverlap != nil {
		c.r.portOverlap.Set(v)
	}
}

func (c *cyc) auditNodePortOverlap() {
	nodePortStr := c.resolveServiceNodePortRange()
	snatStr := c.resolveCiliumSNATRange()
	if nodePortStr == "" {
		nodePortStr = defaultServiceNodePortRange
	}
	nodePort, ok := parsePortRange(nodePortStr)
	if !ok {
		c.setPortOverlapMetric(0)
		return
	}
	isDefaultNodePort := nodePort.start == 30000 && nodePort.end == 32767
	if isDefaultNodePort && snatStr == "" {
		c.setPortOverlapMetric(0)
		return
	}

	var findings []string

	// 1. Check non-default NodePort range against kernel ip_local_port_range minus
	// ip_local_reserved_ports.
	if !isDefaultNodePort {
		if ephem, hasEphem := c.readLocalPortRange(); hasEphem {
			if ov, hasOv := nodePort.overlaps(ephem); hasOv {
				reserved := c.readReservedPorts()
				if unreserved := firstUnreservedPort(ov, reserved); unreserved > 0 {
					findings = append(findings, fmt.Sprintf(
						"--service-node-port-range %s overlaps ip_local_port_range %d-%d without ip_local_reserved_ports reservation (first unreserved port %d)",
						nodePort.string(), ephem.start, ephem.end, unreserved))
				}
			}
		}
	}

	// 2. Check NodePort range against Cilium BPF SNAT port range if configured.
	if snatStr != "" {
		if snatRange, ok := parsePortRange(snatStr); ok {
			if ov, hasOv := nodePort.overlaps(snatRange); hasOv {
				findings = append(findings, fmt.Sprintf(
					"--service-node-port-range %s overlaps Cilium BPF SNAT port range %s (%s)",
					nodePort.string(), snatRange.string(), ov.string()))
			}
		}
	}

	if len(findings) > 0 {
		c.setPortOverlapMetric(1)
		logger().Warn("hostconfig verify: non-default service-node-port-range / SNAT overlap detected (observe-only)",
			"nodePortRange", nodePort.string(),
			"ciliumSNATRange", snatStr,
			"findings", strings.Join(findings, "; "))
		return
	}
	c.setPortOverlapMetric(0)
}

func (c *cyc) resolveServiceNodePortRange() string {
	// 1. Check cluster/topology vars first (safe on both controllers & child workers).
	for _, key := range []string{
		"service_node_port_range",
		"kube_apiserver_service_node_port_range",
		"k0s_service_node_port_range",
	} {
		if v := strings.TrimSpace(c.t.Vars.StrDef(key, "")); v != "" {
			return v
		}
	}
	// 2. CRITICAL k0smotron guard: ONLY read /etc/k0s/k0s.yaml on controllers!
	// Child workers managed by k0smotron do not have /etc/k0s/k0s.yaml.
	if !c.controller() {
		return ""
	}
	raw, err := readBoundedFile(c.r.hp("/etc/k0s/k0s.yaml"), maxPortAuditConfigBytes)
	if err != nil {
		return ""
	}
	var doc struct {
		Spec struct {
			API struct {
				ExtraArgs map[string]any `json:"extraArgs"`
			} `json:"api"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	if v, ok := doc.Spec.API.ExtraArgs["service-node-port-range"]; ok {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func (c *cyc) resolveCiliumSNATRange() string {
	for _, key := range []string{
		"cilium_bpf_snat_port_range",
		"cilium_snat_port_range",
		"bpf_snat_port_range",
	} {
		if v := strings.TrimSpace(c.t.Vars.StrDef(key, "")); v != "" {
			return v
		}
	}
	// Best-effort read of Cilium runtime config if present on disk.
	raw, err := readBoundedFile(c.r.hp("/run/cilium/state/agent-runtime-config.json"), maxPortAuditConfigBytes)
	if err != nil {
		return ""
	}
	var rt map[string]any
	if err := json.Unmarshal(raw, &rt); err != nil {
		return ""
	}
	for _, key := range []string{"snat-port-range", "bpf-snat-port-range"} {
		if v, ok := rt[key]; ok {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func (c *cyc) readLocalPortRange() (portRange, bool) {
	path := filepath.Join(c.r.cfg.ProcRoot, "sys", "net", "ipv4", "ip_local_port_range")
	raw, err := readBoundedFile(path, 4096)
	if err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 {
			return parsePortPair(fields[0], fields[1])
		}
	}
	return portRange{}, false
}

func (c *cyc) readReservedPorts() []portRange {
	path := filepath.Join(c.r.cfg.ProcRoot, "sys", "net", "ipv4", "ip_local_reserved_ports")
	raw, err := readBoundedFile(path, 65536)
	if err != nil {
		return nil
	}
	return parseReservedPortsList(string(raw))
}

func parsePortRange(s string) (portRange, bool) {
	s = strings.TrimSpace(s)
	sep := "-"
	if !strings.Contains(s, "-") && strings.Contains(s, ":") {
		sep = ":"
	}
	parts := strings.SplitN(s, sep, 2)
	if len(parts) != 2 {
		return portRange{}, false
	}
	return parsePortPair(parts[0], parts[1])
}

func parsePortPair(a, b string) (portRange, bool) {
	p1, err1 := strconv.Atoi(strings.TrimSpace(a))
	p2, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil {
		return portRange{}, false
	}
	pr := portRange{start: p1, end: p2}
	return pr, pr.valid()
}

func parseReservedPortsList(raw string) []portRange {
	var out []portRange
	for tok := range strings.SplitSeq(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			if pr, ok := parsePortRange(tok); ok {
				out = append(out, pr)
			}
			continue
		}
		if p, err := strconv.Atoi(tok); err == nil && p >= 1 && p <= 65535 {
			out = append(out, portRange{start: p, end: p})
		}
	}
	return out
}

func firstUnreservedPort(overlap portRange, reserved []portRange) int {
	for port := overlap.start; port <= overlap.end; port++ {
		covered := false
		for _, r := range reserved {
			if port >= r.start && port <= r.end {
				covered = true
				break
			}
		}
		if !covered {
			return port
		}
	}
	return 0
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
