// group_hubmetrics.go — hub/infra node-exporter converge ported from
// hub_converge.yaml (tasks/node_exporter_hub.yaml): pinned deb
// install, textfile drop-in and the HUBMETRICS iptables whitelist on
// standalone hosts the kube-prometheus-stack DS never covers.
package hostconfig

import (
	"context"
	"fmt"
	"os"
	pathpkg "path"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostconfig/converge"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// ---------- hub-metrics-fw (node_exporter_hub.yaml) ----------
//
// Runs on the standalone (HostRoot "/") deployments only — hub
// non-agent nodes and the infra SPOF VMs (api_lb/kine-db) outside the
// mesh: no kubelet => the kube-prometheus-stack node-exporter DS never
// covers them. Converges the textfile drop-in and the HUBMETRICS
// iptables whitelist (mesh node IPs + marker subnet; :9100 has no
// auth so it must be source-gated).

func (c *cyc) groupHubMetricsFW() {
	r, ctx := c.r, c.ctx
	if !r.cfg.Standalone {
		return
	}
	c.hubMetricsNodeExporter()
	_ = r.ensureDir("/var/lib/node-exporter/textfile", 0o755)
	_ = r.ensureDir("/etc/systemd/system/prometheus-node-exporter.service.d", 0o755)
	if ch, _ := r.writeManaged(
		"/etc/systemd/system/prometheus-node-exporter.service.d/textfile.conf",
		[]byte(`# Managed by node-config-agent tasks/node_exporter_hub.yaml
[Service]
ExecStart=
ExecStart=/usr/bin/prometheus-node-exporter --collector.textfile.directory=/var/lib/node-exporter/textfile
`), 0o644); ch {
		r.daemonReload(ctx)
		r.restartService(ctx, "prometheus-node-exporter.service")
	}
	c.convergeHubMetricsFW()
	r.ensureService(ctx, "prometheus-node-exporter.service", true, true)
}

// hubMetricsNodeExporter ports the node_exporter_hub.yaml install
// chain: dpkg-query status+version check → pinned get_url → sha256
// verify → `apt deb:` install. Skipping it left a bare VM with the
// unit enabled+started but no package — enable failed (or worse,
// silently no-op'd) while every other step "converged" green.
//
// The pins reuse the defaults.yaml var names verbatim
// (interdc_nexp_version / interdc_nexp_deb_{url,sha256,file}) so the
// versions.yaml sync path keeps working. interdc_nexp_deb_file
// defaults to the URL basename, same as `{{ interdc_nexp_deb_url |
// basename }}`.
func (c *cyc) hubMetricsNodeExporter() {
	r, ctx := c.r, c.ctx
	ver := c.v("interdc_nexp_version")
	url := c.v("interdc_nexp_deb_url")
	sum := c.v("interdc_nexp_deb_sha256")
	file := c.v("interdc_nexp_deb_file")
	if file == "" {
		file = pathpkg.Base(url)
	}
	if ver == "" || url == "" || sum == "" {
		return // nothing pinned — nothing to install
	}
	if !validStagedBasename(file) {
		c.err("hub-metrics-fw: unsafe deb filename — refusing install", "file", file)
		return
	}
	if c.dpkgVersionSatisfied(ctx, "prometheus-node-exporter", ver) {
		return // installed satisfies the pin — ansible skipped the whole chain
	}
	// Host path /var/lib/node-watchdog/downloads/<file>. Download to the
	// HostRoot-joined path so the agent fs op lands on the host file
	// the runner then installs (preserving DaemonSet host-ns visibility
	// for nsenter apt-get and HostRoot sandboxing in tests).
	hostDeb := defaultDownloadDir + "/" + file
	local := r.hp(hostDeb)
	if _, ok := c.installManagedBinary(managedBinarySpec{
		name:           "hub-metrics-fw",
		url:            url,
		sum:            sum,
		staged:         local,
		stagingDirMode: 0o700,
		// nexpDownload floors the client timeout above HTTPTimeout —
		// the slow-egress infra VMs need minutes for the ~4.5MB deb.
		download: r.nexpDownload,
		downloadErr: func(c *cyc, err error) {
			c.err("hub-metrics-fw: node_exporter deb download failed",
				"url", url, "error", err)
		},
		install: func(c *cyc, _ string) error {
			// ansible apt deb: => apt-get on the deb path (dep resolution
			// included); the runner sees host paths, not HostRoot-joined.
			// runLong: dep resolution on a slow-egress VM outlives the
			// interactive budget.
			return converge.AptInstall(c.ctx, c.r.runLong, hostDeb)
		},
		installErr: func(c *cyc, _ string, err error) {
			c.err("hub-metrics-fw: node_exporter deb install failed",
				"deb", hostDeb, "error", err)
		},
	}); !ok {
		return
	}
}

// nexpDownload mirrors r.download (groups_tuning.go) but floors the
// client timeout at the ansible get_url timeout=300 — the api-lb/db
// infra VMs this runs on have very slow egress, and the ~4.5MB deb
// over ~15KB/s needs minutes (the 2026-09-24 hub-converge run failed
// on the default ~10s read timeout). A Config.HTTPTimeout ABOVE the
// floor still wins.
func (r *Reconciler) nexpDownload(ctx context.Context, url, dst, wantSHA256 string,
	mode os.FileMode) error {
	to := r.cfg.HTTPTimeout
	if to < 300*time.Second {
		to = 300 * time.Second
	}
	return downloadFile(ctx, url, dst, wantSHA256, mode, to)
}

// hubMetricsExtraPorts — hub_metrics_extra_ports from cluster.yaml
// (e.g. 2380 kine /metrics, 2381; do NOT enable on cicd — etcd owns
// 2380 there). Numeric entries only.
func (c *cyc) hubMetricsExtraPorts() []string {
	var out []string
	for _, it := range c.vl("hub_metrics_extra_ports") {
		s := strings.TrimSpace(fmt.Sprint(it))
		if procfs.IsDigits(s) {
			out = append(out, s)
		}
	}
	return out
}

type hubMetricsRule struct {
	src    string
	dport  string
	target string
}

type hubMetricsPlan struct {
	rules  []hubMetricsRule
	ports  []string
	allow6 []string
}

func (c *cyc) buildHubMetricsPlan() (hubMetricsPlan, bool) {
	var ips []string
	safe := c.shMarkerBase("interdc_marker_base", c.markerBase())
	for _, k := range c.t.Nodes.Keys() {
		nv, _ := c.t.Nodes.Get(k)
		om, _ := nv.(*jinja.OMap)
		if om == nil {
			continue
		}
		if ip := nodeIPStr(om, "ip"); ip != "" {
			safe = c.shIPCIDR("mesh node ip", ip) && safe
			ips = append(ips, ip)
		}
	}
	ports := append([]string{"9100", "9115"}, c.hubMetricsExtraPorts()...)
	for _, p := range ports {
		// *Req: every entry lands in a --dport — an empty port is a
		// malformed rule, not "cannot inject".
		safe = c.shPortReq("hubmetrics port", p) && safe
	}
	if !safe {
		return hubMetricsPlan{}, false
	}
	ipsV4, ipsV6 := splitAddrFamilies(ips)
	mb := c.markerBase()
	var rules []hubMetricsRule
	for _, mport := range ports {
		for _, ip := range ipsV4 {
			rules = append(rules, hubMetricsRule{src: ip, dport: mport, target: "ACCEPT"})
		}
		rules = append(rules,
			hubMetricsRule{src: mb + ".0/24", dport: mport, target: "ACCEPT"},
			hubMetricsRule{dport: mport, target: "DROP"},
		)
	}
	return hubMetricsPlan{rules: rules, ports: ports, allow6: ipsV6}, true
}

func (p hubMetricsPlan) renderScript(applyChain, applyHooks bool) string {
	var sb strings.Builder
	if applyChain {
		sb.WriteString("iptables-restore -w 5 --noflush <<'EOF' &&\n*filter\n:HUBMETRICS - [0:0]\n")
		for _, rule := range p.rules {
			if rule.src != "" {
				fmt.Fprintf(&sb, "-A HUBMETRICS -p tcp -s %s --dport %s -j %s\n",
					rule.src, rule.dport, rule.target)
			} else {
				fmt.Fprintf(&sb, "-A HUBMETRICS -p tcp --dport %s -j %s\n",
					rule.dport, rule.target)
			}
		}
		sb.WriteString("COMMIT\nEOF\n")
	}
	if applyHooks {
		for _, mport := range p.ports {
			fmt.Fprintf(&sb, "{ iptables -w 5 -C INPUT -p tcp --dport %s -j HUBMETRICS 2>/dev/null"+
				" || iptables -w 5 -I INPUT 1 -p tcp --dport %s -j HUBMETRICS; } &&\n", mport, mport)
		}
	}
	if applyChain || applyHooks {
		sb.WriteString("{ command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save || true; }")
	}
	return strings.TrimSpace(sb.String())
}

// hubMetricsScript renders the atomic HUBMETRICS rebuild via
// iptables-restore --noflush (avoiding any open window from iptables -F).
// Returns "" when a vars-derived IP/port fails the shell-charset gate —
// the whole script is skipped rather than interpolating a possible injection.
func (c *cyc) hubMetricsScript() string {
	plan, ok := c.buildHubMetricsPlan()
	if !ok {
		return ""
	}
	return plan.renderScript(true, true)
}

func (c *cyc) convergeHubMetricsFW() {
	plan, ok := c.buildHubMetricsPlan()
	if !ok {
		return
	}
	r, ctx := c.r, c.ctx
	curChain, err := r.run(ctx, "iptables", "-w", "5", "-S", "HUBMETRICS")
	chainMatches := err == nil && hubMetricsChainMatches(curChain, plan.rules)
	inputRules, ierr := r.run(ctx, "iptables", "-w", "5", "-S", "INPUT")
	hooksMatch := ierr == nil && hubMetricsInputHooksMatch(inputRules, plan.ports)
	if chainMatches && hooksMatch {
		return
	}
	if s := plan.renderScript(!chainMatches, !hooksMatch); s != "" {
		if out, rerr := r.run(ctx, "sh", "-c", s); rerr != nil {
			c.err("hub-metrics-fw: HUBMETRICS iptables apply failed",
				"error", rerr, "out", strings.TrimSpace(out))
		}
	}
	c.convergeHubMetricsV6(plan)
}

// convergeHubMetricsV6 closes the IPv6 dual-stack exposure on :9100/:9115
// (and any hub_metrics_extra_ports) via nftables table ip6 hubmetrics_guard
// so wildcard [::] listeners are never reachable over public IPv6 (M-05).
func (c *cyc) convergeHubMetricsV6(plan hubMetricsPlan) {
	if len(plan.ports) == 0 {
		return
	}
	var allow6Rule string
	if len(plan.allow6) > 0 {
		allow6Rule = fmt.Sprintf("        ip6 saddr { %s } tcp dport { %s } accept\n",
			strings.Join(plan.allow6, ", "), strings.Join(plan.ports, ", "))
	}
	nft := fmt.Sprintf(`# Managed by node-config-agent - block IPv6 metrics ports from non-cluster sources
destroy table ip6 hubmetrics_guard
table ip6 hubmetrics_guard {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "lo" accept
%s        tcp dport { %s } drop
    }
}
`, allow6Rule, strings.Join(plan.ports, ", "))
	c.applyNftUnit("hubmetrics-v6-guard", "/etc/hubmetrics-v6-guard.nft",
		[]byte(nft), "hubmetrics IPv6 guard (block non-cluster sources)")
}

func hubMetricsChainMatches(raw string, want []hubMetricsRule) bool {
	var got []hubMetricsRule
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "-N HUBMETRICS" {
			continue
		}
		rule, ok := parseIPTablesRule(line, "HUBMETRICS")
		if !ok {
			return false
		}
		got = append(got, rule)
	}
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		w := want[i]
		if w.src != "" && !strings.Contains(w.src, "/") {
			// Canonicalize bare host IPs identically to iptables -S (/32).
			w.src += "/32"
		}
		g := got[i]
		if g.src != "" && !strings.Contains(g.src, "/") {
			g.src += "/32"
		}
		if g != w {
			return false
		}
	}
	return true
}

func hubMetricsInputHooksMatch(raw string, ports []string) bool {
	seen := make(map[string]bool, len(ports))
	for line := range strings.SplitSeq(raw, "\n") {
		rule, ok := parseIPTablesRule(strings.TrimSpace(line), "INPUT")
		if ok && rule.src == "" && rule.target == "HUBMETRICS" {
			seen[rule.dport] = true
		}
	}
	for _, p := range ports {
		if !seen[p] {
			return false
		}
	}
	return true
}

func parseIPTablesRule(line, chain string) (hubMetricsRule, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "-A" || fields[1] != chain {
		return hubMetricsRule{}, false
	}
	var r hubMetricsRule
	protoOK := false
	for i := 2; i < len(fields); {
		switch fields[i] {
		case "-p", "-m":
			if i+1 >= len(fields) || fields[i+1] != "tcp" {
				return hubMetricsRule{}, false
			}
			if fields[i] == "-p" {
				protoOK = true
			}
			i += 2
		case "-s":
			if i+1 >= len(fields) {
				return hubMetricsRule{}, false
			}
			r.src = fields[i+1]
			i += 2
		case "--dport":
			if i+1 >= len(fields) {
				return hubMetricsRule{}, false
			}
			r.dport = fields[i+1]
			i += 2
		case "-j":
			if i+1 >= len(fields) {
				return hubMetricsRule{}, false
			}
			r.target = fields[i+1]
			i += 2
		default:
			return hubMetricsRule{}, false
		}
	}
	return r, protoOK && r.dport != "" && r.target != ""
}
