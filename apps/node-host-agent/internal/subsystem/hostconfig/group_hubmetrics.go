// group_hubmetrics.go — hub/infra node-exporter converge ported from
// hub_converge.yaml (tasks/node_exporter_hub.yaml): pinned deb
// install, textfile drop-in and the HUBMETRICS iptables whitelist on
// standalone hosts the kube-prometheus-stack DS never covers.
package hostconfig

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	pathpkg "path"
	"slices"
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
		c.pruneHubMetricsFW()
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

// pruneHubMetricsFW removes standalone hubmetrics-guard units, rulesets, and
// live nftables tables once the node has joined a Kubernetes cluster, where
// host_internal_ports_guard supersedes hubmetrics_guard.
func (c *cyc) pruneHubMetricsFW() {
	r, ctx := c.r, c.ctx
	if r.fileExists("/etc/systemd/system/hubmetrics-guard.service") {
		_ = r.sysd().DisableNow(ctx, "hubmetrics-guard.service")
	}
	rm1, _ := r.removeManaged("/etc/systemd/system/hubmetrics-guard.service")
	_, _ = r.removeManaged("/etc/hubmetrics-guard.nft")
	if rm1 {
		r.daemonReload(ctx)
	}
	c.pruneLegacyHubMetricsV6Unit()
	for _, fam := range []string{"inet", "ip6"} {
		if out, err := r.run(ctx, "nft", "delete", "table", fam, "hubmetrics_guard"); err != nil {
			msg := strings.ToLower(out + " " + err.Error())
			if !strings.Contains(msg, "no such file or directory") &&
				!strings.Contains(msg, "not found") {
				c.err("hub-metrics-fw: nft delete table failed", "family", fam, "error", err, "output", strings.TrimSpace(out))
			}
		}
	}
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

type hubMetricsPlan struct {
	ports  []string
	allow4 []string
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
		for _, key := range []string{"ip", "ip6"} {
			if ip := nodeIPStr(om, key); ip != "" {
				safe = c.shIPCIDR("mesh node "+key, ip) && safe
				ips = append(ips, ip)
			}
		}
	}
	ports := append([]string{"9100", "9115"}, c.hubMetricsExtraPorts()...)
	for _, p := range ports {
		// *Req: every entry lands in a tcp dport set — an empty port is a
		// malformed rule, not "cannot inject".
		safe = c.shPortReq("hubmetrics port", p) && safe
	}
	if !safe {
		return hubMetricsPlan{}, false
	}
	ipsV4, ipsV6 := splitAddrFamilies(ips)
	if mb := c.markerBase(); mb != "" {
		ipsV4 = append(ipsV4, mb+".0/24")
	}
	ipsV4 = collapseNFTPrefixes(ipsV4)
	ipsV6 = collapseNFTPrefixes(ipsV6)
	ports = compactPreserveOrder(ports)
	return hubMetricsPlan{ports: ports, allow4: ipsV4, allow6: ipsV6}, true
}

// collapseNFTPrefixes canonicalizes bare IPs and CIDRs via net/netip and removes
// duplicates and any prefix overlapped/contained by a broader supernet so
// anonymous nftables sets never fail with "conflicting intervals specified".
func collapseNFTPrefixes(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	var prefixes []netip.Prefix
	var unparsed []string
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			if masked := p.Masked(); masked.IsValid() {
				prefixes = append(prefixes, masked)
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.WithZone("")
			if p := netip.PrefixFrom(addr, addr.BitLen()); p.IsValid() {
				prefixes = append(prefixes, p)
			}
			continue
		}
		unparsed = append(unparsed, s)
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	var kept []netip.Prefix
	for _, p := range prefixes {
		if len(kept) > 0 && kept[len(kept)-1].Overlaps(p) {
			continue
		}
		kept = append(kept, p)
	}
	out := make([]string, 0, len(kept)+len(unparsed))
	for _, p := range kept {
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	if len(unparsed) > 0 {
		slices.Sort(unparsed)
		out = append(out, slices.Compact(unparsed)...)
	}
	return out
}

func compactPreserveOrder(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func (p hubMetricsPlan) renderNFT() string {
	if len(p.ports) == 0 {
		return ""
	}
	ports := strings.Join(p.ports, ", ")
	var allowRules strings.Builder
	if len(p.allow4) > 0 {
		fmt.Fprintf(&allowRules, "        ip saddr { %s } tcp dport { %s } accept\n",
			strings.Join(p.allow4, ", "), ports)
	}
	if len(p.allow6) > 0 {
		fmt.Fprintf(&allowRules, "        ip6 saddr { %s } tcp dport { %s } accept\n",
			strings.Join(p.allow6, ", "), ports)
	}
	return fmt.Sprintf(`# Managed by node-config-agent - block metrics ports from non-cluster sources
destroy table ip6 hubmetrics_guard
destroy table inet hubmetrics_guard
table inet hubmetrics_guard {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "lo" accept
%s        tcp dport { %s } drop
    }
}
`, allowRules.String(), ports)
}

// hubMetricsNFT renders the dual-stack table inet hubmetrics_guard ruleset.
// Returns "" when a vars-derived IP/port fails the shell-charset gate —
// fail closed so no crafted value can splice nftables rules.
func (c *cyc) hubMetricsNFT() string {
	plan, ok := c.buildHubMetricsPlan()
	if !ok {
		return ""
	}
	return plan.renderNFT()
}

func (c *cyc) convergeHubMetricsFW() {
	plan, ok := c.buildHubMetricsPlan()
	if !ok {
		return
	}
	nft := plan.renderNFT()
	if nft == "" {
		return
	}
	if !c.applyNftUnit("hubmetrics-guard", "/etc/hubmetrics-guard.nft",
		[]byte(nft), "hubmetrics dual-stack guard (block non-cluster sources)") {
		return
	}
	c.pruneLegacyHubMetricsV6Unit()
	c.pruneLegacyHubMetricsIPTables()
}

func (c *cyc) pruneLegacyHubMetricsV6Unit() {
	r, ctx := c.r, c.ctx
	hasUnit := r.fileExists("/etc/systemd/system/hubmetrics-v6-guard.service")
	hasNFT := r.fileExists("/etc/hubmetrics-v6-guard.nft")
	if !hasUnit && !hasNFT {
		return
	}
	if hasUnit {
		_, _ = r.run(ctx, "systemctl", "disable", "--now", "hubmetrics-v6-guard.service")
	}
	rm1, _ := r.removeManaged("/etc/systemd/system/hubmetrics-v6-guard.service")
	rm2, _ := r.removeManaged("/etc/hubmetrics-v6-guard.nft")
	if rm1 || rm2 {
		r.daemonReload(ctx)
	}
}

func (c *cyc) pruneLegacyHubMetricsIPTables() {
	r, ctx := c.r, c.ctx
	pruned := false
	if inputRules, err := r.run(ctx, "iptables", "-w", "5", "-S", "INPUT"); err == nil && strings.TrimSpace(inputRules) != "" {
		for _, delArgs := range parseLegacyHubMetricsInputDeletes(inputRules) {
			argv := append([]string{"-w", "5"}, delArgs...)
			if _, derr := r.run(ctx, "iptables", argv...); derr == nil {
				pruned = true
			}
		}
	}
	if curChain, err := r.run(ctx, "iptables", "-w", "5", "-S", "HUBMETRICS"); err == nil && strings.TrimSpace(curChain) != "" {
		if _, ferr := r.run(ctx, "iptables", "-w", "5", "-F", "HUBMETRICS"); ferr == nil {
			pruned = true
		}
		if _, xerr := r.run(ctx, "iptables", "-w", "5", "-X", "HUBMETRICS"); xerr == nil {
			pruned = true
		}
	}
	if pruned {
		_, _ = r.run(ctx, "sh", "-c", "command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save || true")
	}
}

// parseLegacyHubMetricsInputDeletes extracts `-D INPUT ...` argv slices for any
// legacy INPUT jump rule targeting HUBMETRICS so stale port jumps are pruned
// without disturbing unrelated INPUT rules.
func parseLegacyHubMetricsInputDeletes(raw string) [][]string {
	var out [][]string
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 || fields[0] != "-A" || fields[1] != "INPUT" {
			continue
		}
		isHubMetrics := false
		for i := 2; i+1 < len(fields); i++ {
			if fields[i] == "-j" && fields[i+1] == "HUBMETRICS" {
				isHubMetrics = true
				break
			}
		}
		if !isHubMetrics {
			continue
		}
		delArgs := make([]string, len(fields))
		delArgs[0] = "-D"
		copy(delArgs[1:], fields[1:])
		out = append(out, delArgs)
	}
	return out
}
