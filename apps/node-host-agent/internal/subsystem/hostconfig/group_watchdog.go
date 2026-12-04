// group_watchdog.go — T6 node-watchdog.conf converge (+ T15 systemd
// watchdog), the retired shell-stack prune and controller tuning drop-ins.
package hostconfig

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// ---------- T6 watchdog (+ T15 systemd watchdog) ----------

func (c *cyc) groupWatchdog() {
	r, ctx, t := c.r, c.ctx, c.t
	_ = ctx
	// The retired shell watchdog stack is pruned on EVERY node class —
	// infra VMs off-registry carried kine-db-*/api-backend-guard units
	// too, so gating on worker()/Found would never sweep them.
	c.pruneLegacyWatchdog()
	if !c.worker() && !t.Found {
		return
	}
	// conf — worker variant (controller adds SIG13 block when k0scontroller.service is present).
	// Every vars-derived/topology scalar below lands inside a
	// KEY="..." line the watchdog scripts source wholesale — a quote
	// or newline in a value would inject arbitrary conf/shell
	// directives. Each value passes cfgShellVal; ONE refusal fails
	// the whole render closed (conf skipped, no write — the refusals
	// are already counted per value).
	confOK := true
	wval := func(what, v string) string {
		if !c.cfgShellVal(what, v) {
			confOK = false
			return ""
		}
		return v
	}
	var b strings.Builder
	b.WriteString(`# Managed by node-config-agent - node-watchdog sig5 probe
# targets: public IP remote (table 100) + tunnel marker IP
# remote (table 101 = pod-traffic path through the mesh);
# OVERLAY_EGRESS_RELAYS: fallback relay IPs (relay_mode=fallback)
# this node consumes — watchdog toggles ip rule based on the
# direct-underlay probe.
`)
	fmt.Fprintf(&b, "OVERLAY_PROBE_TARGETS=\"%s\"\n", wval("overlay_probe_targets", strings.Join(t.ProbeTargets, " ")))
	fmt.Fprintf(&b, "OVERLAY_PROBE_MARKERS=\"%s\"\n", wval("overlay_probe_markers", strings.Join(t.ProbeMarkers, " ")))
	fmt.Fprintf(&b, "OVERLAY_SLOWPATH_MARKERS=\"%s\"\n", wval("overlay_slowpath_markers", strings.Join(t.SlowpathMkrs, " ")))
	fmt.Fprintf(&b, "OVERLAY_SLOWPATH_RTT_MS=\"%s\"\n", wval("interdc_slowpath_rtt_ms", defStr(c.v("interdc_slowpath_rtt_ms"), "100")))
	fmt.Fprintf(&b, "OVERLAY_SITE_MARKERS=\"%s\"\n", wval("overlay_site_markers", strings.Join(t.SiteMarkers, " ")))
	fmt.Fprintf(&b, "OVERLAY_SITEEDGE_RTT_MS=\"%s\"\n", wval("interdc_siteedge_rtt_ms", defStr(c.v("interdc_siteedge_rtt_ms"), "50")))
	fmt.Fprintf(&b, "OVERLAY_EGRESS_TCP=\"%s\"\n", wval("overlay_egress_tcp", strings.Join(t.EgressProbes, " ")))
	fmt.Fprintf(&b, "OVERLAY_EGRESS_RELAYS=\"%s\"\n", wval("overlay_egress_relays", strings.Join(t.EgressRelays, " ")))
	fmt.Fprintf(&b, "NEBULA_NET=\"%s\"\n", wval("interdc_nebula_net", defStr(c.v("interdc_nebula_net"), "interdc")))
	fmt.Fprintf(&b, "NEBULA_PORT=\"%s\"\n", wval("interdc_nebula_port", defStr(c.v("interdc_nebula_port"), "45670")))
	fmt.Fprintf(&b, "NEBULA_DEV=\"%s\"\n", wval("interdc_nebula_dev", defStr(c.v("interdc_nebula_dev"), "neb1")))
	fmt.Fprintf(&b, "NEBULA_STATS_URL=\"http://%s/metrics\"\n", wval("interdc_nebula_stats_listen", defStr(c.v("interdc_nebula_stats_listen"), "127.0.0.1:9800")))
	fmt.Fprintf(&b, "OVERLAY_ACTIVE=\"%s\"\n", wval("overlay_active", t.Overlay))
	fmt.Fprintf(&b, "OVERLAY_EGRESS_TABLE=\"%s\"\n", wval("interdc_nebula_table_pub", defStr(c.v("interdc_nebula_table_pub"), "100")))
	fb := t.DNSFallbackMap
	// T12-part1: strip cp_endpoint entry when api-local-lb is enabled.
	if c.vb("api_lb_enabled") && c.worker() {
		cp := c.v("cp_endpoint")
		var keep []string
		for e := range strings.FieldsSeq(fb) {
			if !strings.HasPrefix(e, cp+":6443=") {
				keep = append(keep, e)
			}
		}
		fb = strings.Join(keep, " ")
	}
	fmt.Fprintf(&b, "DNS_FALLBACK_MAP=\"%s\"\n", wval("dns_fallback_map", fb))
	// defaults.yaml defines these as jinja over api_lb_backends —
	// resolve the same semantics in Go so an eval failure can never
	// leak Undefined/raw text into the conf.
	pb, lbSrv, lbVip := c.apilbWatchdogVars()
	fmt.Fprintf(&b, "API_BACKENDS=\"%s\"\n", wval("apiserver_probe_backends", strings.Join(pb, " ")))
	fmt.Fprintf(&b, "APISERVER_GAP_MIN=\"%s\"\n", wval("apiserver_wedge_gap_min", defStr(c.v("apiserver_wedge_gap_min"), "10000")))
	fmt.Fprintf(&b, "APISERVER_GAP_CYCLES=\"%s\"\n", wval("apiserver_wedge_gap_cycles", defStr(c.v("apiserver_wedge_gap_cycles"), "2")))
	fmt.Fprintf(&b, "APISERVER_FROZEN_CYCLES=\"%s\"\n", wval("apiserver_wedge_frozen_cycles", defStr(c.v("apiserver_wedge_frozen_cycles"), "2")))
	fmt.Fprintf(&b, "API_LB_SERVERS=\"%s\"\n", wval("apiserver_lb_servers", lbSrv))
	fmt.Fprintf(&b, "API_LB_VIP=\"%s\"\n", wval("apiserver_lb_vip", lbVip))
	fmt.Fprintf(&b, "API_LB_SOCKET=\"/run/api-local-lb-admin.sock\"\n")
	fmt.Fprintf(&b, "API_LB_BACKEND=\"api_local_back\"\n")
	fmt.Fprintf(&b, "API_PROBER_TLS_SERVER_NAME=\"%s\"\n", wval("api_prober_tls_server_name", c.v("api_prober_tls_server_name")))
	fmt.Fprintf(&b, "SIG14_LB_MODE=\"%s\"\n", wval("apiserver_lb_guard_mode", defStr(c.v("apiserver_lb_guard_mode"), "off")))
	fmt.Fprintf(&b, "APISERVER_RECOVER_CYCLES=\"%s\"\n", wval("apiserver_lb_recover_cycles", defStr(c.v("apiserver_lb_recover_cycles"), "3")))
	if c.controller() {
		peers := peerControllerIPs(t)
		peer := ""
		if len(peers) > 0 {
			peer = peers[0] + ":6443"
		}
		fmt.Fprintf(&b, "SIG13_AUTOFIX=\"%s\"\n", wval("sig13_autofix", defStr(c.v("sig13_autofix"), "off")))
		fmt.Fprintf(&b, "SIG13_MIN_RESTART_S=\"%s\"\n", wval("sig13_min_restart_s", defStr(c.v("sig13_min_restart_s"), "7200")))
		fmt.Fprintf(&b, "APISERVER_SOLO_CYCLES=\"%s\"\n", wval("apiserver_wedge_solo_cycles", defStr(c.v("apiserver_wedge_solo_cycles"), "8")))
		fmt.Fprintf(&b, "APISERVER_FAST_PROBE_CYCLES=\"%s\"\n", wval("apiserver_fast_probe_cycles", defStr(c.v("apiserver_fast_probe_cycles"), "3")))
		fmt.Fprintf(&b, "APISERVER_FAST_SOLO_CYCLES=\"%s\"\n", wval("apiserver_fast_solo_cycles", defStr(c.v("apiserver_fast_solo_cycles"), "5")))
		fmt.Fprintf(&b, "APISERVER_STALE_MIN_ERRS=\"%s\"\n", wval("apiserver_stale_min_errs", defStr(c.v("apiserver_stale_min_errs"), "15")))
		fmt.Fprintf(&b, "API_SELF=\"%s:6443\"\n", wval("node_ip", nodeIPStr(t.Node, "ip")))
		fmt.Fprintf(&b, "API_PEER=\"%s\"\n", wval("apiserver_peer", peer))
		fmt.Fprintf(&b, "KINE_DB_PROBE=\"%s\"\n", wval("kine_db_probe", c.v("kine_db_probe")))
		fmt.Fprintf(&b, "KINE_POOL_AUTOFIX=\"%s\"\n", wval("kine_pool_autofix", defStr(c.v("kine_pool_autofix"), "off")))
		fmt.Fprintf(&b, "KINE_POOL_MAX_CONNS=\"%s\"\n", wval("kine_pool_max_conns", defStr(c.v("kine_pool_max_conns"), "72")))
		fmt.Fprintf(&b, "KINE_POOL_CYCLES=\"%s\"\n", wval("kine_pool_cycles", defStr(c.v("kine_pool_cycles"), "3")))
		fmt.Fprintf(&b, "KINE_POOL_MIN_RESTART_S=\"%s\"\n", wval("kine_pool_min_restart_s", defStr(c.v("kine_pool_min_restart_s"), "1200")))
		fmt.Fprintf(&b, "KINE_TTL_AUTOFIX=\"%s\"\n", wval("kine_ttl_autofix", defStr(c.v("kine_ttl_autofix"), "off")))
		fmt.Fprintf(&b, "KINE_TTL_MIN_RESTART_S=\"%s\"\n", wval("kine_ttl_min_restart_s", defStr(c.v("kine_ttl_min_restart_s"), "1800")))
		fmt.Fprintf(&b, "KINE_TTL_REWEDGE_CYCLES=\"%s\"\n", wval("kine_ttl_rewedge_cycles", defStr(c.v("kine_ttl_rewedge_cycles"), "2")))
		fmt.Fprintf(&b, "KINE_TTL_CTL_RESTART_S=\"%s\"\n", wval("kine_ttl_ctl_restart_s", defStr(c.v("kine_ttl_ctl_restart_s"), "7200")))
		fmt.Fprintf(&b, "K0S_OOMLOOP_AUTOFIX=\"%s\"\n", wval("k0s_oomloop_autofix", defStr(c.v("k0s_oomloop_autofix"), "off")))
		fmt.Fprintf(&b, "K0S_OOMLOOP_MIN_KILLS=\"%s\"\n", wval("k0s_oomloop_min_kills", defStr(c.v("k0s_oomloop_min_kills"), "3")))
		fmt.Fprintf(&b, "K0S_OOMLOOP_WINDOW_S=\"%s\"\n", wval("k0s_oomloop_window_s", defStr(c.v("k0s_oomloop_window_s"), "3600")))
		ccmEnabled := "false"
		if c.vb("ccm_lease_loss_enabled") {
			ccmEnabled = "true"
		}
		fmt.Fprintf(&b, "CCM_LEASE_LOSS_ENABLED=\"%s\"\n", ccmEnabled)
		fmt.Fprintf(&b, "CCM_LEASE_LOSS_WINDOW=\"%s\"\n", wval("ccm_lease_loss_window", defStr(c.v("ccm_lease_loss_window"), "30m")))
		fmt.Fprintf(&b, "CCM_LEASE_LOSS_MAX_FAILURES=\"%s\"\n", wval("ccm_lease_loss_max_failures", defStr(c.v("ccm_lease_loss_max_failures"), "3")))
		fmt.Fprintf(&b, "CCM_LEASE_LOSS_AUTOFIX=\"%s\"\n", wval("ccm_lease_loss_autofix", defStr(c.v("ccm_lease_loss_autofix"), "observe")))
	}
	// Fail closed: a refused value means arbitrary conf/shell
	// injection, so the WHOLE conf is skipped — the previous on-disk
	// file keeps serving until the var is fixed (the refusal and its
	// value are already counted+logged by cfgShellVal).
	if confOK {
		_, _ = r.writeManaged("/etc/node-watchdog.conf", []byte(b.String()), 0o644)
	} else {
		logger().Warn("watchdog: node-watchdog.conf render skipped — unsafe value refused, keeping previous conf")
	}

	// log file + textfile dir + state dir + installed marker — still
	// converged: nethealth latches state-*/egress-state-* files in the
	// state dir and hostmetrics/node-exporter read them (the conf +
	// routes/state files stay; only the shell stack dies).
	if f, err := openWatchdogLog(r.hp("/var/log/node-watchdog.log")); err == nil {
		_ = f.Close()
	} else {
		// Best-effort compat file — the Go subsystems write state
		// latches, not this log; a create failure is not counted.
		logger().Warn("watchdog: cannot create log file — state consumers may miss it",
			"path", "/var/log/node-watchdog.log", "error", err)
	}
	_ = r.ensureDir("/var/lib/node-exporter/textfile", 0o755)
	_ = r.ensureDir("/var/lib/node-watchdog", 0o755)
	if !r.fileExists("/var/lib/node-watchdog/installed") {
		_, _ = r.writeManaged("/var/lib/node-watchdog/installed",
			[]byte(strconv.FormatInt(c.r.cfg.Clock.Now().Unix(), 10)), 0o644)
	}
	c.controllerTuning()
}

// peerControllerIPs returns peer controller IPs for API_PEER ordering,
// skipping non-controller worker lighthouses in t.Lighthouses so
// worker lighthouses never become API_PEER targets.
func peerControllerIPs(t *topology.Topology) []string {
	byMesh := map[string]*jinja.OMap{}
	if t.Nodes != nil {
		for _, k := range t.Nodes.Keys() {
			v, _ := t.Nodes.Get(k)
			if om, ok := v.(*jinja.OMap); ok && om != nil {
				if nm := om.Str("name"); nm != "" {
					byMesh[nm] = om
				}
			}
		}
	}
	var peers []string
	for _, l := range t.Lighthouses {
		if l.Name == t.MeshName {
			continue
		}
		if om := byMesh[l.Name]; om != nil && !topology.IsController(om) {
			continue
		}
		peers = append(peers, l.IP)
	}
	if len(peers) == 0 && t.Nodes != nil {
		for _, k := range t.Nodes.Keys() {
			v, _ := t.Nodes.Get(k)
			om, _ := v.(*jinja.OMap)
			if om == nil || om.Str("name") == t.MeshName || !topology.IsController(om) {
				continue
			}
			if ip := strings.TrimSpace(om.Str("ip")); ip != "" {
				peers = append(peers, ip)
			}
		}
	}
	return peers
}

// apilbWatchdogVars resolves the watchdog's api-lb knobs the way
// defaults.yaml's jinja does — apiserver_probe_backends = addrs of
// backends whose name ends _ctrl, apiserver_lb_servers = "name=addr"
// for every backend, apiserver_lb_vip = name of the first *_lb
// backend. Explicit non-empty var resolutions win over derivation.
func (c *cyc) apilbWatchdogVars() (probeBackends []string, lbServers, lbVIP string) {
	probeBackends = strListVar(c, "apiserver_probe_backends")
	lbServers = c.v("apiserver_lb_servers")
	lbVIP = c.v("apiserver_lb_vip")
	needPB := len(probeBackends) == 0
	needSrv := c.t.Vars.StrDef("apiserver_lb_servers", "") == ""
	needVip := c.t.Vars.StrDef("apiserver_lb_vip", "") == ""
	if !needPB && !needSrv && !needVip {
		return probeBackends, lbServers, lbVIP
	}
	var ctrl, srv []string
	vip := lbVIP
	for _, it := range c.vl("api_lb_backends") {
		m, _ := it.(*jinja.OMap)
		if m == nil {
			continue
		}
		name, addr := m.Str("name"), m.Str("addr")
		if name == "" || addr == "" {
			continue
		}
		if needSrv {
			srv = append(srv, name+"="+addr)
		}
		if needPB && strings.HasSuffix(name, "_ctrl") {
			ctrl = append(ctrl, addr)
		}
		if needVip && vip == "" && strings.HasSuffix(name, "_lb") {
			vip = name
		}
	}
	if needPB {
		probeBackends = ctrl
	}
	if needSrv {
		lbServers = strings.Join(srv, " ")
	}
	lbVIP = vip
	return probeBackends, lbServers, lbVIP
}

// strListVar reads a list-ish var safely: a real YAML list returns
// its elements, but a jinja scalar that rendered to a STRING must not
// go through Vars.List — toIter iterates strings rune-by-rune,
// spraying "a b c" into single chars (the API_BACKENDS char bug).
// String scalars split on whitespace (also strips []'"" repr chars).
func strListVar(c *cyc, name string) []string {
	if l := c.vl(name); len(l) > 0 {
		var out []string
		garbage := false
		for _, it := range l {
			s, _ := it.(string)
			out = append(out, s)
			if len(s) <= 1 {
				garbage = true
			}
		}
		if !garbage {
			return out
		}
		logger().Debug("watchdog: var list looked char-split — reparsing as scalar",
			"var", name)
	}
	raw := c.t.Vars.StrDef(name, "")
	if raw == "" {
		return nil
	}
	return strings.FieldsFunc(strings.Trim(raw, `[]'"`),
		func(r rune) bool { return r == ' ' || r == ',' || r == '\'' || r == '"' || r == '[' || r == ']' })
}

// legacyWatchdogDropins — k0s drop-ins of the dead WatchdogSec design
// (10-watchdog.conf is the ansible-era name, 40-watchdog.conf the
// restart-loop variant this port already purged).
var legacyWatchdogDropins = []string{
	"/etc/systemd/system/k0sworker.service.d/10-watchdog.conf",
	"/etc/systemd/system/k0sworker.service.d/40-watchdog.conf",
	"/etc/systemd/system/k0scontroller.service.d/10-watchdog.conf",
	"/etc/systemd/system/k0scontroller.service.d/40-watchdog.conf",
}

// legacyWatchdogScripts — every shell script the stack dropped in
// /usr/local/sbin (worker feeder/remediate, controller feeder/
// remediate/probes, infra-VM kine guards, api-backend-guard, and the
// route guard this port used to render).
var legacyWatchdogScripts = []string{
	"/usr/local/sbin/node-watchdog.sh",
	"/usr/local/sbin/k0s-kubelet-watchdog.sh",
	"/usr/local/sbin/k0sworker-remediate.sh",
	"/usr/local/sbin/k0s-systemd-watchdog-feeder.sh",
	"/usr/local/sbin/k0scontroller-remediate.sh",
	"/usr/local/sbin/k0s-apiserver-wedge-probe.sh",
	"/usr/local/sbin/k0s-kine-pool-probe.sh",
	"/usr/local/sbin/k0s-oomloop-probe.sh",
	"/usr/local/sbin/kine-db-probe.sh",
	"/usr/local/sbin/kine-compact-guard.sh",
	"/usr/local/sbin/kine-db-maint.sh",
	"/usr/local/sbin/api-backend-guard.sh",
	"/usr/local/sbin/nebula-route-guard.sh",
}

// pruneLegacyWatchdog stops, disables and deletes the whole retired
// shell watchdog stack — timers/services, drop-ins, scripts and the
// /usr/local/lib/node-watchdog module dir. Every module is a Go
// subsystem now (apiprober/nethealth/workerhygiene/controllerhygiene),
// so leftover units would double consecutive-* counters and race the
// agent's own converge on /etc/hosts and ip rule. Idempotent:
// systemctl disable + removeManaged are no-ops when already gone.
// /etc/node-watchdog.conf and /etc/nebula/<net>/* are NOT touched —
// still rendered and consumed by the Go subsystems.
func (c *cyc) pruneLegacyWatchdog() {
	r, ctx := c.r, c.ctx
	// Gate the systemctl fan-out on unit files actually present:
	// `systemctl disable` on a long-deleted unit is still a full
	// host exec (nsenter + D-Bus) per name — ~23 forks of pure
	// waste every cycle once the sweep has done its job. The stat
	// pass costs only filesystem reads, and the survivors share
	// ONE disable call (systemctl accepts a unit list).
	var live []string
	for _, u := range watchdogconf.LegacyUnits {
		if r.fileExists("/etc/systemd/system/" + u) {
			live = append(live, u)
		}
	}
	if len(live) > 0 {
		_ = r.sysd().DisableNow(ctx, live...)
	}
	removed := false
	for _, u := range watchdogconf.LegacyUnits {
		if ch, _ := r.removeManaged("/etc/systemd/system/" + u); ch {
			removed = true
		}
	}
	for _, p := range legacyWatchdogDropins {
		if ch, _ := r.removeManaged(p); ch {
			removed = true
		}
	}
	for _, s := range legacyWatchdogScripts {
		_, _ = r.removeManaged(s)
	}
	// module lib dir (lib.sh + modules/*.sh) — removeManaged refuses
	// dirs on purpose, this one is pruned wholesale.
	if err := os.RemoveAll(r.hp("/usr/local/lib/node-watchdog")); err != nil {
		// Best-effort sweep of retired files — leftover shell libs
		// are inert, so a failed prune only warns.
		logger().Warn("prune watchdog lib dir failed",
			"path", "/usr/local/lib/node-watchdog", "error", err)
	}
	if removed {
		r.daemonReload(ctx)
	}
	// stale prom of the shell emitter — standalone hosts keep theirs
	// (hostmetrics still reads state latches from the same dir).
	if !r.cfg.Standalone {
		_, _ = r.removeManaged("/var/lib/node-exporter/textfile/node-watchdog.prom")
	}
}

// controllerTuning keeps the k0scontroller cgroup drop-ins that used
// to ride along in systemd-watchdog-controller.yaml — they are node
// tuning, not watchdog units: the MemoryMax/OOMPolicy boundary is
// what the oomloop guard's design assumes (boot peak swap-out instead
// of OOM-kill), and the sshd CPUWeight keeps SSH responsive under
// control-plane churn. Per-host maps converge both ways (absent host
// => drop-in removed).
func (c *cyc) controllerTuning() {
	r := c.r
	if !c.controller() {
		return
	}
	c.ctrlDropIn("k0scontroller_memory_max_by_host", "50-memory-guard.conf", func(v string) []byte {
		return []byte(`# Managed by passiontech base/node-watchdog - systemd-watchdog-controller.yaml
# cgroup OOM boundary for k0scontroller (OOMPolicy=continue).
# BUG-H2: no MemorySwapMax — the 12GiB /swapfile-kine must stay usable.
[Service]
MemoryMax=` + v + `
OOMPolicy=continue
`)
	})
	c.ctrlDropIn("k0scontroller_go_memlimit_by_host", "51-go-memlimit.conf", func(v string) []byte {
		return []byte(`# Managed by passiontech base/node-watchdog - systemd-watchdog-controller.yaml
# GOMEMLIMIT soft-caps the heap of EVERY Go child in the unit. GOGC=50.
[Service]
Environment=GOMEMLIMIT=` + v + `
Environment=GOGC=50
`)
	})
	// sshd CPUWeight=10000 (controller responsiveness under churn).
	for _, d := range []string{"ssh.service.d", "ssh@.service.d", "sshd.service.d"} {
		_ = r.ensureDir("/etc/systemd/system/"+d, 0o755)
		if ch, _ := r.writeManaged("/etc/systemd/system/"+d+"/10-cpuweight.conf",
			[]byte(`# Managed by passiontech base/node-watchdog - systemd-watchdog-controller.yaml
# Keep sshd responsive when the control plane saturates CPU.
[Service]
CPUWeight=10000
`), 0o644); ch {
			r.daemonReload(c.ctx)
		}
	}
}

func (c *cyc) ctrlDropIn(varName, file string, render func(string) []byte) {
	r := c.r
	path := "/etc/systemd/system/k0scontroller.service.d/" + file
	var val any
	if om, ok := c.t.Vars.Get(varName).(*jinja.OMap); ok {
		val, _ = om.Get(c.r.cfg.NodeName)
	}
	if val == nil {
		if ch, _ := r.removeManaged(path); ch {
			r.daemonReload(c.ctx)
		}
		return
	}
	// The value renders verbatim into a systemd assignment
	// (MemoryMax=/Environment=GOMEMLIMIT=/CPUWeight=) — a control
	// byte (a newline first of all) would splice extra directives
	// systemd applies wholesale, exactly the LimitNOFILE injection
	// shape. Refuse → the drop-in is not written this cycle.
	v := fmt.Sprint(val)
	if !c.cfgScalar(varName+"["+c.r.cfg.NodeName+"]", v) {
		return
	}
	_ = r.ensureDir("/etc/systemd/system/k0scontroller.service.d", 0o755)
	if ch, _ := r.writeManaged(path, render(v), 0o644); ch {
		r.daemonReload(c.ctx)
	}
}
