// derive_stages.go — the twelve deriveStages implementations: one
// pass per row of the table in derive.go (markers/relays, marker
// dup assert, site peers, selfwin, targets/egress/probes, probe
// markers, DNS, lighthouses, nebula relays, unsafe routes, cert SAN
// subnets, bw-audit targets). Split out of derive.go so the
// pipeline file stays under the ~500-LOC bar; stage order lives in
// the table and is load-bearing.
package topology

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// stageMarkersRelays — markers + legacy markers + relay map for
// every named node with an ip.
func stageMarkersRelays(t *Topology, c *deriveCtx) {
	t.Markers = map[string]string{}
	t.MarkersLegacy = map[string]string{}
	t.RelayMap = map[string][]RelayEntry{}
	t.walkNodes(func(_ string, om *jinja.OMap) {
		name, ip := nodeNameOf(om), om.Str("ip")
		if name != "" && ip != "" {
			t.Markers[name] = c.markerOf(om)
			if c.legacyBase != "" {
				mo := LastOctet(ip)
				if m, _ := om.Get("marker_octet"); !jinja.IsNilOrUndef(m) {
					mo = jinja.Stringify(m)
				}
				t.MarkersLegacy[name] = c.legacyBase + "." + mo
			}
		}
		if name != "" {
			t.RelayMap[name] = parseRelays(om)
		}
	})
}

// parseRelays — a node's relay table: per-entry fields override the
// node-level relay_sites/relay_mode defaults.
func parseRelays(om *jinja.OMap) []RelayEntry {
	var relays []RelayEntry
	defSites, _ := om.Get("relay_sites")
	defMode := "always"
	if dm, _ := om.Get("relay_mode"); !jinja.IsNilOrUndef(dm) {
		defMode = jinja.Stringify(dm)
	}
	addSites := func(e *RelayEntry, s any) {
		for _, x := range jinja.ToIter(s) {
			e.Sites = append(e.Sites, jinja.Stringify(x))
		}
	}
	for _, r := range om.Slice("relay") {
		e := RelayEntry{Mode: defMode}
		if rm, ok := r.(*jinja.OMap); ok {
			e.IP = rm.Str("ip")
			if s, _ := rm.Get("sites"); !jinja.IsNilOrUndef(s) {
				addSites(&e, s)
			} else if !jinja.IsNilOrUndef(defSites) {
				addSites(&e, defSites)
			}
			if m, _ := rm.Get("mode"); !jinja.IsNilOrUndef(m) {
				e.Mode = jinja.Stringify(m)
			}
			if w, _ := rm.Get("weight"); !jinja.IsNilOrUndef(w) {
				e.Weight, _ = jinja.ToInt(w)
			}
			if p, _ := rm.Get("probe"); !jinja.IsNilOrUndef(p) {
				e.Probe = jinja.Stringify(p)
			}
		} else {
			e.IP = jinja.Stringify(r)
			if !jinja.IsNilOrUndef(defSites) {
				addSites(&e, defSites)
			}
		}
		relays = append(relays, e)
	}
	return relays
}

// stageMarkerDup — marker uniqueness assert.
func stageMarkerDup(t *Topology, _ *deriveCtx) {
	seen := map[string]string{}
	for _, n := range slices.Sorted(maps.Keys(t.Markers)) {
		m := t.Markers[n]
		if other, dup := seen[m]; dup {
			t.Errors = append(t.Errors, fmt.Sprintf(
				"marker IP %s duplicated between %s and %s — set marker_octet", m, other, n))
		}
		seen[m] = n
	}
}

// stageSitePeers — same-site peers of this node.
func stageSitePeers(t *Topology, c *deriveCtx) {
	t.walkNodes(func(_ string, om *jinja.OMap) {
		nm := nodeNameOf(om)
		if c.site != "" && om.Str("site") == c.site && nm != "" && nm != c.self {
			t.SitePeers = append(t.SitePeers, nm)
		}
	})
}

// relayWeight — unset weight carries tinc's default-10 semantics.
func relayWeight(w int64) int64 {
	if w == 0 {
		return 10
	}
	return w
}

// stageRelayWin — self relay ips + selfwin (the relays whose weight
// this node ties-or-beats across the whole registry).
func stageRelayWin(t *Topology, c *deriveCtx) {
	for _, r := range t.RelayMap[c.self] {
		t.SelfRelayIPs = append(t.SelfRelayIPs, r.IP)
	}
	c.selfwin = map[string]bool{}
	for _, r := range t.RelayMap[c.self] {
		w := relayWeight(r.Weight)
		min := w
		t.walkNodes(func(_ string, om *jinja.OMap) {
			for _, r2 := range t.RelayMap[nodeNameOf(om)] {
				if r2.IP == r.IP && relayWeight(r2.Weight) < min {
					min = relayWeight(r2.Weight)
				}
			}
		})
		if w <= min {
			c.selfwin[r.IP] = true
			t.SelfWinRelays = append(t.SelfWinRelays, r.IP)
		}
	}
	slices.Sort(t.SelfWinRelays)
}

// stageTargetsEgress — cross-site targets (registry ips + always
// relays), fallback egress relays + their probes.
func stageTargetsEgress(t *Topology, c *deriveCtx) {
	var targets, egress, egressProbes, probeT []string
	t.walkNodes(func(_ string, om *jinja.OMap) {
		nsite, nm := om.Str("site"), nodeNameOf(om)
		if nsite != c.site {
			if ip := om.Str("ip"); ip != "" {
				targets = append(targets, ip)
				probeT = append(probeT, ip)
			}
		}
		for _, r := range t.RelayMap[nm] {
			if r.IP == "" {
				continue
			}
			siteOK := r.Sites == nil || slices.Contains(r.Sites, c.site)
			if nsite != c.site && siteOK && r.Mode != "fallback" {
				targets = append(targets, r.IP)
			}
			if nsite != c.site && siteOK && r.Mode == "fallback" {
				egress = append(egress, r.IP)
				if r.Probe != "" && !c.selfwin[r.IP] {
					egressProbes = append(egressProbes, r.IP+":"+r.Probe)
				}
			}
		}
	})
	targets = difference(UniqSorted(targets), t.SelfWinRelays)
	egress = difference(UniqSorted(egress), t.SelfWinRelays)
	egressProbes = UniqSorted(egressProbes)
	t.Targets, t.EgressRelays, t.EgressProbes = targets, egress, egressProbes
	t.ProbeTargets = probeT
}

// stageProbeMarkers — probe markers for remote sites, slowpath
// markers (neither side a far site) and site-peer markers.
func stageProbeMarkers(t *Topology, c *deriveCtx) {
	var probeM, slowM, siteM []string
	t.walkNodes(func(_ string, om *jinja.OMap) {
		nsite, nm := om.Str("site"), nodeNameOf(om)
		mk, hasMk := t.Markers[nm]
		if !hasMk {
			return
		}
		if nsite != c.site {
			probeM = append(probeM, mk)
			if !slices.Contains(c.farSites, c.site) && !slices.Contains(c.farSites, nsite) {
				slowM = append(slowM, mk)
			}
		}
		if slices.Contains(t.SitePeers, nm) {
			siteM = append(siteM, mk)
		}
	})
	t.ProbeMarkers, t.SlowpathMkrs, t.SiteMarkers = probeM, slowM, siteM
}

// IsController reports whether a registry node entry represents a
// kubernetes controller node (rather than a worker or non-controller
// Nebula lighthouse). Explicit `controller` or `role` takes precedence;
// otherwise `agent: false` combined with `hub: true` matches the
// KCL-generated controller entry (`agent` defaults to true for workers).
func IsController(om *jinja.OMap) bool {
	if om == nil {
		return false
	}
	if v, ok := om.Get("controller"); ok {
		if b, isBool := v.(bool); isBool {
			return b
		}
	}
	if role := strings.TrimSpace(om.Str("role")); role != "" {
		return role == "controller"
	}
	if v, ok := om.Get("agent"); ok {
		if b, isBool := v.(bool); isBool {
			if b {
				return false
			}
			return om.BoolDef("hub", false)
		}
	}
	return false
}

func splitHostAndPort(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "None" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		h = strings.TrimSpace(h)
		p = strings.TrimSpace(p)
		if h == "" || h == "None" {
			return "", ""
		}
		return h, p
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return "", ""
	}
	if a, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return a.String(), ""
	}
	if h, p, ok := strings.Cut(raw, ":"); ok {
		h, p = strings.TrimSpace(h), strings.TrimSpace(p)
		if h == "" || h == "None" {
			return "", ""
		}
		return h, p
	}
	return raw, ""
}

// stageDNS — dns resolvers from all hub (Nebula Lighthouse / Hub
// CoreDNS) nodes, and API DNS_FALLBACK_MAP derived strictly from
// controller nodes, api_fallback_ips, api_lb_backends and
// api_lb_vip_ip (never blindly from non-controller hub workers), plus
// optional apiHost (api_host / apiHost) fallback when configured.
func stageDNS(t *Topology, c *deriveCtx) {
	var baseIPs, resolvers []string
	for _, own := range []bool{true, false} {
		t.walkNodes(func(_ string, om *jinja.OMap) {
			if (om.Str("site") == c.site) != own {
				return
			}
			mk, hasMk := t.Markers[nodeNameOf(om)]
			if om.BoolDef("hub", false) && hasMk && mk != "" {
				resolvers = append(resolvers, mk)
			}
			if IsController(om) {
				if ip := strings.TrimSpace(om.Str("ip")); ip != "" {
					baseIPs = append(baseIPs, ip)
					// The marker is a DNS name sibling of the controller
					// IP — an empty marker string would join as a ","
					// gap and parse downstream as a {"": ""} fallback entry.
					if mk != "" {
						baseIPs = append(baseIPs, mk)
					}
				}
			}
		})
	}
	for _, raw := range t.Vars.StrList("api_fallback_ips") {
		if h, _ := splitHostAndPort(raw); h != "" {
			baseIPs = append(baseIPs, h)
		}
	}
	backendPort := ""
	backendIPsByPort := map[string][]string{}
	for _, it := range t.Vars.List("api_lb_backends") {
		m, _ := it.(*jinja.OMap)
		if m == nil {
			continue
		}
		if h, p := splitHostAndPort(m.Str("addr")); h != "" {
			if p == "" {
				baseIPs = append(baseIPs, h)
				continue
			}
			backendIPsByPort[p] = append(backendIPsByPort[p], h)
			if backendPort == "" {
				backendPort = p
			}
		}
	}
	if vip, _ := splitHostAndPort(t.Vars.Str("api_lb_vip_ip")); vip != "" {
		baseIPs = append(baseIPs, vip)
	}

	ipsForPort := func(port string) []string {
		cands := slices.Clone(baseIPs)
		if port != "" {
			cands = append(cands, backendIPsByPort[port]...)
		}
		return UniqSorted(cands)
	}

	var fbEntries []string
	seenEntries := map[string]bool{}
	cpIPs := ipsForPort("6443")
	joinedCPIPs := strings.Join(cpIPs, ",")
	names := append([]string{t.Vars.Str("cp_endpoint")},
		t.Vars.StrList("cp_endpoint_fallback_names")...)
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n != "" && n != "None" && len(cpIPs) > 0 {
			k := n + ":6443"
			if !seenEntries[k] {
				seenEntries[k] = true
				fbEntries = append(fbEntries, k+"="+joinedCPIPs)
			}
		}
	}
	apiHost := strings.TrimSpace(t.Vars.Str("api_host"))
	if apiHost == "" || apiHost == "None" {
		apiHost = strings.TrimSpace(t.Vars.Str("apiHost"))
	}
	if apiHost != "" && apiHost != "None" {
		host, port := splitHostAndPort(apiHost)
		if host != "" {
			if port == "" || port == "None" {
				port = strings.TrimSpace(t.Vars.Str("api_host_port"))
				if port == "" || port == "None" {
					port = strings.TrimSpace(t.Vars.Str("apiHostPort"))
				}
				if port == "" || port == "None" {
					if backendPort != "" {
						port = backendPort
					} else {
						port = "443"
					}
				}
			}
			if portIPs := ipsForPort(port); len(portIPs) > 0 {
				k := host + ":" + port
				if !seenEntries[k] {
					seenEntries[k] = true
					fbEntries = append(fbEntries, k+"="+strings.Join(portIPs, ","))
				}
			}
		}
	}
	fbEntries = append(fbEntries, t.Vars.StrList("interdc_dns_fallback_extra")...)
	t.DNSFallbackMap = strings.Join(fbEntries, " ")
	t.DNSResolvers = UniqSorted(resolvers)
}

// stageLighthouses — hub nodes with markers, ordered by mesh name.
// Also drives AmLighthouse: the self node's "hub" flag IS the
// am-lighthouse decision (nebula derive parity), evaluated here —
// the stage the old assignment sat ahead of.
func stageLighthouses(t *Topology, c *deriveCtx) {
	t.AmLighthouse = c.hub
	lhNames := []string{}
	lhMap := map[string]Lighthouse{}
	t.walkNodes(func(_ string, om *jinja.OMap) {
		nm := nodeNameOf(om)
		if om.BoolDef("hub", false) && nm != "" {
			if mk, ok := t.Markers[nm]; ok {
				lhMap[nm] = Lighthouse{Name: nm, Marker: mk, IP: om.Str("ip")}
				lhNames = append(lhNames, nm)
			}
		}
	})
	slices.Sort(lhNames)
	for _, n := range lhNames {
		t.Lighthouses = append(t.Lighthouses, lhMap[n])
	}
}

// stageNebulaRelays — Nebula protocol relay (>=1.6): am_relay marks
// this node as a relay; nebula_relays lists mesh names of relay
// nodes, resolved to their VPN marker IPs for the config's
// relay.relays (advertised to the lighthouse). Nebula forbids a
// relay node from using relays itself ("cannot relay to a relay"),
// and a listed node without am_relay would reject relay requests —
// both are registry errors, not silent skips.
func stageNebulaRelays(t *Topology, c *deriveCtx) {
	t.AmRelay = t.Node.BoolDef("nebula_am_relay", false)
	byName := map[string]*jinja.OMap{}
	t.walkNodes(func(_ string, om *jinja.OMap) {
		if nm := nodeNameOf(om); nm != "" {
			byName[nm] = om
		}
	})
	var ips []string
	seen := map[string]bool{}
	for _, x := range t.Node.Slice("nebula_relays") {
		name := jinja.Stringify(x)
		if name == "" || name == "None" || seen[name] {
			continue
		}
		seen[name] = true
		bad := func(format string, args ...any) {
			t.Errors = append(t.Errors, fmt.Sprintf(format, args...))
		}
		switch {
		case t.AmRelay:
			bad("node %q (mesh %q): am_relay node must not list nebula_relays — nebula forbids relay-to-relay",
				t.NodeKey, c.self)
		case name == c.self:
			bad("node %q (mesh %q): nebula_relays lists itself",
				t.NodeKey, c.self)
		default:
			target, ok := byName[name]
			switch {
			case !ok:
				bad("node %q (mesh %q): nebula_relays entry %q not in registry",
					t.NodeKey, c.self, name)
			case !target.BoolDef("nebula_am_relay", false):
				bad("node %q (mesh %q): nebula_relays entry %q lacks nebula_am_relay — it would reject relay requests",
					t.NodeKey, c.self, name)
			default:
				if mk, hasMk := t.Markers[name]; hasMk && mk != "" {
					ips = append(ips, mk)
				} else {
					bad("node %q (mesh %q): nebula_relays entry %q has no marker IP",
						t.NodeKey, c.self, name)
				}
			}
		}
	}
	t.NebulaRelayIPs = ips
}

// parseNonDefaultIPv4CIDR returns the canonical masked CIDR for a valid
// non-default IPv4 prefix (ones in [1, 32]).
func parseNonDefaultIPv4CIDR(raw string) (string, bool) {
	_, ipNet, err := net.ParseCIDR(raw)
	if err != nil || ipNet.IP.To4() == nil {
		return "", false
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones <= 0 || ones > 32 {
		return "", false
	}
	return ipNet.String(), true
}

// ensureIPv4CIDR normalizes an IPv4 CIDR string or appends "/32" to a bare
// IPv4 address so pre-CIDR inputs never become "10.0.0.0/24/32".
func ensureIPv4CIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		if canon, ok := parseNonDefaultIPv4CIDR(s); ok {
			return canon
		}
		return s
	}
	return s + "/32"
}

// stageUnsafeRoutes — remote registry ips + relays routed via the
// remote marker.
func stageUnsafeRoutes(t *Topology, c *deriveCtx) {
	t.walkNodes(func(k string, om *jinja.OMap) {
		nsite, nm := om.Str("site"), nodeNameOf(om)
		mk, hasMk := t.Markers[nm]
		if nm == "" || nm == c.self || !hasMk {
			return
		}
		if pc := om.Str("pod_cidr"); pc != "" {
			if canon, ok := parseNonDefaultIPv4CIDR(pc); ok {
				t.PodCIDRRoutes = append(t.PodCIDRRoutes, UnsafeRoute{canon, mk, 100})
				t.UnsafeRoutes = append(t.UnsafeRoutes, UnsafeRoute{canon, mk, 100})
			} else {
				t.Errors = append(t.Errors, fmt.Sprintf(
					"node %q (mesh %q): invalid pod_cidr %q — unsafe route skipped",
					k, nm, pc))
			}
		}
		if nsite == c.site {
			return
		}
		if ip := om.Str("ip"); ip != "" {
			t.UnsafeRoutes = append(t.UnsafeRoutes, UnsafeRoute{ensureIPv4CIDR(ip), mk, 100})
		}
		for _, r := range t.RelayMap[nm] {
			siteOK := r.Sites == nil || slices.Contains(r.Sites, c.site)
			if siteOK && !c.selfwin[r.IP] {
				if r.IP == "" {
					// Same guard as the registry ip above — an
					// empty relay ip must not mint a "/32" route.
					t.Errors = append(t.Errors, fmt.Sprintf(
						"node %q (mesh %q): relay entry has no ip — unsafe route skipped",
						k, nm))
					continue
				}
				t.UnsafeRoutes = append(t.UnsafeRoutes,
					UnsafeRoute{ensureIPv4CIDR(r.IP), mk, relayWeight(r.Weight)})
			}
		}
	})
}

// stageCertSubnets — cert SAN subnets from the SELF node only: an
// empty registry ip must NOT produce a literal "/32" (unparseable
// subnet silently baked into a cert).
func stageCertSubnets(t *Topology, c *deriveCtx) {
	var subnets []string
	if selfIP := t.Node.Str("ip"); selfIP != "" {
		subnets = append(subnets, ensureIPv4CIDR(selfIP))
	} else {
		t.Errors = append(t.Errors, fmt.Sprintf(
			"node %q (mesh %q): registry entry has no ip — cert SAN subnets incomplete",
			t.NodeKey, c.self))
	}
	if selfPodCIDR := t.Node.Str("pod_cidr"); selfPodCIDR != "" {
		if canon, ok := parseNonDefaultIPv4CIDR(selfPodCIDR); ok {
			t.PodCIDR = canon
			subnets = append(subnets, canon)
		} else {
			t.Errors = append(t.Errors, fmt.Sprintf(
				"node %q (mesh %q): invalid pod_cidr %q — cert SAN subnet skipped",
				t.NodeKey, c.self, selfPodCIDR))
		}
	}
	for _, r := range t.RelayMap[c.self] {
		if r.IP == "" {
			t.Errors = append(t.Errors, fmt.Sprintf(
				"node %q (mesh %q): relay entry has no ip — cert SAN subnets incomplete",
				t.NodeKey, c.self))
			continue
		}
		subnets = append(subnets, ensureIPv4CIDR(r.IP))
	}
	t.CertSubnets = UniqSorted(subnets)
}

// stageBwAudit — T11 bw audit targets (registry order, relay addrs
// deduped across the whole registry).
func stageBwAudit(t *Topology, c *deriveCtx) {
	seenAddr := map[string]bool{}
	t.walkNodes(func(k string, om *jinja.OMap) {
		nm := nodeNameOf(om)
		if nm == "" || nm == c.self || om.Str("ip") == "" {
			return
		}
		t.BwAuditTargets = append(t.BwAuditTargets,
			AuditTarget{nm, om.Str("ip")})
		mk := t.Markers[nm]
		if mk == "" {
			mk = c.markerOf(om)
		}
		t.BwAuditTargets = append(t.BwAuditTargets, AuditTarget{nm + "-marker", mk})
		for _, r := range t.RelayMap[nm] {
			if r.IP != "" && !seenAddr[r.IP] {
				seenAddr[r.IP] = true
				t.BwAuditTargets = append(t.BwAuditTargets, AuditTarget{"relay-" + r.IP, r.IP})
			}
		}
	})
}
