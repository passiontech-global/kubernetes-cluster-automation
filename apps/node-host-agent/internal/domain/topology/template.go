// template.go — typed Jinja2 template context projection over a derived
// Topology: separates the static topology/vars view (TemplateView via
// Topology.TemplateContext) from dynamic per-group overrides such as
// api_lb_probe_reachable (WithProbeReachable), plus deterministic
// topology Plain/ZoneSerial helpers.
package topology

import (
	"crypto/sha256"
	json "encoding/json/v2"
	"maps"
	"math/big"
	"slices"
	"strconv"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

func isValidPolicyTableID(s string) bool {
	v, err := strconv.Atoi(s)
	return err == nil && !netlinkx.IsReservedRouteTable(v)
}

// TemplateOptions carries caller-supplied / runtime-sanitized inputs
// layered onto Topology.TemplateContext. Zero values fall back to
// Topology's own derived/vars defaults.
type TemplateOptions struct {
	// Hostname populates ansible_facts.hostname; empty defaults to t.NodeKey.
	Hostname string
	// NebulaDirectTCPPorts overrides nebula_direct_tcp_ports when non-nil.
	NebulaDirectTCPPorts []string
	// APILBBackends overrides api_lb_backends when non-nil.
	APILBBackends *jinja.List
	// APILBExtraLanes overrides api_lb_extra_lanes when non-nil.
	APILBExtraLanes *jinja.List
	// ProbeReachable populates api_lb_probe_reachable (empty when unset).
	ProbeReachable []string
	// Fail2banIgnoreIP overrides fail2ban_ignoreip when non-empty.
	Fail2banIgnoreIP string
	// HubZoneSerial overrides interdc_hub_zone_serial when non-nil.
	HubZoneSerial *int64
}

// TemplateView is the typed projection of a Topology (and resolved
// Vars) consumed by hostconfig's .j2 templates via ToMap. Static fields
// are built once per cycle; WithProbeReachable returns a copy with
// dynamic probe results without mutating the base view.
type TemplateView struct {
	InterDCNode          *jinja.OMap
	InterDCNodes         *jinja.OMap
	InterDCMarkers       *jinja.OMap
	NebulaNet            string
	NebulaDev            string
	NebulaPort           any
	NebulaMTU            any
	NebulaTXQueue        int64
	NebulaStatsListen    string
	NebulaTablePub       any
	NebulaTableMarker    any
	MarkerBase           string
	Lighthouses          *jinja.OMap
	AmLighthouse         bool
	AmRelay              bool
	NebulaRelays         *jinja.List
	UnsafeRoutes         *jinja.List
	PodCIDR              string
	PodCIDRRoutes        *jinja.List
	RelayMap             *jinja.OMap
	Targets              *jinja.List
	EgressRelays         *jinja.List
	NebulaDirectTCPPorts *jinja.List
	Overlay              string
	DNSZone              *jinja.OMap
	DNSResolvers         *jinja.List
	StubPublicUpstream   string
	CPEndpoint           string
	APILBBackends        *jinja.List
	APILBExtraLanes      *jinja.List
	APILBVIP             string
	APILBProbeReachable  *jinja.List
	Fail2banIgnoreIP     string
	HubZoneSerial        int64
	Hostname             string
}

// TemplateContext projects t into a typed TemplateView using opts.
// Static topology projection is separated from dynamic runtime inputs
// (such as ProbeReachable), so consumers never mutate a shared map.
func (t *Topology) TemplateContext(opts TemplateOptions) *TemplateView {
	lh := jinja.NewOMap()
	for _, l := range t.Lighthouses {
		m := jinja.NewOMap()
		m.Set("marker", l.Marker)
		m.Set("ip", l.IP)
		lh.Set(l.Name, m)
	}
	var routes []any
	for _, u := range t.UnsafeRoutes {
		m := jinja.NewOMap()
		m.Set("route", u.Route)
		m.Set("via", u.Via)
		m.Set("metric", u.Metric)
		m.Set("install", false)
		routes = append(routes, m)
	}
	relayMap := jinja.NewOMap()
	for _, name := range slices.Sorted(maps.Keys(t.RelayMap)) {
		es := t.RelayMap[name]
		var l []any
		for _, e := range es {
			m := jinja.NewOMap()
			m.Set("ip", e.IP)
			l = append(l, m)
		}
		relayMap.Set(name, &jinja.List{V: l})
	}

	get := func(name string) any {
		if t.Vars == nil {
			return jinja.NewUndefined(name)
		}
		return t.Vars.Get(name)
	}
	str := func(name string) string {
		if t.Vars == nil {
			return ""
		}
		return t.Vars.Str(name)
	}
	strDef := func(name, def string) string {
		if t.Vars == nil {
			return def
		}
		return t.Vars.StrDef(name, def)
	}

	var txQueue int64
	if t.Vars != nil {
		txQueue = t.Vars.Int("interdc_nebula_tx_queue")
	}
	if txQueue <= 0 {
		txQueue = 4096
	}

	directPorts := opts.NebulaDirectTCPPorts
	if directPorts == nil {
		if t.Vars != nil {
			directPorts = t.Vars.StrList("nebula_direct_tcp_ports")
		}
		if len(directPorts) == 0 {
			directPorts = []string{"22", "6443", "8132", "9443", "39901"}
		}
	}

	backends := opts.APILBBackends
	if backends == nil {
		var raw []any
		if t.Vars != nil {
			raw = t.Vars.List("api_lb_backends")
		}
		backends = &jinja.List{V: raw}
	}

	lanes := opts.APILBExtraLanes
	if lanes == nil {
		var raw []any
		if t.Vars != nil {
			raw = t.Vars.List("api_lb_extra_lanes")
		}
		lanes = &jinja.List{V: raw}
	}

	serial := int64(0)
	if opts.HubZoneSerial != nil {
		serial = *opts.HubZoneSerial
	} else {
		serial = t.ZoneSerial()
	}

	hostname := opts.Hostname
	if hostname == "" {
		hostname = t.NodeKey
	}

	var probeList *jinja.List
	if len(opts.ProbeReachable) > 0 {
		probeList = &jinja.List{V: strSliceToAny(opts.ProbeReachable)}
	} else {
		probeList = &jinja.List{}
	}

	pubTable := strDef("interdc_nebula_table_pub", "100")
	if !isValidPolicyTableID(pubTable) {
		pubTable = ""
	}
	markTable := strDef("interdc_nebula_table_marker", "101")
	if !isValidPolicyTableID(markTable) {
		markTable = ""
	}

	podCIDRRouteList := make([]string, 0, len(t.PodCIDRRoutes))
	for _, pr := range t.PodCIDRRoutes {
		podCIDRRouteList = append(podCIDRRouteList, pr.Route)
	}

	return &TemplateView{
		InterDCNode:          t.Node,
		InterDCNodes:         t.Nodes,
		InterDCMarkers:       omapOf(t.Markers),
		NebulaNet:            strDef("interdc_nebula_net", "interdc"),
		NebulaDev:            strDef("interdc_nebula_dev", "neb1"),
		NebulaPort:           get("interdc_nebula_port"),
		NebulaMTU:            get("interdc_nebula_mtu"),
		NebulaTXQueue:        txQueue,
		NebulaStatsListen:    strDef("interdc_nebula_stats_listen", "127.0.0.1:9800"),
		NebulaTablePub:       pubTable,
		NebulaTableMarker:    markTable,
		MarkerBase:           strDef("interdc_marker_base", "172.29.0"),
		Lighthouses:          lh,
		AmLighthouse:         t.AmLighthouse,
		AmRelay:              t.AmRelay,
		NebulaRelays:         &jinja.List{V: strSliceToAny(t.NebulaRelayIPs)},
		UnsafeRoutes:         &jinja.List{V: routes},
		PodCIDR:              t.PodCIDR,
		PodCIDRRoutes:        &jinja.List{V: strSliceToAny(podCIDRRouteList)},
		RelayMap:             relayMap,
		Targets:              &jinja.List{V: strSliceToAny(t.Targets)},
		EgressRelays:         &jinja.List{V: strSliceToAny(t.EgressRelays)},
		NebulaDirectTCPPorts: &jinja.List{V: strSliceToAny(directPorts)},
		Overlay:              t.Overlay,
		DNSZone:              t.Zone,
		DNSResolvers:         &jinja.List{V: strSliceToAny(t.DNSResolvers)},
		StubPublicUpstream:   strDef("interdc_stub_public_upstream", "1.1.1.1 8.8.8.8"),
		CPEndpoint:           str("cp_endpoint"),
		APILBBackends:        backends,
		APILBExtraLanes:      lanes,
		APILBVIP:             str("api_lb_vip_ip"),
		APILBProbeReachable:  probeList,
		Fail2banIgnoreIP:     opts.Fail2banIgnoreIP,
		HubZoneSerial:        serial,
		Hostname:             hostname,
	}
}

// WithProbeReachable returns a shallow copy of v with APILBProbeReachable
// populated from reachable, leaving the receiver unmodified.
func (v *TemplateView) WithProbeReachable(reachable []string) *TemplateView {
	cp := *v
	if len(reachable) > 0 {
		cp.APILBProbeReachable = &jinja.List{V: strSliceToAny(reachable)}
	} else {
		cp.APILBProbeReachable = &jinja.List{}
	}
	return &cp
}

// ToMap materializes v into the Jinja2 variable map expected by the
// .j2 templates. Each call returns a fresh map so template evaluation
// cannot mutate shared state.
func (v *TemplateView) ToMap() map[string]any {
	probe := v.APILBProbeReachable
	if probe == nil {
		probe = &jinja.List{}
	}
	return map[string]any{
		"interdc_node":                 v.InterDCNode,
		"interdc_nebula_node":          v.InterDCNode,
		"interdc_nodes":                v.InterDCNodes,
		"interdc_markers":              v.InterDCMarkers,
		"interdc_nebula_net":           v.NebulaNet,
		"interdc_nebula_dev":           v.NebulaDev,
		"interdc_nebula_port":          v.NebulaPort,
		"interdc_nebula_mtu":           v.NebulaMTU,
		"interdc_nebula_tx_queue":      v.NebulaTXQueue,
		"interdc_nebula_stats_listen":  v.NebulaStatsListen,
		"interdc_nebula_table_pub":     v.NebulaTablePub,
		"interdc_nebula_table_marker":  v.NebulaTableMarker,
		"interdc_marker_base":          v.MarkerBase,
		"interdc_nebula_lighthouses":   v.Lighthouses,
		"interdc_nebula_am_lighthouse": v.AmLighthouse,
		"interdc_nebula_am_relay":      v.AmRelay,
		"interdc_nebula_relays":        v.NebulaRelays,
		"interdc_nebula_unsafe_routes": v.UnsafeRoutes,
		"interdc_pod_cidr":             v.PodCIDR,
		"interdc_pod_cidr_routes":      v.PodCIDRRoutes,
		"interdc_relay_map":            v.RelayMap,
		"interdc_targets":              v.Targets,
		"interdc_egress_relays":        v.EgressRelays,
		"nebula_direct_tcp_ports":      v.NebulaDirectTCPPorts,
		"interdc_overlay":              v.Overlay,
		"interdc_dns_zone":             v.DNSZone,
		"interdc_dns_resolvers":        v.DNSResolvers,
		"interdc_stub_public_upstream": v.StubPublicUpstream,
		"cp_endpoint":                  v.CPEndpoint,
		"api_lb_backends":              v.APILBBackends,
		"api_lb_extra_lanes":           v.APILBExtraLanes,
		"api_lb_vip_ip":                v.APILBVIP,
		"api_lb_probe_reachable":       probe,
		"fail2ban_ignoreip":            v.Fail2banIgnoreIP,
		"interdc_hub_zone_serial":      v.HubZoneSerial,
		"ansible_facts":                map[string]any{"hostname": v.Hostname},
	}
}

// ZoneSerial computes the deterministic SOA serial from t.Nodes and t.Zone
// (ansible parity: `(interdc_nodes|to_json ~ interdc_dns_zone|to_json) |
// hash('sha256') | int(0,16) % 4294967295`).
func (t *Topology) ZoneSerial() int64 {
	nj, _ := json.Marshal(Plain(t.Nodes), json.Deterministic(true))
	zj, _ := json.Marshal(Plain(t.Zone), json.Deterministic(true))
	h := sha256.Sum256(append(nj, zj...))
	i := new(big.Int).SetBytes(h[:])
	i.Mod(i, big.NewInt(4294967295))
	return i.Int64()
}

// Plain recursively converts *jinja.OMap and *jinja.List into plain
// Go map[string]any / []any values for deterministic JSON marshaling
// and structural equality comparisons.
func Plain(v any) any {
	switch t := v.(type) {
	case *jinja.OMap:
		if t == nil {
			return map[string]any{}
		}
		m := map[string]any{}
		for _, k := range t.Keys() {
			vv, _ := t.Get(k)
			m[k] = Plain(vv)
		}
		return m
	case *jinja.List:
		if t == nil {
			return []any{}
		}
		out := make([]any, len(t.V))
		for i, x := range t.V {
			out[i] = Plain(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = Plain(x)
		}
		return out
	default:
		return v
	}
}

func omapOf(m map[string]string) *jinja.OMap {
	o := jinja.NewOMap()
	for _, k := range slices.Sorted(maps.Keys(m)) {
		o.Set(k, m[k])
	}
	return o
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}
