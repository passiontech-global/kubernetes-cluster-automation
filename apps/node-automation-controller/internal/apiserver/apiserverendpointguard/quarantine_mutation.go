// quarantine_mutation.go — the quarantine bookkeeping + write path
// of apiserver-endpoint-guard: reading/writing the
// passiontech.dev/quarantined-endpoints annotation (the persisted half of
// the quarantine set, mirrored in memory by g.memQuarantine) and the
// pure Endpoints/EndpointSlice mutation helpers run() applies to the
// SSOT object's deep copy before Update.
//
// The deprecated core/v1 Endpoints object stays the writable SSOT on
// hosted planes where EndpointSlice mirroring does not apply — it is
// reached as unstructured maps (dynamic client) so the deprecated
// type is never named in code.
package apiserverendpointguard

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Endpoints (unstructured) navigation.
//
// Nested* accessors deep-copy, so read helpers can consume them
// directly while mutators build a fresh subsets slice and write it
// back through unstructured.SetNestedSlice.
// ---------------------------------------------------------------------------

// endpointSubsets decodes subsets[] into maps — absent/garbage-shaped
// entries are skipped rather than panicking on a hand-edited object.
func endpointSubsets(ep *unstructured.Unstructured) []map[string]any {
	subs, _ := k8smeta.NestedSlice(ep.Object, "subsets")
	out := make([]map[string]any, 0, len(subs))
	for _, s := range subs {
		if m, ok := s.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// nestedMaps decodes a map-typed list field (addresses,
// notReadyAddresses, ports) into maps — same skip-garbage contract.
func nestedMaps(m map[string]any, field string) []map[string]any {
	l, _ := k8smeta.NestedSlice(m, field)
	out := make([]map[string]any, 0, len(l))
	for _, e := range l {
		if em, ok := e.(map[string]any); ok {
			out = append(out, em)
		}
	}
	return out
}

// num64 reads an unstructured scalar as int64 — JSON ints decode as
// int64, but hand-built fixtures (or JSONNumber decoders) can carry
// other numeric shapes.
func num64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

// ---------------------------------------------------------------------------
// Endpoints mutation helpers.
// ---------------------------------------------------------------------------

// endpointIPs returns the sorted deduped controller IPs currently in
// the Endpoints subsets — notReadyAddresses count too: a not-ready
// backend is still a controller IP (and a wedge suspect).
func endpointIPs(ep *unstructured.Unstructured) []string {
	set := map[string]bool{}
	for _, sub := range endpointSubsets(ep) {
		for _, field := range []string{"addresses", "notReadyAddresses"} {
			for _, a := range nestedMaps(sub, field) {
				if ip, _ := a["ip"].(string); ip != "" {
					set[ip] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// routableEndpointIPs returns the IPs kube-proxy actually routes to:
// subsets[].Addresses ONLY — a notReadyAddresses entry is probed and
// quarantined like any backend, but it can never serve traffic, so it
// must not count as a healthy peer when deciding removals.
func routableEndpointIPs(ep *unstructured.Unstructured) map[string]bool {
	set := map[string]bool{}
	for _, sub := range endpointSubsets(ep) {
		for _, a := range nestedMaps(sub, "addresses") {
			if ip, _ := a["ip"].(string); ip != "" {
				set[ip] = true
			}
		}
	}
	return set
}

// parseQuarantineAnnotation reads passiontech.dev/quarantined-endpoints off
// whichever object is the SSOT this cluster (Endpoints <1.33,
// EndpointSlice >=1.33).
func parseQuarantineAnnotation(obj metav1.Object) map[string]bool {
	return kube.ParseCommaSet(obj.GetAnnotations()[endpointGuardAnno])
}

// parseSliceQuarantineAnnotations aggregates quarantine annotations across all
// resolved EndpointSlices so dual-stack or multi-slice annotations are never
// missed when epsList[0] is not the sole carrier.
func parseSliceQuarantineAnnotations(list []*discoveryv1.EndpointSlice) map[string]bool {
	out := map[string]bool{}
	for _, s := range list {
		maps.Copy(out, parseQuarantineAnnotation(s))
	}
	return out
}

// parseQuarantinePortsAnnotation reads ip=port pairs from
// passiontech.dev/quarantined-endpoint-ports.
func parseQuarantinePortsAnnotation(obj metav1.Object) map[string]string {
	raw := obj.GetAnnotations()[endpointGuardPortsAnno]
	if strings.TrimSpace(raw) == "" {
		return map[string]string{}
	}
	out := map[string]string{}
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		ip, portStr, ok := strings.Cut(entry, "=")
		ip = strings.TrimSpace(ip)
		if !ok || ip == "" {
			continue
		}
		if pNum, valid := validPortNumber(portStr); valid {
			out[ip] = strconv.FormatInt(pNum, 10)
		}
	}
	return out
}

// parseSliceQuarantinePortsAnnotations aggregates quarantined port mappings across
// all resolved EndpointSlices.
func parseSliceQuarantinePortsAnnotations(list []*discoveryv1.EndpointSlice) map[string]string {
	out := map[string]string{}
	for _, s := range list {
		maps.Copy(out, parseQuarantinePortsAnnotation(s))
	}
	return out
}

func writeQuarantinePortsAnnotation(obj metav1.Object, ports map[string]string) {
	a := obj.GetAnnotations()
	entries := make([]string, 0, len(ports))
	for _, ip := range slices.Sorted(maps.Keys(ports)) {
		if ip == "" {
			continue
		}
		if pNum, valid := validPortNumber(ports[ip]); valid {
			entries = append(entries, ip+"="+strconv.FormatInt(pNum, 10))
		}
	}
	if len(entries) == 0 {
		if _, ok := a[endpointGuardPortsAnno]; !ok {
			return
		}
		delete(a, endpointGuardPortsAnno)
	} else {
		if a == nil {
			a = map[string]string{}
		}
		a[endpointGuardPortsAnno] = strings.Join(entries, ",")
	}
	obj.SetAnnotations(a)
}

type addrFamily uint8

const (
	familyOther addrFamily = iota
	familyIPv4
	familyIPv6
)

func ipAddrFamily(raw string) addrFamily {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return familyOther
	}
	if addr.Is4() {
		return familyIPv4
	}
	return familyIPv6
}

// maxBackendsPerFamily counts distinct backend IPs per address family (IPv4 vs
// IPv6) and returns the largest family count. On a dual-stack single-controller
// cluster (1 IPv4 + 1 IPv6 = 2 IPs total), each family has only 1 backend so
// the min-backends guard does not falsely treat it as a 2-controller HA cluster.
func maxBackendsPerFamily(ips []string) int {
	var counts [3]int
	for _, raw := range ips {
		counts[ipAddrFamily(raw)]++
	}
	return max(counts[familyIPv4], max(counts[familyIPv6], counts[familyOther]))
}

func writeQuarantineAnnotation(obj metav1.Object, set map[string]bool) {
	a := obj.GetAnnotations()
	if len(set) == 0 {
		if _, ok := a[endpointGuardAnno]; !ok {
			return
		}
		delete(a, endpointGuardAnno)
	} else {
		if a == nil {
			a = map[string]string{}
		}
		a[endpointGuardAnno] = strings.Join(slices.Sorted(maps.Keys(set)), ",")
	}
	// GetAnnotations returns a COPY for unstructured objects — always
	// write the map back (harmless on typed objects where it is live).
	obj.SetAnnotations(a)
}

func unionIPs(a []string, b map[string]bool) []string {
	set := map[string]bool{}
	for _, ip := range a {
		set[ip] = true
	}
	for ip := range b {
		set[ip] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// removeEndpointIP drops ip from every subset's Addresses AND
// notReadyAddresses. A subset left with zero addresses usually drops —
// EXCEPT when it still carries ports: the port shell survives the
// quarantine so addEndpointIP can restore the recovered IP onto the
// ORIGINAL ports instead of inventing a default subset (the object's
// ports may be anything — the apiserver's reconciler writes
// https/443 on some planes, 6443 on others — and kube-proxy reads
// the endpoint port back). A ports-only subset (no addresses) is a
// legal Endpoints shape: it represents "no endpoints on these ports",
// exactly the quarantined state the guard just created. A subset with
// neither addresses nor ports is pure garbage shell and drops.
func removeEndpointIP(ep *unstructured.Unstructured, ip string) {
	subs, found := k8smeta.NestedSlice(ep.Object, "subsets")
	if !found {
		return
	}
	out := make([]any, 0, len(subs))
	for _, s := range subs {
		m, ok := s.(map[string]any)
		if !ok {
			out = append(out, s)
			continue
		}
		empty := true
		for _, f := range []string{"addresses", "notReadyAddresses"} {
			if kept := dropAddrField(m, f, ip); len(kept) > 0 {
				empty = false
			}
		}
		if !empty {
			out = append(out, m)
			continue
		}
		// Emptied of addresses: keep the subset as a ports-only shell
		// when ports survive, else drop it. The now-empty address
		// lists are deleted outright so the object serializes clean.
		if ports := nestedMaps(m, "ports"); len(ports) > 0 {
			delete(m, "addresses")
			delete(m, "notReadyAddresses")
			out = append(out, m)
		}
	}
	_ = unstructured.SetNestedSlice(ep.Object, out, "subsets")
}

// dropAddrField filters ip out of m[field] in place and returns the
// kept entries — an absent field is already empty.
func dropAddrField(m map[string]any, field, ip string) []any {
	addrs, found := k8smeta.NestedSlice(m, field)
	if !found {
		return nil
	}
	kept := addrs[:0]
	for _, a := range addrs {
		if am, ok := a.(map[string]any); !ok || am["ip"] != ip {
			kept = append(kept, a)
		}
	}
	clear(addrs[len(kept):])
	_ = unstructured.SetNestedSlice(m, kept, field)
	return kept
}

// addEndpointIP appends ip to the subset serving :6443 / "https" (falling
// back to the first subset, then to a fresh subset).
func addEndpointIP(ep *unstructured.Unstructured, ip string) {
	addEndpointIPForPort(ep, ip, "")
}

func subsetHasTCPPort(m map[string]any, wantPort int64) bool {
	for _, p := range nestedMaps(m, "ports") {
		portVal, ok := endpointPortInt64(p["port"])
		if !ok || portVal != wantPort {
			continue
		}
		if proto, _ := p["protocol"].(string); proto != "" && !strings.EqualFold(proto, "TCP") {
			continue
		}
		return true
	}
	return false
}

func subsetHasHTTPSName(m map[string]any) bool {
	for _, p := range nestedMaps(m, "ports") {
		if p["name"] == "https" {
			return true
		}
	}
	return false
}

func subsetsHaveAnyPorts(subs []any) bool {
	for _, s := range subs {
		if m, ok := s.(map[string]any); ok && len(nestedMaps(m, "ports")) > 0 {
			return true
		}
	}
	return false
}

func newEndpointSubset(ip string, port int64) map[string]any {
	p := map[string]any{"port": port, "protocol": "TCP"}
	if port == 443 || port == 6443 {
		p["name"] = "https"
	}
	return map[string]any{
		"addresses": []any{map[string]any{"ip": ip}},
		"ports":     []any{p},
	}
}

// addEndpointIPForPort restores ip onto the subset serving targetPort (when set
// and valid) so a recovered backend returns to the same port its probe used,
// falling back to :6443 / "https" or subset[0] when no target port is given.
func addEndpointIPForPort(ep *unstructured.Unstructured, ip, targetPort string) {
	subs, _ := k8smeta.NestedSlice(ep.Object, "subsets")
	for _, sub := range subs {
		if m, ok := sub.(map[string]any); ok {
			for _, a := range nestedMaps(m, "addresses") {
				if a["ip"] == ip {
					return // already back — reconciler beat us to it
				}
			}
		}
	}
	wantPort, hasWantPort := validPortNumber(targetPort)
	idx := -1
	if hasWantPort {
		for i, s := range subs {
			m, ok := s.(map[string]any)
			if !ok || !subsetHasTCPPort(m, wantPort) {
				continue
			}
			if idx < 0 || subsetHasHTTPSName(m) {
				idx = i
			}
		}
		if idx < 0 {
			if len(subs) == 0 {
				subs = []any{newEndpointSubset(ip, wantPort)}
				_ = unstructured.SetNestedSlice(ep.Object, subs, "subsets")
				return
			}
			if subsetsHaveAnyPorts(subs) {
				subs = append(subs, newEndpointSubset(ip, wantPort))
				_ = unstructured.SetNestedSlice(ep.Object, subs, "subsets")
				return
			}
			idx = 0
		}
	} else {
		for i, s := range subs {
			m, _ := s.(map[string]any)
			for _, p := range nestedMaps(m, "ports") {
				if num64(p["port"]) == 6443 || p["name"] == "https" {
					idx = i
					break
				}
			}
			if idx >= 0 {
				break
			}
		}
		if idx < 0 && len(subs) > 0 {
			idx = 0
		}
	}
	if idx < 0 {
		subs = []any{newEndpointSubset(ip, 6443)}
	} else if m, ok := subs[idx].(map[string]any); ok {
		addrs, _ := k8smeta.NestedSlice(m, "addresses")
		addrs = append(addrs, map[string]any{"ip": ip})
		_ = unstructured.SetNestedSlice(m, addrs, "addresses")
		subs[idx] = m
	} else {
		// Garbage-shaped subset entry: append a fresh well-formed
		// subset rather than dropping the unknown blob.
		seedPort := int64(6443)
		if hasWantPort {
			seedPort = wantPort
		}
		subs = append(subs, newEndpointSubset(ip, seedPort))
	}
	_ = unstructured.SetNestedSlice(ep.Object, subs, "subsets")
}

// sliceIPs returns the sorted deduped backend IPs across all
// EndpointSlice endpoints — Ready=false/absent entries count too (same
// convention as Endpoints notReadyAddresses: still a controller IP,
// still a wedge suspect).
func sliceIPs(eps *discoveryv1.EndpointSlice) []string {
	set := map[string]bool{}
	for _, e := range eps.Endpoints {
		for _, a := range e.Addresses {
			set[a] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// routableSliceIPs unions the addresses of READY endpoints across the
// resolved slices — the slice-side routable set (a nil
// conditions.ready counts as ready: the field defaults to true
// server-side). Ready=false endpoints stay in activeIPs for probing
// and quarantine but never vouch as a healthy peer.
func routableSliceIPs(list []*discoveryv1.EndpointSlice) map[string]bool {
	set := map[string]bool{}
	for _, s := range list {
		for _, e := range s.Endpoints {
			if e.Conditions.Ready == nil || *e.Conditions.Ready {
				for _, a := range e.Addresses {
					set[a] = true
				}
			}
		}
	}
	return set
}

// removeSliceIP drops ip from every endpoint's addresses in the slice;
// an endpoint left with zero addresses is dropped. Returns whether the
// slice actually changed.
func removeSliceIP(eps *discoveryv1.EndpointSlice, ip string) bool {
	changed := false
	endpoints := eps.Endpoints[:0]
	for _, e := range eps.Endpoints {
		out := e.Addresses[:0]
		for _, a := range e.Addresses {
			if a == ip {
				changed = true
			} else {
				out = append(out, a)
			}
		}
		clear(e.Addresses[len(out):])
		e.Addresses = out
		if len(e.Addresses) > 0 {
			endpoints = append(endpoints, e)
		}
	}
	clear(eps.Endpoints[len(endpoints):])
	eps.Endpoints = endpoints
	return changed
}

// addSliceIP appends a ready endpoint carrying ip unless the slice
// already lists it (the apiserver's own endpoints reconciler may have
// re-added it first — never duplicate). The slice's own Ports are
// untouched: EndpointSlice ports are slice-level, so both the removal
// and this restore preserve them by construction (unlike Endpoints,
// where the subset port shell must be kept alive — see
// removeEndpointIP).
func addSliceIP(eps *discoveryv1.EndpointSlice, ip string) bool {
	for _, e := range eps.Endpoints {
		if slices.Contains(e.Addresses, ip) {
			return false
		}
	}
	ready := true
	eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
		Addresses:  []string{ip},
		Conditions: discoveryv1.EndpointConditions{Ready: &ready},
	})
	return true
}

// convergeSlices returns deep copies of the slices with the full
// quarantine set applied — every quarantined IP dropped, every
// recovered IP re-added to its address-family slice — plus the
// per-slice dirty flags. The Endpoints-SSOT path runs it once per
// cycle and uses the result twice: the dirty flags ARE the drift
// verdict (a slice update that failed last cycle leaves contents the
// Endpoints-derived toAdd/toRemove diff can no longer see), and the
// copies are what gets Updated. Diffing the actual slice contents —
// not the decision delta — is what lets a drifted slice be detected
// and repaired every cycle until it matches.
func convergeSlices(epsList []*discoveryv1.EndpointSlice,
	quarantined map[string]bool, readd []string, portByIP map[string]string) ([]*discoveryv1.EndpointSlice, []bool) {

	copies := deepCopySlices(epsList)
	dirty := make([]bool, len(copies))
	for i := range copies {
		for ip := range quarantined {
			if removeSliceIP(copies[i], ip) {
				dirty[i] = true
			}
		}
	}
	for _, ip := range readd {
		if i := sliceIdxForIPPort(copies, ip, portByIP[ip]); i >= 0 && addSliceIP(copies[i], ip) {
			dirty[i] = true
		}
	}
	return copies, dirty
}
