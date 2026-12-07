// endpoint_ssot.go — SSOT resolution of apiserver-endpoint-guard:
// which object carries the backend set + quarantine annotation this
// cluster (corev1 Endpoints vs discovery.k8s.io/v1 EndpointSlice).
// Slice discovery goes by the kubernetes.io/service-name=kubernetes
// label — the fixed "kubernetes" name exists only where the
// apiserver's own endpoint reconciler writes the slice; hosted
// control planes carry generated-name (kubernetes-xxxxx) mirror
// slices that are never the SSOT. The >=v1.33 version gate that
// promotes the slice to SSOT lives here too.
package apiserverendpointguard

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Endpoint / EndpointSlice resolution — see the header note.
// ---------------------------------------------------------------------------

// kubernetesSlices returns every EndpointSlice serving the kubernetes
// Service, sorted by name so epsList[0] is a stable "primary" for the
// quarantine annotation. The slice's name is fixed ("kubernetes") only
// where the apiserver's own endpoint reconciler writes it; hosted
// control planes carry generated-name mirror slices, so discovery goes
// by the service-name label. Slices mid-deletion are ignored.
func (g *apiServerEndpointGuard) kubernetesSlices(ctx context.Context) ([]*discoveryv1.EndpointSlice, error) {
	items, err := kube.ListAll(ctx,
		metav1.ListOptions{
			Limit:         kube.DefaultListPageSize,
			LabelSelector: endpointSliceServiceSelector},
		kube.EndpointSlices(g.cs, endpointGuardNS))
	if err != nil {
		return nil, err
	}
	out := make([]*discoveryv1.EndpointSlice, 0, len(items))
	for i := range items {
		if items[i].DeletionTimestamp == nil {
			out = append(out, &items[i])
		}
	}
	slices.SortFunc(out, func(a, b *discoveryv1.EndpointSlice) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// ssotPeerIPs discovers the IPs that are legitimately
// default/kubernetes backends from sources the guard NEVER mutates:
// the InternalIPs of control-plane nodes UNIONED with the
// high-water set of every backend IP that ever validly appeared in
// the kubernetes Endpoints/EndpointSlices (peerHighWater, recorded
// each sweep). On every self-hosted distro (kubeadm, k3s,
// k0s/k0smotron) the apiserver endpoints are control-plane node
// addresses, and hosted planes seed the same shape — a decommissioned
// backend's node disappears, so its IP leaves the node set and the
// re-add verdict can tell "we pulled it" apart from "it is gone".
// The high-water half covers the planes with NO control-plane Node
// objects at all (hosted control planes, workerless k0s
// controllers): there the node list yields nothing, but an IP the
// SSOT itself once carried is still proof the backend was real.
// Restricting the node half to CP nodes also keeps a deleted
// backend's IP from re-entering via reuse on a worker.
// P0-3: on hosted control planes no endpoint reconciler re-lists a
// quarantined IP, so the activeIPs membership check alone
// deadlocked recovered backends out of the set forever — this
// independent peer set is what lets them come back. Returns nil
// when BOTH sources are empty (node list failed or yielded no CP
// InternalIPs AND no backend IP was ever seen): callers treat that
// as "no peer evidence" and keep the reconciler-listing rule (fail
// closed — an unverifiable peer set never re-adds).
func (g *apiServerEndpointGuard) ssotPeerIPs(ctx context.Context,
	activeIPs []string) map[string]bool {
	set := map[string]bool{}
	// High-water first: it needs no API read at all.
	for ip := range g.peerHighWater {
		set[ip] = true
	}
	nodes, err := kube.ListNodesCached(ctx, g.nodeReader, g.cs)
	if err != nil {
		// Fail closed: an unverifiable node census prunes nothing —
		// stale peer evidence is safer than losing live peer IPs.
		logf.FromContext(ctx).Error(err,
			"peer discovery failed — re-adds keep the reconciler-listing rule")
	} else {
		if g.peerNodeIPs == nil {
			g.peerNodeIPs = map[string]bool{}
		}
		current := map[string]bool{}
		for i := range nodes {
			if !kube.IsControlPlane(&nodes[i]) {
				continue
			}
			for _, a := range nodes[i].Status.Addresses {
				if a.Type == corev1.NodeInternalIP && a.Address != "" {
					current[a.Address] = true
					set[a.Address] = true
					g.peerNodeIPs[a.Address] = true
				}
			}
		}
		// Prune node-sourced high-water entries whose node is gone:
		// an IP still carried by the live endpoint set keeps its
		// peerHighWater seat on endpoint evidence alone, but an IP
		// backed ONLY by a deleted CP node is stale evidence — drop
		// it so a later worker reusing the address cannot be
		// mistaken for a legit backend peer.
		active := map[string]bool{}
		for _, ip := range activeIPs {
			active[ip] = true
		}
		for ip := range g.peerNodeIPs {
			if current[ip] || active[ip] {
				continue
			}
			delete(g.peerNodeIPs, ip)
			delete(g.peerHighWater, ip)
			delete(set, ip)
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// mirrorManagedSlice reports whether the slice is generated by the
// endpointslicemirroring controller — a read-through projection of the
// Endpoints object (label managed-by, plus a controller ownerReference
// onto endpoints/kubernetes as belt&braces). A mirror is never the
// SSOT: its edits are rebuilt from the Endpoints object on the next
// mirror reconcile.
func mirrorManagedSlice(eps *discoveryv1.EndpointSlice) bool {
	if eps.Labels[discoveryv1.LabelManagedBy] == endpointSliceMirrorValue {
		return true
	}
	for _, r := range eps.OwnerReferences {
		if r.Kind == "Endpoints" && r.Controller != nil && *r.Controller {
			return true
		}
	}
	return false
}

func deepCopySlices(list []*discoveryv1.EndpointSlice) []*discoveryv1.EndpointSlice {
	out := make([]*discoveryv1.EndpointSlice, len(list))
	for i, s := range list {
		out[i] = s.DeepCopy()
	}
	return out
}

// slicesIPs unions the backend IPs across every resolved slice —
// dual-stack clusters carry one slice per address family.
func slicesIPs(list []*discoveryv1.EndpointSlice) []string {
	set := map[string]bool{}
	for _, s := range list {
		for _, ip := range sliceIPs(s) {
			set[ip] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// sliceIdxForIP picks the slice whose AddressType matches ip's family
// (re-adds must land in the same-family slice on dual-stack clusters).
// Returns -1 when list is empty or no slice matches ip's address family
// so an IPv6 address is never appended to an IPv4 slice (or vice versa).
func sliceIdxForIP(list []*discoveryv1.EndpointSlice, ip string) int {
	return sliceIdxForIPPort(list, ip, "")
}

// sliceIdxForIPPort picks the slice matching ip's address family, preferring a
// slice serving targetPort when specified.
func sliceIdxForIPPort(list []*discoveryv1.EndpointSlice, ip, targetPort string) int {
	if len(list) == 0 {
		return -1
	}
	want := discoveryv1.AddressTypeIPv4
	if strings.Contains(ip, ":") {
		want = discoveryv1.AddressTypeIPv6
	}
	wantPort, hasPort := validPortNumber(targetPort)
	firstFamily := -1
	for i, s := range list {
		if s.AddressType != want {
			continue
		}
		if firstFamily < 0 {
			firstFamily = i
		}
		if hasPort && sliceHasTCPPort(s, wantPort) {
			return i
		}
	}
	return firstFamily
}

func sliceHasTCPPort(s *discoveryv1.EndpointSlice, wantPort int64) bool {
	for _, p := range s.Ports {
		if p.Port == nil || int64(*p.Port) != wantPort {
			continue
		}
		if p.Protocol != nil && !strings.EqualFold(string(*p.Protocol), "TCP") {
			continue
		}
		return true
	}
	return false
}

func validPortNumber(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	p, err := strconv.ParseInt(s, 10, 64)
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

type namedEndpointPort struct {
	name     string
	port     int64
	protocol string
}

func selectEndpointPort(ports []namedEndpointPort) string {
	firstTCP := ""
	for _, p := range ports {
		if p.port <= 0 || p.port > 65535 {
			continue
		}
		if p.protocol != "" && !strings.EqualFold(p.protocol, "TCP") {
			continue
		}
		portStr := strconv.FormatInt(p.port, 10)
		if p.name == "https" {
			return portStr
		}
		if firstTCP == "" {
			firstTCP = portStr
		}
	}
	return firstTCP
}

// sliceBackendPorts extracts the target port per backend IP and a fallback
// port from resolved EndpointSlices, preferring ports named "https".
func sliceBackendPorts(list []*discoveryv1.EndpointSlice) (map[string]string, string) {
	perIP := map[string]string{}
	fallback := ""
	for _, s := range list {
		ports := make([]namedEndpointPort, 0, len(s.Ports))
		for _, p := range s.Ports {
			if p.Port == nil {
				continue
			}
			var name, proto string
			if p.Name != nil {
				name = *p.Name
			}
			if p.Protocol != nil {
				proto = string(*p.Protocol)
			}
			ports = append(ports, namedEndpointPort{
				name:     name,
				port:     int64(*p.Port),
				protocol: proto,
			})
		}
		port := selectEndpointPort(ports)
		if port == "" {
			continue
		}
		if fallback == "" {
			fallback = port
		}
		for _, ep := range s.Endpoints {
			for _, addr := range ep.Addresses {
				if addr != "" && perIP[addr] == "" {
					perIP[addr] = port
				}
			}
		}
	}
	return perIP, fallback
}

// endpointsBackendPorts extracts the target port per backend IP and a fallback
// port from a corev1 Endpoints unstructured object, preferring "https".
func endpointsBackendPorts(ep *unstructured.Unstructured) (map[string]string, string) {
	if ep == nil {
		return nil, ""
	}
	perIP := map[string]string{}
	fallback := ""
	for _, sub := range endpointSubsets(ep) {
		rawPorts := nestedMaps(sub, "ports")
		ports := make([]namedEndpointPort, 0, len(rawPorts))
		for _, pm := range rawPorts {
			portVal, ok := endpointPortInt64(pm["port"])
			if !ok {
				continue
			}
			name, _ := pm["name"].(string)
			proto, _ := pm["protocol"].(string)
			ports = append(ports, namedEndpointPort{
				name:     name,
				port:     portVal,
				protocol: proto,
			})
		}
		port := selectEndpointPort(ports)
		if port == "" {
			continue
		}
		if fallback == "" {
			fallback = port
		}
		for _, field := range []string{"addresses", "notReadyAddresses"} {
			for _, a := range nestedMaps(sub, field) {
				if ip, _ := a["ip"].(string); ip != "" && perIP[ip] == "" {
					perIP[ip] = port
				}
			}
		}
	}
	return perIP, fallback
}

func endpointPortInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

// ---------------------------------------------------------------------------
// Endpoint API version gate — see the header note.
// ---------------------------------------------------------------------------

const endpointModeRefreshTTL = 15 * time.Minute

// endpointMode reports whether this cluster's SSOT is the EndpointSlice
// (true, >=v1.33) or corev1 Endpoints (false). Detection is cached for
// endpointModeRefreshTTL (15m) so in-place minor upgrades take effect without
// a restart; a discovery error returns (false, err) and retries next cycle —
// the caller logs it and keeps the Endpoints path, which stays valid on every
// supported version.
func (g *apiServerEndpointGuard) endpointMode() (bool, error) {
	now := g.now.Now()
	if g.sliceMode != nil {
		if age := now.Sub(g.sliceModeAt); age >= 0 && age < endpointModeRefreshTTL {
			return *g.sliceMode, nil
		}
	}
	fn := g.serverMinorFn
	if fn == nil {
		fn = func() (int, error) { return serverMinor(g.cs) }
	}
	minor, err := fn()
	if err != nil {
		if g.sliceMode != nil {
			return *g.sliceMode, err
		}
		return false, err
	}
	use := minor >= endpointSliceSinceMinor
	changed := g.sliceMode == nil || *g.sliceMode != use
	g.sliceMode = &use
	g.sliceModeAt = now
	if changed {
		g.log.Info("endpoint SSOT detected — quarantine edits target this object",
			"serverMinor", minor, "endpointSliceSSOT", use)
	}
	return use, nil
}

// gitMinorRe extracts "vMAJOR.MINOR" from GitVersion as a last resort
// when Version.Minor is empty or unparseable.
var gitMinorRe = regexp.MustCompile(`^v?\d+\.(\d+)`)

// serverMinor resolves the apiserver's minor version. Minor carries a
// "+" suffix on some distros ("33+" on GKE/EKS) — leading digits win;
// an empty/unparseable Minor falls back to GitVersion.
func serverMinor(cs kubernetes.Interface) (int, error) {
	v, err := cs.Discovery().ServerVersion()
	if err != nil {
		return 0, err
	}
	digits := strings.TrimRightFunc(v.Minor,
		func(r rune) bool { return r < '0' || r > '9' })
	if n, err := strconv.Atoi(digits); err == nil {
		return n, nil
	}
	if m := gitMinorRe.FindStringSubmatch(v.GitVersion); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("unparseable server version %+v", v)
}
