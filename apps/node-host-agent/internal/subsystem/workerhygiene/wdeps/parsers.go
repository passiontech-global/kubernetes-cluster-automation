// parsers.go — the response parsers the Cilium group's derived
// reads (seams.go: WGAllowedIPs / EncryptPeers / ServiceBackends)
// need — the `wg allowed-ips` peer count, the /v1/healthz cluster
// nodes and the /v1/service backend map. They live here (not in
// cilium/) because wdeps cannot import a domain package that
// itself imports wdeps.
package wdeps

import (
	json "encoding/json/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DentryStateUnused reads <procRoot>/sys/fs/dentry-state field 2
// (nr_unused — dentries the kernel has already unlinked but not yet
// reclaimed). The file carries six counters
// (nr_dentry nr_unused age_limit want_pages nr_negative
// nr_unused_negative); a short/unparseable read reports -1 so the
// caller can tell "no data" from "zero unused".
func DentryStateUnused(procRoot string) int64 {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "fs", "dentry-state"))
	if err != nil {
		return -1
	}
	f := strings.Fields(string(data))
	if len(f) < 2 {
		return -1
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// ParseWGAllowedIPs counts peers carrying a real allowed-ips set —
// `wg show <iface> allowed-ips` prints "<pubkey>\t<ip,ip,...>" per
// line, "(none)" for a peer whose routes were wiped.
func ParseWGAllowedIPs(out string) int {
	n := 0
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[1] == "(none)" {
			continue
		}
		n++
	}
	return n
}

// ParseWGDump parses `wg show <iface> dump` TSV output: line 1 is
// the interface row (4 columns), every following row is one peer
// with 8 tab-separated columns — pub, preshared-key, endpoint,
// allowed-ips, latest-handshake (unix seconds, 0 = never), rx bytes,
// tx bytes, persistent-keepalive. Garbled rows are skipped — a
// malformed line is never peer evidence (ParseCtrLeases parity).
func ParseWGDump(out string) []WGDumpPeer {
	peers := []WGDumpPeer{}
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 8 || f[0] == "" {
			continue
		}
		handshake, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)
		peers = append(peers, WGDumpPeer{
			Pub:        f[0],
			AllowedIPs: f[3],
			Handshake:  handshake,
			RX:         rx,
			TX:         tx,
		})
	}
	return peers
}

// ParseCiliumHealthNodes counts remote cluster members in the
// agent's /v1/healthz payload ({"cluster":{"self":...,"nodes":[...]}} —
// the same source `cilium status` reports "Cluster health: N/M").
// Cilium's ClusterStatus.Nodes includes the local node (`cluster.self`),
// so any node entry whose name matches `cluster.self` is excluded to
// count only REMOTE peers this node should hold WireGuard tunnels to;
// virtual/liqo nodes run no agent and never appear. ok=false when the
// section is absent, empty, or contains only self — the caller then
// falls back to the node-list heuristic.
func ParseCiliumHealthNodes(body []byte) (int, bool) {
	var resp struct {
		Cluster *struct {
			Self  string `json:"self"`
			Nodes []struct {
				Name string `json:"name"`
			} `json:"nodes"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(body, &resp); err != nil ||
		resp.Cluster == nil || len(resp.Cluster.Nodes) == 0 {
		return 0, false
	}
	self := strings.TrimSpace(resp.Cluster.Self)
	n := 0
	for _, node := range resp.Cluster.Nodes {
		if self != "" && strings.TrimSpace(node.Name) == self {
			continue
		}
		n++
	}
	if n == 0 {
		return 0, false
	}
	return n, true
}

type ciliumServiceWire struct {
	Spec struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Flags     struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"flags"`
		BackendAddresses []struct {
			IP string `json:"ip"`
		} `json:"backend-addresses"`
	} `json:"spec"`
}

func decodeCiliumServices(body []byte) ([]ciliumServiceWire, error) {
	var list []ciliumServiceWire
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func ciliumServiceKey(svc ciliumServiceWire) (string, bool) {
	ns, name := svc.Spec.Namespace, svc.Spec.Name
	if name == "" {
		ns, name = svc.Spec.Flags.Namespace, svc.Spec.Flags.Name
	}
	if name == "" {
		return "", false
	}
	return ns + "/" + name, true
}

// ParseCiliumServiceBackends reduces the agent's GET /v1/service
// payload (the `cilium-dbg service list -o json` source) to
// "<namespace>/<name>" → backend count. k8s-derived services carry
// their identity in spec.name/spec.namespace (older builds nest it
// under spec.flags); entries without a name (l7lb/synthetic) are
// skipped. Backend counts SUM across a service's per-transport
// entries (kube-dns lists a UDP and a TCP frontend — the desync
// verdict only cares whether ANY backend is programmed).
func ParseCiliumServiceBackends(body []byte) (map[string]int, error) {
	list, err := decodeCiliumServices(body)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, svc := range list {
		key, ok := ciliumServiceKey(svc)
		if !ok {
			continue
		}
		out[key] += len(svc.Spec.BackendAddresses)
	}
	return out, nil
}

// ParseCiliumServiceBackendIPs extracts unique normalized backend IP
// addresses per "<namespace>/<name>" from Cilium GET /v1/service.
func ParseCiliumServiceBackendIPs(body []byte) (map[string][]string, error) {
	list, err := decodeCiliumServices(body)
	if err != nil {
		return nil, err
	}
	seenBySvc := map[string]map[string]bool{}
	out := map[string][]string{}
	for _, svc := range list {
		key, ok := ciliumServiceKey(svc)
		if !ok {
			continue
		}
		seen := seenBySvc[key]
		if seen == nil {
			seen = map[string]bool{}
			seenBySvc[key] = seen
			if _, exists := out[key]; !exists {
				out[key] = nil
			}
		}
		for _, b := range svc.Spec.BackendAddresses {
			raw := strings.TrimSpace(b.IP)
			if raw == "" {
				continue
			}
			if parsed := net.ParseIP(raw); parsed != nil {
				raw = parsed.String()
			}
			if !seen[raw] {
				seen[raw] = true
				out[key] = append(out[key], raw)
			}
		}
	}
	return out, nil
}
