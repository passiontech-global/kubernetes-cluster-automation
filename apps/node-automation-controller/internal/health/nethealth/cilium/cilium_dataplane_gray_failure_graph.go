// cilium_dataplane_gray_failure_graph.go — peer reachability graph builder
// and node-reference/taint/lock helpers for Cilium dataplane gray failure.
package cilium

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type ciliumReachabilityGraph struct {
	readyWorkers                 []*corev1.Node
	inDegree                     map[string]float64
	outDegree                    map[string]float64
	unattribOutDegree            map[string]float64
	unattribCount                map[string]float64
	scalarPartitionSignal        bool
	scalarMultiEndpointPartition bool
}

func buildCiliumReachabilityGraph(
	samples []promq.Sample,
	nodes []corev1.Node,
	pods []corev1.Pod,
) ciliumReachabilityGraph {
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	ipToNode := make(map[string]string, len(nodes)*2)
	readyWorkerSet := make(map[string]bool, len(nodes))
	readyWorkers := make([]*corev1.Node, 0, len(nodes))

	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		for _, addr := range n.Status.Addresses {
			if addr.Address == "" {
				continue
			}
			switch addr.Type {
			case corev1.NodeInternalIP, corev1.NodeExternalIP, corev1.NodeHostName:
				ipToNode[addr.Address] = n.Name
			}
		}
		if n.DeletionTimestamp == nil && kube.IsWorkerNode(n) && kube.NodeReady(n) {
			readyWorkerSet[n.Name] = true
			readyWorkers = append(readyWorkers, n)
		}
	}
	slices.SortFunc(readyWorkers, func(a, b *corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	out := ciliumReachabilityGraph{
		readyWorkers:      readyWorkers,
		inDegree:          make(map[string]float64, len(readyWorkers)),
		outDegree:         make(map[string]float64, len(readyWorkers)),
		unattribOutDegree: make(map[string]float64, len(readyWorkers)),
		unattribCount:     make(map[string]float64, len(readyWorkers)),
	}
	if len(readyWorkers) < 2 {
		return out
	}

	agentPodToNode := make(map[string]string, len(pods))
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" || !isCiliumAgentPod(p) {
			continue
		}
		agentPodToNode[p.Name] = p.Spec.NodeName
		agentPodToNode[p.Namespace+"/"+p.Name] = p.Spec.NodeName
	}

	inPeers := make(map[string]map[string]bool, len(readyWorkers))
	outPeers := make(map[string]map[string]bool, len(readyWorkers))
	unattribMax := make(map[string]float64, len(readyWorkers))

	hasDirectedEdges := false
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		src := extractGrayFailureSourceNode(s, nodeByName, ipToNode, agentPodToNode)
		if !readyWorkerSet[src] {
			continue
		}
		dst := extractGrayFailureTargetNode(s, nodeByName, ipToNode)
		if dst == "" {
			if s.Value > unattribMax[src] {
				unattribMax[src] = s.Value
			}
			continue
		}
		if !readyWorkerSet[dst] || src == dst {
			continue
		}
		hasDirectedEdges = true
		if inPeers[dst] == nil {
			inPeers[dst] = make(map[string]bool)
		}
		inPeers[dst][src] = true
		if outPeers[src] == nil {
			outPeers[src] = make(map[string]bool)
		}
		outPeers[src][dst] = true
	}

	peerCount := float64(len(readyWorkers) - 1)
	var scalarHighOut []string
	scalarMultiEndpoint := 0
	for _, n := range readyWorkers {
		out.inDegree[n.Name] = float64(len(inPeers[n.Name])) / peerCount
		out.outDegree[n.Name] = float64(len(outPeers[n.Name])) / peerCount
		if u := unattribMax[n.Name]; u > 0 {
			out.unattribCount[n.Name] = u
			deg := u / peerCount
			if deg > 1.0 {
				deg = 1.0
			}
			out.unattribOutDegree[n.Name] = deg
			if deg >= ciliumGrayFailureInDegreeThreshold {
				scalarHighOut = append(scalarHighOut, n.Name)
			}
			if u >= 2 {
				scalarMultiEndpoint++
			}
		}
	}

	// Stock cilium-agent exports cilium_unreachable_health_endpoints as a
	// per-agent scalar gauge with no target_node/peer label. When no directed
	// edges are present, triangulate a single isolated Ready worker if it alone
	// has unattribOut >= 0.60 and >= 60% of the remaining peers corroborate
	// with >= 1 unreachable endpoint (and <= 20% of peers report >= 2).
	if !hasDirectedEdges && len(readyWorkers) >= ciliumGrayFailureMinReadyWorkers {
		multiExceeds := scalarMultiEndpoint*100 > len(readyWorkers)*ciliumGrayFailureMaxAffectedPct
		if multiExceeds {
			out.scalarMultiEndpointPartition = true
		}
		if len(scalarHighOut) > 1 || multiExceeds {
			out.scalarPartitionSignal = true
		} else if len(scalarHighOut) == 1 {
			victim := scalarHighOut[0]
			corroborating := 0
			for _, n := range readyWorkers {
				if n.Name == victim {
					continue
				}
				if unattribMax[n.Name] >= 1 && out.unattribOutDegree[n.Name] < ciliumGrayFailureInDegreeThreshold {
					corroborating++
				}
			}
			if float64(corroborating)/peerCount >= ciliumGrayFailureInDegreeThreshold {
				out.inDegree[victim] = float64(corroborating) / peerCount
				out.outDegree[victim] = out.unattribOutDegree[victim]
				out.scalarPartitionSignal = true
			}
		}
	}
	return out
}

func extractGrayFailureSourceNode(
	s promq.Sample,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
	agentPodToNode map[string]string,
) string {
	for _, raw := range []string{
		s.Label("source_node", "src_node", "reporter", "reporter_node"),
		s.Node(),
	} {
		if n := resolveGrayFailureNodeRef(raw, nodeByName, ipToNode); n != "" {
			return n
		}
	}
	if pod := strings.TrimSpace(s.Pod()); pod != "" {
		if ns := strings.TrimSpace(s.Namespace()); ns != "" {
			if n := agentPodToNode[ns+"/"+pod]; n != "" && nodeByName[n] != nil {
				return n
			}
		}
		if n := agentPodToNode[pod]; n != "" && nodeByName[n] != nil {
			return n
		}
	}
	if inst := s.Label("instance"); inst != "" {
		return resolveGrayFailureNodeRef(inst, nodeByName, ipToNode)
	}
	return ""
}

func extractGrayFailureTargetNode(
	s promq.Sample,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
) string {
	raw := s.Label(
		"target_node",
		"destination_node",
		"dst_node",
		"peer_node",
		"remote_node",
		"peer",
		"target",
		"destination",
		"remote",
		"endpoint",
	)
	return resolveGrayFailureNodeRef(raw, nodeByName, ipToNode)
}

func resolveGrayFailureNodeRef(
	raw string,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if nodeByName[raw] != nil {
		return raw
	}
	if n := ipToNode[raw]; n != "" {
		return n
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		raw = host
	}
	if nodeByName[raw] != nil {
		return raw
	}
	return ipToNode[raw]
}

func ciliumNodeLocalRemediationActive(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if until, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoLocalRemediationUntil); ok && until.After(now) {
		return true
	}
	if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.CondLocalRemediation)); c != nil &&
		c.Status == corev1.ConditionTrue &&
		kube.CondHeartbeatLive(c, ciliumGrayFailureLocalRemediationLease, now) {
		return true
	}
	return false
}

func ciliumNodeTaintKeys(n *corev1.Node) []string {
	if len(n.Spec.Taints) == 0 {
		return nil
	}
	keys := make([]string, 0, len(n.Spec.Taints))
	for _, t := range n.Spec.Taints {
		keys = append(keys, t.Key)
	}
	return keys
}

func ciliumKuredLockBlocksNode(raw, nodeName string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "{") {
		var lock struct {
			NodeID string `json:"nodeID,case:ignore"`
		}
		if err := json.Unmarshal([]byte(raw), &lock); err != nil || lock.NodeID == "" {
			return true
		}
		return lock.NodeID == nodeName
	}
	if strings.ContainsAny(raw, " \t\n\r\"'{}[](),:;") {
		return true
	}
	return raw == nodeName
}
