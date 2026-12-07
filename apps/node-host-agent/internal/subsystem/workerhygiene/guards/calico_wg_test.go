// calico_wg_test.go — realistic-fixture tests for wireguard.cali zombie peer
// detection (3-sweep confirmation, non-Ready exclusion, zero-handshake timer,
// recovery), cross-node pod-CIDR route stall detection (wireguard.cali,
// vxlan.calico, BGP via peer, single-node & Cilium zero-false-positive guards),
// local_host RouteStallActive metric wiring, and tiered LatchNodeOverloaded policy.
package guards

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

func makePeerNode(name, internalIP, podCIDR, wgPubKey string, ready bool) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	ann := map[string]string{}
	if wgPubKey != "" {
		ann["projectcalico.org/WireguardPublicKey"] = wgPubKey
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: ann,
		},
		Spec: corev1.NodeSpec{
			PodCIDR:  podCIDR,
			PodCIDRs: []string{podCIDR},
		},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{{
				Type:    corev1.NodeInternalIP,
				Address: internalIP,
			}},
			Conditions: []corev1.NodeCondition{{
				Type:   corev1.NodeReady,
				Status: status,
			}},
		},
	}
}

func mustNet(cidr string) net.IPNet {
	_, ipn, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return *ipn
}

func TestCalicoWireGuardZombiePeer(t *testing.T) {
	ctx := context.Background()

	t.Run("3 consecutive zombie sweeps emit gauge, set latch, acquire lease and delete pod", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		mkCalicoIface(t, d, calicoWGInterface, "1")

		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		localFelix.CreationTimestamp = metav1.NewTime(f.Now.Add(-20 * time.Minute))
		readyPeerPod := makeCalicoPod("kube-system", "calico-node-peer1", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeerPod} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		nodeA := makePeerNode("node-a", "10.0.0.1", "10.244.1.0/24", "localKey==", true)
		nodeB := makePeerNode("node-b", "10.0.0.2", "10.244.2.0/24", "peerBKey==", true)
		nodeDown := makePeerNode("node-c", "10.0.0.3", "10.244.3.0/24", "peerCKey==", false)
		for _, n := range []*corev1.Node{nodeA, nodeB, nodeDown} {
			if _, err := f.CS.CoreV1().Nodes().Create(ctx, n, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		// Peer B has stale handshake (>10m) and advancing tx with 0 rxDelta;
		// Peer C also looks stalled at kernel level, but is NotReady in K8s -> must be ignored!
		var txB uint64 = 1000
		f.CalicoMainRoutes = []netlinkx.MainRoute{
			{Dst: mustNet("10.244.2.0/24"), Dev: calicoWGInterface},
		}
		updateWG := func(tx uint64, rx uint64, hs time.Time) {
			f.CalicoWGPeers = []netlinkx.WGPeer{
				{
					PublicKey:     "peerBKey==",
					Endpoint:      "10.0.0.2:51820",
					AllowedIPs:    []net.IPNet{mustNet("10.244.2.0/24")},
					LastHandshake: hs,
					RxBytes:       rx,
					TxBytes:       tx,
				},
				{
					PublicKey:     "peerCKey==",
					Endpoint:      "10.0.0.3:51820",
					AllowedIPs:    []net.IPNet{mustNet("10.244.3.0/24")},
					LastHandshake: hs,
					RxBytes:       100,
					TxBytes:       tx * 2,
				},
			}
		}

		c := &CalicoCheck{d: d}
		e := runEnv(*localFelix)
		staleHS := f.Now.Add(-15 * time.Minute)

		// Baseline sweep -> records initial sample, gauge 0, pod survives.
		updateWG(txB, 500, staleHS)
		c.Run(ctx, e)
		if got := testutil.ToFloat64(d.CalicoWGPeerStalled.WithLabelValues("node-a", "node-b")); got != 0 {
			t.Fatalf("baseline stalled gauge = %v, want 0", got)
		}

		// Delta sweeps 1 & 2 -> pending (<3), gauge still 0, no latch, pod survives.
		for i := range 2 {
			f.Now = f.Now.Add(30 * time.Second)
			txB += 250
			updateWG(txB, 500, staleHS)
			c.Run(ctx, e)
			if got := testutil.ToFloat64(d.CalicoWGPeerStalled.WithLabelValues("node-a", "node-b")); got != 0 {
				t.Fatalf("sweep %d stalled gauge = %v, want 0", i+1, got)
			}
			if d.State.Exists(latchdefs.LatchCalicoWireGuardStalled) {
				t.Fatalf("latch entered prematurely on sweep %d", i+1)
			}
		}

		// Delta sweep 3 -> confirmed zombie! Emits gauge=1, enters latch, acquires lease, deletes local calico-node!
		f.Now = f.Now.Add(30 * time.Second)
		txB += 250
		updateWG(txB, 500, staleHS)
		gotUID := deleteUIDPrecondition(f)
		c.Run(ctx, e)

		if got := testutil.ToFloat64(d.CalicoWGPeerStalled.WithLabelValues("node-a", "node-b")); got != 1 {
			t.Fatalf("sweep 3 stalled gauge = %v, want 1", got)
		}
		if !d.State.Exists(latchdefs.LatchCalicoWireGuardStalled) {
			t.Fatal("expected LatchCalicoWireGuardStalled to be set")
		}
		if gotUID == nil || *gotUID != types.UID("uid-local") {
			t.Fatalf("delete UID precondition = %v, want uid-local", gotUID)
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected local calico-node deleted, err=%v", err)
		}
		if lease, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Get(ctx, calicoRestartLeaseName, metav1.GetOptions{}); err != nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "node-a" {
			t.Fatalf("expected lease held by node-a, lease=%+v err=%v", lease, err)
		}

		// NotReady peer C must never produce a metric series.
		if c := testutil.CollectAndCount(d.CalicoWGPeerStalled); c != 1 {
			t.Fatalf("expected 1 WGPeerStalled label series (only Ready peer node-b), got %d", c)
		}

		// Recovery: fresh handshake + RX bytes advancing clears gauge & latch!
		f.Now = f.Now.Add(30 * time.Second)
		txB += 250
		updateWG(txB, 800, f.Now.Add(-5*time.Second))
		c.Run(ctx, e)
		if got := testutil.ToFloat64(d.CalicoWGPeerStalled.WithLabelValues("node-a", "node-b")); got != 0 {
			t.Fatalf("recovered stalled gauge = %v, want 0", got)
		}
		if d.State.Exists(latchdefs.LatchCalicoWireGuardStalled) {
			t.Fatal("expected LatchCalicoWireGuardStalled to exit after recovery")
		}
	})

	t.Run("zero-handshake peer requires zero-flow window >= 5m plus 3 sweeps", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		mkCalicoIface(t, d, calicoWGInterface, "1")

		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		readyPeerPod := makeCalicoPod("kube-system", "calico-node-peer1", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeerPod} {
			_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{})
		}
		_, _ = f.CS.CoreV1().Nodes().Create(ctx, makePeerNode("node-b", "10.0.0.2", "10.244.2.0/24", "peerBKey==", true), metav1.CreateOptions{})
		f.CalicoMainRoutes = []netlinkx.MainRoute{{Dst: mustNet("10.244.2.0/24"), Dev: calicoWGInterface}}

		c := &CalicoCheck{d: d}
		e := runEnv(*localFelix)

		// Baseline + 2 sweeps at 30s each with zero handshake -> < 5m, must NOT latch yet!
		tx := uint64(100)
		for range 3 {
			f.CalicoWGPeers = []netlinkx.WGPeer{{
				PublicKey: "peerBKey==", Endpoint: "10.0.0.2:51820",
				AllowedIPs: []net.IPNet{mustNet("10.244.2.0/24")},
				TxBytes:    tx, RxBytes: 0,
			}}
			c.Run(ctx, e)
			f.Now = f.Now.Add(30 * time.Second)
			tx += 100
		}
		if d.State.Exists(latchdefs.LatchCalicoWireGuardStalled) {
			t.Fatal("zero-handshake peer < 5m must not trigger zombie latch")
		}

		// Advance past 5m zero-flow threshold and run 3 consecutive delta sweeps -> triggers!
		f.Now = f.Now.Add(5 * time.Minute)
		for range 3 {
			f.CalicoWGPeers = []netlinkx.WGPeer{{
				PublicKey: "peerBKey==", Endpoint: "10.0.0.2:51820",
				AllowedIPs: []net.IPNet{mustNet("10.244.2.0/24")},
				TxBytes:    tx, RxBytes: 0,
			}}
			c.Run(ctx, e)
			f.Now = f.Now.Add(30 * time.Second)
			tx += 100
		}
		if !d.State.Exists(latchdefs.LatchCalicoWireGuardStalled) {
			t.Fatal("expected zero-handshake peer >= 5m and 3 sweeps to set zombie latch")
		}
	})
}

func TestCalicoCrossNodeRouteStall(t *testing.T) {
	ctx := context.Background()

	t.Run("healthy sub-block route on wireguard.cali, vxlan.calico, and single-node produce zero false positives", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, localFelix, metav1.CreateOptions{})
		c := &CalicoCheck{d: d}
		e := runEnv(*localFelix)

		// Single node (0 peers): 0 false positives even with empty MainRoutes!
		for range 4 {
			c.Run(ctx, e)
		}
		if d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("single-node cluster must never trigger LatchCalicoCrossNodeRouteMissing")
		}

		// 3 peer nodes: node-b (/26 sub-block via wireguard.cali), node-c (/24 via vxlan.calico), node-d (NotReady -> ignored).
		for _, n := range []*corev1.Node{
			makePeerNode("node-a", "10.0.0.1", "10.244.1.0/24", "", true),
			makePeerNode("node-b", "10.0.0.2", "10.244.2.0/24", "", true),
			makePeerNode("node-c", "10.0.0.3", "10.244.3.0/24", "", true),
			makePeerNode("node-d", "10.0.0.4", "10.244.4.0/24", "", false),
		} {
			_, _ = f.CS.CoreV1().Nodes().Create(ctx, n, metav1.CreateOptions{})
		}
		f.CalicoMainRoutes = []netlinkx.MainRoute{
			{Dst: mustNet("10.244.2.0/26"), Dev: calicoWGInterface},
			{Dst: mustNet("10.244.3.0/24"), Dev: "vxlan.calico"},
		}
		for range 4 {
			c.Run(ctx, e)
		}
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 0 {
			t.Fatalf("healthy cross_node_cidr gauge = %v, want 0", got)
		}
		if d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("healthy cross-node routes must not enter latch")
		}
	})

	t.Run("missing Ready peer pod CIDR route for 3 sweeps triggers gauge, latch, Lease heal, and clears on Cilium", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("kube-system", "calico-node-peer1", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{})
		}
		_, _ = f.CS.CoreV1().Nodes().Create(ctx, makePeerNode("node-b", "10.0.0.2", "10.244.2.0/24", "", true), metav1.CreateOptions{})

		// Default route 0.0.0.0/0 on eth0 must NOT satisfy peer pod CIDR!
		f.CalicoMainRoutes = []netlinkx.MainRoute{
			{Dst: mustNet("0.0.0.0/0"), Dev: "eth0", Via: net.ParseIP("10.0.0.254").To4()},
		}

		c := &CalicoCheck{d: d}
		e := runEnv(*localFelix)

		// Sweeps 1 & 2 -> pending (<3), gauge=0, no latch, pod alive.
		c.Run(ctx, e)
		c.Run(ctx, e)
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 0 {
			t.Fatalf("sweep 2 cross_node_cidr gauge = %v, want 0", got)
		}
		if d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("latch must not fire before 3 sweeps")
		}

		// Sweep 3 -> confirmed! Gauge=1, latch set, local calico-node deleted with UID!
		gotUID := deleteUIDPrecondition(f)
		c.Run(ctx, e)
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 1 {
			t.Fatalf("sweep 3 cross_node_cidr gauge = %v, want 1", got)
		}
		if !d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("expected LatchCalicoCrossNodeRouteMissing set at sweep 3")
		}
		if gotUID == nil || *gotUID != types.UID("uid-local") {
			t.Fatalf("delete UID = %v, want uid-local", gotUID)
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected local calico-node deleted, err=%v", err)
		}

		// Cilium coexistence check: once cilium_host exists, resets gauge=0 and exits latch!
		mkCalicoIface(t, d, "cilium_host", "1")
		c.Run(ctx, e)
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 0 {
			t.Fatalf("Cilium reset cross_node_cidr gauge = %v, want 0", got)
		}
		if d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("expected Cilium host to clear LatchCalicoCrossNodeRouteMissing")
		}
	})

	t.Run("WireGuard policy table 1 route satisfies WG peer while vxlan.calico main fallback alone does NOT", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		mkCalicoIface(t, d, calicoWGInterface, "1")
		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("kube-system", "calico-node-peer1", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{})
		}
		// Simulate Calico IPAM cluster where Node.Spec.PodCIDR is empty and routes live in WG AllowedIPs.
		nodeB := makePeerNode("node-b", "10.0.0.2", "", "peerBKey==", true)
		nodeB.Spec.PodCIDR = ""
		nodeB.Spec.PodCIDRs = nil
		_, _ = f.CS.CoreV1().Nodes().Create(ctx, nodeB, metav1.CreateOptions{})

		f.CalicoWGPeers = []netlinkx.WGPeer{{
			PublicKey:     "peerBKey==",
			Endpoint:      "10.0.0.2:51820",
			AllowedIPs:    []net.IPNet{mustNet("10.244.2.0/26")},
			LastHandshake: f.Now.Add(-10 * time.Second),
			RxBytes:       1000,
			TxBytes:       1000,
		}}

		// Healthy case: wireguard.cali route lives in Calico policy table 1 (NOT main 254).
		f.CalicoMainRoutes = []netlinkx.MainRoute{
			{Dst: mustNet("10.244.2.0/26"), Dev: calicoWGInterface, Table: 1},
		}
		c := &CalicoCheck{d: d}
		e := runEnv(*localFelix)
		for range 4 {
			c.Run(ctx, e)
		}
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 0 {
			t.Fatalf("table-1 wireguard.cali route should be healthy (0), got %v", got)
		}
		if d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("table-1 wireguard.cali route must not enter latch")
		}

		// Fault case: table-1 wireguard.cali route vanishes while only main-table vxlan.calico remains!
		f.CalicoMainRoutes = []netlinkx.MainRoute{
			{Dst: mustNet("10.244.2.0/26"), Dev: "vxlan.calico", Table: unix.RT_TABLE_MAIN},
		}
		for range 3 {
			c.Run(ctx, e)
		}
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindCrossNodeCIDR)); got != 1 {
			t.Fatalf("missing table-1 wireguard.cali route masked by vxlan.calico must fire (1), got %v", got)
		}
		if !d.State.Exists(latchdefs.LatchCalicoCrossNodeRouteMissing) {
			t.Fatal("expected LatchCalicoCrossNodeRouteMissing when table-1 wireguard.cali route is missing")
		}
	})
}

func TestCalicoTieredNodeOverloadedPolicy(t *testing.T) {
	ctx := context.Background()

	t.Run("LatchNodeOverloaded allows confirmed CNI dataplane loss but still blocks soft heuristics", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		mkCalicoIface(t, d, "cali10", "1")
		mkCalicoIface(t, d, calicoWGInterface, "1")

		// LatchNodeOverloaded active!
		d.State.Enter(latchdefs.LatchNodeOverloaded, "cpu-psi-high")

		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		localFelix.Status.StartTime = &metav1.Time{Time: f.Now.Add(-20 * time.Minute)}
		readyPeer := makeCalicoPod("kube-system", "calico-node-peer1", "node-b", "uid-peer", true)
		workloadPod := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: "app-0",
				CreationTimestamp: metav1.Time{Time: f.Now.Add(-10 * time.Minute)},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.50"},
		}
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{})
		}
		nodeA := makePeerNode("node-a", "10.0.0.1", "10.244.1.0/24", "", true)
		nodeA.Annotations["projectcalico.org/IPv4Address"] = "172.29.0.11/24" // soft heuristic IP drift
		nodeB := makePeerNode("node-b", "10.0.0.2", "10.244.2.0/24", "peerBKey==", true)
		_, _ = f.CS.CoreV1().Nodes().Create(ctx, nodeA, metav1.CreateOptions{})
		_, _ = f.CS.CoreV1().Nodes().Create(ctx, nodeB, metav1.CreateOptions{})

		c := &CalicoCheck{d: d}

		// 1) Soft heuristic (IP drift) MUST be blocked under LatchNodeOverloaded.
		eSoft := runEnv(*localFelix)
		c.ipDriftFails = d.Cfg.ConsecNeeded - 1
		c.checkCalicoNodeIPDrift(ctx, eSoft, localFelix)
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("soft ip-drift must be blocked by LatchNodeOverloaded: %v", err)
		}

		// 2) Confirmed local_host route stall MUST BYPASS LatchNodeOverloaded and emit RouteStallActive{node,"local_host"}=1!
		d.Cfg.Seams.Host.CalicoHostRoutesFn = func(int) (map[string]string, error) {
			return map[string]string{}, nil
		}
		eLocal := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: []corev1.Pod{*localFelix, workloadPod}}
		c.routeStallFails = max(calicoRouteStallRestartFails, d.Cfg.ConsecNeeded) - 1
		c.checkCalicoRouteStall(ctx, eLocal, localFelix)
		if got := testutil.ToFloat64(d.CalicoRouteStallActive.WithLabelValues("node-a", calicoRouteKindLocalHost)); got != 1 {
			t.Fatalf("local_host RouteStallActive = %v, want 1", got)
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("confirmed local_host route stall must bypass LatchNodeOverloaded and delete pod, err=%v", err)
		}

		// 3) Reset cooldown & reseed pod; confirmed cross_node_cidr missing route MUST BYPASS LatchNodeOverloaded!
		f.Now = f.Now.Add(4 * time.Hour)
		localFelix2 := makeCalicoPod("kube-system", "calico-node-local2", "node-a", "uid-local2", true)
		_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, localFelix2, metav1.CreateOptions{})
		f.CalicoMainRoutes = nil
		c.crossNodeRouteFails = calicoCrossNodeConsecNeeded - 1
		c.checkCalicoCrossNodeRoutes(ctx, eSoft, localFelix2, "node-a", []calicoPeerNode{{
			name: "node-b", internalIP: "10.0.0.2", podCIDRs: []net.IPNet{mustNet("10.244.2.0/24")},
		}})
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix2.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("confirmed cross_node_cidr route stall must bypass LatchNodeOverloaded and delete pod, err=%v", err)
		}

		// 4) Reset cooldown & reseed pod; confirmed wireguard.cali zombie peer MUST BYPASS LatchNodeOverloaded!
		f.Now = f.Now.Add(4 * time.Hour)
		localFelix3 := makeCalicoPod("kube-system", "calico-node-local3", "node-a", "uid-local3", true)
		_, _ = f.CS.CoreV1().Pods("kube-system").Create(ctx, localFelix3, metav1.CreateOptions{})
		staleHS := f.Now.Add(-20 * time.Minute)
		tx := uint64(500)
		for range 4 {
			f.Now = f.Now.Add(30 * time.Second)
			tx += 100
			f.CalicoWGPeers = []netlinkx.WGPeer{{
				PublicKey: "peerBKey==", Endpoint: "10.0.0.2:51820",
				AllowedIPs:    []net.IPNet{mustNet("10.244.2.0/24")},
				LastHandshake: staleHS, RxBytes: 100, TxBytes: tx,
			}}
			c.checkCalicoWireGuardZombies(ctx, eSoft, localFelix3, "node-a", []calicoPeerNode{{
				name: "node-b", internalIP: "10.0.0.2", wgPubKey: "peerBKey==", podCIDRs: []net.IPNet{mustNet("10.244.2.0/24")},
			}})
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix3.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("confirmed wireguard.cali zombie peer must bypass LatchNodeOverloaded and delete pod, err=%v", err)
		}
	})
}
