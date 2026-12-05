package nethealth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	nhTestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func TestCNIPMTUGuardPresenceGatesAndDetectOnly(t *testing.T) {
	t.Run("gated_when_no_cni_tunnel_device", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.checkCNIPMTUGuard(context.Background())
		if got := testutil.ToFloat64(e.n.cniPMTUBlackhole); got != 0 {
			t.Fatalf("cniPMTUBlackhole=%v want 0", got)
		}
	})

	t.Run("gated_when_nebula_present", func(t *testing.T) {
		e := fixture(t, nil)
		nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "neb1", "mtu"), "1300\n")
		nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_vxlan", "mtu"), "1500\n")
		e.n.checkCNIPMTUGuard(context.Background())
		if got := testutil.ToFloat64(e.n.cniPMTUBlackhole); got != 0 {
			t.Fatalf("cniPMTUBlackhole=%v want 0 when nebula present", got)
		}
	})

	t.Run("static_mtu_violation_flags_without_mutating", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.NodeName = "worker-1"
		e.n.cfg.Client = fake.NewClientset()
		routeFile := filepath.Join(t.TempDir(), "route")
		nhTestutil.WriteFile(t, routeFile, "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\n"+
			"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\n")
		e.n.cfg.RouteFile = routeFile
		nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "eth0", "mtu"), "1500\n")
		// cilium_vxlan needs <= 1500-50 = 1450; 1500 violates static contract.
		nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_vxlan", "mtu"), "1500\n")
		nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "lxc1234", "mtu"), "1500\n")

		e.n.checkCNIPMTUGuard(context.Background())
		if got := testutil.ToFloat64(e.n.cniPMTUBlackhole); got != 1 {
			t.Fatalf("cniPMTUBlackhole=%v want 1 on static MTU violation", got)
		}
		// Strictly detect-only: never invoke `ip link set mtu`!
		for _, call := range e.host.Cmds() {
			if strings.Contains(strings.Join(call, " "), "mtu") {
				t.Fatalf("cni-pmtu-guard must NEVER mutate MTU, ran %v", call)
			}
		}
		evs, err := e.n.cfg.Client.CoreV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 1 || evs.Items[0].Reason != "CNIMTUBlackhole" {
			t.Fatalf("expected CNIMTUBlackhole warning event, got %+v", evs.Items)
		}
	})
}

func TestCNIPMTUGuardActiveProbeThresholdAndUnreachableSkip(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.NodeName = "worker-1"
	e.n.cfg.Client = fake.NewClientset()
	e.n.cfg.CNIPMTUPeersFn = func(context.Context) []string {
		return []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	}
	routeFile := filepath.Join(t.TempDir(), "route")
	nhTestutil.WriteFile(t, routeFile, "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\neth0\t00000000\t0101000A\t0003\t0\t0\t100\n")
	e.n.cfg.RouteFile = routeFile
	nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "eth0", "mtu"), "1500\n")
	nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_geneve", "mtu"), "1450\n")

	// Small pings succeed for all 3 peers; DF pings fail.
	for _, p := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		e.pingOK[p+"|false"] = true
	}
	dfPingCount := 0
	e.n.cfg.runHostCmd = func(_ context.Context, argv []string) (string, error) {
		if len(argv) > 0 && argv[0] == "ping" {
			dfPingCount++
			return "", errors.New("frag needed and DF set")
		}
		return "", nil
	}

	// Probe 1 at t=0: peer 10.0.0.1 fails (consec=1, distinctPeers=1).
	e.n.checkCNIPMTUGuard(context.Background())
	// Within 5m cadence: second call immediately must NOT run another DF probe.
	e.n.checkCNIPMTUGuard(context.Background())
	if dfPingCount != 1 {
		t.Fatalf("dfPingCount=%d within 5m cadence, want 1", dfPingCount)
	}

	// Simulate >=50% peers unreachable during outage -> MUST skip and NOT advance consecFails!
	e.now = e.now.Add(5 * time.Minute)
	e.pingOK["10.0.0.1|false"] = false
	e.pingOK["10.0.0.2|false"] = false
	e.n.checkCNIPMTUGuard(context.Background())
	if e.n.cniPMTU.consecFails != 1 {
		t.Fatalf("consecFails=%d after >=50%% unreachable outage, want 1 (skipped)", e.n.cniPMTU.consecFails)
	}

	// Peers reachable again; probe 2 (10.0.0.3) & probe 3 (10.0.0.1 or .2) reach consec=3 across >=2 peers.
	for _, p := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		e.pingOK[p+"|false"] = true
	}
	e.now = e.now.Add(5 * time.Minute)
	e.n.checkCNIPMTUGuard(context.Background())
	if testutil.ToFloat64(e.n.cniPMTUBlackhole) != 0 {
		t.Fatal("blackholed after only 2 failures (need 3)")
	}
	e.now = e.now.Add(5 * time.Minute)
	e.n.checkCNIPMTUGuard(context.Background())
	if testutil.ToFloat64(e.n.cniPMTUBlackhole) != 1 {
		t.Fatal("expected blackhole=1 after 3 consecutive failures across >=2 distinct peers")
	}

	// Recovery on passing DF ping resets metric + streak.
	e.n.cfg.runHostCmd = func(context.Context, []string) (string, error) { return "", nil }
	e.now = e.now.Add(5 * time.Minute)
	e.n.checkCNIPMTUGuard(context.Background())
	if testutil.ToFloat64(e.n.cniPMTUBlackhole) != 0 || e.n.cniPMTU.consecFails != 0 {
		t.Fatalf("expected clean reset after passing DF probe, metric=%v consec=%d",
			testutil.ToFloat64(e.n.cniPMTUBlackhole), e.n.cniPMTU.consecFails)
	}
}

func TestCNIPMTUGuardDefaultOnAndEnvDisable(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{Deps: hostctx.Deps{HostRoot: "/"}})
	if cfg.CNIPMTUGuardMode != envx.ModeOn {
		t.Fatalf("CNIPMTUGuardMode=%v want ModeOn", cfg.CNIPMTUGuardMode)
	}
	t.Setenv(envnames.EnvCNIPMTUGuardEnabled, "false")
	cfgOff := ConfigFromEnv(EnvDeps{Deps: hostctx.Deps{HostRoot: "/"}})
	if cfgOff.CNIPMTUGuardMode != envx.ModeOff {
		t.Fatalf("CNIPMTUGuardMode=%v want ModeOff", cfgOff.CNIPMTUGuardMode)
	}
	_ = os.ErrNotExist
}

func TestCNIPMTUGuardCensusExcludesExternalIPAndHandlesIPv6Overhead(t *testing.T) {
	t.Run("census_only_probes_NodeInternalIP", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
				Status: corev1.NodeStatus{
					Addresses: []corev1.NodeAddress{
						{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
						{Type: corev1.NodeExternalIP, Address: "198.51.100.1"},
					},
				},
			},
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "worker-2"},
				Status: corev1.NodeStatus{
					Addresses: []corev1.NodeAddress{
						{Type: corev1.NodeInternalIP, Address: "10.0.0.2"},
						{Type: corev1.NodeExternalIP, Address: "203.0.113.2"},
						{Type: corev1.NodeHostName, Address: "worker-2"},
					},
				},
			},
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "worker-3"},
				Status: corev1.NodeStatus{
					Addresses: []corev1.NodeAddress{
						{Type: corev1.NodeInternalIP, Address: "fd00::3"},
						{Type: corev1.NodeExternalIP, Address: "2001:db8::3"},
					},
				},
			},
		)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		census := kubeutil.NewClusterCensus(cs, nil)
		census.Start(ctx)

		e := fixture(t, nil)
		e.n.cfg.NodeName = "worker-1"
		e.n.cfg.Census = census
		peers := e.n.cniPMTUPeerIPs(ctx)
		if len(peers) != 2 || peers[0] != "10.0.0.2" || peers[1] != "fd00::3" {
			t.Fatalf("peers=%v want [10.0.0.2 fd00::3] (ExternalIP must be excluded)", peers)
		}
	})

	t.Run("cniDFPayloadSize_ipv4_ipv6_and_clamp", func(t *testing.T) {
		tunnels := []cniTunnelDev{{name: "cilium_vxlan", mtu: 1450, overhead: 50}}
		if got := cniDFPayloadSize(tunnels, "10.0.0.2"); got != 1422 {
			t.Fatalf("IPv4 payload=%d want 1422 (1450-28)", got)
		}
		if got := cniDFPayloadSize(tunnels, "fd00::2"); got != 1402 {
			t.Fatalf("IPv6 payload=%d want 1402 (1450-48)", got)
		}
		if got := cniDFPayloadSize(tunnels, "::ffff:10.0.0.1"); got != 1402 {
			t.Fatalf("IPv4-mapped IPv6 payload=%d want 1402 (1450-48)", got)
		}
		tiny := []cniTunnelDev{{name: "cilium_vxlan", mtu: 30, overhead: 50}}
		if got := cniDFPayloadSize(tiny, "fd00::2"); got != 0 {
			t.Fatalf("clamped IPv6 payload=%d want 0", got)
		}
	})

	t.Run("df_probe_uses_48B_overhead_for_ipv6_and_v4mapped_peer", func(t *testing.T) {
		for _, peer := range []string{"fd00::2", "::ffff:10.0.0.1"} {
			e := fixture(t, nil)
			e.n.cfg.NodeName = "worker-1"
			e.n.cfg.CNIPMTUPeersFn = func(context.Context) []string {
				return []string{peer}
			}
			nhTestutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_vxlan", "mtu"), "1450\n")
			var gotArgs []string
			e.n.cfg.runHostCmd = func(_ context.Context, argv []string) (string, error) {
				gotArgs = argv
				return "", nil
			}
			e.n.checkCNIPMTUGuard(context.Background())
			joined := strings.Join(gotArgs, " ")
			if !strings.Contains(joined, "-s 1402 "+peer) {
				t.Fatalf("peer=%s: expected IPv6 DF ping payload 1402, got %v", peer, gotArgs)
			}
		}
	})
}

type paginatedNodesClient struct {
	kubernetes.Interface
	pages func(metav1.ListOptions) (*corev1.NodeList, error)
}

func (c *paginatedNodesClient) CoreV1() typedcorev1.CoreV1Interface {
	return &paginatedNodesCoreV1{
		CoreV1Interface: c.Interface.CoreV1(),
		pages:           c.pages,
	}
}

type paginatedNodesCoreV1 struct {
	typedcorev1.CoreV1Interface
	pages func(metav1.ListOptions) (*corev1.NodeList, error)
}

func (c *paginatedNodesCoreV1) Nodes() typedcorev1.NodeInterface {
	return &paginatedNodes{
		NodeInterface: c.CoreV1Interface.Nodes(),
		pages:         c.pages,
	}
}

type paginatedNodes struct {
	typedcorev1.NodeInterface
	pages func(metav1.ListOptions) (*corev1.NodeList, error)
}

func (p *paginatedNodes) List(_ context.Context, opts metav1.ListOptions) (*corev1.NodeList, error) {
	return p.pages(opts)
}

func TestCNIPMTUNodeListPaginationAndEventCreateWarnLog(t *testing.T) {
	t.Run("paginates_nodes_with_continue_token", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.NodeName = "self-node"
		var listOpts []metav1.ListOptions
		e.n.cfg.Client = &paginatedNodesClient{
			Interface: fake.NewClientset(),
			pages: func(opts metav1.ListOptions) (*corev1.NodeList, error) {
				listOpts = append(listOpts, opts)
				if len(listOpts) == 1 {
					return &corev1.NodeList{
						ListMeta: metav1.ListMeta{Continue: "page-2"},
						Items: []corev1.Node{
							{
								ObjectMeta: metav1.ObjectMeta{Name: "self-node"},
								Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.1"}}},
							},
							{
								ObjectMeta: metav1.ObjectMeta{Name: "peer-1"},
								Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.2"}}},
							},
						},
					}, nil
				}
				return &corev1.NodeList{
					Items: []corev1.Node{
						{
							ObjectMeta: metav1.ObjectMeta{Name: "peer-2"},
							Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.3"}}},
						},
					},
				}, nil
			},
		}
		peers := e.n.cniPMTUPeerIPs(context.Background())
		if len(listOpts) != 2 {
			t.Fatalf("expected 2 paginated List calls, got %d", len(listOpts))
		}
		if listOpts[0].ResourceVersion != "0" || listOpts[0].Continue != "" || listOpts[0].Limit != 500 {
			t.Fatalf("page 1 opts = %+v, want ResourceVersion=\"0\" Continue=\"\" Limit=500", listOpts[0])
		}
		if listOpts[1].ResourceVersion != "" || listOpts[1].Continue != "page-2" || listOpts[1].Limit != 500 {
			t.Fatalf("page 2 opts = %+v, want ResourceVersion=\"\" Continue=\"page-2\" Limit=500", listOpts[1])
		}
		if len(peers) != 2 || peers[0] != "10.0.0.2" || peers[1] != "10.0.0.3" {
			t.Fatalf("peers = %v, want [10.0.0.2 10.0.0.3]", peers)
		}
	})

	t.Run("logs_warn_when_event_create_fails", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.NodeName = "worker-1"
		fc := fake.NewClientset()
		fc.PrependReactor("create", "events", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver event write denied")
		})
		e.n.cfg.Client = fc

		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		e.n.emitCNIPMTUWarning(context.Background(), "pmtu blackhole test")
		if !strings.Contains(buf.String(), "create warning event failed") {
			t.Fatalf("expected event create warning log, got:\n%s", buf.String())
		}
	})
}
