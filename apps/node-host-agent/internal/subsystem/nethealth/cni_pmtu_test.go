package nethealth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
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
