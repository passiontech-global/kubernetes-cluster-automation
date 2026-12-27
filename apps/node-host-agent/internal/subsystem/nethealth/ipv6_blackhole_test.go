// ipv6_blackhole_test.go — Wave 3 (#12) realistic-fixture tests for dual-stack
// IPv6 ICMPv6 PTB/NDP firewall audit and differential egress probe.
package nethealth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

func TestHasGlobalIPv6FromProc(t *testing.T) {
	dir := t.TempDir()
	// Link-local (scope 20) + loopback (scope 10) only -> false.
	p1 := filepath.Join(dir, "if_inet6_ll")
	_ = os.WriteFile(p1, []byte(
		"00000000000000000000000000000001 01 80 10 80       lo\n"+
			"fe8000000000000002163efffe000001 02 40 20 80     eth0\n",
	), 0o644)
	if hasGlobalIPv6FromProc(p1) {
		t.Fatal("link-local/loopback only must return false")
	}

	// Scope 00 (global) on eth0 -> true.
	p2 := filepath.Join(dir, "if_inet6_global")
	_ = os.WriteFile(p2, []byte(
		"20010db8000000000000000000000001 02 40 00 80     eth0\n",
	), 0o644)
	if !hasGlobalIPv6FromProc(p2) {
		t.Fatal("global scope 00 on eth0 must return true")
	}
}

func TestAnalyzeIPv6FirewallRules(t *testing.T) {
	t.Run("nft drops blanket icmpv6 without prior accept", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		ip6 nexthdr ipv6-icmp drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || !ndp {
			t.Fatalf("got (ptb=%t, ndp=%t), want (true, true)", ptb, ndp)
		}
	})

	t.Run("nft accepts PTB and NDP before blanket drop", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		icmpv6 type { packet-too-big, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		ip6 nexthdr ipv6-icmp drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if ptb || ndp {
			t.Fatalf("got (ptb=%t, ndp=%t), want (false, false)", ptb, ndp)
		}
	})

	t.Run("ip6tables explicit PTB drop without accept", func(t *testing.T) {
		ip6 := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp --icmpv6-type 2 -j DROP
COMMIT`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if !ptb || ndp {
			t.Fatalf("got (ptb=%t, ndp=%t), want (true, false)", ptb, ndp)
		}
	})
}

func TestCheckIPv6BlackholeDifferentialAndFirewall(t *testing.T) {
	nh, err := New(Config{
		Base:            subframe.Base{WatchdogStateDir: t.TempDir()},
		hasGlobalIPv6Fn: func() bool { return true },
		ipv6ProbeTarget: "1.1.1.1:443,[2606:4700:4700::1111]:443",
		runHostCmd: func(_ context.Context, argv []string) (string, error) {
			if argv[0] == "nft" {
				return "table ip6 filter {\n chain input {\n  icmpv6 type packet-too-big drop\n }\n}\n", nil
			}
			return "", nil
		},
		tcpProbe: func(_ context.Context, host, _ string, _ time.Duration) error {
			if host == "1.1.1.1" {
				return nil
			}
			return errors.New("i/o timeout")
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	nh.checkIPv6Blackhole(context.Background())
	if v := testutil.ToFloat64(nh.ipv6Blackhole.WithLabelValues(ipv6ReasonPTBDrop)); v != 1 {
		t.Fatalf("ptb gauge = %v, want 1", v)
	}
	if v := testutil.ToFloat64(nh.ipv6Blackhole.WithLabelValues(ipv6ReasonNDPDrop)); v != 0 {
		t.Fatalf("ndp gauge = %v, want 0", v)
	}
	if v := testutil.ToFloat64(nh.ipv6Blackhole.WithLabelValues(ipv6ReasonEgressProbe)); v != 1 {
		t.Fatalf("egress gauge = %v, want 1", v)
	}
}
