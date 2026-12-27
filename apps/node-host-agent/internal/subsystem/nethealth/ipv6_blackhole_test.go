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

	t.Run("nft counters and comments with 133-136 or type 200 do not false-positive", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		icmpv6 type echo-request limit rate 5/second counter packets 134 bytes 1350 drop comment "drop 135 icmpv6 echo"
		icmpv6 type 200 counter packets 136 bytes 1330 drop comment "type 2 experimental"
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if ptb || ndp {
			t.Fatalf("counter/comment/type-200 false positive: got (ptb=%t, ndp=%t), want (false, false)", ptb, ndp)
		}
	})

	t.Run("nft dead post-drop accept does not mask earlier blanket drop", func(t *testing.T) {
		nft := `table ip6 filter {
	chain input {
		type filter hook input priority 0; policy accept;
		ip6 nexthdr ipv6-icmp counter packets 5 bytes 400 drop
		icmpv6 type { packet-too-big, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || !ndp {
			t.Fatalf("dead post-drop accept masked earlier blanket drop: got (ptb=%t, ndp=%t), want (true, true)", ptb, ndp)
		}
	})

	t.Run("ip6tables type 200 does not prefix-match type 2", func(t *testing.T) {
		ip6 := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp --icmpv6-type 200 -j DROP
COMMIT`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if ptb || ndp {
			t.Fatalf("type 200 prefix-matched PTB: got (ptb=%t, ndp=%t), want (false, false)", ptb, ndp)
		}
	})

	t.Run("ip6tables ACCEPT in mangle does not silence DROP in filter", func(t *testing.T) {
		ip6 := `*mangle
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp --icmpv6-type 2 -j ACCEPT
COMMIT
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp --icmpv6-type 2 -j DROP
COMMIT`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if !ptb || ndp {
			t.Fatalf("mangle ACCEPT silenced filter DROP: got (ptb=%t, ndp=%t), want (true, false)", ptb, ndp)
		}
	})

	t.Run("ip6tables negated icmpv6-type DROP and ACCEPT handled", func(t *testing.T) {
		// `! --icmpv6-type 128 -j DROP` drops everything except echo-request (so drops PTB + NDP).
		ip6Drop := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp ! --icmpv6-type 128 -j DROP
COMMIT`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6Drop)
		if !ptb || !ndp {
			t.Fatalf("negated DROP missed PTB/NDP: got (ptb=%t, ndp=%t), want (true, true)", ptb, ndp)
		}
		// `! --icmpv6-type 2 -j ACCEPT` accepts NDP, NOT PTB; subsequent blanket DROP still drops PTB!
		ip6Acc := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p ipv6-icmp ! --icmpv6-type 2 -j ACCEPT
-A INPUT -p ipv6-icmp -j DROP
COMMIT`
		ptb, ndp = analyzeIPv6FirewallRules("", ip6Acc)
		if !ptb || ndp {
			t.Fatalf("negated ACCEPT wrong: got (ptb=%t, ndp=%t), want (true, false)", ptb, ndp)
		}
	})

	t.Run("nft nested multiline set brace does not exit chain prematurely", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		ip6 saddr {
			2001:db8::1,
			2001:db8::2
		} accept
		icmpv6 type packet-too-big drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || ndp {
			t.Fatalf("nested nft block exited chain early: got (ptb=%t, ndp=%t), want (true, false)", ptb, ndp)
		}
	})

	t.Run("scoped destination accept (nft daddr and ip6tables -d/--destination/--dst) does not mask blanket drop", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		ip6 daddr 2001:db8::1 icmpv6 type packet-too-big accept
		icmpv6 type packet-too-big drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || ndp {
			t.Fatalf("nft daddr-scoped accept masked blanket PTB drop: got (ptb=%t, ndp=%t), want (true, false)", ptb, ndp)
		}

		for _, flag := range []string{"-d", "--destination", "--dst"} {
			ip6 := "*filter\n:INPUT ACCEPT [0:0]\n" +
				"-A INPUT " + flag + " 2001:db8::1/128 -p ipv6-icmp --icmpv6-type 2 -j ACCEPT\n" +
				"-A INPUT -p ipv6-icmp --icmpv6-type 2 -j DROP\nCOMMIT\n"
			ptb, ndp = analyzeIPv6FirewallRules("", ip6)
			if !ptb || ndp {
				t.Fatalf("ip6tables %s scoped accept masked blanket PTB drop: got (ptb=%t, ndp=%t), want (true, false)", flag, ptb, ndp)
			}
		}
	})
}

func TestConfigIfInet6FileUsesProcRoot(t *testing.T) {
	proc := t.TempDir()
	host := t.TempDir()
	nh, err := New(Config{
		Base: subframe.Base{
			HostRoot:         host,
			WatchdogStateDir: t.TempDir(),
		},
		procRoot: proc,
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(proc, "1", "net", "if_inet6")
	if nh.cfg.ifInet6File != want {
		t.Fatalf("ifInet6File = %q, want %q (must use procRoot, not HostRoot/proc)", nh.cfg.ifInet6File, want)
	}
}

func TestCheckIPv6BlackholeDifferentialAndFirewall(t *testing.T) {
	failBoth := false
	now := time.Unix(1700000000, 0)
	nh, err := New(Config{
		Base:            subframe.Base{WatchdogStateDir: t.TempDir()},
		hasGlobalIPv6Fn: func() bool { return true },
		ipv6ProbeTarget: "1.1.1.1:443,[2606:4700:4700::1111]:443",
		runHostCmd: func(_ context.Context, argv []string) (string, error) {
			t.Fatalf("unexpected runHostCmd (NSNet) call %v; firewall commands must use runMountCmd (NSMountNet)", argv)
			return "", nil
		},
		runMountCmd: func(_ context.Context, argv []string) (string, error) {
			if failBoth {
				return "", errors.New("executable file not found in $PATH")
			}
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
	nh.cfg.Clock.Set(func() time.Time { return now })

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

	// When both nft and ip6tables-save fail on a subsequent audit, preserve
	// previous firewall gauges instead of resetting them to 0.
	failBoth = true
	now = now.Add(10 * time.Minute)
	nh.checkIPv6Blackhole(context.Background())
	if v := testutil.ToFloat64(nh.ipv6Blackhole.WithLabelValues(ipv6ReasonPTBDrop)); v != 1 {
		t.Fatalf("ptb gauge reset on dual firewall command failure: got %v, want preserved 1", v)
	}
	if v := testutil.ToFloat64(nh.cycles.WithLabelValues(checkIPv6Blackhole, "abort")); v != 1 {
		t.Fatalf("dual firewall failure abort counter = %v, want 1", v)
	}
}
