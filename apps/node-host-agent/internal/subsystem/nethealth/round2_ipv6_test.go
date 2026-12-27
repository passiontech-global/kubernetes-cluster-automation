// round2_ipv6_test.go — Round 2 regression tests for Item 9: 5-bit ICMPv6
// PTB/NDP bitmask analysis, reject-with stripping, strict ip6tables -p match,
// and interface/source-scoped accept handling.
package nethealth

import "testing"

func TestAnalyzeIPv6FirewallRulesRound2BitmaskAndScoping(t *testing.T) {
	t.Run("nft_accepting_ra_does_not_mask_ns_drop", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		icmpv6 type nd-router-advert accept
		icmpv6 type nd-neighbor-solicit drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if ptb || !ndp {
			t.Fatalf("got (ptb=%v, ndp=%v), want (false, true)", ptb, ndp)
		}
	})

	t.Run("nft_negated_drop_detects_other_ndp_and_ptb_types", func(t *testing.T) {
		nft := `table ip6 filter {
	chain input {
		icmpv6 type != { nd-router-advert } drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || !ndp {
			t.Fatalf("negated drop got (ptb=%v, ndp=%v), want (true, true)", ptb, ndp)
		}
	})

	t.Run("nft_reject_with_icmpv6_type_still_detects_blanket_drop", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		meta l4proto ipv6-icmp reject with icmpv6 type admin-prohibited
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || !ndp {
			t.Fatalf("reject-with blanket got (ptb=%v, ndp=%v), want (true, true)", ptb, ndp)
		}
	})

	t.Run("nft_scoped_accept_does_not_silence_subsequent_blanket_drop", func(t *testing.T) {
		nft := `table inet filter {
	chain input {
		iifname "lo" meta l4proto ipv6-icmp accept
		ip6 saddr fe80::/10 icmpv6 type { packet-too-big, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		meta l4proto ipv6-icmp drop
	}
}`
		ptb, ndp := analyzeIPv6FirewallRules(nft, "")
		if !ptb || !ndp {
			t.Fatalf("scoped accept silenced blanket drop: got (ptb=%v, ndp=%v), want (true, true)", ptb, ndp)
		}
	})

	t.Run("ip6tables_negated_proto_and_icmpv6_chain_name_do_not_false_positive", func(t *testing.T) {
		ip6 := `*filter
-A INPUT ! -p ipv6-icmp -j DROP
-A ICMPV6_CUSTOM -p tcp --dport 22 -j DROP
`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if ptb || ndp {
			t.Fatalf("false positive on negated proto / chain name: got (ptb=%v, ndp=%v), want (false, false)", ptb, ndp)
		}
	})

	t.Run("ip6tables_negated_type_drop_and_scoped_accept", func(t *testing.T) {
		ip6 := `*filter
-A INPUT -i lo -p ipv6-icmp -j ACCEPT
-A INPUT -p ipv6-icmp ! --icmpv6-type 133 -j DROP
`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if !ptb || !ndp {
			t.Fatalf("ip6tables scoped accept / negated type drop got (ptb=%v, ndp=%v), want (true, true)", ptb, ndp)
		}
	})

	t.Run("ip6tables_accepting_all_5_types_unscoped_covers_subsequent_drop", func(t *testing.T) {
		ip6 := `*filter
-A INPUT -p ipv6-icmp --icmpv6-type 2 -j ACCEPT
-A INPUT -p ipv6-icmp --icmpv6-type 133 -j ACCEPT
-A INPUT -p ipv6-icmp --icmpv6-type 134 -j ACCEPT
-A INPUT -p ipv6-icmp --icmpv6-type 135 -j ACCEPT
-A INPUT -p ipv6-icmp --icmpv6-type 136 -j ACCEPT
-A INPUT -p ipv6-icmp -j DROP
`
		ptb, ndp := analyzeIPv6FirewallRules("", ip6)
		if ptb || ndp {
			t.Fatalf("full unscoped accepts got (ptb=%v, ndp=%v), want (false, false)", ptb, ndp)
		}
	})
}
