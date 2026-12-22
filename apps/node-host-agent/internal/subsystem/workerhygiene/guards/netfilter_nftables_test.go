// netfilter_nftables_test.go — W20-10 unit tests for read-only nftables rule &
// set-element bloat counting, 10m cadence throttling, suspect logging, and
// graceful degradation.
package guards

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestParseNftablesRulesetCounts(t *testing.T) {
	t.Run("realistic_ruleset_counts_rules_sets_maps_and_elements", func(t *testing.T) {
		raw := `{
			"nftables": [
				{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},
				{"table": {"family": "inet", "name": "filter", "handle": 1}},
				{"chain": {"family": "inet", "name": "input", "handle": 2}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 3, "expr": []}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": []}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": []}},
				{"set": {"family": "inet", "table": "filter", "name": "empty_set", "type": "ipv4_addr"}},
				{"set": {"family": "inet", "table": "filter", "name": "svc_ips", "type": "ipv4_addr", "elem": ["10.96.0.1", "10.96.0.10", {"prefix": {"addr": "10.96.1.0", "len": 24}}]}},
				{"set": {"family": "inet", "table": "filter", "name": "wrapped_set", "type": "ipv4_addr", "elem": {"set": ["10.96.2.1", "10.96.2.2"]}}},
				{"map": {"family": "inet", "table": "filter", "name": "svc_map", "elem": [["10.96.0.1", {"jump": {"target": "SVC_1"}}], ["10.96.0.2", {"jump": {"target": "SVC_2"}}]]}},
				{"element": {"family": "inet", "table": "filter", "name": "svc_ips", "elem": ["10.96.0.3"]}}
			]
		}`
		rules, elems, err := parseNftablesRulesetCounts(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rules != 3 {
			t.Fatalf("rules=%d want 3", rules)
		}
		if elems != 8 {
			t.Fatalf("setElems=%d want 8 (3+2+2+1)", elems)
		}
	})

	t.Run("anonymous_inline_sets_and_maps_with_named_refs_no_double_count", func(t *testing.T) {
		raw := `{
			"nftables": [
				{"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
				{"table": {"family": "inet", "name": "filter", "handle": 1}},
				{"set": {"family": "inet", "table": "filter", "name": "allowed_ips", "type": "ipv4_addr", "elem": ["10.0.0.1", "10.0.0.2"]}},
				{"map": {"family": "inet", "table": "filter", "name": "svc_map", "elem": [["10.0.0.1", {"jump": {"target": "SVC_1"}}]]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 10, "expr": [
					{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"set": ["192.0.2.1", "192.0.2.2"]}}},
					{"accept": null}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 11, "expr": [
					{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@allowed_ips"}},
					{"accept": null}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 12, "expr": [
					{"set": {"op": "add", "elem": {"payload": {"protocol": "ip", "field": "saddr"}}, "set": "@allowed_ips"}}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 13, "expr": [
					{"vmap": {"key": {"payload": {"protocol": "ip", "field": "protocol"}}, "data": {"set": [["tcp", {"accept": null}], ["udp", {"drop": null}]]}}}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "prerouting", "handle": 14, "expr": [
					{"dnat": {"addr": {"map": {"key": {"payload": {"protocol": "ip", "field": "daddr"}}, "data": {"set": [["10.96.0.1", "10.244.0.1"], ["10.96.0.2", "10.244.0.2"]]}}}}}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 15, "expr": [
					{"match": {"op": "==", "left": {"concat": [{"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "tcp", "field": "dport"}}]}, "right": {"set": [
						{"concat": ["192.0.2.1", 80]},
						{"prefix": {"addr": "192.0.2.0", "len": 24}},
						{"range": ["192.0.2.10", "192.0.2.20"]}
					]}}},
					{"accept": null}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "prerouting", "handle": 16, "expr": [
					{"vmap": {"key": {"payload": {"protocol": "ip", "field": "daddr"}}, "data": "@svc_map"}}
				]}},
				{"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 17, "expr": [
					{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"set": [
						{"elem": {"val": "198.51.100.1", "timeout": 60}},
						"198.51.100.2"
					]}}},
					{"drop": null}
				]}}
			]
		}`
		rules, elems, err := parseNftablesRulesetCounts(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rules != 8 {
			t.Fatalf("rules=%d want 8", rules)
		}
		if elems != 14 {
			t.Fatalf("setElems=%d want 14 (top-level 2+1, inline 2+0+0+2+2+3+0+2)", elems)
		}
	})

	t.Run("empty_ruleset", func(t *testing.T) {
		rules, elems, err := parseNftablesRulesetCounts(`{"nftables":[{"metainfo":{"version":"1.0.9"}}]}`)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rules != 0 || elems != 0 {
			t.Fatalf("got rules=%d elems=%d want 0, 0", rules, elems)
		}
	})

	t.Run("invalid_inputs_return_error", func(t *testing.T) {
		for _, bad := range []string{"", "not json", `{}`, `{"other":[]}`} {
			if _, _, err := parseNftablesRulesetCounts(bad); err == nil {
				t.Fatalf("expected error for input %q", bad)
			}
		}
	})
}

func TestNetfilterGuardNftablesBloatCadenceAndGauges(t *testing.T) {
	d, f := gDeps(t)
	c := nfCheck(t, d)

	calls := 0
	payload := `{"nftables":[{"rule":{"handle":1}},{"rule":{"handle":2}},{"set":{"name":"s1","elem":["1.1.1.1","2.2.2.2","3.3.3.3"]}}]}`
	c.nftRulesetFn = func(_ context.Context) (string, error) {
		calls++
		return payload, nil
	}

	ctx := context.Background()
	c.Run(ctx, nfEnv())
	if calls != 1 {
		t.Fatalf("cycle 1 nft calls=%d want 1", calls)
	}
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 2 {
		t.Fatalf("node_host_agent_nftables_rules_total=%v want 2", got)
	}
	if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != 3 {
		t.Fatalf("node_host_agent_nftables_set_elements_total=%v want 3", got)
	}

	// Within 10m cadence throttle: runner must not be invoked again.
	f.Now = f.Now.Add(5 * time.Minute)
	payload = `{"nftables":[{"rule":{"handle":1}}]}`
	c.Run(ctx, nfEnv())
	if calls != 1 {
		t.Fatalf("cycle 2 within 10m window invoked nft: calls=%d want 1", calls)
	}
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 2 {
		t.Fatalf("gauges changed during throttle window: rules=%v want 2", got)
	}

	// After 10m cadence elapses: runner runs again and updates gauges.
	f.Now = f.Now.Add(5 * time.Minute)
	c.Run(ctx, nfEnv())
	if calls != 2 {
		t.Fatalf("cycle 3 at 10m window nft calls=%d want 2", calls)
	}
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 1 {
		t.Fatalf("node_host_agent_nftables_rules_total=%v want 1", got)
	}
	if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != 0 {
		t.Fatalf("node_host_agent_nftables_set_elements_total=%v want 0", got)
	}
	if log := f.LogLines(t); strings.Contains(log, "suspect: nftables-bloat") {
		t.Fatalf("unexpected bloat suspect log for healthy ruleset: %s", log)
	}
}

func TestNetfilterGuardNftablesBloatSuspectLog(t *testing.T) {
	t.Run("rules_over_10000", func(t *testing.T) {
		d, f := gDeps(t)
		c := nfCheck(t, d)
		var sb strings.Builder
		sb.WriteString(`{"nftables":[`)
		for i := range nftablesRuleBloatLimit + 1 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`{"rule":{}}`)
		}
		sb.WriteString(`]}`)
		raw := sb.String()
		c.nftRulesetFn = func(_ context.Context) (string, error) { return raw, nil }

		c.Run(context.Background(), nfEnv())
		if got := testutil.ToFloat64(d.NftablesRulesTotal); got != float64(nftablesRuleBloatLimit+1) {
			t.Fatalf("rules=%v want %d", got, nftablesRuleBloatLimit+1)
		}
		if log := f.LogLines(t); !strings.Contains(log, fmt.Sprintf("suspect: nftables-bloat rules=%d", nftablesRuleBloatLimit+1)) {
			t.Fatalf("expected suspect nftables-bloat log, got:\n%s", log)
		}
		entries, err := os.ReadDir(d.Cfg.WatchdogStateDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), "state-") {
				t.Fatalf("nftables bloat must not create any NodeCondition latch file, found %s", ent.Name())
			}
		}
	})

	t.Run("set_elements_over_50000", func(t *testing.T) {
		d, f := gDeps(t)
		c := nfCheck(t, d)
		var sb strings.Builder
		sb.WriteString(`{"nftables":[{"set":{"name":"huge","elem":[`)
		for i := range nftablesSetElemBloatLimit + 1 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`"1"`)
		}
		sb.WriteString(`]}}]}`)
		raw := sb.String()
		c.nftRulesetFn = func(_ context.Context) (string, error) { return raw, nil }

		c.Run(context.Background(), nfEnv())
		if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != float64(nftablesSetElemBloatLimit+1) {
			t.Fatalf("setElems=%v want %d", got, nftablesSetElemBloatLimit+1)
		}
		if log := f.LogLines(t); !strings.Contains(log, fmt.Sprintf("set_elements=%d", nftablesSetElemBloatLimit+1)) {
			t.Fatalf("expected suspect nftables-bloat log for set elements, got:\n%s", log)
		}
	})

	t.Run("inline_anonymous_set_elements_over_50000", func(t *testing.T) {
		d, f := gDeps(t)
		c := nfCheck(t, d)
		var sb strings.Builder
		sb.WriteString(`{"nftables":[{"rule":{"expr":[{"match":{"op":"==","right":{"set":[`)
		for i := range nftablesSetElemBloatLimit + 1 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`"1"`)
		}
		sb.WriteString(`]}}}]}}]}`)
		raw := sb.String()
		c.nftRulesetFn = func(_ context.Context) (string, error) { return raw, nil }

		c.Run(context.Background(), nfEnv())
		if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 1 {
			t.Fatalf("rules=%v want 1", got)
		}
		if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != float64(nftablesSetElemBloatLimit+1) {
			t.Fatalf("setElems=%v want %d", got, nftablesSetElemBloatLimit+1)
		}
		if log := f.LogLines(t); !strings.Contains(log, fmt.Sprintf("set_elements=%d", nftablesSetElemBloatLimit+1)) {
			t.Fatalf("expected suspect nftables-bloat log for inline set elements, got:\n%s", log)
		}
	})
}

func TestNetfilterGuardNftablesGracefulDegradationAndHostExec(t *testing.T) {
	d, f := gDeps(t)
	c := nfCheck(t, d)

	// Production path through HostExec runs strictly read-only stateless `nft -j -s list ruleset`.
	f.SDReply.Set("nft -j -s list ruleset", `{"nftables":[{"rule":{"handle":1}},{"set":{"elem":["10.0.0.1","10.0.0.2"]}}]}`)
	c.Run(context.Background(), nfEnv())
	if !f.SDRan("nft -j -s list ruleset") {
		t.Fatalf("expected read-only stateless 'nft -j -s list ruleset' invocation, cmds=%v", f.SDCmds)
	}
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 1 {
		t.Fatalf("rules=%v want 1", got)
	}
	if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != 2 {
		t.Fatalf("setElems=%v want 2", got)
	}

	// Next 10m window: nft missing / returns error -> degrades gracefully, preserves previous gauges.
	f.Now = f.Now.Add(nftablesScanInterval)
	c.nftRulesetFn = func(_ context.Context) (string, error) {
		return "", errors.New("exec: \"nft\": executable file not found in $PATH")
	}
	c.Run(context.Background(), nfEnv())
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 1 {
		t.Fatalf("rules=%v want 1 preserved on nft exec error", got)
	}
	if got := testutil.ToFloat64(d.NftablesSetElementsTotal); got != 2 {
		t.Fatalf("setElems=%v want 2 preserved on nft exec error", got)
	}

	// Next 10m window: malformed JSON -> degrades gracefully, preserves previous gauges.
	f.Now = f.Now.Add(nftablesScanInterval)
	c.nftRulesetFn = func(_ context.Context) (string, error) {
		return "not-json", nil
	}
	c.Run(context.Background(), nfEnv())
	if got := testutil.ToFloat64(d.NftablesRulesTotal); got != 1 {
		t.Fatalf("rules=%v want 1 preserved on invalid JSON", got)
	}

	// Verify no state-* latches were written.
	matches, _ := filepath.Glob(filepath.Join(d.Cfg.WatchdogStateDir, "state-*"))
	if len(matches) != 0 {
		t.Fatalf("unexpected state latch files: %v", matches)
	}
}
