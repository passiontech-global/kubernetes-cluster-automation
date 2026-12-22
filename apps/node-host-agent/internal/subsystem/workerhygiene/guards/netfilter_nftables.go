// netfilter_nftables.go — W20-10 read-only nftables rule & set-element bloat
// detector paired with NetfilterGuardCheck. Runs `nft -j -s list ruleset` at
// most once per 10m cadence, counts rules and set/map elements with
// encoding/json/v2, exports Prometheus gauges, and emits a structured suspect
// log past bloat ceilings. Strictly observe-only (zero nft mutations, zero new
// NodeConditions).
package guards

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
)

const (
	nftablesScanInterval      = 10 * time.Minute
	nftablesRuleBloatLimit    = 10_000
	nftablesSetElemBloatLimit = 50_000
)

type nftRulesetDoc struct {
	Nftables []nftEntry `json:"nftables"`
}

type nftEntry struct {
	Rule    jsontext.Value `json:"rule"`
	Set     *nftElemHolder `json:"set"`
	Map     *nftElemHolder `json:"map"`
	Element *nftElemHolder `json:"element"`
}

type nftElemHolder struct {
	Elem jsontext.Value `json:"elem"`
}

type nftElemSetWrapper struct {
	Set []jsontext.Value `json:"set"`
}

type nftRuleDoc struct {
	Expr jsontext.Value `json:"expr"`
}

// parseNftablesRulesetCounts parses the JSON emitted by `nft -j list ruleset`
// and returns the total count of rule entries and set/map element entries,
// including anonymous inline sets/maps serialized inside rule expressions.
func parseNftablesRulesetCounts(raw string) (rules, setElems int64, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, errors.New("empty nftables JSON output")
	}
	var doc nftRulesetDoc
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return 0, 0, fmt.Errorf("decode nftables JSON: %w", err)
	}
	if doc.Nftables == nil {
		return 0, 0, errors.New("missing nftables top-level array")
	}
	for _, entry := range doc.Nftables {
		if len(entry.Rule) > 0 && entry.Rule.Kind() == '{' {
			rules++
			var rule nftRuleDoc
			if err := json.Unmarshal(entry.Rule, &rule); err == nil && len(rule.Expr) > 0 {
				setElems += countInlineNftSetElems(rule.Expr)
			}
		}
		if entry.Set != nil && len(entry.Set.Elem) > 0 {
			setElems += countNftElems(entry.Set.Elem)
		}
		if entry.Map != nil && len(entry.Map.Elem) > 0 {
			setElems += countNftElems(entry.Map.Elem)
		}
		if entry.Element != nil && len(entry.Element.Elem) > 0 {
			setElems += countNftElems(entry.Element.Elem)
		}
	}
	return rules, setElems, nil
}

// countInlineNftSetElems walks a rule's JSON "expr" array and counts elements
// of anonymous inline sets and maps (encoded by libnftables as {"set":[...]}).
// Named set/map references (e.g. "@svc_ips") and dynamic set statements
// ({"set":{"op":...,"set":"@name"}}) are skipped so top-level named sets are
// never double-counted.
func countInlineNftSetElems(raw jsontext.Value) int64 {
	if len(raw) == 0 || raw.Kind() != '[' {
		return 0
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	var count int64
	_ = walkNftExprElems(dec, &count)
	return count
}

func walkNftExprElems(dec *jsontext.Decoder, count *int64) error {
	switch dec.PeekKind() {
	case '{':
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		for dec.PeekKind() != '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return err
			}
			if tok.String() == "set" && dec.PeekKind() == '[' {
				if err := countNftSetArray(dec, count); err != nil {
					return err
				}
				continue
			}
			if err := walkNftExprElems(dec, count); err != nil {
				return err
			}
		}
		_, err := dec.ReadToken()
		return err
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		for dec.PeekKind() != ']' {
			if err := walkNftExprElems(dec, count); err != nil {
				return err
			}
		}
		_, err := dec.ReadToken()
		return err
	default:
		_, err := dec.ReadToken()
		return err
	}
}

func countNftSetArray(dec *jsontext.Decoder, count *int64) error {
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	for dec.PeekKind() != ']' {
		*count++
		if err := walkNftExprElems(dec, count); err != nil {
			return err
		}
	}
	_, err := dec.ReadToken()
	return err
}

// countNftElems counts element entries in an nftables JSON "elem" field.
// libnftables typically encodes "elem" as a JSON array, occasionally as a
// {"set":[...]} wrapper or a single scalar/object element.
func countNftElems(raw jsontext.Value) int64 {
	switch raw.Kind() {
	case 0, 'n':
		return 0
	case '[':
		var items []jsontext.Value
		if err := json.Unmarshal(raw, &items); err != nil {
			return 0
		}
		return int64(len(items))
	case '{':
		var wrapped nftElemSetWrapper
		if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Set != nil {
			return int64(len(wrapped.Set))
		}
		return 1
	default:
		return 1
	}
}

// probeNftablesBloat samples `nft -j -s list ruleset` at a 10m cadence and
// updates node_host_agent_nftables_rules_total and
// node_host_agent_nftables_set_elements_total. Fails closed on missing nft
// binary, exec error, or malformed JSON (keeping previous/0 values cleanly).
func (c *NetfilterGuardCheck) probeNftablesBloat(ctx context.Context) {
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if !c.lastNftablesScan.IsZero() {
		if age := now.Sub(c.lastNftablesScan); age >= 0 && age < nftablesScanInterval {
			return
		}
	}
	c.lastNftablesScan = now

	var (
		out string
		err error
	)
	if c.nftRulesetFn != nil {
		out, err = c.nftRulesetFn(ctx)
	} else {
		if c.d.Cfg.HostExec == nil {
			return
		}
		timeout := time.Duration(c.d.Cfg.Wave2.NetfilterGuardCmdTimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 60 * time.Second
		}
		// Strictly read-only stateless inspection (`nft -j -s list ruleset`).
		out, err = c.d.Cfg.HostExec.ExecBounded(ctx, hostexec.NSAll, timeout, "nft", "-j", "-s", "list", "ruleset")
	}
	if err != nil {
		return
	}
	rules, setElems, err := parseNftablesRulesetCounts(out)
	if err != nil {
		return
	}
	if c.d.NftablesRulesTotal != nil {
		c.d.NftablesRulesTotal.Set(float64(rules))
	}
	if c.d.NftablesSetElementsTotal != nil {
		c.d.NftablesSetElementsTotal.Set(float64(setElems))
	}
	if rules > nftablesRuleBloatLimit || setElems > nftablesSetElemBloatLimit {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: nftables-bloat rules=%d (limit=%d) set_elements=%d (limit=%d)",
			rules, nftablesRuleBloatLimit, setElems, nftablesSetElemBloatLimit))
		logger().Warn("nftables ruleset bloat detected",
			"rules", rules,
			"rules_limit", nftablesRuleBloatLimit,
			"set_elements", setElems,
			"set_elements_limit", nftablesSetElemBloatLimit)
	}
}
