package jinja

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	yaml3 "go.yaml.in/yaml/v3"
)

// DecodeYAML parses a YAML document into jinja values: mappings →
// *OMap (ordered), sequences → []any, ints stay int64. The vars
// files are single-document — extra documents that decode to real
// values error rather than being silently dropped (half-loaded
// vars, no error); ones decoding to nil (a trailing bare `---`
// separator) are legal YAML and accepted.
func DecodeYAML(data []byte) (any, error) {
	if len(data) > parseMaxBytes {
		return nil, fmt.Errorf("yaml: input exceeds %d bytes", parseMaxBytes)
	}
	var node yaml3.Node
	dec := yaml3.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&node); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	// One shared step budget for the whole decode — alias
	// re-expansion (billion laughs) multiplies node visits without
	// adding depth, so only a total counter catches it.
	steps := 0
	for {
		var extra yaml3.Node
		err := dec.Decode(&extra)
		switch {
		case err == nil:
			v, verr := yamlNodeToValue(&extra, &steps)
			if verr != nil {
				return nil, verr
			}
			if v != nil {
				return nil, errors.New("unexpected second yaml document")
			}
			// nil-decoding doc (bare `---`) — keep scanning.
		case errors.Is(err, io.EOF):
			return yamlNodeToValue(&node, &steps)
		default:
			return nil, err
		}
	}
}

// hasExplicitIntBase reports whether s carries an explicit 0x/0o/0b base
// prefix (optionally preceded by '+' or '-').
func hasExplicitIntBase(s string) bool {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if len(s) < 3 || s[0] != '0' {
		return false
	}
	switch s[1] {
	case 'x', 'X', 'o', 'O', 'b', 'B':
		return true
	default:
		return false
	}
}

// stripYAMLDecimalUnderscores removes valid '_' digit separators from an
// optionally signed decimal integer string (no leading, trailing, or
// consecutive underscores). Returns (s, true) when s contains no underscores.
func stripYAMLDecimalUnderscores(s string) (string, bool) {
	if !strings.ContainsRune(s, '_') {
		return s, true
	}
	start := 0
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		start = 1
	}
	if start >= len(s) {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:start])
	prevDigit := false
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
			prevDigit = true
		case c == '_':
			if !prevDigit || i+1 == len(s) {
				return "", false
			}
			prevDigit = false
		default:
			return "", false
		}
	}
	return b.String(), true
}

// isDecimalInt reports whether s is an optionally-signed run of
// ASCII digits — used to re-classify yaml.v3's !!float-tagged
// leading-zero decimals ("08", "09") as the ints they are.
func isDecimalInt(s string) bool {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	if i == len(s) {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// yamlMaxDepth bounds yamlNodeToValue — a recursive anchor
// (&x {self: *x}) links the node graph into a cycle that would
// otherwise recurse until the stack burst.
const yamlMaxDepth = 100

func yamlNodeToValue(n *yaml3.Node, steps *int) (any, error) {
	return yamlNodeAt(n, 0, steps)
}

func yamlNodeAt(n *yaml3.Node, depth int, steps *int) (any, error) {
	if n == nil {
		return nil, nil
	}
	// Step budget before the depth bail — same rule as the value
	// walkers: every recursive call burns a step so a wide
	// structure at the cap can't walk unbounded.
	if stepBudgetExhausted(steps) {
		// Depth alone can't catch billion-laughs: every alias
		// re-walks its target, multiplying visits per level while
		// staying shallow. The shared counter errors the decode.
		return nil, fmt.Errorf("yaml: decode exceeds %d node steps (billion-laughs alias expansion?)", walkMaxSteps)
	}
	if depth > yamlMaxDepth {
		return nil, fmt.Errorf("yaml: nesting exceeds %d levels (anchor cycle?)", yamlMaxDepth)
	}
	if n.Kind == yaml3.DocumentNode {
		if len(n.Content) == 0 {
			return nil, nil
		}
		return yamlNodeAt(n.Content[0], depth+1, steps)
	}
	switch n.Kind {
	case yaml3.MappingNode:
		nPairs := len(n.Content) / 2
		m := NewOMapCap(nPairs)
		// Resolve each key once via yamlScalarKey into a stack-backed
		// buffer for normal mappings (<=16 keys) instead of re-resolving
		// alias chains up to 3x across merge detection, explicit collection,
		// and value decoding.
		var keyBuf [16]*yaml3.Node
		var keys []*yaml3.Node
		if nPairs <= len(keyBuf) {
			keys = keyBuf[:nPairs]
		} else {
			keys = make([]*yaml3.Node, nPairs)
		}
		hasMerge := false
		for i := range nPairs {
			kn, err := yamlScalarKey(n.Content[2*i])
			if err != nil {
				return nil, err
			}
			keys[i] = kn
			if isYAMLMergeKey(kn) {
				hasMerge = true
			}
		}
		var explicit map[string]bool
		if hasMerge {
			explicit = make(map[string]bool, nPairs)
			for _, kn := range keys {
				if !isYAMLMergeKey(kn) {
					explicit[kn.Value] = true
				}
			}
		}
		for i, kn := range keys {
			vn := n.Content[2*i+1]
			if isYAMLMergeKey(kn) {
				if err := yamlMergeInto(m, vn, explicit, depth+1, steps); err != nil {
					return nil, err
				}
				continue
			}
			v, err := yamlNodeAt(vn, depth+1, steps)
			if err != nil {
				return nil, err
			}
			m.Set(kn.Value, v)
		}
		return m, nil
	case yaml3.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := yamlNodeAt(c, depth+1, steps)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml3.ScalarNode:
		switch n.Tag {
		case "!!int":
			if hasExplicitIntBase(n.Value) {
				if i, err := strconv.ParseInt(n.Value, 0, 64); err == nil {
					return i, nil
				}
				if u, err := strconv.ParseUint(n.Value, 0, 64); err == nil {
					return u, nil
				}
			}
			// YAML 1.2 Core Schema: only explicit 0x/0o/0b prefixes use
			// non-decimal bases; leading-zero digits like "08"/"09"/"010"
			// parse as decimal (matching parser_expr.go). Strip valid
			// digit-separating underscores (e.g. "1_000" -> "1000") since
			// strconv.ParseInt(..., 10, 64) rejects '_'.
			dec, ok := stripYAMLDecimalUnderscores(n.Value)
			if !ok {
				return n.Value, nil
			}
			if i, err := strconv.ParseInt(dec, 10, 64); err == nil {
				return i, nil
			}
			// (MaxInt64, MaxUint64] stays an exact uint64 — the
			// engine's asUint64/numMag machinery carries it; the
			// sign-less ParseUint rejects negatives, which keep
			// the string fallback below.
			if u, err := strconv.ParseUint(dec, 10, 64); err == nil {
				return u, nil
			}
			return n.Value, nil
		case "!!float":
			switch strings.ToLower(n.Value) {
			case ".nan":
				return math.NaN(), nil
			case ".inf", "+.inf":
				return math.Inf(1), nil
			case "-.inf":
				return math.Inf(-1), nil
			}
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
				// yaml.v3 tags leading-zero decimals like "08"/"09"
				// as !!float (they match no YAML 1.1 int pattern) —
				// a digits-only scalar is an int in every practical
				// sense; keep it int64. "1.0"/"1e3" keep float.
				if isDecimalInt(n.Value) {
					if i, ierr := strconv.ParseInt(n.Value, 10, 64); ierr == nil {
						return i, nil
					}
				}
				return f, nil
			}
			return n.Value, nil
		case "!!bool":
			// Strict YAML 1.2 Core Schema: only true/True/TRUE are true;
			// YAML 1.1 scalars (yes/on) intentionally decode as false under !!bool.
			return n.Value == "true" || n.Value == "True" || n.Value == "TRUE", nil
		case "!!null":
			// Every YAML null spelling (~, null, Null, NULL, empty)
			// is nil — returning n.Value leaked the literal "Null"
			// string into templates.
			return nil, nil
		case "":
			if n.Value == "" || n.Value == "null" || n.Value == "~" {
				return nil, nil
			}
			return n.Value, nil
		default:
			return n.Value, nil
		}
	case yaml3.AliasNode:
		return yamlNodeAt(n.Alias, depth+1, steps)
	default:
		return nil, fmt.Errorf("unsupported yaml node kind %v", n.Kind)
	}
}

// yamlScalarKey resolves a mapping key to its scalar node: an alias
// used in key position (*k: val) dereferences to its anchor, and a
// non-scalar key (mapping/sequence) errors instead of silently
// becoming the empty string.
func yamlScalarKey(kn *yaml3.Node) (*yaml3.Node, error) {
	// Dereference alias CHAINS recursively — `*a` where a anchors
	// another alias used to leave an AliasNode in key position and
	// error "not a scalar". Bounded by yamlMaxDepth: alias targets
	// precede their references in document order so chains
	// terminate, but a pathological self-referential anchor must
	// not spin.
	for i := 0; i < yamlMaxDepth && kn != nil && kn.Kind == yaml3.AliasNode; i++ {
		kn = kn.Alias
	}
	if kn == nil {
		return nil, errors.New("yaml: missing mapping key node")
	}
	if kn.Kind != yaml3.ScalarNode {
		return nil, fmt.Errorf("yaml: mapping key is not a scalar (kind %v)", kn.Kind)
	}
	return kn, nil
}

// isYAMLMergeKey reports whether kn is a `<<` merge key. yaml.v3 tags
// the unquoted form !!merge; a PLAIN (unquoted, untagged) scalar whose
// value is "<<" is the same key. A QUOTED "<<" (DoubleQuotedStyle /
// SingleQuotedStyle) is a literal string key, NOT a merge — checking
// Kind+Style keeps `"<<": 1` in a vars file from silently splicing.
func isYAMLMergeKey(kn *yaml3.Node) bool {
	if kn == nil || kn.Kind != yaml3.ScalarNode {
		return false
	}
	return kn.Tag == "!!merge" || (kn.Tag == "" && kn.Style == 0 && kn.Value == "<<")
}

// yamlMergeInto splices the mapping(s) referenced by a `<<` value
// into m. The value is an alias to a mapping (single merge) or a
// sequence of such aliases (multi-merge, earlier sources win per the
// YAML spec). Keys already explicit in the enclosing mapping — or
// already merged from an earlier source — are skipped.
func yamlMergeInto(m *OMap, n *yaml3.Node, explicit map[string]bool, depth int, steps *int) error {
	if stepBudgetExhausted(steps) {
		return fmt.Errorf("yaml: decode exceeds %d node steps (billion-laughs alias expansion?)", walkMaxSteps)
	}
	if depth > yamlMaxDepth {
		return fmt.Errorf("yaml: nesting exceeds %d levels (anchor cycle?)", yamlMaxDepth)
	}
	if n == nil {
		return errors.New("yaml: merge source is nil")
	}
	switch n.Kind {
	case yaml3.AliasNode:
		return yamlMergeInto(m, n.Alias, explicit, depth+1, steps)
	case yaml3.MappingNode:
		v, err := yamlNodeAt(n, depth+1, steps)
		if err != nil {
			return err
		}
		om, ok := v.(*OMap)
		if !ok || om == nil {
			return errors.New("yaml: merge source is not a mapping")
		}
		for _, k := range om.Keys() {
			if explicit[k] {
				continue
			}
			if _, dup := m.Get(k); dup {
				continue
			}
			vv, _ := om.Get(k)
			m.Set(k, vv)
		}
		return nil
	case yaml3.SequenceNode:
		for _, c := range n.Content {
			if err := yamlMergeInto(m, c, explicit, depth+1, steps); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("yaml: unsupported merge source kind %v", n.Kind)
}
