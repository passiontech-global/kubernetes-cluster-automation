// filters_select.go — the map/select/reject filter family:
// attribute-path walking (selectAttrKey) plus per-item
// filter/test application over an iterable.
package jinja

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func seqElemLen(v any) int {
	switch t := v.(type) {
	case *List:
		if t == nil {
			return 0
		}
		return len(t.V)
	case []any:
		return len(t)
	case []string:
		return len(t)
	}
	return 0
}

func filterMap(v any, args []any, kw map[string]any, s *scope) (any, error) {
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("map: %w", err)
	}
	// map(attribute='x'[, default=y]) — presence decides, not
	// nil-ness: default=none maps missing attributes to a literal
	// None, which the old kw["default"] != nil check dropped.
	if attr, ok := kw["attribute"]; ok {
		_, hasDefault := kw["default"]
		out := make([]any, 0, len(items))
		for _, it := range items {
			got := selectAttrKey(it, Stringify(attr))
			if _, u := got.(Undefined); u && hasDefault {
				got = kw["default"]
			}
			out = append(out, got)
		}
		return &List{out}, nil
	}
	if len(args) == 0 {
		// Clone like `|list` — ToIter hands back the LIVE backing
		// slice; wrapping it unchecked aliases the caller's value.
		return &List{slices.Clone(items)}, nil
	}
	name := Stringify(args[0])
	// map('basename') / map('regex_replace', p, r) — filter by name.
	// kw travels with the call so keyword-taking filters (e.g.
	// map('default', x, default=none)) keep working. Only an
	// UNKNOWN filter falls back to the attribute/method read: a
	// runtime error inside a known filter (bad regex, bad JSON,
	// divide by zero) must surface, not degrade to Undefined.
	out := make([]any, 0, len(items))
	var totalBytes, totalElems int
	for _, it := range items {
		fv, err := applyFilter(name, it, args[1:], kw, s)
		if err != nil {
			if errors.Is(err, errUnknownFilter) {
				out = append(out, getAttr(it, name))
				continue
			}
			return nil, err
		}
		if str, ok := fv.(string); ok {
			totalBytes += len(str)
			if totalBytes > maxStringBytes {
				return nil, fmt.Errorf("map(%s): cumulative output exceeds %d bytes", name, maxStringBytes)
			}
		} else if n := seqElemLen(fv); n > 0 {
			totalElems += n
			if totalElems > maxSeqElems {
				return nil, fmt.Errorf("map(%s): cumulative nested elements exceed %d", name, maxSeqElems)
			}
		}
		out = append(out, fv)
	}
	return &List{out}, nil
}

func selectAttrKey(v any, path string) any {
	cur := v
	for seg := range strings.SplitSeq(path, ".") {
		if allDigits(seg) && !isMappingValue(cur) {
			i, err := strconv.ParseInt(seg, 10, 64)
			if err != nil {
				return Undefined{seg}
			}
			next, err := getIndex(cur, i)
			if err != nil {
				return Undefined{seg}
			}
			cur = next
		} else {
			cur = getAttr(cur, seg)
		}
		if _, u := cur.(Undefined); u {
			return cur
		}
	}
	return cur
}

func filterSelectAttr(v any, args []any, keep bool, s *scope) (any, error) {
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		name := "rejectattr"
		if keep {
			name = "selectattr"
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(args) == 0 {
		return &List{slices.Clone(items)}, nil
	}
	path := Stringify(args[0])
	testName := ""
	var testArgs []any
	if len(args) > 1 {
		testName = Stringify(args[1])
		testArgs = args[2:]
	}
	var out []any
	for _, it := range items {
		val := selectAttrKey(it, path)
		var ok bool
		if testName == "" {
			ok = Truthy(val)
		} else {
			var err error
			ok, err = runTestInScope(testName, val, testArgs, s)
			if err != nil {
				return nil, err
			}
		}
		if ok == keep {
			out = append(out, it)
		}
	}
	return &List{out}, nil
}

func filterTest(v any, args []any, keep bool, s *scope) (any, error) {
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		name := "reject"
		if keep {
			name = "select"
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var out []any
	if len(args) == 0 {
		// select/reject with no test filters on truthiness —
		// `x | select` keeps Truthy items, `| reject` drops them
		// (previously the whole list passed through unchanged).
		for _, it := range items {
			if Truthy(it) == keep {
				out = append(out, it)
			}
		}
		return &List{out}, nil
	}
	testName := Stringify(args[0])
	for _, it := range items {
		ok, err := runTestInScope(testName, it, args[1:], s)
		if err != nil {
			return nil, err
		}
		if ok == keep {
			out = append(out, it)
		}
	}
	return &List{out}, nil
}
