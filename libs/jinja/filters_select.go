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
		} else if n, ok := seqLen(fv); ok && n > 0 {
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
	name := "rejectattr"
	if keep {
		name = "selectattr"
	}
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(args) == 0 {
		return &List{slices.Clone(items)}, nil
	}
	if len(items) == 0 {
		return &List{}, nil
	}
	path := Stringify(args[0])
	testName := ""
	var testArgs []any
	if len(args) > 1 {
		testName = Stringify(args[1])
		testArgs = args[2:]
	}
	var matcher inMatcher
	useInMatcher := false
	if testName == "in" && len(testArgs) > 0 {
		matcher, _, err = newInMatcher(testArgs[0], len(items), name, s.getBudget())
		if err != nil {
			return nil, err
		}
		useInMatcher = true
	}
	var out []any
	for _, it := range items {
		val := selectAttrKey(it, path)
		var ok bool
		if testName == "" {
			ok = Truthy(val)
		} else if useInMatcher {
			ok, err = matcher.match(val)
			if err != nil {
				return nil, err
			}
		} else {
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
	name := "reject"
	if keep {
		name = "select"
	}
	items, err := toSeqBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if items.len() == 0 {
		return &List{}, nil
	}
	var out []any
	if len(args) == 0 {
		// select/reject with no test filters on truthiness —
		// `x | select` keeps Truthy items, `| reject` drops them
		// (previously the whole list passed through unchanged).
		if items.kind == seqStr {
			for _, str := range items.strVal {
				if (str != "") == keep {
					out = append(out, str)
				}
			}
			return &List{out}, nil
		}
		for _, it := range items.anyVal {
			if Truthy(it) == keep {
				out = append(out, it)
			}
		}
		return &List{out}, nil
	}
	testName := Stringify(args[0])
	if testName == "in" && len(args) > 1 {
		matcher, useFast, err := newInMatcher(args[1], items.len(), name, s.getBudget())
		if err != nil {
			return nil, err
		}
		if useFast && matcher.strSet != nil && items.kind == seqStr {
			for _, str := range items.strVal {
				_, hit := matcher.strSet[str]
				if hit == keep {
					out = append(out, str)
				}
			}
			return &List{out}, nil
		}
		for _, it := range items.sliceAny() {
			ok, err := matcher.match(it)
			if err != nil {
				return nil, err
			}
			if ok == keep {
				out = append(out, it)
			}
		}
		return &List{out}, nil
	}
	for _, it := range items.sliceAny() {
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

// inMatcher accelerates `select('in', seq)` / `selectattr(attr, 'in', seq)`
// with an O(1) hash set when the target sequence is all-plain string or int64
// while falling back to seqOps-budgeted binOpBudget("in") for non-matching scalar
// types (e.g. int 1 vs "1" or float 1.0 vs 1) and non-plain targets.
type inMatcher struct {
	strSet map[string]struct{}
	intSet map[int64]struct{}
	target any
	ops    *int
}

func newInMatcher(target any, itemCount int, filterName string, b *renderBudget) (inMatcher, bool, error) {
	ops := b.seqOpsPtr()
	sv, ok := asSeq(target)
	if !ok || sv.len() > maxSeqElems {
		return inMatcher{target: target, ops: ops}, false, nil
	}
	if sv.len() == 0 {
		if err := chargeSeqElems(b.seqElemsPtr(), itemCount, filterName); err != nil {
			return inMatcher{}, false, err
		}
		return inMatcher{strSet: map[string]struct{}{}, target: target, ops: ops}, true, nil
	}
	if seqAllStrings(sv) {
		if err := chargeSeqElems(b.seqElemsPtr(), itemCount+sv.len(), filterName); err != nil {
			return inMatcher{}, false, err
		}
		set := make(map[string]struct{}, sv.len())
		if sv.kind == seqStr {
			for _, s := range sv.strVal {
				set[s] = struct{}{}
			}
		} else {
			for _, it := range sv.anyVal {
				set[it.(string)] = struct{}{}
			}
		}
		return inMatcher{strSet: set, target: target, ops: ops}, true, nil
	}
	if seqAllInt64s(sv) {
		if err := chargeSeqElems(b.seqElemsPtr(), itemCount+sv.len(), filterName); err != nil {
			return inMatcher{}, false, err
		}
		set := make(map[int64]struct{}, sv.len())
		for _, it := range sv.anyVal {
			set[it.(int64)] = struct{}{}
		}
		return inMatcher{intSet: set, target: target, ops: ops}, true, nil
	}
	return inMatcher{target: target, ops: ops}, false, nil
}

func (m inMatcher) match(val any) (bool, error) {
	if m.strSet != nil {
		if len(m.strSet) == 0 {
			return false, nil
		}
		if s, ok := val.(string); ok {
			_, hit := m.strSet[s]
			return hit, nil
		}
	} else if m.intSet != nil {
		if i, ok := asInt64(val); ok {
			_, hit := m.intSet[i]
			return hit, nil
		}
	}
	r, err := binOpBudget("in", val, m.target, m.ops)
	if err != nil {
		return false, err
	}
	b, _ := r.(bool)
	return b, nil
}
