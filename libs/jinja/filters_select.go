// filters_select.go — the map/select/reject filter family:
// attribute-path walking (selectAttrKey) plus per-item
// filter/test application over an iterable.
package jinja

import (
	"errors"
	"fmt"
	"math/bits"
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
	active := map[any]bool{}
	for _, it := range items {
		fv, err := applyFilter(name, it, args[1:], kw, s)
		if err != nil {
			if errors.Is(err, errUnknownFilter) {
				out = append(out, getAttr(it, name))
				continue
			}
			return nil, err
		}
		if err := chargeMapValue(fv, name, 0, active, &totalElems, &totalBytes); err != nil {
			return nil, err
		}
		out = append(out, fv)
	}
	return &List{out}, nil
}

func chargeMapValue(v any, name string, depth int, active map[any]bool, totalElems, totalBytes *int) error {
	if depth > walkMaxDepth {
		return nil
	}
	if str, ok := v.(string); ok {
		*totalBytes += len(str)
		if *totalBytes > maxStringBytes {
			return fmt.Errorf("map(%s): cumulative output exceeds %d bytes", name, maxStringBytes)
		}
		return nil
	}
	if r, ok := v.(intRange); ok {
		*totalElems += r.count
		if *totalElems > maxSeqElems {
			return fmt.Errorf("map(%s): cumulative nested elements exceed %d", name, maxSeqElems)
		}
		return nil
	}
	if l, ok := v.(*List); ok && l != nil {
		if active[l] {
			return nil
		}
		active[l] = true
		defer delete(active, l)
	} else if m, ok := v.(*OMap); ok && m != nil {
		if active[m] {
			return nil
		}
		active[m] = true
		defer delete(active, m)
	}
	if sv, ok := asSeq(v); ok {
		n := sv.len()
		*totalElems += n
		if *totalElems > maxSeqElems {
			return fmt.Errorf("map(%s): cumulative nested elements exceed %d", name, maxSeqElems)
		}
		for i := range n {
			if err := chargeMapValue(sv.at(i), name, depth+1, active, totalElems, totalBytes); err != nil {
				return err
			}
		}
		return nil
	}
	if mv, ok := asMap(v); ok {
		*totalElems += mv.len()
		if *totalElems > maxSeqElems {
			return fmt.Errorf("map(%s): cumulative nested elements exceed %d", name, maxSeqElems)
		}
		for _, k := range mv.keys() {
			*totalBytes += len(k)
			if *totalBytes > maxStringBytes {
				return fmt.Errorf("map(%s): cumulative output exceeds %d bytes", name, maxStringBytes)
			}
			val, _ := mv.get(k)
			if err := chargeMapValue(val, name, depth+1, active, totalElems, totalBytes); err != nil {
				return err
			}
		}
	}
	return nil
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
		if items.kind == seqRange {
			for i := range items.rngVal.count {
				val := items.rngVal.intAt(i)
				if (val != 0) == keep {
					out = append(out, val)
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
		if useFast && items.kind == seqStr && (matcher.hasOnlyStr || matcher.strSet != nil) {
			return filterSeqStrIn(items.strVal, matcher, keep), nil
		}
		if items.kind == seqRange {
			if useFast && matcher.hasRng {
				for i := range items.rngVal.count {
					val := items.rngVal.intAt(i)
					if matcher.rng.contains(val) == keep {
						out = append(out, val)
					}
				}
				return &List{out}, nil
			}
			for i := range items.rngVal.count {
				it := items.rngVal.intAt(i)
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
	for i := range items.len() {
		it := items.at(i)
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
// with an O(1) hash set (or single-value equality when all targets match) when
// the target sequence is all-plain string or int64 while falling back to
// seqOps-budgeted binOpBudget("in") for non-matching scalar types (e.g. int 1
// vs "1" or float 1.0 vs 1) and non-plain targets.
type inMatcher struct {
	strSet     map[string]struct{}
	intSet     map[int64]struct{}
	onlyStr    string
	onlyStrAny any
	hasOnlyStr bool
	onlyInt    int64
	hasOnlyInt bool
	rng        intRange
	hasRng     bool
	target     any
	ops        *int
}

func boxCachedStr(s string, prevStr *string, prevAny *any) any {
	if *prevAny != nil && s == *prevStr {
		return *prevAny
	}
	v := any(s)
	*prevStr = s
	*prevAny = v
	return v
}

func filterSeqStrIn(strs []string, matcher inMatcher, keep bool) *List {
	if matcher.hasOnlyStr {
		target := matcher.onlyStr
		matched := 0
		for _, s := range strs {
			if (s == target) == keep {
				matched++
			}
		}
		if matched == 0 {
			return &List{}
		}
		out := make([]any, matched)
		if keep {
			onlyAny := matcher.onlyStrAny
			for j := range out {
				out[j] = onlyAny
			}
			return &List{out}
		}
		var prevStr string
		var prevAny any
		j := 0
		for _, s := range strs {
			if s != target {
				out[j] = boxCachedStr(s, &prevStr, &prevAny)
				j++
			}
		}
		return &List{out}
	}
	if len(matcher.strSet) == 0 {
		if keep {
			return &List{}
		}
		out := make([]any, len(strs))
		var prevStr string
		var prevAny any
		for i, s := range strs {
			out[i] = boxCachedStr(s, &prevStr, &prevAny)
		}
		return &List{out}
	}
	var stackMask [16]uint64
	mask := stackMask[:]
	if len(strs) > len(stackMask)*64 {
		mask = make([]uint64, (len(strs)+63)/64)
	}
	matched := 0
	for i, s := range strs {
		_, hit := matcher.strSet[s]
		if hit == keep {
			mask[i>>6] |= uint64(1) << (uint(i) & 63)
			matched++
		}
	}
	if matched == 0 {
		return &List{}
	}
	out := make([]any, matched)
	var prevStr string
	var prevAny any
	j := 0
	for w, word := range mask {
		base := w * 64
		for word != 0 {
			b := bits.TrailingZeros64(word)
			out[j] = boxCachedStr(strs[base+b], &prevStr, &prevAny)
			j++
			word &= word - 1
		}
	}
	return &List{out}
}

func seqStrAllEqual(sv seqView) (string, any, bool) {
	if sv.kind == seqStr {
		first := sv.strVal[0]
		for _, s := range sv.strVal[1:] {
			if s != first {
				return "", nil, false
			}
		}
		return first, first, true
	}
	firstAny := sv.anyVal[0]
	first := firstAny.(string)
	for _, it := range sv.anyVal[1:] {
		if it.(string) != first {
			return "", nil, false
		}
	}
	return first, firstAny, true
}

func seqInt64AllEqual(items []any) (int64, bool) {
	first, _ := asPlainInt64(items[0])
	for _, it := range items[1:] {
		v, _ := asPlainInt64(it)
		if v != first {
			return 0, false
		}
	}
	return first, true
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
	if sv.kind == seqRange {
		if err := chargeSeqElems(b.seqElemsPtr(), itemCount+sv.len(), filterName); err != nil {
			return inMatcher{}, false, err
		}
		return inMatcher{rng: sv.rngVal, hasRng: true, target: target, ops: ops}, true, nil
	}
	if seqAllStrings(sv) {
		if err := chargeSeqElems(b.seqElemsPtr(), itemCount+sv.len(), filterName); err != nil {
			return inMatcher{}, false, err
		}
		if only, onlyAny, uniform := seqStrAllEqual(sv); uniform {
			return inMatcher{onlyStr: only, onlyStrAny: onlyAny, hasOnlyStr: true, target: target, ops: ops}, true, nil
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
		if only, uniform := seqInt64AllEqual(sv.anyVal); uniform {
			return inMatcher{onlyInt: only, hasOnlyInt: true, target: target, ops: ops}, true, nil
		}
		set := make(map[int64]struct{}, sv.len())
		for _, it := range sv.anyVal {
			v, _ := asPlainInt64(it)
			set[v] = struct{}{}
		}
		return inMatcher{intSet: set, target: target, ops: ops}, true, nil
	}
	return inMatcher{target: target, ops: ops}, false, nil
}

func (m inMatcher) match(val any) (bool, error) {
	if m.hasOnlyStr {
		if s, ok := val.(string); ok {
			return s == m.onlyStr, nil
		}
	} else if m.strSet != nil {
		if len(m.strSet) == 0 {
			return false, nil
		}
		if s, ok := val.(string); ok {
			_, hit := m.strSet[s]
			return hit, nil
		}
	} else if m.hasRng {
		if i, ok := asInt64(val); ok {
			return m.rng.contains(i), nil
		}
	} else if m.hasOnlyInt {
		if i, ok := asInt64(val); ok {
			return i == m.onlyInt, nil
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
