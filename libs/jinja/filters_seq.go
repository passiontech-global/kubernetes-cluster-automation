// filters_seq.go — the sequence/set/dict filter family: unique,
// difference, union, flatten, min, max, zip, dict2items, items2dict.
package jinja

import (
	"fmt"
)

// filterUnique keeps the first occurrence of each element —
// membership is deepEq (whose scalar arm is numEq), so 1 and 1.0
// dedupe together. All-plain-string inputs take the O(N) hash-set
// path: deepEq on two plain strings is plain equality, so first-seen
// dedupe through a set is semantics-free — anything else (1 vs 1.0,
// mixed shapes) stays on the deepEq scan.
func filterUnique(v any) (any, error) {
	return filterUniqueBudget(v, new(int), new(int))
}

func filterUniqueBudget(v any, ops, elems *int) (any, error) {
	if ops == nil {
		ops = new(int)
	}
	if elems == nil {
		elems = new(int)
	}
	items, err := toSeqBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("unique: %w", err)
	}
	if seqAllStrings(items) {
		return dedupStrSeq(items, elems)
	}
	if seqAllInt64s(items) {
		return dedupInt64Slice(items.anyVal, elems)
	}
	out, err := appendUniqueBudget(nil, items.sliceAny(), maxSeqElems, "unique", ops)
	if err != nil {
		return nil, err
	}
	return &List{out}, nil
}

func dedupStrSeq(items seqView, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, items.len(), "unique"); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, min(items.len(), maxSeqElems))
	out, err := appendUniqueStrs(nil, seen, items, "unique")
	if err != nil {
		return nil, err
	}
	return &List{out}, nil
}

func dedupInt64Slice(items []any, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, len(items), "unique"); err != nil {
		return nil, err
	}
	seen := make(map[int64]struct{}, min(len(items), maxSeqElems))
	var out []any
	for _, it := range items {
		val := it.(int64)
		if _, dup := seen[val]; !dup {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("unique: output exceeds %d elements", maxSeqElems)
			}
			seen[val] = struct{}{}
			out = append(out, it)
		}
	}
	return &List{out}, nil
}

// filterDifference drops every element that deep-equals a member of
// the exclusion list (args[0]). Both operands all-plain-string →
// hash-set membership (equality, like deepEq's string arm); the
// deepEq scan would be O(len(v)×len(excl)).
func filterDifference(v any, args []any) (any, error) {
	return filterDifferenceBudget(v, args, new(int), new(int))
}

func filterDifferenceBudget(v any, args []any, ops, elems *int) (any, error) {
	if ops == nil {
		ops = new(int)
	}
	if elems == nil {
		elems = new(int)
	}
	items, err := toSeqBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("difference: %w", err)
	}
	var excl seqView
	if len(args) > 0 {
		excl, err = toSeqBounded(args[0], maxSeqElems)
		if err != nil {
			return nil, fmt.Errorf("difference: %w", err)
		}
	}
	if seqAllStrings(items) && seqAllStrings(excl) {
		return diffStrSeq(items, excl, elems)
	}
	if seqAllInt64s(items) && seqAllInt64s(excl) {
		return diffInt64Slice(items.anyVal, excl.anyVal, elems)
	}
	exclAny := excl.sliceAny()
	var out []any
	for _, it := range items.sliceAny() {
		hit, err := containsDeepEqBudget(exclAny, it, ops, "difference")
		if err != nil {
			return nil, err
		}
		if !hit {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
			}
			out = append(out, it)
		}
	}
	return &List{out}, nil
}

func diffStrSeq(items, excl seqView, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, items.len()+excl.len(), "difference"); err != nil {
		return nil, err
	}
	drop := make(map[string]struct{}, excl.len())
	if excl.kind == seqStr {
		for _, s := range excl.strVal {
			drop[s] = struct{}{}
		}
	} else {
		for _, e := range excl.anyVal {
			drop[e.(string)] = struct{}{}
		}
	}
	var out []any
	if items.kind == seqStr {
		for _, s := range items.strVal {
			if _, hit := drop[s]; !hit {
				if len(out) >= maxSeqElems {
					return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
				}
				out = append(out, s)
			}
		}
		return &List{out}, nil
	}
	for _, it := range items.anyVal {
		if _, hit := drop[it.(string)]; !hit {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
			}
			out = append(out, it)
		}
	}
	return &List{out}, nil
}

func diffInt64Slice(items, excl []any, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, len(items)+len(excl), "difference"); err != nil {
		return nil, err
	}
	drop := make(map[int64]struct{}, len(excl))
	for _, e := range excl {
		drop[e.(int64)] = struct{}{}
	}
	var out []any
	for _, it := range items {
		if _, hit := drop[it.(int64)]; !hit {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
			}
			out = append(out, it)
		}
	}
	return &List{out}, nil
}

// filterUnion is the ansible set union: unique elements across ALL
// operands — the seed operand's own duplicates collapse too,
// keeping the first occurrence of each value. Every operand
// all-plain-string → one shared hash set across the sweep.
func filterUnion(v any, args []any) (any, error) {
	return filterUnionBudget(v, args, new(int), new(int))
}

func filterUnionBudget(v any, args []any, ops, elems *int) (any, error) {
	if ops == nil {
		ops = new(int)
	}
	if elems == nil {
		elems = new(int)
	}
	seed, err := toSeqBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("union: %w", err)
	}
	rest := make([]seqView, len(args))
	allStrings := seqAllStrings(seed)
	allInts := seqAllInt64s(seed)
	totalLen := seed.len()
	for i, a := range args {
		rest[i], err = toSeqBounded(a, maxSeqElems)
		if err != nil {
			return nil, fmt.Errorf("union: %w", err)
		}
		totalLen += rest[i].len()
		if allStrings && !seqAllStrings(rest[i]) {
			allStrings = false
		}
		if allInts && !seqAllInt64s(rest[i]) {
			allInts = false
		}
	}
	if allInts {
		return unionInt64Seqs(seed, rest, totalLen, elems)
	}
	if allStrings {
		return unionStrSeqs(seed, rest, totalLen, elems)
	}
	out, err := appendUniqueBudget(nil, seed.sliceAny(), maxSeqElems, "union", ops)
	if err != nil {
		return nil, err
	}
	for _, items := range rest {
		out, err = appendUniqueBudget(out, items.sliceAny(), maxSeqElems, "union", ops)
		if err != nil {
			return nil, err
		}
	}
	return &List{out}, nil
}

func unionStrSeqs(seed seqView, rest []seqView, totalLen int, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, totalLen, "union"); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, min(seed.len(), maxSeqElems))
	out, err := appendUniqueStrs(nil, seen, seed, "union")
	if err != nil {
		return nil, err
	}
	for _, items := range rest {
		out, err = appendUniqueStrs(out, seen, items, "union")
		if err != nil {
			return nil, err
		}
	}
	return &List{out}, nil
}

func unionInt64Seqs(seed seqView, rest []seqView, totalLen int, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, totalLen, "union"); err != nil {
		return nil, err
	}
	seen := make(map[int64]struct{}, min(seed.len(), maxSeqElems))
	var out []any
	add := func(items []any) error {
		for _, it := range items {
			val := it.(int64)
			if _, dup := seen[val]; !dup {
				if len(out) >= maxSeqElems {
					return fmt.Errorf("union: output exceeds %d elements", maxSeqElems)
				}
				seen[val] = struct{}{}
				out = append(out, it)
			}
		}
		return nil
	}
	if err := add(seed.anyVal); err != nil {
		return nil, err
	}
	for _, items := range rest {
		if err := add(items.anyVal); err != nil {
			return nil, err
		}
	}
	return &List{out}, nil
}

func appendUniqueStrs(out []any, seen map[string]struct{}, sv seqView, filter string) ([]any, error) {
	if sv.kind == seqStr {
		for _, val := range sv.strVal {
			if _, dup := seen[val]; !dup {
				if len(out) >= maxSeqElems {
					return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
				}
				seen[val] = struct{}{}
				out = append(out, val)
			}
		}
		return out, nil
	}
	for _, it := range sv.anyVal {
		val := it.(string)
		if _, dup := seen[val]; !dup {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
			}
			seen[val] = struct{}{}
			out = append(out, it)
		}
	}
	return out, nil
}

// toSeqBounded adapts v to a seqView without boxing []string or *OMap
// keys into []any when callers can consume string slices directly.
func toSeqBounded(v any, maxElems int) (seqView, error) {
	if sv, ok := asSeq(v); ok {
		if sv.len() > maxElems {
			return seqView{}, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return sv, nil
	}
	if mv, ok := asMap(v); ok {
		if mv.len() > maxElems {
			return seqView{}, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return seqView{kind: seqStr, strVal: mv.keys()}, nil
	}
	items, err := toIterBounded(v, maxElems)
	if err != nil {
		return seqView{}, err
	}
	return seqView{kind: seqAny, anyVal: items}, nil
}

func seqAllStrings(sv seqView) bool {
	return sv.kind == seqStr || allPlain[string](sv.anyVal)
}

func seqAllInt64s(sv seqView) bool {
	if sv.kind == seqStr {
		return len(sv.strVal) == 0
	}
	return allPlain[int64](sv.anyVal)
}

// allPlain reports whether every element is exactly T (string or int64) —
// the gate for the O(N) hash-set dedupe fast paths. Any other type
// (named string, float64, bool, uint64) disqualifies the input so
// membership keeps running through deepEq (1 == 1.0 still dedupes).
func allPlain[T string | int64](items []any) bool {
	for _, it := range items {
		if _, ok := it.(T); !ok {
			return false
		}
	}
	return true
}

// appendUnique appends every item of items not already present in
// out, preserving first-occurrence order — the shared core of
// unique/union (the three filters used to spell the same nested
// deepEq loop out three times).
func appendUnique(out, items []any, limit int, filter string) ([]any, error) {
	return appendUniqueBudget(out, items, limit, filter, new(int))
}

func appendUniqueBudget(out, items []any, limit int, filter string, ops *int) ([]any, error) {
	for _, it := range items {
		hit, err := containsDeepEqBudget(out, it, ops, filter)
		if err != nil {
			return nil, err
		}
		if !hit {
			if limit > 0 && len(out) >= limit {
				return nil, fmt.Errorf("%s: output exceeds %d elements", filter, limit)
			}
			out = append(out, it)
		}
	}
	return out, nil
}

func chargeSeqElems(elems *int, n int, filter string) error {
	if elems == nil || n <= 0 {
		return nil
	}
	const maxRenderSeqElems = 10_000_000
	if *elems >= maxRenderSeqElems || n > maxRenderSeqElems-*elems {
		*elems = maxRenderSeqElems + 1
		return fmt.Errorf("%s: sequence element budget exceeded (%d)", filter, maxRenderSeqElems)
	}
	*elems += n
	return nil
}

// containsDeepEqBudget reports whether v deep-equals any element of list,
// charging each comparison and its deepEq walk steps against ops and
// failing cleanly once maxSeqCompareOps is exceeded.
func containsDeepEqBudget(list []any, v any, ops *int, filter string) (bool, error) {
	for _, e := range list {
		eq, err := deepEqBudget(v, e, ops, filter)
		if err != nil {
			return false, err
		}
		if eq {
			return true, nil
		}
	}
	return false, nil
}

// filterDict2Items renders a mapping as [key,value] pair items —
// *OMap in insertion order, plain Go maps sorted (deterministic).
func filterDict2Items(v any) (any, error) {
	mv, ok := asMap(v)
	if !ok {
		return &List{}, nil
	}
	if mv.kind == mapOMap {
		return &List{mv.om.Items()}, nil
	}
	keys := mv.keys()
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		p := NewOMapCap(2)
		p.Set("key", k)
		val, _ := mv.get(k)
		p.Set("value", val)
		out = append(out, p)
	}
	return &List{out}, nil
}

// filterItems2Dict is ansible items2dict(items, key_name='key',
// value_name='value') — the kwargs pick which pair fields become
// dict key/value; positionals follow the ansible signature.
// Non-mapping items are skipped (asMapping below).
func filterItems2Dict(v any, args []any, kw map[string]any) (any, error) {
	ap := argParser{args: args, kw: kw}
	keyName := ap.strArg("key_name", 0, "key")
	valueName := ap.strArg("value_name", 1, "value")
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("items2dict: %w", err)
	}
	m := NewOMapCap(len(items))
	for _, it := range items {
		// mapLookup accepts *OMap AND the Go-native maps a vars-file
		// decode produces — items2dict over YAML data must not
		// silently drop plain-map entries. Two single-key probes, so
		// the sorted view asMapping builds per item is pure waste.
		if !isMappingValue(it) {
			continue
		}
		k, _ := mapLookup(it, keyName)
		val, _ := mapLookup(it, valueName)
		m.Set(Stringify(k), val)
	}
	return m, nil
}

// filterFlattenBudget recursively expands nested lists into one flat list.
func filterFlattenBudget(v any, steps *int) (any, error) {
	if steps == nil {
		steps = new(int)
	}
	var out []any
	var rec func(x any, depth int) error
	rec = func(x any, depth int) error {
		if stepBudgetExhausted(steps) {
			return fmt.Errorf("flatten: walk exceeds %d steps (branching cycle or DAG?)", walkMaxSteps)
		}
		// Only real lists nest. ToIter char-splits strings and
		// dumps map keys, so routing everything through it
		// turned ["ab","cd"] into [a b c d]; a dict is an atom.
		sv, ok := asSeq(x)
		if !ok {
			if len(out) >= flattenMaxOut {
				return fmt.Errorf("flatten: output exceeds %d elements", flattenMaxOut)
			}
			out = append(out, x)
			return nil
		}
		items := sv.sliceAny()
		if depth >= flattenMaxDepth {
			// Depth cap keeps a self-referential list from
			// recursing forever — keep the tail unexpanded.
			if len(out)+len(items) > flattenMaxOut {
				return fmt.Errorf("flatten: output exceeds %d elements", flattenMaxOut)
			}
			out = append(out, items...)
			return nil
		}
		for _, it := range items {
			if err := rec(it, depth+1); err != nil {
				return err
			}
			if len(out) > flattenMaxOut {
				// A BRANCHING cycle (l.V=[l,l]) never nears
				// the depth cap yet doubles output per level —
				// budget total elements, not just depth.
				return fmt.Errorf("flatten: output exceeds %d elements", flattenMaxOut)
			}
		}
		return nil
	}
	if err := rec(v, 0); err != nil {
		return nil, err
	}
	return &List{out}, nil
}

// filterMinMax is min (wantMax=false) / max (wantMax=true): the
// extreme element under minMaxLess — numeric when both operands are
// numbers, lexical on the string form otherwise. Empty input yields
// the named Undefined like jinja2's undefined-on-empty.
func filterMinMax(v any, name string, wantMax bool) (any, error) {
	l, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(l) == 0 {
		return Undefined{name}, nil
	}
	best := l[0]
	for _, it := range l[1:] {
		if wantMax {
			if minMaxLess(best, it) {
				best = it
			}
		} else if minMaxLess(it, best) {
			best = it
		}
	}
	return best, nil
}

// filterZip pairs the i-th element of every operand into a tuple —
// length is the SHORTEST input (python zip parity).
func filterZip(v any, args []any) (any, error) {
	first, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("zip: %w", err)
	}
	lists := make([][]any, 1, 1+len(args))
	lists[0] = first
	for _, a := range args {
		l, err := toIterBounded(a, maxSeqElems)
		if err != nil {
			return nil, fmt.Errorf("zip: %w", err)
		}
		lists = append(lists, l)
	}
	minLen := -1
	for _, l := range lists {
		if minLen < 0 || len(l) < minLen {
			minLen = len(l)
		}
	}
	if minLen > 0 && len(lists) > 0 && minLen > maxSeqElems/len(lists) {
		return nil, fmt.Errorf("zip: result exceeds max %d elements", maxSeqElems)
	}
	out := make([]any, 0, max(minLen, 0))
	for i := 0; i < minLen; i++ {
		pair := make([]any, len(lists))
		for j, l := range lists {
			pair[j] = l[i]
		}
		out = append(out, &List{pair})
	}
	return &List{out}, nil
}
