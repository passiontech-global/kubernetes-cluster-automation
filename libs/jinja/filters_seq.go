// filters_seq.go — the sequence/set/dict filter family: unique,
// difference, union, flatten, min, max, zip, dict2items, items2dict.
package jinja

import (
	"fmt"
	"slices"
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
		return dedupInt64Seq(items, elems)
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
	hint := items.len()
	if hint >= 1024 && seqStrUniformPrefix(items, 64) {
		hint = 256
	}
	seen := make(map[string]struct{}, min(hint, maxSeqElems))
	out, err := appendUniqueStrs(nil, seen, items, 0, "unique")
	if err != nil {
		return nil, err
	}
	return &List{out}, nil
}

func seqStrUniformPrefix(sv seqView, n int) bool {
	if sv.kind == seqStr {
		first := sv.strVal[0]
		for _, s := range sv.strVal[1:min(n, len(sv.strVal))] {
			if s != first {
				return false
			}
		}
		return true
	}
	first := sv.anyVal[0].(string)
	for _, it := range sv.anyVal[1:min(n, len(sv.anyVal))] {
		if it.(string) != first {
			return false
		}
	}
	return true
}

func growSeqOut(out []any, remInSlice, extraCap int) []any {
	if len(out) < 1024 {
		want := min(max(cap(out)*2, 16), 1024)
		if want <= len(out) {
			want = len(out) + 1
		}
		return slices.Grow(out, min(want, maxSeqElems)-len(out))
	}
	return slices.Grow(out, min(remInSlice+extraCap, maxSeqElems-len(out)))
}

const (
	int64StackBits = 1024 // [16]uint64 = 128B stack bitset for small non-negative ints
	int64MaxBitCap = 4_194_304
)

// int64Seen deduplicates int64 values via a pointerless bitset for dense
// non-negative values in [0, wantCap) and a lazily allocated map otherwise.
type int64Seen struct {
	stackBits    [int64StackBits / 64]uint64
	heapBits     []uint64
	wantCap      uint64
	fallbackHint int
	fallback     map[int64]struct{}
}

func newInt64Seen(hint int) int64Seen {
	var wantCap uint64 = int64StackBits
	if hint > int64StackBits {
		wantCap = uint64(min(hint*2, int64MaxBitCap))
	}
	return int64Seen{
		wantCap:      wantCap,
		fallbackHint: hint,
	}
}

func (s *int64Seen) add(val int64) bool {
	if val >= 0 {
		u := uint64(val)
		if u < int64StackBits {
			w := u >> 6
			mask := uint64(1) << (u & 63)
			if s.stackBits[w]&mask != 0 {
				return false
			}
			s.stackBits[w] |= mask
			return true
		}
		if u < s.wantCap {
			if s.heapBits == nil {
				s.heapBits = make([]uint64, (s.wantCap-int64StackBits+63)/64)
			}
			rel := u - int64StackBits
			w := rel >> 6
			mask := uint64(1) << (rel & 63)
			if s.heapBits[w]&mask != 0 {
				return false
			}
			s.heapBits[w] |= mask
			return true
		}
	}
	if s.fallback == nil {
		s.fallback = make(map[int64]struct{}, min(s.fallbackHint, maxSeqElems))
	}
	if _, dup := s.fallback[val]; dup {
		return false
	}
	s.fallback[val] = struct{}{}
	return true
}

func (s *int64Seen) has(val int64) bool {
	if val >= 0 {
		u := uint64(val)
		if u < int64StackBits {
			return s.stackBits[u>>6]&(uint64(1)<<(u&63)) != 0
		}
		if u < s.wantCap {
			if s.heapBits == nil {
				return false
			}
			rel := u - int64StackBits
			return s.heapBits[rel>>6]&(uint64(1)<<(rel&63)) != 0
		}
	}
	if s.fallback == nil {
		return false
	}
	_, hit := s.fallback[val]
	return hit
}

func appendUniqueInt64s(out []any, seen *int64Seen, sv seqView, extraCap int, filter string) ([]any, error) {
	if sv.kind == seqRange {
		n := sv.rngVal.count
		for i := range n {
			val := sv.rngVal.intAt(i)
			if seen.add(val) {
				if len(out) >= maxSeqElems {
					return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
				}
				if len(out) == cap(out) {
					out = growSeqOut(out, n-i, extraCap)
				}
				out = append(out, val)
			}
		}
		return out, nil
	}
	for i, it := range sv.anyVal {
		val, _ := asPlainInt64(it)
		if seen.add(val) {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
			}
			if len(out) == cap(out) {
				out = growSeqOut(out, len(sv.anyVal)-i, extraCap)
			}
			out = append(out, it)
		}
	}
	return out, nil
}

func dedupInt64Seq(items seqView, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, items.len(), "unique"); err != nil {
		return nil, err
	}
	seen := newInt64Seen(items.len())
	out, err := appendUniqueInt64s(nil, &seen, items, 0, "unique")
	if err != nil {
		return nil, err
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
		return diffInt64Seq(items, excl, elems)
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
	if items.len() == 0 {
		return &List{}, nil
	}
	hint := excl.len()
	if hint >= 1024 && seqStrUniformPrefix(excl, 64) {
		hint = 256
	}
	drop := make(map[string]struct{}, hint)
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

func diffInt64Seq(items, excl seqView, elems *int) (*List, error) {
	if err := chargeSeqElems(elems, items.len()+excl.len(), "difference"); err != nil {
		return nil, err
	}
	if items.len() == 0 {
		return &List{}, nil
	}
	drop := newInt64Seen(excl.len())
	if excl.kind == seqRange {
		for i := range excl.rngVal.count {
			drop.add(excl.rngVal.intAt(i))
		}
	} else {
		for _, e := range excl.anyVal {
			val, _ := asPlainInt64(e)
			drop.add(val)
		}
	}
	var out []any
	if items.kind == seqRange {
		n := items.rngVal.count
		for i := range n {
			val := items.rngVal.intAt(i)
			if !drop.has(val) {
				if len(out) >= maxSeqElems {
					return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
				}
				if len(out) == cap(out) {
					out = growSeqOut(out, n-i, 0)
				}
				out = append(out, val)
			}
		}
		return &List{out}, nil
	}
	for i, it := range items.anyVal {
		val, _ := asPlainInt64(it)
		if !drop.has(val) {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("difference: output exceeds %d elements", maxSeqElems)
			}
			if len(out) == cap(out) {
				out = growSeqOut(out, len(items.anyVal)-i, 0)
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
	var restBuf [4]seqView
	var rest []seqView
	if len(args) <= len(restBuf) {
		rest = restBuf[:len(args)]
	} else {
		rest = make([]seqView, len(args))
	}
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
	if allStrings {
		return unionStrSeqs(seed, rest, totalLen, elems)
	}
	if allInts {
		return unionInt64Seqs(seed, rest, totalLen, elems)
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
	hint := min(totalLen, maxSeqElems)
	if seed.len() >= 1024 && seqStrUniformPrefix(seed, 64) {
		hint = 256
	}
	seen := make(map[string]struct{}, hint)
	rem := totalLen - seed.len()
	out, err := appendUniqueStrs(nil, seen, seed, 0, "union")
	if err != nil {
		return nil, err
	}
	for _, items := range rest {
		rem -= items.len()
		out, err = appendUniqueStrs(out, seen, items, rem, "union")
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
	seen := newInt64Seen(min(totalLen, maxSeqElems))
	rem := totalLen - seed.len()
	out, err := appendUniqueInt64s(nil, &seen, seed, 0, "union")
	if err != nil {
		return nil, err
	}
	for _, items := range rest {
		rem -= items.len()
		out, err = appendUniqueInt64s(out, &seen, items, rem, "union")
		if err != nil {
			return nil, err
		}
	}
	return &List{out}, nil
}

func appendUniqueStrs(out []any, seen map[string]struct{}, sv seqView, extraCap int, filter string) ([]any, error) {
	if sv.kind == seqStr {
		for i, val := range sv.strVal {
			if _, dup := seen[val]; !dup {
				if len(out) >= maxSeqElems {
					return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
				}
				if len(out) == cap(out) {
					out = growSeqOut(out, len(sv.strVal)-i, extraCap)
				}
				seen[val] = struct{}{}
				out = append(out, val)
			}
		}
		return out, nil
	}
	for i, it := range sv.anyVal {
		val := it.(string)
		if _, dup := seen[val]; !dup {
			if len(out) >= maxSeqElems {
				return nil, fmt.Errorf("%s: output exceeds %d elements", filter, maxSeqElems)
			}
			if len(out) == cap(out) {
				out = growSeqOut(out, len(sv.anyVal)-i, extraCap)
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
	if sv.kind == seqStr {
		return true
	}
	if sv.kind == seqRange {
		return sv.rngVal.count == 0
	}
	return allPlain[string](sv.anyVal)
}

func seqAllInt64s(sv seqView) bool {
	if sv.kind == seqStr {
		return false
	}
	if sv.kind == seqRange {
		return true
	}
	return allPlain[int64](sv.anyVal)
}

func asPlainInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	default:
		return 0, false
	}
}

// allPlain reports whether every element is exactly T (string or int64,
// normalizing Go int to int64 on the int64 path) — the gate for the O(N)
// hash-set dedupe fast paths. Any other type (named string, float64, bool,
// uint64) disqualifies the input so membership keeps running through deepEq
// (1 == 1.0 still dedupes).
func allPlain[T string | int64](items []any) bool {
	var zero T
	_, wantInt64 := any(zero).(int64)
	for _, it := range items {
		if _, ok := it.(T); ok {
			continue
		}
		if wantInt64 {
			if _, ok := it.(int); ok {
				continue
			}
		}
		return false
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
		if depth >= flattenMaxDepth {
			// Depth cap keeps a self-referential list from
			// recursing forever — keep the tail unexpanded.
			if len(out)+sv.len() > flattenMaxOut {
				return fmt.Errorf("flatten: output exceeds %d elements", flattenMaxOut)
			}
			out = sv.appendTo(out)
			return nil
		}
		for i := range sv.len() {
			if err := rec(sv.at(i), depth+1); err != nil {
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
	var totalSteps int
	for _, it := range l[1:] {
		var (
			less bool
			err  error
		)
		if wantMax {
			less, err = minMaxLess(best, it, &totalSteps)
		} else {
			less, err = minMaxLess(it, best, &totalSteps)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if less {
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
