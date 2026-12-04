// equality.go — depth- and step-budgeted deep equality (deepEq,
// deepEqBudget, deepEqAt) shared by ==, !=, in, equalto/sameas, and
// sequence set filters.
package jinja

import "fmt"

func deepEq(l, r any) bool {
	steps := 0
	return deepEqAt(l, r, 0, &steps)
}

// deepEqBudget compares l and r while charging the comparison and its
// walk steps against ops (when non-nil), failing once maxSeqCompareOps
// is exceeded.
func deepEqBudget(l, r any, ops *int, opName string) (bool, error) {
	if ops != nil && *ops >= maxSeqCompareOps {
		return false, fmt.Errorf("%s: comparison budget exceeded (%d ops)", opName, maxSeqCompareOps)
	}
	callSteps := 0
	eq := deepEqAt(l, r, 0, &callSteps)
	if ops != nil {
		*ops += 1 + callSteps
		if *ops > maxSeqCompareOps {
			return false, fmt.Errorf("%s: comparison budget exceeded (%d ops)", opName, maxSeqCompareOps)
		}
	}
	return eq, nil
}

// deepEqAt is deepEq under the walkMaxDepth recursion budget AND
// the walkMaxSteps total-step budget — cyclic structures can't be
// compared meaningfully and would overflow the stack (the deep
// tail answers false), while a branching cycle doubles the
// comparison work per level without ever deepening; the shared
// counter bails out in bounded time. Identical container pointers
// short-circuit true so `l == l` stays true even for a
// self-referential list.
func deepEqAt(l, r any, depth int, steps *int) bool {
	// Empty string slices compare equal in O(1) — there is nothing to
	// walk, so answering from the remaining budget would tie
	// `[]string{} == []string{}` to unrelated prior work. This is the
	// one zero-work case allowed to skip the step burn below; the
	// depth cap still applies first, so an over-deep tail answers
	// false like every other call.
	if depth <= walkMaxDepth {
		if ls, ok := l.([]string); ok && len(ls) == 0 {
			if rs, rok := r.([]string); rok && len(rs) == 0 {
				return true
			}
		}
	}
	// stepBudgetExhausted FIRST: `depth > max || budget` short-
	// circuits the counter on depth-exceeded calls, leaving a
	// wide structure at the cap unbounded — every call must burn
	// a step no matter which bail fires (the empty-string-slice
	// shortcut above is the sole zero-work exception).
	if stepBudgetExhausted(steps) || depth > walkMaxDepth {
		return false
	}
	if lt, ok := l.(*List); ok && lt == r {
		return true
	}
	if lt, ok := l.(*OMap); ok && lt == r {
		return true
	}
	if lr, ok := l.(intRange); ok {
		// intRange is a comparable value (lo/step/count): identical
		// ranges are equal without walking count elements. Without
		// this, range(100000) == range(100000) would burn the whole
		// step budget and answer false with no error. Only intRange-
		// vs-intRange takes the shortcut; every other sequence pair
		// still compares structurally, element by element, below.
		if rr, rok := r.(intRange); rok && lr == rr {
			return true
		}
	}
	// Mappings compare order-insensitively across *OMap,
	// map[string]any and map[string]string without allocating sorted
	// key slices.
	if lm, lok := asMap(l); lok {
		rm, rok := asMap(r)
		if !rok || lm.len() != rm.len() {
			return false
		}
		return deepEqMap(lm, rm, depth, steps)
	}
	if isMappingValue(r) {
		return false
	}
	if ls, lok := asSeq(l); lok {
		rs, rok := asSeq(r)
		if !rok || ls.len() != rs.len() {
			return false
		}
		if ls.kind == seqStr && rs.kind == seqStr {
			if depth+1 > walkMaxDepth {
				_ = stepBudgetExhausted(steps)
				return false
			}
			if steps == nil {
				for i := range ls.strVal {
					if ls.strVal[i] != rs.strVal[i] {
						return false
					}
				}
				return true
			}
			rem := walkMaxSteps - *steps
			if rem <= 0 {
				*steps++
				return false
			}
			limit := min(len(ls.strVal), rem)
			for i := range limit {
				if ls.strVal[i] != rs.strVal[i] {
					*steps += i + 1
					return false
				}
			}
			if len(ls.strVal) > rem {
				*steps += rem + 1
				return false
			}
			*steps += len(ls.strVal)
			return true
		}
		for i := range ls.len() {
			if !deepEqAt(ls.at(i), rs.at(i), depth+1, steps) {
				return false
			}
		}
		return true
	}
	if _, rok := asSeq(r); rok {
		return false
	}
	if IsNilOrUndef(l) || IsNilOrUndef(r) {
		return IsNilOrUndef(l) && IsNilOrUndef(r)
	}
	return numEq(l, r)
}

func deepEqMap(lm, rm mapView, depth int, steps *int) bool {
	switch lm.kind {
	case mapOMap:
		for _, k := range lm.om.Keys() {
			lv, _ := lm.om.Get(k)
			rv, ok := rm.get(k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	case mapAny:
		for k, lv := range lm.anyM {
			rv, ok := rm.get(k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	case mapStr:
		if rm.kind == mapStr {
			for k, lv := range lm.strM {
				if stepBudgetExhausted(steps) || depth+1 > walkMaxDepth {
					return false
				}
				rv, ok := rm.strM[k]
				if !ok || lv != rv {
					return false
				}
			}
			return true
		}
		for k, lv := range lm.strM {
			rv, ok := rm.get(k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	}
	return false
}
