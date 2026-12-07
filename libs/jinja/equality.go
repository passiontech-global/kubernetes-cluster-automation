// equality.go — depth- and step-budgeted deep equality (deepEq,
// deepEqBudget, deepEqAt) shared by ==, !=, in, equalto/sameas, and
// sequence set filters.
package jinja

import "fmt"

func deepEq(l, r any) bool {
	steps := 0
	eq, _ := deepEqAt(l, r, 0, &steps)
	return eq
}

// deepEqBudget compares l and r while charging the comparison and its
// walk steps against ops (when non-nil), failing once maxSeqCompareOps
// or walkMaxSteps is exceeded.
func deepEqBudget(l, r any, ops *int, opName string) (bool, error) {
	if ops != nil && *ops >= maxSeqCompareOps {
		return false, fmt.Errorf("%s: comparison budget exceeded (%d ops)", opName, maxSeqCompareOps)
	}
	callSteps := 0
	eq, exhausted := deepEqAt(l, r, 0, &callSteps)
	if ops != nil {
		*ops += 1 + callSteps
		if *ops > maxSeqCompareOps {
			return false, fmt.Errorf("%s: comparison budget exceeded (%d ops)", opName, maxSeqCompareOps)
		}
	}
	if exhausted {
		return false, fmt.Errorf("%s: comparison budget exceeded (%d ops)", opName, maxSeqCompareOps)
	}
	return eq, nil
}

// deepEqAt is deepEq under the walkMaxDepth recursion budget AND
// the walkMaxSteps total-step budget — cyclic structures can't be
// compared meaningfully and would overflow the stack (the deep
// tail answers false), while a branching cycle doubles the
// comparison work per level without ever deepening; the shared
// counter bails out in bounded time with exhausted=true. Identical
// container pointers short-circuit true so `l == l` stays true even
// for a self-referential list.
func deepEqAt(l, r any, depth int, steps *int) (bool, bool) {
	// Empty string slices compare equal in O(1) — there is nothing to
	// walk, so answering from the remaining budget would tie
	// `[]string{} == []string{}` to unrelated prior work. This is the
	// one zero-work case allowed to skip the step burn below; the
	// depth cap still applies first, so an over-deep tail answers
	// false like every other call.
	if depth <= walkMaxDepth {
		if ls, ok := l.([]string); ok && len(ls) == 0 {
			if rs, rok := r.([]string); rok && len(rs) == 0 {
				return true, false
			}
		}
	}
	// stepBudgetExhausted FIRST: `depth > max || budget` short-
	// circuits the counter on depth-exceeded calls, leaving a
	// wide structure at the cap unbounded — every call must burn
	// a step no matter which bail fires (the empty-string-slice
	// shortcut above is the sole zero-work exception).
	if stepBudgetExhausted(steps) {
		return false, true
	}
	if depth > walkMaxDepth {
		return false, false
	}
	if lt, ok := l.(*List); ok && lt == r {
		return true, false
	}
	if lt, ok := l.(*OMap); ok && lt == r {
		return true, false
	}
	if lr, ok := l.(intRange); ok {
		// intRange is an arithmetic progression (lo/step/count): two
		// intRanges compare in O(1) without walking count elements.
		// Only intRange-vs-intRange takes this shortcut; comparing an
		// intRange against a *List/[]any still runs structurally below.
		if rr, rok := r.(intRange); rok {
			if lr.count != rr.count {
				return false, false
			}
			switch lr.count {
			case 0:
				return true, false
			case 1:
				return lr.lo == rr.lo, false
			default:
				return lr.lo == rr.lo && lr.step == rr.step, false
			}
		}
	}
	// Mappings compare order-insensitively across *OMap,
	// map[string]any and map[string]string without allocating sorted
	// key slices.
	if lm, lok := asMap(l); lok {
		rm, rok := asMap(r)
		if !rok || lm.len() != rm.len() {
			return false, false
		}
		return deepEqMap(lm, rm, depth, steps)
	}
	if isMappingValue(r) {
		return false, false
	}
	if ls, lok := asSeq(l); lok {
		rs, rok := asSeq(r)
		if !rok || ls.len() != rs.len() {
			return false, false
		}
		if ls.kind == seqStr && rs.kind == seqStr {
			if depth+1 > walkMaxDepth {
				return false, stepBudgetExhausted(steps)
			}
			if steps == nil {
				for i := range ls.strVal {
					if ls.strVal[i] != rs.strVal[i] {
						return false, false
					}
				}
				return true, false
			}
			rem := walkMaxSteps - *steps
			if rem <= 0 {
				*steps++
				return false, true
			}
			limit := min(len(ls.strVal), rem)
			for i := range limit {
				if ls.strVal[i] != rs.strVal[i] {
					*steps += i + 1
					return false, false
				}
			}
			if len(ls.strVal) > rem {
				*steps += rem + 1
				return false, true
			}
			*steps += len(ls.strVal)
			return true, false
		}
		for i := range ls.len() {
			eq, exhausted := deepEqAt(ls.at(i), rs.at(i), depth+1, steps)
			if exhausted {
				return false, true
			}
			if !eq {
				return false, false
			}
		}
		return true, false
	}
	if _, rok := asSeq(r); rok {
		return false, false
	}
	if IsNilOrUndef(l) || IsNilOrUndef(r) {
		return IsNilOrUndef(l) && IsNilOrUndef(r), false
	}
	return numEq(l, r), false
}

func deepEqMap(lm, rm mapView, depth int, steps *int) (bool, bool) {
	switch lm.kind {
	case mapOMap:
		for _, k := range lm.om.Keys() {
			lv, _ := lm.om.Get(k)
			rv, ok := rm.get(k)
			if !ok {
				return false, false
			}
			eq, exhausted := deepEqAt(lv, rv, depth+1, steps)
			if exhausted {
				return false, true
			}
			if !eq {
				return false, false
			}
		}
		return true, false
	case mapAny:
		for k, lv := range lm.anyM {
			rv, ok := rm.get(k)
			if !ok {
				return false, false
			}
			eq, exhausted := deepEqAt(lv, rv, depth+1, steps)
			if exhausted {
				return false, true
			}
			if !eq {
				return false, false
			}
		}
		return true, false
	case mapStr:
		if rm.kind == mapStr {
			for k, lv := range lm.strM {
				if stepBudgetExhausted(steps) {
					return false, true
				}
				if depth+1 > walkMaxDepth {
					return false, false
				}
				rv, ok := rm.strM[k]
				if !ok || lv != rv {
					return false, false
				}
			}
			return true, false
		}
		for k, lv := range lm.strM {
			rv, ok := rm.get(k)
			if !ok {
				return false, false
			}
			eq, exhausted := deepEqAt(lv, rv, depth+1, steps)
			if exhausted {
				return false, true
			}
			if !eq {
				return false, false
			}
		}
		return true, false
	}
	return false, false
}
