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
	// stepBudgetExhausted FIRST: `depth > max || budget` short-
	// circuits the counter on depth-exceeded calls, leaving a
	// wide structure at the cap unbounded — every call must burn
	// a step no matter which bail fires.
	if stepBudgetExhausted(steps) || depth > walkMaxDepth {
		return false
	}
	switch lt := l.(type) {
	case *List:
		if lt == nil {
			// Typed-nil unwraps to an EMPTY slice — same shape
			// (*OMap)(nil) takes through asMapping — so it compares
			// equal to [] and unequal to None, like python's [].
			l = []any(nil)
		} else {
			if lt == r {
				return true
			}
			l = lt.V
		}
	case *OMap:
		if lt == r {
			return true
		}
	}
	switch rt := r.(type) {
	case *List:
		if rt == nil {
			r = []any(nil)
		} else {
			if rt == l {
				return true
			}
			r = rt.V
		}
	}
	// Mappings compare order-insensitively across *OMap,
	// map[string]any and map[string]string — a vars-file OMap and a
	// Go-native map with the same entries are the same value.
	// Iterate directly without asMapping's sorted-key copy so equality
	// stays allocation-free.
	switch lt := l.(type) {
	case *OMap:
		rn, rok := mappingLen(r)
		if !rok || lt.Len() != rn {
			return false
		}
		for _, k := range lt.Keys() {
			lv, _ := lt.Get(k)
			rv, ok := mapLookup(r, k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	case map[string]any:
		rn, rok := mappingLen(r)
		if !rok || len(lt) != rn {
			return false
		}
		for k, lv := range lt {
			rv, ok := mapLookup(r, k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	case map[string]string:
		rn, rok := mappingLen(r)
		if !rok || len(lt) != rn {
			return false
		}
		if rt, ok := r.(map[string]string); ok {
			for k, lv := range lt {
				if stepBudgetExhausted(steps) || depth+1 > walkMaxDepth {
					return false
				}
				rv, ok := rt[k]
				if !ok || lv != rv {
					return false
				}
			}
			return true
		}
		for k, lv := range lt {
			rv, ok := mapLookup(r, k)
			if !ok || !deepEqAt(lv, rv, depth+1, steps) {
				return false
			}
		}
		return true
	}
	if isMappingValue(r) {
		return false
	}
	switch lt := l.(type) {
	case []any:
		switch rt := r.(type) {
		case []any:
			if len(lt) != len(rt) {
				return false
			}
			for i := range lt {
				if !deepEqAt(lt[i], rt[i], depth+1, steps) {
					return false
				}
			}
			return true
		case []string:
			if len(lt) != len(rt) {
				return false
			}
			for i := range lt {
				if !deepEqAt(lt[i], rt[i], depth+1, steps) {
					return false
				}
			}
			return true
		default:
			return false
		}
	case []string:
		switch rt := r.(type) {
		case []string:
			if len(lt) != len(rt) {
				return false
			}
			for i := range lt {
				if stepBudgetExhausted(steps) || depth+1 > walkMaxDepth {
					return false
				}
				if lt[i] != rt[i] {
					return false
				}
			}
			return true
		case []any:
			if len(lt) != len(rt) {
				return false
			}
			for i := range lt {
				if !deepEqAt(lt[i], rt[i], depth+1, steps) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	switch r.(type) {
	case []any, []string:
		return false
	}
	if IsNilOrUndef(l) || IsNilOrUndef(r) {
		return IsNilOrUndef(l) && IsNilOrUndef(r)
	}
	return numEq(l, r)
}
