// binop.go — the binary-operator engine binExpr.eval dispatches to.
// binOp lives here (not value.go/num.go) because it IS the
// eval-time operator: the numeric helpers it leans on
// (toFloat/ToInt/isNum/addInt64/…) are split across value.go
// (coercions) and num.go (exact-number machinery).
package jinja

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strings"
)

// ---------------- binary operators ----------------

func binOp(op string, l, r any) (any, error) {
	switch op {
	case "~":
		ls, rs := Stringify(l), Stringify(r)
		if len(ls)+len(rs) > maxStringBytes {
			return nil, fmt.Errorf("~: concatenated string exceeds %d bytes", maxStringBytes)
		}
		return ls + rs, nil
	case "+":
		// seq+seq concatenates across *List, []any, and []string
		// without boxing []string into an intermediate []any.
		if ls, ok := l.([]string); ok {
			if rs, ok := r.([]string); ok {
				if len(ls)+len(rs) > maxSeqElems {
					return nil, fmt.Errorf("+: concatenated sequence exceeds %d elements", maxSeqElems)
				}
				return slices.Concat(ls, rs), nil
			}
		}
		if ln, ok := seqLen(l); ok {
			if rn, ok := seqLen(r); ok {
				if ln+rn > maxSeqElems {
					return nil, fmt.Errorf("+: concatenated sequence exceeds %d elements", maxSeqElems)
				}
				out := make([]any, 0, ln+rn)
				out = appendSeq(out, l)
				out = appendSeq(out, r)
				if _, isList := l.(*List); isList {
					return &List{out}, nil
				}
				if _, isList := r.(*List); isList {
					return &List{out}, nil
				}
				return out, nil
			}
		}
		if isStr(l) || isStr(r) {
			// str+str concatenates; str+number silently producing
			// "53" for '5'+3 hides template bugs — python raises
			// TypeError (use ~ for concat-coercion).
			ls, lok := l.(string)
			rs, rok := r.(string)
			if lok && rok {
				if len(ls)+len(rs) > maxStringBytes {
					return nil, fmt.Errorf("+: concatenated string exceeds %d bytes", maxStringBytes)
				}
				return ls + rs, nil
			}
			// Name the NON-string operand — reporting r's type
			// blamed the string half when l was the offender.
			bad := r
			if !lok {
				bad = l
			}
			return nil, fmt.Errorf("cannot concatenate string and %T (use ~ for coercion)", bad)
		}
		if lf, ok := toArithFloat(l); ok {
			if rf, ok := toArithFloat(r); ok {
				li, lInt := ToInt(l)
				ri, rInt := ToInt(r)
				if lInt && rInt && isNum(l) && isNum(r) &&
					!isFloatNum(l) && !isFloatNum(r) {
					if s, ok := addInt64(li, ri); ok {
						return s, nil
					}
				}
				// When the int64 fast path overflows or an operand is past
				// int64 (uint64 > MaxInt64), keep exact integer precision
				// while the result fits int64 or uint64.
				if isNum(l) && isNum(r) && !isFloatNum(l) && !isFloatNum(r) {
					if lneg, lm, lok := numMag(l); lok {
						if rneg, rm, rok := numMag(r); rok {
							if s, ok := exactIntAdd(lneg, lm, rneg, rm); ok {
								return s, nil
							}
						}
					}
				}
				return lf + rf, nil
			}
		}
		// list+num, dict+num, none+num … used to fall through to
		// a silent Stringify-concat — same bug-hiding class as
		// str+num. Only num+num, str+str and seq+seq are legal.
		return nil, fmt.Errorf("unsupported operand types for +: %T and %T", l, r)
	case "-", "*", "/", "//", "%":
		lf, lok := toArithFloat(l)
		rf, rok := toArithFloat(r)
		if !lok || !rok {
			return nil, fmt.Errorf("non-numeric %s operands", op)
		}
		li, lInt := ToInt(l)
		ri, rInt := ToInt(r)
		// ToInt TRUNCATES every float64 (5.5 → 5, ok=true), so
		// lInt/rInt alone would route `5.5 * 2.0` through the
		// integer branch below and silently drop the fraction
		// (10 instead of 11). The fast-path is only for genuinely
		// integer-typed operands — any float64 takes the float
		// math further down.
		if lInt && rInt && isNum(l) && isNum(r) &&
			!isFloatNum(l) && !isFloatNum(r) && op != "/" {
			switch op {
			case "-":
				if d, ok := subInt64(li, ri); ok {
					return d, nil
				}
			case "*":
				if p, ok := mulInt64(li, ri); ok {
					return p, nil
				}
			case "//":
				if ri == 0 {
					return nil, errors.New("division by zero")
				}
				if li == math.MinInt64 && ri == -1 {
					// The only int64 divide whose quotient overflows:
					// the hardware divide would raise SIGFPE. The exact
					// integer quotient is 2^63, which fits uint64.
					return uint64(1) << 63, nil
				}
				// python // FLOORS: -7//2 = -4, 7//-2 = -4 — Go's
				// truncating division would give -3 for both.
				q := li / ri
				if li%ri != 0 && (li < 0) != (ri < 0) {
					q--
				}
				return q, nil
			case "%":
				if ri == 0 {
					return nil, errors.New("modulo by zero")
				}
				if li == math.MinInt64 && ri == -1 {
					// Same divide-overflow SIGFPE hazard; the
					// remainder never overflows and is exactly 0
					// (x % -1 == 0 in python for every x).
					return int64(0), nil
				}
				// python's % takes the DIVISOR's sign: -7%2 = 1,
				// 7%-2 = -1 — Go's remainder truncates toward zero.
				m := li % ri
				if m != 0 && (m < 0) != (ri < 0) {
					m += ri
				}
				return m, nil
			}
		}
		// When the int64 fast path overflows or an operand is past
		// int64 (uint64 > MaxInt64), keep exact integer precision
		// while the true result fits int64 or uint64.
		if isNum(l) && isNum(r) && !isFloatNum(l) && !isFloatNum(r) {
			if lneg, lm, lok := numMag(l); lok {
				if rneg, rm, rok := numMag(r); rok {
					switch op {
					case "-":
						if s, ok := exactIntSub(lneg, lm, rneg, rm); ok {
							return s, nil
						}
					case "*":
						// The product of two magnitudes past
						// int64 can still fit int64/uint64
						// exactly (e.g. 2^63 * -1, 2^63 * 3).
						hi, lo := bits.Mul64(lm, rm)
						if hi == 0 {
							if s, ok := magToInt(lneg != rneg, lo); ok {
								return s, nil
							}
						}
					case "//", "%":
						// rm == 0 falls through to the float
						// path, which raises the
						// division-by-zero error.
						if rm != 0 {
							if s, ok := exactFloorDivMod(op, lneg, lm, rneg, rm); ok {
								return s, nil
							}
						}
					}
				}
			}
		}
		switch op {
		case "-":
			return lf - rf, nil
		case "*":
			return lf * rf, nil
		case "/", "//":
			if rf == 0 {
				return nil, errors.New("division by zero")
			}
			if op == "//" {
				// python's float // floors too: -7.0//2 = -4.0
				// (plain division truncates toward zero).
				return math.Floor(lf / rf), nil
			}
			return lf / rf, nil
		case "%":
			if rf == 0 {
				return nil, errors.New("modulo by zero")
			}
			// math.Mod, NOT int64(lf) % int64(rf): operands reaching
			// this branch aren't int-representable (a float-string
			// like "0.5"), and truncating a sub-1 divisor to
			// int64(rf)==0 was an integer divide-by-zero PANIC.
			// Python's % takes the DIVISOR's sign (floored modulo),
			// so shift an fmod result whose sign disagrees with rf.
			m := math.Mod(lf, rf)
			if m != 0 && (m < 0) != (rf < 0) {
				m += rf
			}
			return m, nil
		}
	case "==":
		return deepEq(l, r), nil
	case "!=":
		return !deepEq(l, r), nil
	case "<", "<=", ">", ">=":
		if isNum(l) && isNum(r) {
			c, ok := numCmp(l, r)
			if !ok {
				// A NaN operand makes EVERY ordering comparison false
				// (IEEE-754 / python) — falling through to the string
				// branch would compare "NaN" < "5" lexically and
				// answer nonsense.
				return false, nil
			}
			return cmpOpResult(op, c), nil
		}
		// Consistent with numEq: when one non-bool operand is numeric and
		// the other is a numeric string (e.g. 10 and "2" or "010"), compare
		// numerically so `10 == "010"` and `10 > "010"` cannot both hold.
		// String-vs-string stays lexicographic.
		_, lBool := l.(bool)
		_, rBool := r.(bool)
		if !lBool && !rBool && ((isNum(l) && isStr(r)) || (isStr(l) && isNum(r))) {
			if c, ok := numCmp(l, r); ok {
				return cmpOpResult(op, c), nil
			}
			// If the numeric operand is NaN, ordering is always false.
			if isFloatNum(l) || isFloatNum(r) {
				if _, ok := toArithFloat(l); !ok && isNum(l) {
					return false, nil
				}
				if _, ok := toArithFloat(r); !ok && isNum(r) {
					return false, nil
				}
			}
		}
		ls, rs := Stringify(l), Stringify(r)
		switch op {
		case "<":
			return ls < rs, nil
		case "<=":
			return ls <= rs, nil
		case ">":
			return ls > rs, nil
		case ">=":
			return ls >= rs, nil
		}
	case "in":
		switch rt := r.(type) {
		case string:
			// Undefined stringifies to "", which must never match as a
			// substring in strings (matching undef == "" being false).
			if _, isUndef := l.(Undefined); isUndef {
				return false, nil
			}
			return strings.Contains(rt, Stringify(l)), nil
		case *List:
			var rv []any
			if rt != nil {
				rv = rt.V
			}
			return binOp("in", l, rv)
		case []any:
			for _, it := range rt {
				if deepEq(it, l) {
					return true, nil
				}
			}
			return false, nil
		case []string:
			for _, it := range rt {
				if deepEq(it, l) {
					return true, nil
				}
			}
			return false, nil
		case *OMap:
			// Undefined must never match an empty-string map key "".
			if _, isUndef := l.(Undefined); isUndef {
				return false, nil
			}
			_, ok := rt.Get(Stringify(l))
			return ok, nil
		}
		// Plain Go maps get the same membership test *OMap has —
		// "k" in map[string]any was a silent false while deepEq
		// already treats all three mapping shapes equivalently.
		// mapLookup keeps the hit case O(1): asMapping's sorted-key
		// view bought nothing for a single membership probe.
		if _, isUndef := l.(Undefined); isUndef {
			return false, nil
		}
		if _, found := mapLookup(r, Stringify(l)); found {
			return true, nil
		}
		return false, nil
	}
	return nil, fmt.Errorf("unsupported op %q", op)
}

func cmpOpResult(op string, c int) bool {
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	}
	return false
}
