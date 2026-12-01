// value.go — value coercions (Truthy/ToInt/toFloat), iteration
// (ToIter), the shared walk budgets and the list/map unwraps
// (seqElems). The numeric machinery — exact-magnitude compares,
// the int64 fast paths, numEq/numCmp/minMaxLess — lives in num.go.
// Method/attribute dispatch is methods.go, python-repr and JSON
// writers are stringify.go, and the binary-operator evaluator
// (binOp) is in binop.go next to the AST nodes that call it.
package jinja

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---------------- value helpers ----------------

func Truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case Undefined:
		return false
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	case float32:
		return t != 0
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case []string:
		return len(t) > 0
	case *List:
		// A typed-nil *List is an empty list, not a panic.
		return t != nil && len(t.V) > 0
	case *OMap:
		return t.Len() > 0
	case map[string]any:
		return len(t) > 0
	case map[string]string:
		return len(t) > 0
	}
	if i, ok := asInt64(v); ok {
		return i != 0
	}
	if u, ok := asUint64(v); ok {
		return u != 0
	}
	return true
}

// walkMaxSteps bounds the TOTAL number of node visits in one
// top-level walk (stringify / json / plain / deepEq / yaml-decode),
// shared through a *int across the whole recursion. A depth cap
// alone can't stop an exponentially BRANCHING structure — a list
// containing two copies of itself doubles the work every level
// while staying shallow — so the walkers also burn a shared step
// budget and bail (or error) once it's gone. That same budget is
// what turns a YAML billion-laughs document into a decode error
// instead of a hang.
const walkMaxSteps = 100_000

// stepBudgetExhausted bumps the shared walk counter and reports
// whether the budget is spent — the walker must stop descending
// NOW. A nil counter (leaf-only helpers) is never exhausted.
func stepBudgetExhausted(steps *int) bool {
	if steps == nil {
		return false
	}
	*steps++
	return *steps > walkMaxSteps
}

func ToIter(v any) []any {
	switch t := v.(type) {
	case *List:
		if t == nil {
			return nil
		}
		return t.V
	case []any:
		return t
	case []string:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = x
		}
		return out
	case *OMap:
		if t == nil {
			return nil
		}
		out := make([]any, 0, t.Len())
		for _, k := range t.Keys() {
			out = append(out, k)
		}
		return out
	case map[string]any:
		return sortedMapKeys(t)
	case map[string]string:
		return sortedMapKeys(t)
	case string:
		// Bound string iteration against maxSeqElems so a 16 MiB string
		// cannot pre-allocate a 256 MiB []any slice before callers check caps.
		capLen := min(len(t), maxSeqElems+1)
		out := make([]any, 0, capLen)
		for _, r := range t {
			out = append(out, string(r))
			if len(out) > maxSeqElems {
				break
			}
		}
		return out
	}
	return nil
}

// toIterBounded converts v to []any while enforcing maxElems BEFORE
// allocating a multi-megabyte element slice for huge strings or containers.
func toIterBounded(v any, maxElems int) ([]any, error) {
	switch t := v.(type) {
	case *List:
		if t == nil {
			return nil, nil
		}
		if len(t.V) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return t.V, nil
	case []any:
		if len(t) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return t, nil
	case []string:
		if len(t) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return ToIter(t), nil
	case *OMap:
		if t == nil {
			return nil, nil
		}
		if t.Len() > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return ToIter(t), nil
	case map[string]any:
		if len(t) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return ToIter(t), nil
	case map[string]string:
		if len(t) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return ToIter(t), nil
	case string:
		if len(t) > maxElems && utf8.RuneCountInString(t) > maxElems {
			return nil, fmt.Errorf("sequence exceeds max %d elements", maxElems)
		}
		return ToIter(t), nil
	}
	return nil, nil
}

// sortedMapKeys yields a plain Go map's keys in sorted order — jinja
// iterates a mapping's keys, and Go's random map order would make
// `for k in map` / `| join` / `| sort` output nondeterministic.
func sortedMapKeys[V any](m map[string]V) []any {
	out := make([]any, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b any) int {
		return strings.Compare(a.(string), b.(string))
	})
	return out
}

func ToInt(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case float64:
		// floatToInt64, not int64(t): NaN/±Inf/out-of-range used to
		// return platform garbage (usually MinInt64) with ok=true.
		return floatToInt64(t)
	case float32:
		return floatToInt64(float64(t))
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case string:
		// Base-10 only: ParseInt(s, 0, ...) reads a leading 0 as
		// OCTAL ("010"→8, "08"→error) — python's int('010') is 10.
		i, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return i, err == nil
	}
	if i, ok := asInt64(v); ok {
		return i, true
	}
	return 0, false
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case int64:
		return float64(t), true
	case uint64:
		// Values past MaxInt64 have no int64 form; the float64
		// conversion is the best representable answer (exact up to
		// 2^53, nearest above).
		return float64(t), true
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return 0, false
		}
		return t, true
	case float32:
		f := float64(t)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		// NaN/±Inf (ParseFloat accepts "nan"/"inf") are rejected so
		// a numeric-looking string can never smuggle a non-finite
		// float into comparisons or int conversion.
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	if i, ok := asInt64(v); ok {
		return float64(i), true
	}
	if u, ok := asUint64(v); ok {
		return float64(u), true
	}
	return 0, false
}

// toArithFloat converts v to float64 for arithmetic and comparisons:
// unlike toFloat (which rejects all non-finite floats so |float keeps
// returning its default on ±Inf), toArithFloat preserves ±Inf on
// float64/float32 operands while still rejecting NaN and non-finite
// strings.
func toArithFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) {
			return 0, false
		}
		return t, true
	case float32:
		f := float64(t)
		if math.IsNaN(f) {
			return 0, false
		}
		return f, true
	}
	return toFloat(v)
}

func isStr(v any) bool { _, ok := v.(string); return ok }

func IsNilOrUndef(v any) bool {
	if v == nil {
		return true
	}
	_, u := v.(Undefined)
	return u
}

// seqLen reports whether v is a list-like sequence (*List, []any,
// []string) and its length, without boxing []string to []any.
func seqLen(v any) (int, bool) {
	switch t := v.(type) {
	case *List:
		if t == nil {
			return 0, true
		}
		return len(t.V), true
	case []any:
		return len(t), true
	case []string:
		return len(t), true
	}
	return 0, false
}

// appendSeq appends every element of a sequence (*List, []any, []string)
// onto dst without allocating an intermediate []any for []string.
func appendSeq(dst []any, v any) []any {
	switch t := v.(type) {
	case *List:
		if t != nil {
			return append(dst, t.V...)
		}
	case []any:
		return append(dst, t...)
	case []string:
		for _, x := range t {
			dst = append(dst, x)
		}
	}
	return dst
}
