// tests.go — the `is <test>` predicate dispatch (runTestInScope), the
// engine's ansible test-plugin surface.
package jinja

import (
	"fmt"
	"log/slog"
	"unicode/utf8"
)

// ---------------- tests ----------------

func runTestInScope(name string, v any, args []any, s *scope) (bool, error) {
	switch name {
	case "defined":
		_, u := v.(Undefined)
		return !u, nil
	case "undefined":
		_, u := v.(Undefined)
		return u, nil
	case "none":
		return v == nil, nil
	case "mapping":
		return isMappingValue(v), nil
	case "iterable":
		if _, ok := v.(string); ok {
			return true, nil
		}
		if _, ok := asSeq(v); ok {
			return true, nil
		}
		return isMappingValue(v), nil
	case "sequence":
		if _, ok := v.(string); ok {
			return true, nil
		}
		_, ok := asSeq(v)
		return ok, nil
	case "string":
		_, ok := v.(string)
		return ok, nil
	case "number":
		if _, isBool := v.(bool); isBool {
			return false, nil
		}
		return isNum(v), nil
	case "boolean", "bool":
		_, ok := v.(bool)
		return ok, nil
	case "search":
		if len(args) == 0 {
			return false, nil
		}
		pat := Stringify(args[0])
		re, err := cachedRegexp(pat)
		if err != nil {
			// an unparseable or oversized pattern is no match, not a template error
			const maxLogPatBytes = 256
			logPat := pat
			if len(logPat) > maxLogPatBytes {
				cut := maxLogPatBytes
				for cut > 0 && !utf8.RuneStart(logPat[cut]) {
					cut--
				}
				logPat = logPat[:cut] + "..."
			}
			slog.Debug("jinja: search pattern does not compile — no match",
				"pattern", logPat, "error", err)
			return false, nil
		}
		s := Stringify(v)
		if len(s) > maxStringBytes {
			return false, fmt.Errorf("search: input exceeds %d bytes", maxStringBytes)
		}
		return re.MatchString(s), nil
	case "equalto", "eq":
		if len(args) == 0 {
			return false, nil
		}
		return deepEqBudget(v, args[0], s.getBudget().seqOpsPtr(), name)
	case "sameas":
		if len(args) == 0 {
			return false, nil
		}
		return sameAs(v, args[0]), nil
	case "changed", "failed", "succeeded", "skipped":
		return false, nil
	case "in":
		if len(args) == 0 {
			return false, nil
		}
		r, err := binOpBudget("in", v, args[0], s.getBudget().seqOpsPtr())
		if err != nil {
			return false, err
		}
		b, _ := r.(bool)
		return b, nil
	}
	// Unknown test name — almost always a typo (is defind), and
	// evaluating it was actively dangerous: false + `is not`
	// negated to TRUE and silently opened the gate. Jinja raises
	// "no test named"; do the same.
	return false, fmt.Errorf("no test named %q", name)
}

func sameAs(a, b any) bool {
	if _, ua := a.(Undefined); ua {
		_, ub := b.(Undefined)
		return ub
	}
	if _, ub := b.(Undefined); ub {
		return false
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch x := a.(type) {
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	case *List:
		y, ok := b.(*List)
		return ok && x == y
	case *OMap:
		y, ok := b.(*OMap)
		return ok && x == y
	case intRange:
		y, ok := b.(intRange)
		return ok && x == y
	}
	if _, isBool := b.(bool); isBool {
		return false
	}
	if isNum(a) && isNum(b) {
		return isFloatNum(a) == isFloatNum(b) && numEq(a, b)
	}
	return false
}
