// tests.go — the `is <test>` predicate dispatch (runTest), the
// engine's ansible test-plugin surface.
package jinja

import (
	"fmt"
	"log/slog"
)

// ---------------- tests ----------------

func runTest(name string, v any, args []any) (bool, error) {
	return runTestInScope(name, v, args, nil)
}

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
	case "iterable", "sequence":
		if _, ok := v.(string); ok {
			return true, nil
		}
		if _, ok := asSeq(v); ok {
			return true, nil
		}
		return isMappingValue(v), nil
	case "string":
		_, ok := v.(string)
		return ok, nil
	case "number":
		return isNum(v), nil
	case "boolean", "bool":
		_, ok := v.(bool)
		return ok, nil
	case "search":
		if len(args) == 0 {
			return false, nil
		}
		re, err := cachedRegexp(Stringify(args[0]))
		if err != nil {
			// an unparseable pattern is no match, not a template error
			slog.Debug("jinja: search pattern does not compile — no match",
				"pattern", Stringify(args[0]), "error", err)
			return false, nil
		}
		s := Stringify(v)
		if len(s) > maxStringBytes {
			return false, fmt.Errorf("search: input exceeds %d bytes", maxStringBytes)
		}
		return re.MatchString(s), nil
	case "equalto", "eq", "sameas":
		if len(args) == 0 {
			return false, nil
		}
		return deepEqBudget(v, args[0], s.getBudget().seqOpsPtr(), name)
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
