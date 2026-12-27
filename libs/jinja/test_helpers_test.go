// test_helpers_test.go — shared test helpers (renderBounded, branchingCycle) for the jinja test suite.
package jinja

import (
	"regexp/syntax"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	yaml3 "go.yaml.in/yaml/v3"
)

// renderBounded runs Render on a goroutine so a regression that
// hangs (the whole point of the step budget) fails the test on the
// deadline instead of stalling the suite.
func renderBounded(t *testing.T, tpl string, ctx map[string]any) (string, error) {
	t.Helper()
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		out, err := Render(tpl, ctx, nil)
		done <- res{out, err}
	}()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.out, r.err
	case <-timer.C:
		t.Fatalf("render %q did not terminate within 30s", tpl)
		return "", nil
	}
}

// budgetBailCeiling is the wall-clock ceiling for tests that assert a
// runaway render bailed out on the budget rather than grinding. The real
// guarantee is the deterministic budget error (asserted verbatim at each
// call site) plus renderBounded's 30s deadline; this ceiling only catches
// gross constant-factor regressions and must stay tolerant of shared CI
// runners, where the same bailout can take 15-30x its local wall clock.
const budgetBailCeiling = 10 * time.Second

// branchingCycle builds l.V=[l,l] — the structure that doubles the
// walk work per level while never deepening past the depth cap.
func branchingCycle() *List {
	l := &List{}
	l.V = []any{l, l}
	return l
}

// Test-only convenience wrappers kept out of production files.

func yamlValueAt(v any, depth int, steps *int) (*yaml3.Node, error) {
	bytes := 1
	return yamlValueBudgetAt(v, depth, steps, &bytes)
}

func writeJSONString(s string, b *strings.Builder) {
	_ = writeJSONStringBounded(s, b, 0)
}

func splitWS(s string) []any {
	var out []any
	for f := range strings.FieldsSeq(s) {
		out = append(out, f)
	}
	return out
}

func filterUnique(v any) (any, error) {
	return filterUniqueBudget(v, new(int), new(int))
}

func filterDifference(v any, args []any) (any, error) {
	return filterDifferenceBudget(v, args, new(int), new(int))
}

func filterUnion(v any, args []any) (any, error) {
	return filterUnionBudget(v, args, new(int), new(int))
}

func appendUnique(out, items []any, limit int, filter string) ([]any, error) {
	return appendUniqueBudget(out, items, limit, filter, new(int))
}

func runTest(name string, v any, args []any) (bool, error) {
	return runTestInScope(name, v, args, nil)
}

func newSortKey(v any) sortKey {
	var steps int
	sk, err := newSortKeyAt(v, true, 0, &steps)
	if err != nil {
		return sortKey{rank: 3, str: Stringify(v)}
	}
	return sk
}

func classifyRegexReplace(pat string, hasExpand bool) (mode int, lit string, isLit, isEmpty, isLinePrefix bool) {
	if !hasExpand && !strings.ContainsAny(pat, `^$\.*+?()[]{}|`) {
		if utf8.ValidString(pat) && pat != "" && !strings.ContainsRune(pat, utf8.RuneError) {
			return regexLeftFree, pat, true, false, false
		}
	}
	ast, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return regexLeftFull, "", false, false, false
	}
	return classifyRegexReplaceAST(pat, ast, hasExpand)
}
