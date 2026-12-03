// test_helpers_test.go — shared test helpers (renderBounded, branchingCycle) for the jinja test suite.
package jinja

import (
	"testing"
	"time"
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

// branchingCycle builds l.V=[l,l] — the structure that doubles the
// walk work per level while never deepening past the depth cap.
func branchingCycle() *List {
	l := &List{}
	l.V = []any{l, l}
	return l
}
