package jinja

import (
	"math"
	"strings"
	"testing"
)

// B18: equalto/eq/sameas inside select/reject/selectattr/rejectattr
// must charge deepEqAt walk steps against shared s.seqOps so
// adversarial cyclic inputs fail promptly instead of multiplying
// walkMaxSteps by len(items).
func TestSelectCyclicListChargesSeqOpsBudget(t *testing.T) {
	// Case 1: cyclic lists where each deepEqAt walks walkMaxDepth (200) -> 201 steps.
	// 5,500 items * 202 ops = 1,111,000 > maxSeqCompareOps (1,000,000).
	cyc1 := &List{}
	cyc1.V = []any{cyc1, cyc1}
	cyc2 := &List{}
	cyc2.V = []any{cyc2, cyc2}

	items := make([]any, 5500)
	maps := make([]any, 5500)
	for i := range items {
		items[i] = cyc1
		maps[i] = map[string]any{"k": cyc1}
	}
	ctx := map[string]any{
		"items": &List{items},
		"maps":  &List{maps},
		"cyc":   cyc2,
	}
	for _, tpl := range []string{
		`{{ items | select('equalto', cyc) | length }}`,
		`{{ items | reject('eq', cyc) | length }}`,
		`{{ items | select('sameas', cyc) | length }}`,
		`{{ maps | selectattr('k', 'equalto', cyc) | length }}`,
		`{{ maps | rejectattr('k', 'sameas', cyc) | length }}`,
	} {
		_, err := renderBounded(t, tpl, ctx)
		if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
			t.Fatalf("render %q err = %v, want comparison budget exceeded (1000000 ops)", tpl, err)
		}
	}

	// Case 2: shallow branching DAGs (2^18 visits -> hits walkMaxSteps=100,000 per compare).
	// Just 12 items exceed maxSeqCompareOps (1,000,000).
	makeDiamond := func() *List {
		cur := &List{V: []any{int64(1), int64(1)}}
		for range 17 {
			cur = &List{V: []any{cur, cur}}
		}
		return cur
	}
	d1, d2 := makeDiamond(), makeDiamond()
	dItems := make([]any, 12)
	for i := range dItems {
		dItems[i] = d1
	}
	_, err := renderBounded(t, `{{ items | select('equalto', target) | length }}`, map[string]any{
		"items":  &List{dItems},
		"target": d2,
	})
	if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
		t.Fatalf("diamond select err = %v, want comparison budget exceeded (1000000 ops)", err)
	}
}

// B30: strict Jinja2 defined parity (none is defined == True,
// undefined is defined == False).
func TestDefinedStrictJinja2Parity(t *testing.T) {
	ctx := map[string]any{
		"nilval": nil,
		"items":  &List{[]any{nil, Undefined{"missing"}, "ok"}},
		"objs": &List{[]any{
			map[string]any{"k": nil},
			map[string]any{},
			map[string]any{"k": int64(1)},
		}},
	}
	cases := map[string]string{
		`{{ none is defined }}`:                            "True",
		`{{ none is not defined }}`:                        "False",
		`{{ nilval is defined }}`:                          "True",
		`{{ missing is defined }}`:                         "False",
		`{{ missing is not defined }}`:                     "True",
		`{{ items | select('defined') | length }}`:         "2",
		`{{ objs | selectattr('k', 'defined') | length }}`: "2",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q, want %q", tpl, got, want)
		}
	}
}

// B30: %d supports uint64 > math.MaxInt64, %c rejects >1 rune strings,
// and bool participates in exact numMag arithmetic.
func TestB30FormatAndNumMag(t *testing.T) {
	ctx := map[string]any{
		"u63":  uint64(1) << 63,
		"umax": uint64(math.MaxUint64),
		"imax": int64(math.MaxInt64),
	}
	cases := map[string]string{
		`{{ '%d' | format(u63) }}`:          "9223372036854775808",
		`{{ '%d' | format(umax) }}`:         "18446744073709551615",
		`{{ '%21d' | format(umax) }}`:       " 18446744073709551615",
		`{{ '%c' | format('A') }}`:          "A",
		`{{ '%c' | format('😀') }}`:          "😀",
		`{{ true + imax }}`:                 "9223372036854775808",
		`{{ (true + imax) == (imax + 1) }}`: "True",
		`{{ (true + imax) > imax }}`:        "True",
		`{{ (false + umax) == umax }}`:      "True",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q, want %q", tpl, got, want)
		}
	}

	for _, bad := range []string{
		`{{ '%c' | format('ab') }}`,
		`{{ '%c' | format('😀x') }}`,
		`{{ '%c' | format('') }}`,
	} {
		if out, err := renderBounded(t, bad, ctx); err == nil {
			t.Fatalf("render %q = %q, want error", bad, out)
		}
	}
}

// Perf: verify []string concatenation and JSON/for-loop paths keep exact results.
func TestStringSliceConcatAndForLoopNoRedundantClone(t *testing.T) {
	om := NewOMap()
	om.Set("k1", "v1")
	om.Set("k2", "v2")
	ctx := map[string]any{
		"s1": []string{"a", "b"},
		"s2": []string{"c"},
		"om": om,
		"l":  &List{[]any{"x", "y"}},
	}
	cases := map[string]string{
		`{{ (s1 + s2) | join(',') }}`:                               "a,b,c",
		`{{ (s1 + l) | join(',') }}`:                                "a,b,x,y",
		`{{ (l + s2) | join(',') }}`:                                "x,y,c",
		`{{ s1 | to_json }}`:                                        `["a","b"]`,
		`{% for k in om %}{{ k }}{% endfor %}`:                      "k1k2",
		`{% for x in s1 %}{{ x }}{% endfor %}`:                      "ab",
		`{% for x in l %}{{ x }}{% set _ = l.pop(0) %}{% endfor %}`: "xy",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q, want %q", tpl, got, want)
		}
	}
}
