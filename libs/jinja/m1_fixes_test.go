package jinja

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestDefaultFilterZeroArgs(t *testing.T) {
	cases := []struct {
		tpl  string
		ctx  map[string]any
		want string
	}{
		{`[{{ missing | default }}]`, nil, "[]"},
		{`[{{ v | d }}]`, map[string]any{"v": nil}, "[]"},
		{`[{{ v | default(boolean=true) }}]`, map[string]any{"v": false}, "[]"},
		{`[{{ v | default }}]`, map[string]any{"v": "ok"}, "[ok]"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, tc.ctx)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

func TestStringifyAnySliceCap(t *testing.T) {
	chunk := strings.Repeat("x", 1024)
	n := maxStringBytes/1024 + 50
	s := make([]any, n)
	for i := range s {
		s[i] = chunk
	}
	got := Stringify(s)
	if !strings.Contains(got, "[...]") {
		t.Fatalf("expected truncated [...] marker in Stringify([]any), got len=%d", len(got))
	}
	if len(got) > maxStringBytes+2048 {
		t.Fatalf("Stringify([]any) exceeded cap significantly: got len=%d", len(got))
	}
}

func TestOMapStrConcreteSliceStepBudget(t *testing.T) {
	s := make([]int, walkMaxSteps+100)
	for i := range s {
		s[i] = 1
	}
	m := NewOMap()
	m.Set("nums", s)
	got := m.Str("nums")
	if strings.HasSuffix(got, ",") {
		t.Fatalf("expected no trailing comma from exhausted step budget, got suffix %q", got[max(0, len(got)-10):])
	}
	if strings.Contains(got, ",,") {
		t.Fatalf("expected no empty comma-separated elements from exhausted step budget")
	}
}

func TestSortKeyDigitOverflow(t *testing.T) {
	ctx := map[string]any{
		"items": []any{
			[]any{"a"},
			[]any{"b"},
		},
	}
	_, err := renderBounded(t, `{{ items | sort(attribute='99999999999999999999') }}`, ctx)
	if err == nil {
		t.Fatal("expected overflow error for >MaxInt64 digit segment in sort attribute")
	}
	if !errors.Is(err, strconv.ErrRange) {
		t.Fatalf("expected strconv.ErrRange, got %v", err)
	}
}

func TestFlattenMaxOutExactBoundary(t *testing.T) {
	// At depth >= flattenMaxDepth, len(out)+len(items) == flattenMaxOut is allowed.
	exact := make([]any, flattenMaxOut)
	cur := any(&List{V: exact})
	for range flattenMaxDepth {
		cur = &List{V: []any{cur}}
	}
	res, err := applyFilter("flatten", cur, nil, nil, nil)
	if err != nil {
		t.Fatalf("expected exact flattenMaxOut (%d) to succeed, got %v", flattenMaxOut, err)
	}
	if l, ok := res.(*List); !ok || len(l.V) != flattenMaxOut {
		t.Fatalf("expected *List of len %d, got %T", flattenMaxOut, res)
	}

	// Adding 1 element before a depth-tail of flattenMaxOut makes total = flattenMaxOut + 1, which must fail.
	tail := any(&List{V: exact})
	for range flattenMaxDepth - 1 {
		tail = &List{V: []any{tail}}
	}
	over := &List{V: []any{1, tail}}
	if _, err := applyFilter("flatten", over, nil, nil, nil); err == nil {
		t.Fatal("expected flattenMaxOut+1 to fail")
	}
}
