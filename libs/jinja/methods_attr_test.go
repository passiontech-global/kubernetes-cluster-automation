// methods_attr_test.go — receiver method tables, attribute/index access, and OMap/mapping helpers.
package jinja

import (
	"reflect"
	"strings"
	"testing"
)

// Del must remove a key while preserving the order of the rest, and
// a miss must be a no-op (no phantom key, no reordering).
func TestOMapDel(t *testing.T) {
	m := NewOMap()
	m.Set("a", 1)
	m.Set("b", 2)
	m.Set("c", 3)

	m.Del("b")
	if got := m.Keys(); !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Fatalf("Keys after Del = %v want [a c]", got)
	}
	if _, ok := m.Get("b"); ok {
		t.Fatalf("deleted key still present")
	}
	if m.Len() != 2 {
		t.Fatalf("Len = %d want 2", m.Len())
	}

	m.Del("zz")
	if got := m.Keys(); !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Fatalf("Del of absent key mutated keys: %v", got)
	}

	m.Del("a")
	m.Del("c")
	if m.Len() != 0 {
		t.Fatalf("Len = %d want 0", m.Len())
	}
}

// String indexing counts runes, matching iteration and Python semantics.
func TestStringIndexRune(t *testing.T) {
	tpl := `{{ s[1] }}|{{ s[-4] }}`
	got, err := Render(tpl, map[string]any{"s": "héllo"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "é|é"; got != want {
		t.Fatalf("index = %q want %q", got, want)
	}
}

func TestTypeValidatedMethodTablesAndYAMLSliceMethods(t *testing.T) {
	// Undefined predicates on mismatched receiver types.
	for _, tc := range []struct {
		tpl  string
		want string
	}{
		{`{{ "abc".append is defined }}`, "False"},
		{`{{ "abc".items is defined }}`, "False"},
		{`{{ "abc".strip is defined }}`, "True"},
		{`{{ [1, 2].strip is defined }}`, "False"},
		{`{{ [1, 2].keys is defined }}`, "False"},
		{`{{ [1, 2].append is defined }}`, "True"},
		{`{{ {'a': 1}.append is defined }}`, "False"},
		{`{{ {'a': 1}.strip is defined }}`, "False"},
		{`{{ {'a': 1}.items is defined }}`, "True"},
		{`{{ "  hi  ".strip() }}`, "hi"},
		{`{{ "a,b".split(",") | join("-") }}`, "a-b"},
		{`{{ "abc".index("bc") }}`, "1"},
		{`{{ "héllo".index("llo") }}`, "2"},
		{`{{ [10, 20, 30].index(20) }}`, "1"},
	} {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
		}
	}

	// Mismatched method calls error instead of coercing via Stringify.
	for _, bad := range []string{
		`{{ [1, 2].strip() }}`,
		`{{ [1, 2].split(',') }}`,
		`{{ [1, 2].startswith('[') }}`,
		`{{ [1, 2].endswith(']') }}`,
		`{{ {'a': 1}.strip() }}`,
		`{{ {'a': 1}.append(1) }}`,
		`{{ "abc".append('d') }}`,
		`{{ "abc".index('z') }}`,
	} {
		if _, err := renderBounded(t, bad, nil); err == nil {
			t.Fatalf("render %q succeeded — want method/callable error", bad)
		}
	}

	// YAML sequences decode to []any and cannot be mutated in-place;
	// explicit errors tell the caller, while `| list` produces a mutable *List.
	yamlDoc, err := DecodeYAML([]byte("items:\n  - a\n  - b\n"))
	if err != nil {
		t.Fatalf("DecodeYAML: %v", err)
	}
	ctx := map[string]any{"doc": yamlDoc, "nilList": (*List)(nil)}
	for _, tc := range []struct {
		tpl     string
		wantErr string
	}{
		{`{% set _ = doc.items.append('c') %}`, "cannot mutate"},
		{`{% set _ = doc.items.extend(['c']) %}`, "cannot mutate"},
		{`{% set _ = doc.items.pop() %}`, "cannot mutate"},
		{`{% set _ = nilList.append('c') %}`, "nil *List"},
		{`{% set _ = nilList.extend(['c']) %}`, "nil *List"},
		{`{% set _ = nilList.pop() %}`, "nil *List"},
	} {
		_, err := renderBounded(t, tc.tpl, ctx)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("render %q err = %v, want substring %q", tc.tpl, err, tc.wantErr)
		}
	}
	// Read-only .index() and | list conversion work on YAML []any.
	got, err := renderBounded(t,
		`{{ doc.items.index('b') }}|{% set m = doc.items | list %}{% set _ = m.append('c') %}{{ m | join(',') }}|{{ doc.items | join(',') }}`,
		ctx)
	if err != nil {
		t.Fatalf("yaml list | list: %v", err)
	}
	if got != "1|a,b,c|a,b" {
		t.Fatalf("yaml list | list = %q, want 1|a,b,c|a,b", got)
	}
}

func TestSelectAttrDigitPathSegment(t *testing.T) {
	ctx := map[string]any{
		"pairs": []any{
			[]any{"alpha", int64(1)},
			[]any{"beta", int64(2)},
		},
		"nested": []any{
			map[string]any{"items": []any{map[string]any{"name": "n0"}}},
			map[string]any{"items": []any{map[string]any{"name": "n1"}}},
		},
		"digitKeys": []any{
			map[string]any{"01": "k01"},
		},
	}
	cases := map[string]string{
		`{{ pairs | map(attribute='0') | join(',') }}`:                                       "alpha,beta",
		`{{ pairs | selectattr('1', 'equalto', 2) | map(attribute='0') | join(',') }}`:       "beta",
		`{{ pairs | rejectattr('0', 'equalto', 'alpha') | map(attribute='0') | join(',') }}`: "beta",
		`{{ nested | map(attribute='items.0.name') | join(',') }}`:                           "n0,n1",
		`{{ pairs | map(attribute='9', default='missing') | join(',') }}`:                    "missing,missing",
		`{{ pairs | map(attribute='99999999999999999999', default='x') | join(',') }}`:       "x,x",
		`{{ digitKeys | map(attribute='01') | join(',') }}`:                                  "k01",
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

func TestMappingLenAndStringifyMap(t *testing.T) {
	om := NewOMap()
	om.Set("z", 1)
	om.Set("a", 2)

	if n, ok := mappingLen(om); !ok || n != 2 {
		t.Fatalf("OMap len = (%d,%v), want (2,true)", n, ok)
	}
	if n, ok := mappingLen(map[string]any{"k": 1}); !ok || n != 1 {
		t.Fatalf("map[string]any len = (%d,%v), want (1,true)", n, ok)
	}
	if n, ok := mappingLen(map[string]string{"a": "1", "b": "2", "c": "3"}); !ok || n != 3 {
		t.Fatalf("map[string]string len = (%d,%v), want (3,true)", n, ok)
	}
	if _, ok := mappingLen(123); ok {
		t.Fatal("non-mapping reported ok")
	}

	got, err := Render(`{{ m }}|{{ m | length }}|{{ s }}|{{ s | length }}`, map[string]any{
		"m": map[string]any{"b": 2, "a": 1},
		"s": map[string]string{"y": "2", "x": "1"},
	}, &Env{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	want := `{'a': 1, 'b': 2}|2|{'x': 1, 'y': 2}|2`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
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
