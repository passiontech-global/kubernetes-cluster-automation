// slice5a_fixes_test.go — targeted regression tests for Slice 5A fixes:
// unary +/- vs | filter precedence and unary + type check, type-validated
// receiver method tables and YAML []any mutation errors, |first/|last
// maxSeqElems bounds, for...if slice cloning, %c width/alignment,
// digit path segments in map/selectattr, and stringify key-length bounds.
package jinja

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestUnaryVsFilterPrecedenceAndUnaryPlusTypeCheck(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ -1 | string }}`, "-1"},
		{`{{ -1 | bool }}`, "True"},
		{`{{ -5 | int }}`, "-5"},
		{`{{ -(1 | int) }}`, "-1"},
		{`{{ 1 + -2 | int }}`, "-1"},
		{`{{ +1 | string }}`, "1"},
		{`{{ +true }}`, "1"},
		{`{{ +false }}`, "0"},
		{`{{ +3.5 }}`, "3.5"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
		}
	}

	for _, bad := range []string{
		`{{ +"abc" }}`,
		`{{ +[] }}`,
		`{{ +none }}`,
		`{{ +{} }}`,
		`{{ 1 + -2 | string }}`,
	} {
		if _, err := renderBounded(t, bad, nil); err == nil {
			t.Fatalf("render %q succeeded — want unary + type error", bad)
		}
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

func TestFirstLastBoundedByMaxSeqElems(t *testing.T) {
	oversize := make([]any, maxSeqElems+1)
	oversize[0] = "head"
	oversize[len(oversize)-1] = "tail"
	ctx := map[string]any{"xs": oversize}
	for _, tpl := range []string{`{{ xs | first }}`, `{{ xs | last }}`} {
		if _, err := renderBounded(t, tpl, ctx); err == nil {
			t.Fatalf("render %q on len=%d succeeded — want maxSeqElems error", tpl, len(oversize))
		}
	}
}

func TestForIfClonesSliceBeforeFilterPass(t *testing.T) {
	ctx := map[string]any{
		"l": &List{V: []any{"a", "b", "c"}},
	}
	got, err := renderBounded(t,
		`{% for x in l if (l.pop(0) or true) %}{{ x }}{% endfor %}|{{ l | length }}`,
		ctx)
	if err != nil {
		t.Fatalf("for...if mutating list: %v", err)
	}
	if got != "abc|0" {
		t.Fatalf("for...if mutating list = %q, want abc|0", got)
	}
}

func TestFormatCharWidthAndAlignment(t *testing.T) {
	cases := map[string]string{
		`{{ '%5c' | format('a') }}`:  "    a",
		`{{ '%-5c' | format('a') }}`: "a    ",
		`{{ '%5c' | format(65) }}`:   "    A",
		`{{ '%-5c' | format(65) }}`:  "A    ",
		`{{ '%4c' | format('é') }}`:  "   é",
		`{{ '%-4c' | format('é') }}`: "é   ",
		`{{ '%-s' | format('hi') }}`: "hi",
		`{{ '%-c' | format('a') }}`:  "a",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q, want %q", tpl, got, want)
		}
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

func TestStringifyRespectsMaxStringBytesOnMapKeys(t *testing.T) {
	hugeKey := strings.Repeat("k", maxStringBytes)
	om := NewOMap()
	om.Set(hugeKey, "v")
	if got := Stringify(om); got != "{[...]}" {
		t.Fatalf("OMap huge key len=%d, got=%q want {[...]}", len(got), got)
	}

	plain := map[string]any{hugeKey: "v"}
	if got := Stringify(plain); got != "{[...]}" {
		t.Fatalf("map[string]any huge key len=%d, got=%q want {[...]}", len(got), got)
	}

	smap := map[string]string{hugeKey: "v"}
	if got := Stringify(smap); got != "{[...]}" {
		t.Fatalf("map[string]string huge key len=%d, got=%q want {[...]}", len(got), got)
	}
}

func TestUnaryPlusCacheConcurrent(t *testing.T) {
	const tpl = `{{ -x | string }}|{{ +x | string }}`
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := range 4 {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			for range 25 {
				out, err := Render(tpl, map[string]any{"x": id + 1}, nil)
				if err != nil {
					errs <- err
					return
				}
				want := "-" + string(rune('1'+id)) + "|" + string(rune('1'+id))
				if out != want {
					errs <- fmt.Errorf("got %q, want %q", out, want)
					return
				}
			}
		}(int64(g))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
