// filters_core_test.go — core scalar, string, format, sort, sequence, and map/items2dict filters.
package jinja

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	yaml3 "go.yaml.in/yaml/v3"
)

// |indent: a huge width must clamp to maxIndentWidth — strings.
// Repeat with a million-count pad per line is an OOM lever.
func TestIndentWidthCap(t *testing.T) {
	out, err := renderBounded(t, "{{ 'a\\nb' | indent(1000000) }}", nil)
	if err != nil {
		t.Fatalf("indent overflow: %v", err)
	}
	lines := strings.Split(out, "\n")
	if len(lines) != 2 {
		t.Fatalf("indent lines = %d want 2", len(lines))
	}
	for i, ln := range lines {
		want := maxIndentWidth + 1 // pad + the single content char
		if len(ln) != want {
			t.Fatalf("indent line %d len = %d want %d (len %q)", i, len(ln), want, ln)
		}
		if strings.TrimSpace(ln) != "ab"[i:i+1] {
			t.Fatalf("indent line %d = %q — content mangled", i, ln)
		}
	}
	// Widths within the cap still indent, 0/-n don't (negative is
	// covered by TestIndentNegativeWidth).
	out, err = renderBounded(t, "{{ 'a\\nb' | indent(3) }}", nil)
	if err != nil {
		t.Fatal(err)
	}
	if out != "   a\n   b" {
		t.Fatalf("indent(3) = %q", out)
	}
}

// |int: NaN/±Inf and out-of-int64-range values truncate to
// platform garbage (usually MinInt64) — the default is the honest
// answer instead.
func TestIntFilterNonFiniteAndRange(t *testing.T) {
	ctx := map[string]any{
		"nan": math.NaN(),
		"inf": math.Inf(1),
		"nif": math.Inf(-1),
	}
	cases := map[string]string{
		`{{ 'nan' | int(7) }}`:     "7",
		`{{ 'inf' | int(7) }}`:     "7",
		`{{ '-inf' | int(7) }}`:    "7",
		`{{ nan | int(7) }}`:       "7",
		`{{ inf | int(7) }}`:       "7",
		`{{ nif | int(7) }}`:       "7",
		`{{ 1e300 | int(7) }}`:     "7",                   // finite but far past int64
		`{{ 9.3e18 | int(7) }}`:    "7",                   // past MaxInt64
		`{{ '9.5e18' | int(7) }}`:  "7",                   // string float past MaxInt64
		`{{ 9.2e18 | int }}`:       "9200000000000000000", // biggest legit render
		`{{ 3.7 | int }}`:          "3",
		`{{ -3.7 | int }}`:         "-3",
		`{{ '42' | int }}`:         "42",
		`{{ 'ff' | int(0, 16) }}`:  "255",
		`{{ '0x10' | int(0, 0) }}`: "16",
		`{{ none | int(5) }}`:      "5",
		`{{ true | int }}`:         "1",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
}

// map(attribute=..., default=none): presence decides — default=none
// must map missing attributes to a literal None, not stay undefined.
func TestMapAttributeDefaultNone(t *testing.T) {
	items, err := DecodeYAML([]byte("- k: 1\n- other: 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		`{{ items | map(attribute='k') | join(',') }}`:               "1,", // undefined renders ""
		`{{ items | map(attribute='k', default='x') | join(',') }}`:  "1,x",
		`{{ items | map(attribute='k', default=none) | join(',') }}`: "1,None",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, map[string]any{"items": items})
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
}

// map('filter', ...): kwargs travel into the applied filter, and
// only an UNKNOWN filter falls back to the attribute read — a
// runtime error inside a known filter must surface.
func TestMapFilterErrorAndKwargHandling(t *testing.T) {
	// kw propagation: the applied filter sees the keyword args.
	got, err := renderBounded(t, `{{ [none, 5] | map('default', 'x') | join(',') }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "x,5" {
		t.Fatalf("map('default') = %q want \"x,5\"", got)
	}

	// A known filter's runtime error now propagates (bad JSON used
	// to be swallowed into Undefined attribute reads).
	if _, err := renderBounded(t, `{{ ['{oops'] | map('from_json') | join(',') }}`, nil); err == nil {
		t.Fatal("map('from_json') on bad JSON succeeded — want error")
	}
	if _, err := renderBounded(t, `{{ ['a'] | map('regex_replace', '(', 'x') | join(',') }}`, nil); err == nil {
		t.Fatal("map('regex_replace') with bad pattern succeeded — want error")
	}

	// Unknown filters still degrade to the attribute/method read.
	got, err = renderBounded(t, `{{ [{'nope': 1}] | map('notafilter') | join(',') }}`, nil)
	if err != nil {
		t.Fatalf("map with unknown filter errored: %v", err)
	}
	if got != "" {
		t.Fatalf("map with unknown filter = %q want \"\"", got)
	}
}

// %s/%v/%r and %c run the same flags→width→.precision validator as
// the numeric conversions.
func TestPyFormatSpecValidation(t *testing.T) {
	cases := map[string]string{
		`{{ '%s %v' | format('a', 1) }}`: "a 1",
		`{{ '%-5s!' | format('a') }}`:    "a    !",
		`{{ '%5s!' | format('a') }}`:     "    a!",
		`{{ '%c' | format(65) }}`:        "A",
		`{{ '%5c' | format(65) }}`:       "    A",
		`{{ '%-5c' | format(65) }}`:      "A    ",
	}
	for tpl, want := range cases {
		got, err := renderBounded(t, tpl, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
	for _, tpl := range []string{
		`{{ '%5-2s' | format('a') }}`, // '-' mid-spec
		`{{ '%5-2v' | format('a') }}`,
		`{{ '%5-2r' | format('a') }}`,
		`{{ '%.2c' | format(65) }}`, // %c takes no precision
		`{{ '%5-2c' | format(65) }}`,
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want spec-validation error", tpl)
		}
	}
}

// M1-F10b: |int(default, base) base-prefix, base validation, and base=0 edge cases.
func TestFilterIntBasePrefixes(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ '0x10' | int(0, 16) }}`, "16"},
		{`{{ '0X1f' | int(0, 16) }}`, "31"},
		{`{{ '-0x10' | int(0, 16) }}`, "-16"},
		{`{{ '+0x10' | int(0, 16) }}`, "16"},
		{`{{ '  -0X10  ' | int(0, 16) }}`, "-16"},
		{`{{ '-0x8000000000000000' | int(0, 16) }}`, fmt.Sprintf("%d", int64(math.MinInt64))},
		{`{{ '0x' | int(7, 16) }}`, "7"},
		{`{{ '-0x' | int(7, 16) }}`, "7"},
		{`{{ '0x-10' | int(7, 16) }}`, "7"},
		{`{{ '0x+10' | int(7, 16) }}`, "7"},
		{`{{ '0x10' | int(7) }}`, "7"},
		{`{{ '0x10' | int(7, 0) }}`, "16"},
		{`{{ '-0X1f' | int(7, 0) }}`, "-31"},
		{`{{ '+0x10' | int(7, 0) }}`, "16"},
		{`{{ '0o17' | int(7, 0) }}`, "15"},
		{`{{ '-0O17' | int(7, 0) }}`, "-15"},
		{`{{ '0b101' | int(7, 0) }}`, "5"},
		{`{{ '-0B101' | int(7, 0) }}`, "-5"},
		{`{{ '0x' | int(7, 0) }}`, "7"},
		{`{{ '0x-10' | int(7, 0) }}`, "7"},
		{`{{ '0o' | int(7, 0) }}`, "7"},
		{`{{ '0b' | int(7, 0) }}`, "7"},
		{`{{ '0b101' | int(0, 2) }}`, "5"},
		{`{{ '-0b101' | int(0, 2) }}`, "-5"},
		{`{{ '0b' | int(7, 2) }}`, "7"},
		{`{{ '0o17' | int(0, 8) }}`, "15"},
		{`{{ '-0o17' | int(0, 8) }}`, "-15"},
		{`{{ '010' | int(0, 8) }}`, "8"},
		// Python 3 int(s, 0) leading-zero & all-zero rules.
		{`{{ '0' | int(-1, 0) }}`, "0"},
		{`{{ '000' | int(-1, 0) }}`, "0"},
		{`{{ '-000' | int(-1, 0) }}`, "0"},
		{`{{ '+0' | int(-1, 0) }}`, "0"},
		{`{{ '010' | int(-1, 0) }}`, "-1"},
		{`{{ '-010' | int(-1, 0) }}`, "-1"},
		{`{{ '08' | int(-1, 0) }}`, "-1"},
		// Underscores rejected consistently across bases 0, 2, 8, 10, 16.
		{`{{ '0x_10' | int(-1, 0) }}`, "-1"},
		{`{{ '0x_10' | int(-1, 16) }}`, "-1"},
		{`{{ '1_000' | int(-1, 0) }}`, "-1"},
		{`{{ '1_000' | int(-1, 10) }}`, "-1"},
		{`{{ '1_000' | int(-1) }}`, "-1"},
		{`{{ '0b_10' | int(-1, 0) }}`, "-1"},
		{`{{ '0b_10' | int(-1, 2) }}`, "-1"},
		{`{{ '0o_10' | int(-1, 0) }}`, "-1"},
		{`{{ '0o_10' | int(-1, 8) }}`, "-1"},
		// Invalid/undefined/nil base arguments must NOT silently coerce to base=0.
		{`{{ '0x10' | int(-1, 'notabase') }}`, "-1"},
		{`{{ '0x10' | int(-1, undef) }}`, "-1"},
		{`{{ '0x10' | int(-1, none) }}`, "-1"},
		{`{{ '0x10' | int(-1, []) }}`, "-1"},
		{`{{ '0x10' | int(-1, base='notabase') }}`, "-1"},
		{`{{ '0x10' | int(-1, base=undef) }}`, "-1"},
		{`{{ '0x10' | int(-1, base=none) }}`, "-1"},
		{`{{ '0x10' | int(-1, base=16) }}`, "16"},
		{`{{ '0x10' | int(-1, 'notabase', base=16) }}`, "16"},
		{`{{ '0x10' | int(-1, 16, base='notabase') }}`, "-1"},
		{`{{ 42 | int(-1, 'notabase') }}`, "-1"},
		{`{{ '10' | int(-1, 1) }}`, "-1"},
		{`{{ '10' | int(-1, 37) }}`, "-1"},
		{`{{ '10' | int(-1, -1) }}`, "-1"},
		{`{{ '10' | int(-1, '16') }}`, "16"},
		{`{{ '10' | int(-1, true) }}`, "-1"},
		{`{{ '0x10' | int(-1, false) }}`, "16"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

// splitWS fields on any whitespace and yields [] (nil) for blanks;
// splitAny keeps empty segments exactly like strings.Split — both
// back the |split filter's argless vs sep forms.
func TestSplitHelpers(t *testing.T) {
	cases := []struct {
		name string
		got  []any
		want []any
	}{
		{"ws fields", splitWS("  a  b\tc\nd "), []any{"a", "b", "c", "d"}},
		{"ws blank", splitWS("   "), nil},
		{"sep segments", splitAny("a,b,,c", ","), []any{"a", "b", "", "c"}},
		{"sep no match", splitAny("x", ","), []any{"x"}},
	}
	for _, tc := range cases {
		if len(tc.got) != len(tc.want) {
			t.Fatalf("%s: len = %d want %d (%v)", tc.name, len(tc.got), len(tc.want), tc.got)
		}
		for i := range tc.got {
			if tc.got[i] != tc.want[i] {
				t.Fatalf("%s[%d] = %v want %v", tc.name, i, tc.got[i], tc.want[i])
			}
		}
	}
}

// union is a set union: unique elements across all operands (Jinja2/Ansible).
func TestUnionDedupes(t *testing.T) {
	tpl := `{{ [1, 2] | union([2, 3]) }}|{{ [true, 'x'] | union([true]) }}|{{ [1, 1, 2] | union([3]) }}`
	got, err := Render(tpl, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "[1, 2, 3]|[True, x]|[1, 2, 3]"; got != want {
		t.Fatalf("union = %q want %q", got, want)
	}
}

// unique dedupes by value equality, not stringified form.
func TestUniqueDeepEq(t *testing.T) {
	tpl := `{{ [true, 'True'] | unique | length }}|{{ [[1], [1]] | unique | length }}|{{ [1, 1.0] | unique | length }}|{{ ['a', 'a', 'b'] | unique | length }}`
	got, err := Render(tpl, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "2|1|1|2"; got != want {
		t.Fatalf("unique = %q want %q", got, want)
	}
}

func TestSortAndItems2DictNoneAttrs(t *testing.T) {
	ctx := map[string]any{
		"strs": []any{"b", "a", "c"},
		"pairs": []any{
			map[string]any{"key": "k1", "value": int64(1)},
			map[string]any{"key": "k2", "value": int64(2)},
		},
	}
	cases := map[string]string{
		`{{ strs | sort(attribute=none) }}`:                                      "[a, b, c]",
		`{{ strs | sort(false, false, none) }}`:                                  "[a, b, c]",
		`{{ strs | sort(reverse=true, attribute=none) }}`:                        "[c, b, a]",
		`{{ pairs | items2dict(key_name=none, value_name=none) }}`:               "{'k1': 1, 'k2': 2}",
		`{{ pairs | items2dict(none, none) }}`:                                   "{'k1': 1, 'k2': 2}",
		`{{ pairs | items2dict(key_name=missing_var, value_name=missing_var) }}`: "{'k1': 1, 'k2': 2}",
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

// |sort on MIXED types must be a strict weak ordering: the old
// comparator stringified non-numeric keys, which is intransitive
// (10 < "2" < 3 < 10 could cycle). Rank-bucketed keys make every
// cross-type pair decidable — this input used to be able to hang
// or scramble slices.SortStableFunc.
func TestSortMixedTypes(t *testing.T) {
	out, err := renderBounded(t, `{{ [3, "10", 1, true, none, [2], "a"] | sort | join("|") }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Rank order: numbers first — true is numeric 1.0 (bool==number
	// parity with numEq), tying with int 1 and sorting after it on
	// the string half ("1" < "True") — then strings ("10","a"),
	// sequences ([2]), and everything else (none→"None") last.
	if want := "1|True|3|10|a|[2]|None"; out != want {
		t.Fatalf("sort output = %q, want %q", out, want)
	}
}

// |sort reverse=True keeps equal elements in ORIGINAL order (python
// parity) — it inverts the comparator, it does not reverse the
// result.
func TestSortReverseStability(t *testing.T) {
	out, err := renderBounded(t, `{{ [{"k": 1, "v": "a"}, {"k": 1, "v": "b"}, {"k": 0, "v": "c"}] | sort(attribute="k", reverse=true) | map(attribute="v") | join(",") }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	// k=1 pair stays a-before-b (stable), k=0 sinks last under
	// reverse.
	if want := "a,b,c"; out != want {
		t.Fatalf("reverse sort = %q, want %q", out, want)
	}
}

// |list, bare |map, and bare |selectattr|rejectattr must CLONE the
// iterable: ToIter hands back the live backing slice, and wrapping
// it unchecked let .pop()/.append() mutate the caller's value.
func TestListFiltersClone(t *testing.T) {
	ctx := map[string]any{
		"x": &List{V: []any{int64(1), int64(2), int64(3)}},
	}
	out, err := renderBounded(t, `{% set y = x | list %}{{ y.pop() }};{{ x | length }}`, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := "3;3"; out != want {
		t.Fatalf("list clone = %q, want %q (x mutated through alias)", out, want)
	}

	out, err = renderBounded(t, `{% set y = x | map %}{{ y.pop() }};{{ x | length }}`, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := "3;3"; out != want {
		t.Fatalf("map clone = %q, want %q", out, want)
	}

	out, err = renderBounded(t, `{% set y = x | selectattr %}{{ y.pop() }};{{ x | length }}`, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := "3;3"; out != want {
		t.Fatalf("selectattr clone = %q, want %q", out, want)
	}
}

func TestFormatLeftAlignSignedFlags(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ '%-+5d' | format(7) }}`, "+7   "},
		{`{{ '%-+5d' | format(-7) }}`, "-7   "},
		{`{{ '%- 5d' | format(7) }}`, " 7   "},
		{`{{ '%- 5d' | format(-7) }}`, "-7   "},
		{`{{ '%+-5d' | format(7) }}`, "+7   "},
		{`{{ '%-05d' | format(7) }}`, "7    "},
		{`{{ '%-5d' | format(7) }}`, "7    "},
		{`{{ '%+5d' | format(7) }}`, "   +7"},
		{`{{ '% 5d' | format(7) }}`, "    7"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

func TestFilterDifferenceAndZip(t *testing.T) {
	cases := []struct {
		name string
		tmpl string
		ctx  map[string]any
		want string
	}{
		{
			name: "difference_strings",
			tmpl: `{{ items | difference(excl) | to_json }}`,
			ctx:  map[string]any{"items": []any{"a", "b", "c", "a"}, "excl": []any{"b"}},
			want: `["a","c","a"]`,
		},
		{
			name: "difference_ints",
			tmpl: `{{ items | difference(excl) | to_json }}`,
			ctx:  map[string]any{"items": []any{int64(1), int64(2), int64(3)}, "excl": []any{int64(2)}},
			want: `[1,3]`,
		},
		{
			name: "difference_mixed_deepeq",
			tmpl: `{{ items | difference(excl) | to_json }}`,
			ctx: map[string]any{
				"items": []any{int64(1), "a", map[string]any{"k": int64(1)}},
				"excl":  []any{map[string]any{"k": int64(1)}, "b"},
			},
			want: `[1,"a"]`,
		},
		{
			name: "difference_no_args",
			tmpl: `{{ [1, 2] | difference | to_json }}`,
			want: `[1,2]`,
		},
		{
			name: "zip_equal_and_unequal",
			tmpl: `{{ [1, 2, 3] | zip(["a", "b"]) | to_json }}`,
			want: `[[1,"a"],[2,"b"]]`,
		},
		{
			name: "zip_three_lists",
			tmpl: `{{ [1, 2] | zip(["x", "y", "z"], [true, false]) | to_json }}`,
			want: `[[1,"x",true],[2,"y",false]]`,
		},
		{
			name: "zip_empty",
			tmpl: `{{ [] | zip([1, 2]) | to_json }}`,
			want: `[]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Render(tc.tmpl, tc.ctx, &Env{})
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSortKeyAsUint64AndSortingLargeUints(t *testing.T) {
	big1 := uint64(math.MaxInt64) + 5
	big2 := uint64(math.MaxInt64) + 1
	got, err := Render(`{{ xs | sort | to_json }}`, map[string]any{
		"xs": []any{big1, int64(10), float64(3.0), big2},
	}, &Env{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	want := `[3,10,9223372036854775808,9223372036854775812]`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	// Direct unit tests for sortKeyAsUint64 branches.
	if u, ok := sortKeyAsUint64(sortKey{numKind: numUint64, u64: 42}); !ok || u != 42 {
		t.Fatalf("numUint64: got (%d,%v)", u, ok)
	}
	if u, ok := sortKeyAsUint64(sortKey{numKind: numInt64, i64: 7}); !ok || u != 7 {
		t.Fatalf("numInt64>=0: got (%d,%v)", u, ok)
	}
	if _, ok := sortKeyAsUint64(sortKey{numKind: numInt64, i64: -1}); ok {
		t.Fatal("numInt64<0 should be false")
	}
	if u, ok := sortKeyAsUint64(sortKey{numKind: numFloat, num: 12.0}); !ok || u != 12 {
		t.Fatalf("numFloat int: got (%d,%v)", u, ok)
	}
	if _, ok := sortKeyAsUint64(sortKey{numKind: numFloat, num: 1.5}); ok {
		t.Fatal("numFloat fractional should be false")
	}
	if _, ok := sortKeyAsUint64(sortKey{numKind: numFloat, num: math.Inf(1)}); ok {
		t.Fatal("numFloat Inf should be false")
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
	cases := []struct {
		tpl, want string
	}{
		{`{{ (s1 + s2) | join(',') }}`, "a,b,c"},
		{`{{ (s1 + l) | join(',') }}`, "a,b,x,y"},
		{`{{ (l + s2) | join(',') }}`, "x,y,c"},
		{`{{ s1 | to_json }}`, `["a","b"]`},
		{`{% for k in om %}{{ k }}{% endfor %}`, "k1k2"},
		{`{% for x in s1 %}{{ x }}{% endfor %}`, "ab"},
		{`{% for x in l %}{{ x }}{% set _ = l.pop(0) %}{% endfor %}`, "xy"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

func TestSortKeyExactCmp(t *testing.T) {
	bigFloat := sortKey{numKind: numFloat, num: 1e20}
	u64Big := sortKey{numKind: numUint64, u64: math.MaxUint64}
	u64Small := sortKey{numKind: numUint64, u64: math.MaxInt64 + 10}
	i64Val := sortKey{numKind: numInt64, i64: 42}
	nanKey := sortKey{numKind: numFloat, num: math.NaN()}

	cases := []struct {
		name   string
		a, b   sortKey
		want   int
		wantOK bool
	}{
		{"int64_cmp", i64Val, sortKey{numKind: numInt64, i64: 100}, -1, true},
		{"uint64_cmp", u64Small, u64Big, -1, true},
		{"bigfloat_gt_uint64", bigFloat, u64Big, 1, true},
		{"bigfloat_gt_int64", bigFloat, i64Val, 1, true},
		{"uint64_lt_bigfloat", u64Big, bigFloat, -1, true},
		{"int64_lt_bigfloat", i64Val, bigFloat, -1, true},
		{"nan_not_exact", nanKey, i64Val, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sortKeyExactCmp(tc.a, tc.b)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("sortKeyExactCmp = (%d, %v), want (%d, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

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

func TestPyFormatPrecisionUTF8(t *testing.T) {
	cases := []struct {
		tpl  string
		ctx  map[string]any
		want string
	}{
		{`{{ "%.0s" | format(s) }}`, map[string]any{"s": "héllo世界"}, ""},
		{`{{ "%.3s" | format(s) }}`, map[string]any{"s": "héllo世界"}, "hél"},
		{`{{ "%.6s" | format(s) }}`, map[string]any{"s": "héllo世界"}, "héllo世"},
		{`{{ "%-5.3s" | format(s) }}`, map[string]any{"s": "héllo"}, "hél  "},
		{`{{ "%5.3s" | format(s) }}`, map[string]any{"s": "héllo"}, "  hél"},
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

func TestFilterDict2ItemsSortedMaps(t *testing.T) {
	gotAny, err := renderBounded(t, `{% for i in m | dict2items %}{{ i.key }}={{ i.value }},{% endfor %}`,
		map[string]any{"m": map[string]any{"b": 2, "a": 1}})
	if err != nil {
		t.Fatalf("dict2items map[string]any failed: %v", err)
	}
	if gotAny != "a=1,b=2," {
		t.Fatalf("got %q, want %q", gotAny, "a=1,b=2,")
	}

	gotStr, err := renderBounded(t, `{% for i in m | dict2items %}{{ i.key }}={{ i.value }},{% endfor %}`,
		map[string]any{"m": map[string]string{"z": "last", "a": "first"}})
	if err != nil {
		t.Fatalf("dict2items map[string]string failed: %v", err)
	}
	if gotStr != "a=first,z=last," {
		t.Fatalf("got %q, want %q", gotStr, "a=first,z=last,")
	}
}

func BenchmarkPyFormatPrecision(b *testing.B) {
	ctx := map[string]any{"s": "abcdefghij"}
	for b.Loop() {
		if _, err := Render(`{{ "%.4s" | format(s) }}`, ctx, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDict2Items(b *testing.B) {
	m := map[string]string{"k1": "v1", "k2": "v2", "k3": "v3", "k4": "v4"}
	for b.Loop() {
		if _, err := filterDict2Items(m); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPyReprControlCharsHexLookup(t *testing.T) {
	ctx := map[string]any{
		"s": "a\x00\x07\x1f\x7f\n\r\t'b",
	}
	got, err := renderBounded(t, `{{ '%r' | format(s) }}`, ctx)
	if err != nil {
		t.Fatalf("pyRepr format: %v", err)
	}
	want := `"a\x00\x07\x1f\x7f\n\r\t'b"`
	if got != want {
		t.Fatalf("pyRepr = %q, want %q", got, want)
	}
}

func TestLoopVarShadowingAndUsesLoopOptimization(t *testing.T) {
	cases := []struct {
		name string
		tpl  string
		want string
	}{
		{
			name: "outer_loop_used_in_inner_if_cond",
			tpl:  `{% for x in [1,2] %}{% for y in ['a','b'] if loop.first %}{{ x }}{{ y }};{% endfor %}{% endfor %}`,
			want: "1a;1b;",
		},
		{
			name: "outer_loop_used_in_inner_list_expr",
			tpl:  `{% for x in [1,2] %}{% for y in [loop.index, loop.revindex] %}{{ y }},{% endfor %}|{% endfor %}`,
			want: "1,2,|2,1,|",
		},
		{
			name: "inner_loop_shadows_outer_loop",
			tpl:  `{% for x in [1,2] %}{% for y in ['a','b'] %}{{ loop.index }}{% endfor %}-{{ loop.index }};{% endfor %}`,
			want: "12-1;12-2;",
		},
		{
			name: "loop_inside_nested_if",
			tpl:  `{% for x in [1,2,3] %}{% if x > 1 %}{% if loop.last %}L{% else %}M{% endif %}{% endif %}{% endfor %}`,
			want: "ML",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBounded(t, tc.tpl, nil)
			if err != nil || got != tc.want {
				t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.name, got, err, tc.want)
			}
		})
	}
}

func TestPyFormatLiteralEdgesAndIndentBlankLinesFastPath(t *testing.T) {
	if _, err := pyFormat("plain", []any{1}); err == nil {
		t.Fatal("expected literal format with extra arg to error")
	}
	for _, tc := range []struct {
		tpl, want string
	}{
		{`{{ "abc%" | format }}`, "abc%"},
		{`{{ "abc%5" | format }}`, "abc%5"},
		{`{{ "a%%b%s" | format("c") }}`, "a%bc"},
		{`{{ "a\n\n" | indent(2) }}`, "  a\n\n"},
		{`{{ "\n\n" | indent(2) }}`, "  \n\n"},
		{`{{ "a\n" | indent(2) }}`, "  a\n"},
		{`{{ "a\n\nb" | indent(2) }}`, "  a\n\n  b"},
	} {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}
}

func TestFilterToYAMLPlainASCIIFastPathParity(t *testing.T) {
	pad := strings.Repeat("aZ09_-", 60) // 360 bytes
	cases := []struct {
		name  string
		input string
	}{
		{"alpha_long", strings.Repeat("a", 300)},
		{"underscore_prefix", "_" + pad},
		{"yaml11_yes_prefix", "yes" + pad},
		{"yaml11_true_prefix", "True" + pad},
		{"yaml11_false_prefix", "FALSE-" + pad},
		{"yaml11_on_prefix", "on_" + pad},
		{"yaml11_off_prefix", "OFF-" + pad},
		{"digit_prefix_fallback", "0" + pad},
		{"dash_prefix_fallback", "---" + pad},
		{"dot_prefix_fallback", "..." + pad},
		{"space_fallback", pad + " " + pad},
		{"colon_fallback", pad + ": " + pad},
		{"hash_fallback", pad + " #x"},
		{"newline_fallback", pad + "\nline2"},
		{"short_yes_quoted", "yes"},
		{"short_base60_quoted", "12:30"},
		{"invalid_utf8_fallback", "abc\xff" + pad},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := toYAMLNode(tc.input)
			if err != nil {
				t.Fatalf("toYAMLNode: %v", err)
			}
			var lw yamlLimitWriter
			lw.max = maxStringBytes
			enc := yaml3.NewEncoder(&lw)
			if err := enc.Encode(node); err != nil {
				t.Fatalf("yaml3 Encode: %v", err)
			}
			if err := enc.Close(); err != nil {
				t.Fatalf("yaml3 Close: %v", err)
			}
			got, err := filterToYAML(tc.input)
			if err != nil {
				t.Fatalf("filterToYAML: %v", err)
			}
			if got != lw.b.String() {
				t.Fatalf("filterToYAML mismatch:\ngot:  %q\nwant: %q", got, lw.b.String())
			}
		})
	}
}

func TestIntRangeParityAndOperations(t *testing.T) {
	for _, tc := range []struct {
		tpl, want string
	}{
		{`{{ range(10, -5, -3) | join(',') }}`, "10,7,4,1,-2"},
		{`{{ range(10, -5, -3) | unique | join(',') }}`, "10,7,4,1,-2"},
		{`{{ range(4, -5, -3) | union(range(-2, 6, 3)) | join(',') }}`, "4,1,-2"},
		{`{{ range(10, -5, -3) | difference(range(4, -5, -3)) | join(',') }}`, "10,7"},
		{`{{ range(-5, 6) | select('in', range(0, 10, 2)) | join(',') }}`, "0,2,4"},
		{`{{ range(5) | reject('in', range(0, 5, 2)) | join(',') }}`, "1,3"},
		{`{{ (4 in range(10, -5, -3)) }}|{{ (5 in range(10, -5, -3)) }}`, "True|False"},
		{`{{ range(10, 0, -2)[0] }}|{{ range(10, 0, -2)[-1] }}|{{ range(5).index(3) }}`, "10|2|3"},
		{`{{ range(4) | to_json }}|{{ range(3) }}`, "[0,1,2,3]|[0, 1, 2]"},
		{`{{ range(2) | to_yaml | trim }}`, "- 0\n- 1"},
		{`{% set m = range(2) | list %}{% set _ = m.append(9) %}{{ m | join(',') }}`, "0,1,9"},
		{`{{ range(-1, -2, -9223372036854775808) | select('in', range(-1, -2, -9223372036854775808)) | join(',') }}`, "-1"},
		{`{{ range(0, 5) | select | join(',') }}|{{ range(0, 3) | reject | join(',') }}`, "1,2,3,4|0"},
	} {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}
	for _, mutTpl := range []string{
		`{% set _ = range(3).append(1) %}`,
		`{% set _ = range(3).extend([1]) %}`,
		`{% set _ = range(3).pop() %}`,
	} {
		if _, err := renderBounded(t, mutTpl, nil); err == nil || !strings.Contains(err.Error(), "cannot mutate") {
			t.Fatalf("%s err = %v, want cannot mutate", mutTpl, err)
		}
	}
}

func TestInt64SeenAndSeqStrInFastPaths(t *testing.T) {
	ctx := map[string]any{
		"intsA": []any{int64(0), int64(1023), int64(1024), int64(2500), int64(-5), int64(math.MinInt64), int64(1024), int64(-5)},
		"intsB": []any{int64(2500), int64(math.MaxInt64), int64(math.MinInt64), int64(7)},
		"same":  []string{"x", "x", "x"},
		"empty": []string{"", ""},
		"mixed": []any{int64(1), "x", ""},
	}
	for _, tc := range []struct {
		tpl, want string
	}{
		{`{{ intsA | unique | join(',') }}`, fmt.Sprintf("0,1023,1024,2500,-5,%d", int64(math.MinInt64))},
		{`{{ intsA | union(intsB) | join(',') }}`, fmt.Sprintf("0,1023,1024,2500,-5,%d,%d,7", int64(math.MinInt64), int64(math.MaxInt64))},
		{`{{ intsA | difference(intsB) | join(',') }}`, "0,1023,1024,-5,1024,-5"},
		{`{{ ['a', 'x', 'b', 'x'] | select('in', same) | join(',') }}`, "x,x"},
		{`{{ ['a', 'x', 'b', 'x'] | reject('in', same) | join(',') }}`, "a,b"},
		{`{{ ['a', '', 'b'] | select('in', empty) | length }}`, "1"},
		{`{{ mixed | select('in', same) | join(',') }}|{{ mixed | reject('in', empty) | length }}`, "x|2"},
		{`{{ (1 + 2 + 3 + 4) }}|{{ (false or false or 'ok') }}|{{ (true and 1 < 2 and 2 < 3) }}`, "10|ok|True"},
	} {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}

	// Multi-word bitset (> 1024 elements) for select('in', ...) / reject('in', ...).
	items := make([]string, 1500)
	keepSet := make([]string, 0, 200)
	for i := range items {
		items[i] = fmt.Sprintf("k%d", i)
		if i%7 == 0 {
			keepSet = append(keepSet, items[i])
		}
	}
	wantKeep := len(keepSet)
	got, err := renderBounded(t, `{{ xs | select('in', ks) | length }}|{{ xs | reject('in', ks) | length }}`,
		map[string]any{"xs": items, "ks": keepSet})
	want := fmt.Sprintf("%d|%d", wantKeep, len(items)-wantKeep)
	if err != nil || got != want {
		t.Fatalf("multi-word select/reject = (%q, %v), want %q", got, err, want)
	}
}

func TestBoolFilterAnsibleParity(t *testing.T) {
	ctx := map[string]any{
		"s_false":       "false",
		"s_false_upper": "FALSE",
		"s_false_pad":   "  False  ",
		"s_no":          "no",
		"s_no_upper":    "NO",
		"s_off":         "off",
		"s_off_upper":   "Off",
		"s_zero":        "0",
		"s_empty":       "",
		"s_space":       "   ",
		"s_maybe":       "maybe",
		"s_true":        "true",
		"s_true_upper":  "TRUE",
		"s_true_pad":    " True ",
		"s_yes":         "yes",
		"s_yes_upper":   "YES",
		"s_on":          "on",
		"s_on_upper":    "ON",
		"s_one":         "1",
		"s_one_pad":     " 1 ",
		"b_true":        true,
		"b_false":       false,
		"i_zero":        int64(0),
		"i_one":         int64(1),
		"i_neg":         int64(-1),
		"f_zero":        0.0,
		"f_nonzero":     2.5,
		"empty_list":    []any{},
		"nonempty_list": []any{1},
		"empty_map":     NewOMap(),
		"nonempty_map": func() *OMap {
			m := NewOMap()
			m.Set("k", 1)
			return m
		}(),
		"nilv": nil,
	}
	cases := []struct {
		tpl, want string
	}{
		// False strings (Ansible to_bool / OMap.BoolDef parity).
		{`{{ s_false | bool }}`, "False"},
		{`{{ s_false_upper | bool }}`, "False"},
		{`{{ s_false_pad | bool }}`, "False"},
		{`{{ s_no | bool }}`, "False"},
		{`{{ s_no_upper | bool }}`, "False"},
		{`{{ s_off | bool }}`, "False"},
		{`{{ s_off_upper | bool }}`, "False"},
		{`{{ s_zero | bool }}`, "False"},
		{`{{ s_empty | bool }}`, "False"},
		{`{{ s_space | bool }}`, "False"},
		{`{{ s_maybe | bool }}`, "False"},
		// True strings.
		{`{{ s_true | bool }}`, "True"},
		{`{{ s_true_upper | bool }}`, "True"},
		{`{{ s_true_pad | bool }}`, "True"},
		{`{{ s_yes | bool }}`, "True"},
		{`{{ s_yes_upper | bool }}`, "True"},
		{`{{ s_on | bool }}`, "True"},
		{`{{ s_on_upper | bool }}`, "True"},
		{`{{ s_one | bool }}`, "True"},
		{`{{ s_one_pad | bool }}`, "True"},
		// Conditionals using | bool (must branch false for "false"/"no"/"off"/"0").
		{`{% if 'false' | bool %}Y{% else %}N{% endif %}`, "N"},
		{`{% if 'no' | bool %}Y{% else %}N{% endif %}`, "N"},
		{`{% if 'off' | bool %}Y{% else %}N{% endif %}`, "N"},
		{`{% if '0' | bool %}Y{% else %}N{% endif %}`, "N"},
		{`{% if 'yes' | bool %}Y{% else %}N{% endif %}`, "Y"},
		{`{% if (missing_var | default(false)) | bool %}Y{% else %}N{% endif %}`, "N"},
		// Non-strings fall back to Truthy.
		{`{{ b_true | bool }}`, "True"},
		{`{{ b_false | bool }}`, "False"},
		{`{{ i_zero | bool }}`, "False"},
		{`{{ i_one | bool }}`, "True"},
		{`{{ i_neg | bool }}`, "True"},
		{`{{ f_zero | bool }}`, "False"},
		{`{{ f_nonzero | bool }}`, "True"},
		{`{{ empty_list | bool }}`, "False"},
		{`{{ nonempty_list | bool }}`, "True"},
		{`{{ empty_map | bool }}`, "False"},
		{`{{ nonempty_map | bool }}`, "True"},
		{`{{ nilv | bool }}`, "False"},
		{`{{ missing_var | bool }}`, "False"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}
}

func TestFormatPythonIntegerPrecisionAndZeroPad(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ '%.0d' | format(0) }}`, "0"},
		{`{{ '%.d' | format(0) }}`, "0"},
		{`{{ '%.0x' | format(0) }}`, "0"},
		{`{{ '%.0X' | format(0) }}`, "0"},
		{`{{ '%06.4d' | format(7) }}`, "000007"},
		{`{{ '%06.4d' | format(-7) }}`, "-00007"},
		{`{{ '%-06.4d' | format(-7) }}`, "-0007 "},
		{`{{ '%6.4d' | format(-7) }}`, " -0007"},
		{`{{ '%+06.4d' | format(7) }}`, "+00007"},
		{`{{ '% 06.4d' | format(7) }}`, " 00007"},
		{`{{ '%4.0d' | format(0) }}`, "   0"},
		{`{{ '%04.0d' | format(0) }}`, "0000"},
		{`{{ '%#x' | format(0) }}`, "0x0"},
		{`{{ '%#.0x' | format(0) }}`, "0x0"},
		{`{{ '%#06.4x' | format(7) }}`, "0x0007"},
		{`{{ '%#08.4X' | format(0) }}`, "0X000000"},
		{`{{ '%06.4X' | format(255) }}`, "0000FF"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}
}
