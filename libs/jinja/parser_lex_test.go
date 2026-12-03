// parser_lex_test.go — tokenizer, tag/expression parser strictness, precedence, and AST cache tests.
package jinja

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// A block opened but never closed must be a parse error — the
// render used to silently truncate.
func TestUnclosedBlockErrors(t *testing.T) {
	for _, tpl := range []string{
		"{% if x %}a",
		"{% if x %}a{% elif y %}b",
		"{% if x %}a{% else %}b",
		"{% for i in [1] %}a",
		"{% if a %}{% for i in [1] %}{% endfor %}", // inner frame closed, if left open
		"{% if a %}{% for i in [1] %}x",            // innermost (for) reported
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want missing end-block error", tpl)
		} else if !strings.Contains(err.Error(), "missing {% end") {
			t.Fatalf("render %q err = %v — want missing end-block message", tpl, err)
		}
	}
	// Well-formed blocks still parse and render.
	got, err := renderBounded(t, "{% if x %}a{% elif y %}b{% else %}c{% endif %}", map[string]any{"y": true})
	if err != nil || got != "b" {
		t.Fatalf("elif chain = %q, %v", got, err)
	}
}

// {% else %} takes no arguments, and nothing may follow the else
// arm.
func TestElseArmStrictness(t *testing.T) {
	for _, tpl := range []string{
		"{% if x %}a{% else if y %}b{% endif %}", // else-if typo class
		"{% if x %}a{% else %}b{% else %}c{% endif %}",
		"{% if x %}a{% else %}b{% elif y %}c{% endif %}",
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want else-arm error", tpl)
		}
	}
}

// {% set %}: the '=' splitter must ignore !=/<=/>=/==, and the
// target must be a plain identifier.
func TestSetTagStrictness(t *testing.T) {
	// Comparisons in the VALUE survive the '=' scan.
	ctx := map[string]any{"a": int64(1), "b": int64(2)}
	cases := map[string]string{
		`{% set ok = a != b %}{{ ok }}`: "True",
		`{% set ok = a == b %}{{ ok }}`: "False",
		`{% set ok = a <= b %}{{ ok }}`: "True",
		`{% set ok = a >= b %}{{ ok }}`: "False",
		`{% set ok = a < b %}{{ ok }}`:  "True",
		`{% set x=1 %}{{ x }}`:          "1",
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
	// Typos / bad targets must error, not bind garbage.
	for _, tpl := range []string{
		"{% set x != 1 %}",  // '=' lives inside !=
		"{% set x == 1 %}",  // '=' lives inside ==
		"{% set x <= 1 %}",  //
		"{% set 1x = 2 %}",  // leading digit
		"{% set x.y = 2 %}", // dotted target (namespace unsupported)
		"{% set = 2 %}",     // no name at all
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want set error", tpl)
		}
	}
}

// '.' and '|' must be followed by a name token.
func TestPostfixNameTokenRequired(t *testing.T) {
	ctx := map[string]any{"d": NewOMap()}
	for _, tpl := range []string{
		"{{ x | }}",
		"{{ x | 1 }}",
		"{{ x | (a) }}",
		"{{ d. }}",
		"{{ d.1 }}",
		`{{ d."k" }}`,
	} {
		if _, err := renderBounded(t, tpl, ctx); err == nil {
			t.Fatalf("render %q succeeded — want postfix name error", tpl)
		}
	}
	// Real postfix chains still parse.
	cases := map[string]string{
		`{{ 'a' | upper }}`:          "A",
		`{{ 'a b' | trim | upper }}`: "A B",
		`{{ 'x' | default('y') }}`:   "x",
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
	d := NewOMap()
	d.Set("k", "value")
	got, err := renderBounded(t, "{{ d.k }}", map[string]any{"d": d})
	if err != nil || got != "value" {
		t.Fatalf("attr postfix = %q, %v", got, err)
	}
}

// {% for %}: loop-variable names must be plain identifiers — a
// missing comma (`for x y in items`) must error, not bind a garbage
// "x y" name whose body reads back Undefined (rendered empty into a
// converged config). Well-formed loops keep rendering.
func TestForTagStrictness(t *testing.T) {
	got, err := renderBounded(t, `{% for x in ['a','b'] %}{{ x }}{% endfor %}`, nil)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if got != "ab" {
		t.Fatalf("well-formed loop = %q want %q", got, "ab")
	}
	// Garbage / unsupported loop-variable shapes must error.
	for _, tpl := range []string{
		"{% for x y in items %}{{ x }}{% endfor %}", // missing comma
		"{% for 1x in items %}{{ x }}{% endfor %}",  // leading digit
		"{% for x.y in items %}{{ x }}{% endfor %}", // dotted name
		"{% for in items %}{{ x }}{% endfor %}",     // no name at all
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want for-tag error", tpl)
		}
	}
}

// Call/test/filter argument lists must demand a ',' or ')' between
// arguments: `default('n/a' 0)` used to bind 0 as the second
// (boolean-mode) positional without warning, silently inverting the
// filter's semantics.
func TestArgListCommaStrictness(t *testing.T) {
	for _, tpl := range []string{
		"{{ nosuch | default('n/a' 0) }}",
		"{{ nosuch | default('n/a' 'b') }}",
		"{{ x is equalto('a' 'b') }}",
		"{{ missing('a' 'b') }}",
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want arg-list comma error", tpl)
		}
	}
	// Comma-separated and keyword arguments keep parsing. default's
	// fallback fires on UNDEFINED, not on an empty-but-defined value.
	cases := map[string]string{
		`{{ nosuch | default('n/a', true) }}`: "n/a",
		`{{ nosuch | default('ok') }}`:        "ok",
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
	ctx := map[string]any{"x": ""}
	if got, err := renderBounded(t, `{{ x is equalto('') }}`, ctx); err != nil || got != "True" {
		t.Fatalf("equalto('') = %q err=%v, want True", got, err)
	}
}

// List and dict LITERALS follow jinja2's comma grammar: a ',' is
// required BETWEEN items (the old optional-comma loop read `[1 2]`
// as `[1, 2]`, silently dropping the typo), while a trailing comma
// stays legal — after a comma, `]`/`}` closes the literal.
func TestLiteralCommaRequired(t *testing.T) {
	for _, tpl := range []string{
		`{{ [1 2] }}`,
		`{{ ['a' 'b'] }}`,
		`{{ {'k': 1 'j': 2} }}`,
		`{{ {'k' 1} }}`,
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want missing-comma error", tpl)
		}
	}
	cases := map[string]string{
		`{{ [1, 2] }}`:                "[1, 2]",
		`{{ [1, 2,] }}`:               "[1, 2]", // trailing comma closes
		`{{ [1,] }}`:                  "[1]",
		`{{ [] }}`:                    "[]",
		`{{ {'a': 1, 'b': 2} }}`:      "{'a': 1, 'b': 2}",
		`{{ {'a': 1, 'b': 2,} }}`:     "{'a': 1, 'b': 2}",
		`{{ {'a': 1,} }}`:             "{'a': 1}",
		`{{ {} }}`:                    "{}",
		`{{ [1, [2, 3], 4] }}`:        "[1, [2, 3], 4]", // nested literals keep their own commas
		`{{ {'a': [1, 2], 'b': 3} }}`: "{'a': [1, 2], 'b': 3}",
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
}

// `.in` / `.if` are legal ATTRIBUTE names — the lexer has no keyword
// token kind — so postfix chains (`{{ a.if }}`) and for-loop heads
// (`for x in box.in`, `for x in ys if x.on`) must reach the
// expression parser intact instead of topLevelWords splitting the
// head at the attribute name.
func TestKeywordAttributeAccess(t *testing.T) {
	box := map[string]any{"items": []any{"a", "b"}, "in": "inside", "if": "yes"}
	ctx := map[string]any{"box": box, "a": box, "ys": []any{"p", "q"}}
	cases := map[string]string{
		`{% for item in box.items %}{{ item }}{% endfor %}`: "ab",
		`{{ a.if }}`:                             "yes",
		`{{ a.in }}`:                             "inside",
		`{% for x in a.in %}{{ x }}{% endfor %}`: "inside",
		// `.in`/`.if` attributes inside the head's filter conditions —
		// the case that used to shred the head into garbage conds.
		`{% for x in ys if a.if %}{{ x }}{% endfor %}`:             "pq",
		`{% for x in ys if a.in == 'inside' %}{{ x }}{% endfor %}`: "pq",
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
	// A real `in` test inside a for-head cond still splits correctly
	// (the separator is the FIRST top-level word, the test the rest).
	got, err := renderBounded(t, `{% for x in ys if 'p' in x %}{{ x }}{% endfor %}`, ctx)
	if err != nil {
		t.Fatalf("render in-test cond: %v", err)
	}
	if got != "p" {
		t.Fatalf("in-test cond = %q want %q", got, "p")
	}
}

// M1-F10a: Lexer preserves backslashes on unrecognized escapes while keeping standard ones.
func TestLexerEscapePreservation(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ '\d+' }}`, `\d+`},
		{`{{ '\.' }}`, `\.`},
		{`{{ '\s\w\b' }}`, `\s\w\b`},
		{`{{ 'a1b2' | regex_findall('\d+') | join(',') }}`, "1,2"},
		{`{{ 'a.b' | regex_replace('\.', '-') }}`, "a-b"},
		{`{{ 'a\nb\tc\rd' }}`, "a\nb\tc\rd"},
		{`{{ 'it\'s' }}`, "it's"},
		{`{{ "a\"b" }}`, `a"b`},
		{`{{ 'a\\b' }}`, `a\b`},
		{`{{ '\\d' }}`, `\d`},
		{`{{ '\\\\d' }}`, `\\d`},
		{`{{ 'abc\\' }}`, `abc\`},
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

// M1-F13a + M1-F13b: clockCache.get concurrent cold-to-warm + eviction under -race,
// and single-pass template tag scanner edge cases.
func TestClockCacheHammerAndSinglePassTagScan(t *testing.T) {
	c := newClockCache[int](8)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				key := fmt.Sprintf("k-%d", (id*7+i)%24)
				if _, ok := c.get(key); !ok {
					c.putIfAbsent(key, i)
				}
			}
		}(g)
	}
	wg.Wait()

	cases := []struct {
		tpl  string
		want string
	}{
		{`{'k': 1} {{ x }}`, `{'k': 1} ok`},
		{`{ {{ x }}`, `{ ok`},
		{`{a{{ x }}`, `{aok`},
		{`{ {% if x %}1{% endif %}`, `{ 1`},
		{`a{`, `a{`},
		{`{%- if x -%}ok{%- endif -%}`, `ok`},
		{`{# comment { {{ {% #}{{ x }}`, `ok`},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, map[string]any{"x": "ok"})
		if err != nil {
			t.Fatalf("render %q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
		}
	}
	if _, err := Render(`a{{`, nil, nil); err == nil {
		t.Fatal("expected unclosed {{ at EOF to error")
	}
}

// RenderScoped shares the render pipeline: a parse error errors the
// render instead of emitting partial output — and so does an eval
// failure (lookup() with no env hook fails loud).
func TestRenderScopedParseError(t *testing.T) {
	if _, err := RenderScoped("{{ oops", nil, func(name string) any { return NewUndefined(name) }); err == nil {
		t.Fatalf("unparseable template must error")
	}
	_, err := RenderScoped("{{ lookup('file', 'x') }}", nil, func(name string) any { return NewUndefined(name) })
	if err == nil || !strings.Contains(err.Error(), "no file lookup configured") {
		t.Fatalf("eval failure must error, got %v", err)
	}
}

// The {% if/elif/else %} STATEMENT node: first truthy arm renders,
// the nil-cond else arm is the fallback, and no match at all renders
// nothing (distinct from the `x if c else y` expression the engine
// test already covers).
func TestIfStatementRender(t *testing.T) {
	cases := []struct {
		x    string
		want string
	}{
		{"1", "one"},
		{"2", "two"},
		{"3", "other"},
	}
	tpl := `{% if x == 1 %}one{% elif x == 2 %}two{% else %}other{% endif %}`
	for _, tc := range cases {
		got, err := Render(tpl, map[string]any{"x": tc.x}, nil)
		if err != nil {
			t.Fatalf("x=%s: %v", tc.x, err)
		}
		if got != tc.want {
			t.Fatalf("x=%s: got %q want %q", tc.x, got, tc.want)
		}
	}

	got, err := Render(`{% if x == 1 %}one{% endif %}`, map[string]any{"x": "9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("no matching arm rendered %q want \"\"", got)
	}
}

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
