// fuzz_test.go — fuzz tests and regression tests for jinja render, YAML decode, and pyFormat.
package jinja

import (
	"math"
	"strings"
	"testing"
)

func FuzzRender(f *testing.F) {
	f.Add("hello {{ name|default('world') }}")
	f.Add("{% if(x) %}{{ x }}{% elif(y) %}{{ y }}{% else %}none{% endif %}")
	f.Add("{% for i in range(5) %}{{ i }}{% endfor %}")
	f.Add("{{ items|unique|join(',') }}")
	f.Fuzz(func(_ *testing.T, tmpl string) {
		_, _ = Render(tmpl, map[string]any{
			"name":  "alice",
			"x":     true,
			"y":     false,
			"items": []any{"a", "b", "a"},
		}, nil)
	})
}

func FuzzDecodeYAML(f *testing.F) {
	f.Add("a: 1\nb:\n  - x\n  - y\n")
	f.Add("base: &b\n  k: v\nchild:\n  <<: *b\n")
	f.Add("")
	f.Add("{{ invalid: [")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = DecodeYAML([]byte(raw))
	})
}

func FuzzPyFormat(f *testing.F) {
	f.Add("%s %d %x %r", "hello", int64(42))
	f.Add("%.3f %% %X", "world", int64(-1))
	f.Add("%10s", "abc", int64(0))
	f.Fuzz(func(_ *testing.T, format, s string, n int64) {
		_, _ = pyFormat(format, []any{s, n, uint64(n), s})
	})
}

func TestRenderSharedSeqBudget(t *testing.T) {
	// 25 iterations * 200 mixed-type items = 25 * ~20,000 deepEq ops, or
	// 50 iterations * 300 mixed items > maxSeqCompareOps (1,000,000).
	mixed := make([]any, 300)
	for i := range mixed {
		if i%2 == 0 {
			mixed[i] = i
		} else {
			mixed[i] = string(rune('a' + i%26))
		}
	}
	tmpl := `{% for i in range(50) %}{{ items|unique|length }}{% endfor %}`
	if _, err := Render(tmpl, map[string]any{"items": mixed}, nil); err == nil {
		t.Fatalf("expected shared seq budget error across loop iterations, got nil")
	}

	// Nested |flatten across loop iterations must share walkMaxSteps (100,000).
	nested := make([]any, 5000)
	for i := range nested {
		nested[i] = i
	}
	tmplFlat := `{% for i in range(25) %}{{ items|flatten|length }}{% endfor %}`
	if _, err := Render(tmplFlat, map[string]any{"items": nested}, nil); err == nil {
		t.Fatalf("expected shared flatten step budget error across loop iterations, got nil")
	}
}

func TestParseParenthesizedIfElif(t *testing.T) {
	tmpl := `{% if(a) %}A{% elif(b) %}B{% else %}C{% endif %}`
	out, err := Render(tmpl, map[string]any{"a": false, "b": true}, nil)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if out != "B" {
		t.Fatalf("got %q want %q", out, "B")
	}
}

func TestRegexMaxStringBytes(t *testing.T) {
	big := strings.Repeat("a", maxStringBytes+1)
	if _, err := filterRegexFindall(big, []any{"a"}); err == nil {
		t.Fatalf("filterRegexFindall accepted > maxStringBytes input")
	}
	if _, err := filterRegexSearch(big, []any{"a"}); err == nil {
		t.Fatalf("filterRegexSearch accepted > maxStringBytes input")
	}
	if _, err := runTest("search", big, []any{"a"}); err == nil {
		t.Fatalf("runTest(search) accepted > maxStringBytes input")
	}
}

func TestPyFormatReprAndUint64Hex(t *testing.T) {
	got, err := pyFormat("%r %r", []any{"hi\n'there'", `a"b`})
	if err != nil {
		t.Fatalf("pyFormat %%r: %v", err)
	}
	if got != `"hi\n'there'" 'a"b'` {
		t.Fatalf("pyFormat %%r = %q", got)
	}

	gotHex, err := pyFormat("%x %X", []any{uint64(math.MaxUint64), uint64(math.MaxInt64) + 1})
	if err != nil {
		t.Fatalf("pyFormat %%x/%%X uint64: %v", err)
	}
	if gotHex != "ffffffffffffffff 8000000000000000" {
		t.Fatalf("pyFormat %%x/%%X = %q", gotHex)
	}
}

func TestMagFloatCmpExact(t *testing.T) {
	if c := magFloatCmp(false, math.MaxUint64, math.Ldexp(1, 64)); c != -1 {
		t.Fatalf("MaxUint64 vs 2^64 = %d want -1", c)
	}
	if c := magFloatCmp(false, (1<<53)+1, float64(1<<53)); c != 1 {
		t.Fatalf("(2^53+1) vs 2^53 = %d want 1", c)
	}
	if c := magFloatCmp(true, (1<<53)+1, -float64(1<<53)); c != -1 {
		t.Fatalf("-(2^53+1) vs -2^53 = %d want -1", c)
	}
	if c := magFloatCmp(false, 0, math.Copysign(0, -1)); c != 0 {
		t.Fatalf("0 vs -0.0 = %d want 0", c)
	}
}
