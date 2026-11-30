package jinja

import (
	"math"
	"strings"
	"sync"
	"testing"
)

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

func TestRegexReplaceInvalidUTF8Pat(t *testing.T) {
	// Invalid UTF-8 pattern must NOT take the literal fast path (RE2 converts
	// invalid UTF-8 bytes in patterns to U+FFFD).
	if _, _, isLit, _, _ := classifyRegexReplace("\xff", false); isLit {
		t.Fatal("classifyRegexReplace(\"\\xff\", false) took literal fast path, want regex path")
	}
	if _, lit, isLit, _, _ := classifyRegexReplace("abc", false); !isLit || lit != "abc" {
		t.Fatalf("classifyRegexReplace(\"abc\", false) = (%q, %v), want (\"abc\", true)", lit, isLit)
	}
	if _, _, isLit, _, _ := classifyRegexReplace("\ufffd", false); isLit {
		t.Fatal("classifyRegexReplace(\"\\ufffd\", false) took literal fast path, want regex path for RE2 invalid-UTF8 parity")
	}
	// Pattern containing U+FFFD must stay on the RE2 path so invalid UTF-8
	// bytes in input s (e.g. "\xff") decode to U+FFFD and match, matching RE2
	// and parenthesized "(\ufffd)" / anchored "^\ufffd" patterns; invalid UTF-8
	// pattern ("\xff") stays off the literal fast path and errors in regexp.Compile.
	for _, tc := range []struct {
		name string
		s    string
		pat  string
		want string
	}{
		{"valid_fffd", "a\ufffdb", "\ufffd", "aXb"},
		{"invalid_utf8_input_matches_fffd", "a\xffb", "\ufffd", "aXb"},
		{"invalid_utf8_input_matches_paren_fffd", "a\xffb", "(\ufffd)", "aXb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBounded(t, `{{ s | regex_replace(pat, 'X') }}`, map[string]any{
				"s":   tc.s,
				"pat": tc.pat,
			})
			if err != nil {
				t.Fatalf("regex_replace: %v", err)
			}
			if got != tc.want {
				t.Fatalf("regex_replace = %q, want %q", got, tc.want)
			}
		})
	}
	if _, err := renderBounded(t, `{{ 'abc' | regex_replace(pat, 'X') }}`, map[string]any{
		"pat": "\xff",
	}); err == nil {
		t.Fatal("expected invalid UTF-8 regex_replace pattern to error")
	}
}

func TestSelectAndSelectAttrMaxSeqElemsCap(t *testing.T) {
	over := make([]any, maxSeqElems+1)
	for i := range over {
		over[i] = int64(1)
	}
	ctx := map[string]any{"xs": over}
	for _, tpl := range []string{
		`{{ xs | select }}`,
		`{{ xs | reject }}`,
		`{{ xs | select('number') }}`,
		`{{ xs | reject('none') }}`,
		`{{ xs | selectattr }}`,
		`{{ xs | rejectattr }}`,
		`{{ xs | selectattr('k') }}`,
		`{{ xs | rejectattr('k', 'defined') }}`,
	} {
		if _, err := renderBounded(t, tpl, ctx); err == nil || !strings.Contains(err.Error(), "exceeds max") {
			t.Fatalf("render %q = err:%v, want exceeds max error", tpl, err)
		}
	}
}

func TestFloat32AndInfSupport(t *testing.T) {
	if Truthy(float32(0)) {
		t.Fatal("Truthy(float32(0)) = true, want false")
	}
	if !Truthy(float32(0.5)) {
		t.Fatal("Truthy(float32(0.5)) = false, want true")
	}
	if i, ok := ToInt(float32(3.75)); !ok || i != 3 {
		t.Fatalf("ToInt(float32(3.75)) = (%d, %v), want (3, true)", i, ok)
	}
	if f, ok := toFloat(float32(2.25)); !ok || f != 2.25 {
		t.Fatalf("toFloat(float32(2.25)) = (%v, %v), want (2.25, true)", f, ok)
	}
	if f, ok := numAsFloat(float32(1.5)); !ok || f != 1.5 {
		t.Fatalf("numAsFloat(float32(1.5)) = (%v, %v), want (1.5, true)", f, ok)
	}
	if !isNum(float32(1.5)) {
		t.Fatal("isNum(float32(1.5)) = false, want true")
	}
	if got := Stringify(float32(0.1)); got != "0.1" {
		t.Fatalf("Stringify(float32(0.1)) = %q, want \"0.1\"", got)
	}
	if got := Stringify(float32(3.0)); got != "3" {
		t.Fatalf("Stringify(float32(3.0)) = %q, want \"3\"", got)
	}
	if got := Stringify([]any{float32(0.1), float32(3.0)}); got != "[0.1, 3]" {
		t.Fatalf("Stringify([]any{float32}) = %q, want \"[0.1, 3]\"", got)
	}

	ctx := map[string]any{
		"f32":    float32(2.5),
		"f32inf": float32(math.Inf(1)),
		"f32nin": float32(math.Inf(-1)),
		"inf":    math.Inf(1),
		"ninf":   math.Inf(-1),
		"nan":    math.NaN(),
		"big":    int64(9007199254740993),
		"u64":    uint64(math.MaxUint64),
	}
	cases := map[string]string{
		`{{ f32 }}`:                     "2.5",
		`{{ f32 + 1 }}`:                 "3.5",
		`{{ f32 * 2 }}`:                 "5",
		`{{ -f32 }}`:                    "-2.5",
		`{{ f32 | int }}`:               "2",
		`{{ f32 | float }}`:             "2.5",
		`{{ f32 is number }}`:           "True",
		`{{ f32 == 2.5 }}`:              "True",
		`{{ f32 < 3 }}`:                 "True",
		`{{ inf + 1 }}`:                 "+Inf",
		`{{ ninf - 1 }}`:                "-Inf",
		`{{ inf * 2 }}`:                 "+Inf",
		`{{ ninf * -2 }}`:               "+Inf",
		`{{ 1 / inf }}`:                 "0",
		`{{ 1 // inf }}`:                "0",
		`{{ inf // 2 }}`:                "+Inf",
		`{{ inf == inf }}`:              "True",
		`{{ f32inf == inf }}`:           "True",
		`{{ ninf == ninf }}`:            "True",
		`{{ inf == ninf }}`:             "False",
		`{{ inf > 5 }}`:                 "True",
		`{{ inf > u64 }}`:               "True",
		`{{ ninf < big }}`:              "True",
		`{{ ninf < inf }}`:              "True",
		`{{ inf <= inf }}`:              "True",
		`{{ inf >= inf }}`:              "True",
		`{{ inf < inf }}`:               "False",
		`{{ [5, inf, ninf] | min }}`:    "-Inf",
		`{{ [5, inf, ninf] | max }}`:    "+Inf",
		`{{ [inf, 5, f32nin] | sort }}`: "[-Inf, 5, +Inf]",
		`{{ nan == nan }}`:              "False",
		`{{ nan < inf }}`:               "False",
		`{{ nan > ninf }}`:              "False",
		`{{ nan <= 5 }}`:                "False",
		`{{ nan >= 5 }}`:                "False",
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

	// NaN arithmetic still errors (toArithFloat rejects NaN).
	if _, err := renderBounded(t, `{{ nan + 1 }}`, ctx); err == nil {
		t.Fatal("expected nan + 1 to error")
	}
}

func TestDecodeYAMLNonFiniteFloats(t *testing.T) {
	doc := []byte(`
nan1: .nan
nan2: .NaN
nan3: .NAN
inf1: .inf
inf2: .Inf
inf3: .INF
pinf1: +.inf
pinf2: +.Inf
ninf1: -.inf
ninf2: -.Inf
ninf3: -.INF
qnan: ".nan"
qinf: ".inf"
`)
	v, err := DecodeYAML(doc)
	if err != nil {
		t.Fatalf("DecodeYAML: %v", err)
	}
	m := v.(*OMap)
	for _, k := range []string{"nan1", "nan2", "nan3"} {
		raw, ok := m.Get(k)
		if !ok {
			t.Fatalf("missing key %s", k)
		}
		f, ok := raw.(float64)
		if !ok || !math.IsNaN(f) {
			t.Fatalf("%s = %T(%#v), want math.NaN()", k, raw, raw)
		}
	}
	for _, k := range []string{"inf1", "inf2", "inf3", "pinf1", "pinf2"} {
		raw, _ := m.Get(k)
		f, ok := raw.(float64)
		if !ok || !math.IsInf(f, 1) {
			t.Fatalf("%s = %T(%#v), want +Inf", k, raw, raw)
		}
	}
	for _, k := range []string{"ninf1", "ninf2", "ninf3"} {
		raw, _ := m.Get(k)
		f, ok := raw.(float64)
		if !ok || !math.IsInf(f, -1) {
			t.Fatalf("%s = %T(%#v), want -Inf", k, raw, raw)
		}
	}
	for _, k := range []string{"qnan", "qinf"} {
		raw, _ := m.Get(k)
		if _, ok := raw.(string); !ok {
			t.Fatalf("%s = %T(%#v), want quoted string", k, raw, raw)
		}
	}
}

func TestPhase1JinjaConcurrentRace(t *testing.T) {
	const tpl = `{{ f32 + 1 }}|{{ inf > 5 }}|{{ [3, 1, 2] | sort(attribute=none) }}|{{ pairs | items2dict(key_name=none, value_name=none) }}|{{ [1, 0, 2] | select }}|{{ s | regex_replace(pat, 'X') }}`
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				ctx := map[string]any{
					"f32": float32(1.5),
					"inf": math.Inf(1),
					"pairs": []any{
						map[string]any{"key": "a", "value": int64(1)},
					},
					"s":   "a\ufffdb",
					"pat": "\ufffd",
				}
				got, err := Render(tpl, ctx, nil)
				if err != nil {
					t.Errorf("Render: %v", err)
					return
				}
				const want = `2.5|True|[1, 2, 3]|{'a': 1}|[1, 2]|aXb`
				if got != want {
					t.Errorf("Render = %q, want %q", got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}
