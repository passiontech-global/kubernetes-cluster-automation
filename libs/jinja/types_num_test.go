// types_num_test.go — numeric promotion/overflow, float32/Inf/NaN, Truthy, Undefined, and typed-nil container semantics.
package jinja

import (
	"math"
	"sync"
	"testing"
)

// toFloat must reject non-finite floats from EVERY source (string
// parse and float64 value alike).
func TestToFloatRejectsNonFinite(t *testing.T) {
	for _, in := range []any{"nan", "NAN", "inf", "-inf", "+Inf", math.NaN(), math.Inf(1), math.Inf(-1)} {
		if f, ok := toFloat(in); ok {
			t.Fatalf("toFloat(%#v) = %v, true — want rejection", in, f)
		}
	}
	for _, in := range []any{"1e2", " 2.5 ", int64(-3), 0.25, true} {
		if _, ok := toFloat(in); !ok {
			t.Fatalf("toFloat(%#v) rejected — want ok", in)
		}
	}
	// The |float filter surfaces the rejection as 0 rather than a
	// non-finite poison value.
	got, err := renderBounded(t, "{{ 'nan' | float }}|{{ 'inf' | float }}", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "0|0" {
		t.Fatalf("float of non-finite = %q want \"0|0\"", got)
	}
}

// M1-F10c: Exact MinInt64 & uint64 arithmetic + float64 fallback beyond uint64.
func TestExactMinInt64AndUint64Math(t *testing.T) {
	// Direct numNeg type verification.
	if v, err := numNeg(int64(math.MinInt64)); err != nil || v != uint64(1<<63) {
		t.Fatalf("numNeg(MinInt64) = (%T(%#v), %v), want uint64(1<<63)", v, v, err)
	}
	if v, err := numNeg(uint64(1 << 63)); err != nil || v != int64(math.MinInt64) {
		t.Fatalf("numNeg(2^63) = (%T(%#v), %v), want int64(MinInt64)", v, v, err)
	}
	if v, err := numNeg(uint64(1<<63) + 1); err != nil || v != -float64(uint64(1<<63)+1) {
		t.Fatalf("numNeg(2^63+1) = (%T(%#v), %v), want -float64", v, v, err)
	}
	if v, err := binOp("+", uint64(1<<63), int64(-1)); err != nil || v != int64(math.MaxInt64) {
		t.Fatalf("2^63 + (-1) = (%T(%#v), %v), want int64(MaxInt64)", v, v, err)
	}

	ctx := map[string]any{"min64": int64(math.MinInt64)}
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ -(-9223372036854775808) }}`, "9223372036854775808"},
		{`{{ (-min64) + 1 }}`, "9223372036854775809"},
		{`{{ (-min64) - 1 }}`, "9223372036854775807"},
		{`{{ -9223372036854775808 + 1 }}`, "-9223372036854775807"},
		{`{{ 9223372036854775807 + 9223372036854775807 }}`, "18446744073709551614"},
		{`{{ 9223372036854775807 - (-1) }}`, "9223372036854775808"},
		{`{{ 0 - (-9223372036854775808) }}`, "9223372036854775808"},
		{`{{ 9223372036854775807 - (-9223372036854775808) }}`, "18446744073709551615"},
		{`{{ 9223372036854775807 * 2 }}`, "18446744073709551614"},
		{`{{ -9223372036854775808 * -1 }}`, "9223372036854775808"},
		{`{{ 18446744073709551615 + 1 }}`, "1.8446744073709552e+19"},
		{`{{ 9223372036854775807 * 3 }}`, "2.7670116110564327e+19"},
		{`{{ -9223372036854775809 }}`, "-9223372036854775808"},
		{`{{ -9223372036854777856 }}`, "-9.223372036854778e+18"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil {
			t.Fatalf("%s: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

// NewUndefined is the missing-name marker: falsy, undef-tested, and
// it renders as "" (while Undefined.String — the debug form — keeps
// the name).
func TestUndefinedValue(t *testing.T) {
	u := NewUndefined("missing")
	if got := u.String(); got != "Undefined(missing)" {
		t.Fatalf("String() = %q want %q", got, "Undefined(missing)")
	}
	if Truthy(u) {
		t.Fatalf("undefined must be falsy")
	}
	if !IsNilOrUndef(u) {
		t.Fatalf("undefined must satisfy IsNilOrUndef")
	}
	if got := Stringify(u); got != "" {
		t.Fatalf("Stringify(undefined) = %q want \"\"", got)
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

// A typed-nil *List/*OMap arriving from a Go caller must behave as
// an empty container everywhere the engine touches it — never panic.
func TestTypedNilContainers(t *testing.T) {
	ctx := map[string]any{
		"nl": (*List)(nil),
		"nm": (*OMap)(nil),
	}
	out, err := renderBounded(t,
		`{{ nl | length }}|{{ nl | list | length }}|{{ nl | join(",") }}|{{ nm | length }}|{{ nm | dict2items | length }}`,
		ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := "0|0||0|0"; out != want {
		t.Fatalf("typed-nil render = %q, want %q", out, want)
	}
}

// int64 arithmetic that would wrap must promote to exact uint64 when
// representable (and float64 past [-2^63, 2^64-1]) — a silent wrap
// flips the sign.
func TestInt64OverflowPromotes(t *testing.T) {
	out, err := renderBounded(t, `{{ 9223372036854775807 + 1 }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "9223372036854775808"; out != want {
		t.Fatalf("max+1 = %q, want %q", out, want)
	}

	ctx := map[string]any{"x": int64(math.MinInt64)}
	out, err = renderBounded(t, `{{ x - 1 }}|{{ -x }}|{{ x * -1 }}`, ctx)
	if err != nil {
		t.Fatal(err)
	}
	// x - 1 is -(2^63 + 1), which falls back to float64 (-9223372036854775808);
	// -x and x * -1 are exact +2^63 (uint64 9223372036854775808).
	if want := "-9223372036854775808|9223372036854775808|9223372036854775808"; out != want {
		t.Fatalf("min-int64 ops = %q, want %q", out, want)
	}
}

func TestExactFloorDivMod(t *testing.T) {
	// (MaxInt64 + 2) % 2 == 1 (float64 would round and return 0).
	big := uint64(math.MaxInt64) + 2
	got, err := Render(`{{ x % 2 }}|{{ x // 2 }}`, map[string]any{"x": big}, &Env{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if got != "1|4611686018427387904" {
		t.Fatalf("got %q, want 1|4611686018427387904", got)
	}

	// Exercise remaining branches of exactFloorDivMod.
	if v, ok := exactFloorDivMod("%", false, 10, false, 2); !ok || v != int64(0) {
		t.Fatalf("10%%2 = (%v,%v), want (0,true)", v, ok)
	}
	if v, ok := exactFloorDivMod("%", true, 7, false, 3); !ok || v != int64(2) {
		t.Fatalf("-7%%3 = (%v,%v), want (2,true)", v, ok)
	}
	if v, ok := exactFloorDivMod("%", false, 7, false, 3); !ok || v != int64(1) {
		t.Fatalf("7%%3 = (%v,%v), want (1,true)", v, ok)
	}
	if v, ok := exactFloorDivMod("//", true, 7, false, 2); !ok || v != int64(-4) {
		t.Fatalf("-7//2 = (%v,%v), want (-4,true)", v, ok)
	}
}

func TestTruthyAllTypes(t *testing.T) {
	var nilList *List
	var nilMap *OMap
	omEmpty := NewOMap()
	omNonEmpty := NewOMap()
	omNonEmpty.Set("a", 1)

	cases := []struct {
		name string
		val  any
		want bool
	}{
		{"nil", nil, false},
		{"undefined", Undefined{}, false},
		{"bool_true", true, true},
		{"bool_false", false, false},
		{"int64_zero", int64(0), false},
		{"int64_nonzero", int64(-3), true},
		{"float64_zero", float64(0), false},
		{"float64_nonzero", float64(1.5), true},
		{"string_empty", "", false},
		{"string_nonempty", "0", true},
		{"slice_any_empty", []any{}, false},
		{"slice_any_nonempty", []any{1}, true},
		{"slice_str_empty", []string{}, false},
		{"slice_str_nonempty", []string{"a"}, true},
		{"list_nil", nilList, false},
		{"list_empty", &List{}, false},
		{"list_nonempty", &List{V: []any{1}}, true},
		{"omap_nil", nilMap, false},
		{"omap_empty", omEmpty, false},
		{"omap_nonempty", omNonEmpty, true},
		{"map_any_empty", map[string]any{}, false},
		{"map_any_nonempty", map[string]any{"k": 1}, true},
		{"map_str_empty", map[string]string{}, false},
		{"map_str_nonempty", map[string]string{"k": "v"}, true},
		{"int_zero", 0, false},
		{"int_nonzero", 7, true},
		{"uint64_zero", uint64(0), false},
		{"uint64_large", uint64(math.MaxUint64), true},
		{"struct", struct{}{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Truthy(tc.val); got != tc.want {
				t.Fatalf("Truthy(%T %v) = %v, want %v", tc.val, tc.val, got, tc.want)
			}
		})
	}
}

// intRange is a comparable value: identical range() outputs must be
// equal in O(1), not by walking up to 100k elements (which would burn
// the walkMaxSteps budget and silently answer false).
func TestRangeValueIdentityEquality(t *testing.T) {
	rng, err := builtinRange([]any{int64(100000)}, nil, nil)
	if err != nil {
		t.Fatalf("builtinRange(100000): %v", err)
	}
	if _, ok := rng.(intRange); !ok {
		t.Fatalf("builtinRange(100000) = %T, want intRange", rng)
	}
	ctx := map[string]any{"r": rng}
	for _, tc := range []struct{ tpl, want string }{
		{"{{ r == r }}", "True"},
		{"{{ range(100000) == range(100000) }}", "True"},
		{"{{ r != r }}", "False"},
	} {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil {
			t.Fatalf("%q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("%q = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

// deepEqAt on two identical intRanges must return true without
// charging the element walk: the counter advances by at most the two
// per-call burns, never by count.
func TestDeepEqAtIntRangeShortcut(t *testing.T) {
	a := intRange{lo: 0, step: 1, count: 100000}
	b := intRange{lo: 0, step: 1, count: 100000}
	steps := walkMaxSteps - 2
	if eq, exhausted := deepEqAt(a, b, 0, &steps); !eq || exhausted {
		t.Fatalf("deepEqAt(identical intRange) = (%v, %v), want (true, false)", eq, exhausted)
	}
	if advanced := steps - (walkMaxSteps - 2); advanced > 2 {
		t.Fatalf("identical intRange advanced %d steps, want <= 2 (element walk?)", advanced)
	}
	steps = walkMaxSteps - 2
	if eq, exhausted := deepEqAt(a, intRange{lo: 0, step: 2, count: 100000}, 0, &steps); eq || exhausted {
		t.Fatalf("deepEqAt(different intRange) = (%v, %v), want (false, false)", eq, exhausted)
	}
}

// Two empty []string walk nothing, so they stay equal even with the
// step budget already exhausted; the guard still rejects non-empty
// slices in that state (they would need real work).
func TestDeepEqAtEmptyStringSliceExhausted(t *testing.T) {
	steps := walkMaxSteps
	if eq, exhausted := deepEqAt([]string{}, []string{}, 0, &steps); !eq || exhausted {
		t.Fatalf("deepEqAt([]string{}, []string{}) at exhausted budget = (%v, %v), want (true, false)", eq, exhausted)
	}
	steps = walkMaxSteps
	if eq, exhausted := deepEqAt([]string{"a"}, []string{"a"}, 0, &steps); eq || !exhausted {
		t.Fatalf("deepEqAt([\"a\"], [\"a\"]) at exhausted budget = (%v, %v), want (false, true)", eq, exhausted)
	}
}
