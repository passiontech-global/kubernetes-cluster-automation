// eval_operators_test.go — expression evaluation, operators, equality/comparisons, scopes, and test predicates.
package jinja

import (
	"math"
	"testing"
)

// == must not coerce across types: strings compare as strings
// (never as floats), bools pair numerically only with numbers, and
// a non-finite number equals nothing — not even itself.
func TestEqualityCoercion(t *testing.T) {
	nan := math.NaN()
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		// NaN equals nothing (IEEE-754); ±Inf equals same-sign ±Inf.
		{"nan==nan false", deepEq(nan, nan), false},
		{"numEq nan 1", numEq(nan, int64(1)), false},
		{"numEq nan string", numEq(nan, "nan"), false},
		{"numEq inf inf", numEq(math.Inf(1), math.Inf(1)), true},
		{"numEq -inf -inf", numEq(math.Inf(-1), math.Inf(-1)), true},
		{"numEq inf -inf", numEq(math.Inf(1), math.Inf(-1)), false},
		{"numEq inf 1", numEq(math.Inf(1), int64(1)), false},
		{"numEq inf string", numEq(math.Inf(1), "inf"), false},
		// strings never coerce numerically against strings.
		{"'0'=='00'", deepEq("0", "00"), false},
		{"'1e2'=='100'", deepEq("1e2", "100"), false},
		{"'1'=='1'", deepEq("1", "1"), true},
		{"'nan'=='nan' (strings)", deepEq("nan", "nan"), true},
		// bool vs string never equal; bool vs number is numeric.
		{"false=='0'", deepEq(false, "0"), false},
		{"true=='1'", deepEq(true, "1"), false},
		{"true=='True'", deepEq(true, "True"), false},
		{"true==1", deepEq(true, int64(1)), true},
		{"false==0", deepEq(false, int64(0)), true},
		{"true==1.0", deepEq(true, 1.0), true},
		{"true==true", deepEq(true, true), true},
		// number vs numeric string stays numeric.
		{"1=='1'", deepEq(int64(1), "1"), true},
		{"1==1.0", deepEq(int64(1), 1.0), true},
		{"1=='2'", deepEq(int64(1), "2"), false},
		// number vs non-numeric string is plain unequal.
		{"1=='abc'", deepEq(int64(1), "abc"), false},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %v want %v", tc.name, tc.got, tc.want)
		}
	}

	// The same semantics through templates.
	tplCases := map[string]string{
		`{{ '0' == '00' }}`:    "False",
		`{{ '1e2' == '100' }}`: "False",
		`{{ false == '0' }}`:   "False",
		`{{ true == 1 }}`:      "True",
		`{{ false == 0 }}`:     "True",
		`{{ 1 == 1.0 }}`:       "True",
		`{{ 'a' == 'a' }}`:     "True",
		`{{ 'x' == 'y' }}`:     "False",
		`{{ nan == nan }}`:     "False",
		`{{ nan == 1 }}`:       "False",
		`{{ [1,2] == [1,2] }}`: "True",
		`{{ [1,2] == [1,3] }}`: "False",
	}
	for tpl, want := range tplCases {
		got, err := renderBounded(t, tpl, map[string]any{"nan": nan})
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
}

// // and % are python-floored: the quotient takes the floor and the
// remainder takes the DIVISOR's sign.
func TestFloorDivisionAndModulo(t *testing.T) {
	i := func(v int64) any { return v }
	cases := []struct {
		op   string
		l, r any
		want any
	}{
		{"//", i(-7), i(2), i(-4)},
		{"//", i(7), i(-2), i(-4)},
		{"//", i(-7), i(-2), i(3)},
		{"//", i(7), i(2), i(3)},
		{"%", i(-7), i(2), i(1)},
		{"%", i(7), i(-2), i(-1)},
		{"%", i(-7), i(-2), i(-1)},
		{"%", i(7), i(2), i(1)},
		// float path (non-int-representable operands): // floors.
		{"//", "7.5", "2", 3.0},
		{"//", "-7.5", "2", -4.0},
		{"//", "0.5", "0.25", 2.0},
		// float % keeps its existing floored (divisor-sign) form.
		{"%", "-7.5", "2", 0.5},
		{"%", "7.5", "-2", -0.5},
	}
	for _, tc := range cases {
		got, err := binOp(tc.op, tc.l, tc.r)
		if err != nil {
			t.Fatalf("%v %s %v: %v", tc.l, tc.op, tc.r, err)
		}
		want := tc.want
		if lf, ok := got.(float64); ok {
			wf, wok := want.(float64)
			if !wok || lf != wf {
				t.Fatalf("%v %s %v = %#v want %#v", tc.l, tc.op, tc.r, got, want)
			}
			continue
		}
		if got != want {
			t.Fatalf("%v %s %v = %#v want %#v", tc.l, tc.op, tc.r, got, want)
		}
	}
	// Through the renderer (integer literals keep the integer
	// fast-path — same results as the binOp cases above).
	tplCases := map[string]string{
		`{{ -7 // 2 }}`: "-4",
		`{{ 7 // -2 }}`: "-4",
		`{{ -7 % 2 }}`:  "1",
		`{{ 7 % -2 }}`:  "-1",
		`{{ -7 % -2 }}`: "-1",
		`{{ 7 // 2 }}`:  "3",
	}
	for tpl, want := range tplCases {
		got, err := renderBounded(t, tpl, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
	// Zero divisors still error.
	for _, tpl := range []string{`{{ 7 // 0 }}`, `{{ 7 % 0 }}`, `{{ "7.5" % "0" }}`} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("render %q succeeded — want division-by-zero error", tpl)
		}
	}
}

// binOp's integer fast-path used to capture float operands: ToInt
// truncates every float64 (5.5 → 5, ok=true), so `5.5 * 2.0` ran
// int64 math and lost the fraction (10 instead of 11), and
// `5.5 % 2.0` gave 1 instead of 1.5. The fast-path now requires
// genuinely integer-typed operands; any float64 takes the float
// path. The integer path also guards the one int64 division whose
// quotient overflows (MinInt64 // -1, % -1) — the hardware divide
// would raise SIGFPE there.
func TestBinOpIntegerFastPathExcludesFloats(t *testing.T) {
	i := func(v int64) any { return v }
	cases := []struct {
		op   string
		l, r any
		want any
	}{
		// floats keep their fraction — and their TYPE: every
		// result below must be float64, not a truncated int64.
		{"*", 5.5, 2.0, 11.0},
		{"*", 5.5, i(2), 11.0}, // mixed float/int → float path
		{"+", 5.5, 2.0, 7.5},
		{"-", 5.5, 2.0, 3.5},
		{"/", 5.5, 2.0, 2.75},
		{"//", 5.5, 2.0, 2.0},  // floored
		{"//", 5.5, 2.25, 2.0}, // floor(2.44)
		{"%", 5.5, 2.0, 1.5},
		{"%", -5.5, 2.0, 0.5}, // remainder takes divisor's sign
		{"%", 5.5, -2.0, -0.5},
		// int64 operands stay on the integer fast-path — and keep
		// returning int64 (pinned by TestFloorDivisionAndModulo
		// through the renderer too).
		{"*", i(3), i(4), i(12)},
		{"+", i(3), i(4), i(7)},
		{"-", i(3), i(4), i(-1)},
		{"//", i(7), i(2), i(3)},
		{"//", i(-7), i(2), i(-4)},
		{"%", i(-7), i(2), i(1)},
		// bools count as integer-typed (python True == 1).
		{"*", true, i(4), i(4)},
		// comparisons never used ToInt — float order is exact.
		{"<", 5.5, 2.0, false},
		{">=", 5.5, 2.0, true},
		{"<", i(5), 5.5, true},
	}
	for _, tc := range cases {
		got, err := binOp(tc.op, tc.l, tc.r)
		if err != nil {
			t.Fatalf("%v %s %v: %v", tc.l, tc.op, tc.r, err)
		}
		var ok bool
		switch w := tc.want.(type) {
		case float64:
			var f float64
			f, ok = got.(float64)
			if ok && f != w {
				t.Fatalf("%v %s %v = %v want %v", tc.l, tc.op, tc.r, f, w)
			}
		case int64:
			var n int64
			n, ok = got.(int64)
			if ok && n != w {
				t.Fatalf("%v %s %v = %v want %v", tc.l, tc.op, tc.r, n, w)
			}
		case bool:
			var b bool
			b, ok = got.(bool)
			if ok && b != w {
				t.Fatalf("%v %s %v = %v want %v", tc.l, tc.op, tc.r, b, w)
			}
		}
		if !ok {
			t.Fatalf("%v %s %v = %T(%#v), want %T", tc.l, tc.op, tc.r, got, got, tc.want)
		}
	}

	// MinInt64 // -1 and % -1: the quotient overflows int64 and the
	// hardware divide raises SIGFPE — no panic, exact answers.
	mi := int64(math.MinInt64)
	q, err := binOp("//", mi, i(-1))
	if err != nil {
		t.Fatalf("MinInt64 // -1: %v", err)
	}
	qu, ok := q.(uint64)
	if !ok || qu != uint64(1)<<63 {
		t.Fatalf("MinInt64 // -1 = %T(%#v), want uint64(1<<63)", q, q)
	}
	m, err := binOp("%", mi, i(-1))
	if err != nil {
		t.Fatalf("MinInt64 %% -1: %v", err)
	}
	if m != i(0) {
		t.Fatalf("MinInt64 %% -1 = %#v, want int64 0", m)
	}

	// Through the renderer: float literals take the float path,
	// integer literals the integer path, and the guard survives
	// context-fed int64 values.
	tplCases := map[string]string{
		`{{ 5.5 * 2.0 }}`:  "11",
		`{{ 5.5 + 2.0 }}`:  "7.5",
		`{{ 5.5 - 2.0 }}`:  "3.5",
		`{{ 5.5 // 2.0 }}`: "2",
		`{{ 5.5 % 2.0 }}`:  "1.5",
		`{{ 5.5 * 2 }}`:    "11", // mixed operands → float path
		`{{ 2 * 3 }}`:      "6",
		`{{ 7 // 2 }}`:     "3",
		`{{ -7 // 2 }}`:    "-4",
		`{{ -7 % 2 }}`:     "1",
		`{{ a % b }}`:      "0", // MinInt64 % -1 via context
	}
	for tpl, want := range tplCases {
		ctx := map[string]any{"a": mi, "b": i(-1)}
		got, err := renderBounded(t, tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
}

// M1-F6: Undefined equality/inequality/membership symmetry while keeping
// nil == Undefined true and "" == Undefined false.
func TestUndefinedEqualitySymmetry(t *testing.T) {
	u := NewUndefined("missing")
	u2 := NewUndefined("other")

	// Direct deepEq and numEq symmetry checks.
	eqCases := []struct {
		name string
		l, r any
		want bool
	}{
		{"empty_vs_undef", "", u, false},
		{"undef_vs_empty", u, "", false},
		{"nil_vs_undef", nil, u, true},
		{"undef_vs_nil", u, nil, true},
		{"undef_vs_undef", u, u2, true},
		{"zero_vs_undef", int64(0), u, false},
		{"undef_vs_zero", u, int64(0), false},
		{"false_vs_undef", false, u, false},
		{"undef_vs_false", u, false, false},
		{"slice_vs_undef", []any{}, u, false},
		{"undef_vs_slice", u, []any{}, false},
		{"nil_list_vs_undef", (*List)(nil), u, false},
		{"undef_vs_nil_list", u, (*List)(nil), false},
		{"nil_omap_vs_undef", (*OMap)(nil), u, false},
		{"undef_vs_nil_omap", u, (*OMap)(nil), false},
	}
	for _, tc := range eqCases {
		t.Run("deepEq/"+tc.name, func(t *testing.T) {
			if got := deepEq(tc.l, tc.r); got != tc.want {
				t.Fatalf("deepEq(%#v, %#v) = %v, want %v", tc.l, tc.r, got, tc.want)
			}
		})
	}

	numEqCases := []struct {
		name string
		l, r any
		want bool
	}{
		{"empty_vs_undef", "", u, false},
		{"undef_vs_empty", u, "", false},
		{"nil_vs_None_str", nil, "None", false},
		{"None_str_vs_nil", "None", nil, false},
		{"nil_vs_undef", nil, u, true},
		{"undef_vs_nil", u, nil, true},
	}
	for _, tc := range numEqCases {
		t.Run("numEq/"+tc.name, func(t *testing.T) {
			if got := numEq(tc.l, tc.r); got != tc.want {
				t.Fatalf("numEq(%#v, %#v) = %v, want %v", tc.l, tc.r, got, tc.want)
			}
		})
	}

	// Template-level ==, !=, in, not in, is in, equalto, unique symmetry.
	ctx := map[string]any{
		"u":         u,
		"emptyAny":  map[string]any{"": 1, "a": 2},
		"emptyStrM": map[string]string{"": "v", "a": "w"},
		"nilOMap":   (*OMap)(nil),
	}
	tplCases := []struct {
		tpl  string
		want string
	}{
		{`{{ [''] == [u] }}|{{ [u] == [''] }}`, "False|False"},
		{`{{ {'k': ''} == {'k': u} }}|{{ {'k': u} == {'k': ''} }}`, "False|False"},
		{`{{ '' != u }}|{{ u != '' }}|{{ none != u }}|{{ u != none }}`, "True|True|False|False"},
		{`{{ '' in [u] }}|{{ u in [''] }}|{{ u in [none] }}|{{ none in [u] }}`, "False|False|True|True"},
		{`{{ '' is equalto(u) }}|{{ u is equalto('') }}`, "False|False"},
		{`{{ [u, ''] | unique | length }}`, "2"},
		// Undefined membership on strings, *OMap, and plain Go maps must be False.
		{`{{ undef in 'abc' }}|{{ undef in '' }}|{{ u in 'abc' }}|{{ u in '' }}`, "False|False|False|False"},
		{`{{ undef not in 'abc' }}|{{ undef not in '' }}|{{ undef is in('abc') }}|{{ undef is not in('abc') }}`, "True|True|False|True"},
		{`{{ '' in 'abc' }}|{{ '' in '' }}`, "True|True"},
		{`{{ undef in {'': 1} }}|{{ undef in emptyAny }}|{{ undef in emptyStrM }}|{{ undef in nilOMap }}`, "False|False|False|False"},
		{`{{ undef not in {'': 1} }}|{{ undef not in emptyAny }}|{{ undef is in({'': 1}) }}|{{ undef is in(emptyAny) }}`, "True|True|False|False"},
		{`{{ '' in {'': 1} }}|{{ '' in emptyAny }}|{{ '' in emptyStrM }}`, "True|True|True"},
		{`{{ 1 < 2 and undef not in 'abc' }}|{{ (undef in 'abc') == false }}|{{ [undef, 'a'] | select('in', 'abc') | join(',') }}`, "True|True|a"},
	}
	for _, tc := range tplCases {
		got, err := renderBounded(t, tc.tpl, ctx)
		if err != nil {
			t.Fatalf("render %q: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
		}
	}
}

// M1-F7: Chained comparisons, single intermediate evaluation, short-circuit,
// and `is` test precedence separation.
func TestChainedComparisonsAndTestPrecedence(t *testing.T) {
	ctx := map[string]any{
		"nan": math.NaN(),
	}
	cases := []struct {
		name string
		tpl  string
		want string
	}{
		{"false_chain", `{{ 5 < 10 < 3 }}`, "False"},
		{"true_chain", `{{ 1 < 2 < 3 }}`, "True"},
		{"eq_chain", `{{ 2 == 2 == 2 }}`, "True"},
		{"ne_chain", `{{ 1 != 2 != 1 }}`, "True"},
		{"mixed_le_lt", `{{ 1 <= 2 <= 2 < 3 }}`, "True"},
		{"lt_in", `{{ 1 < 2 in [2, 3] }}`, "True"},
		{"lt_not_in_true", `{{ 1 < 2 not in [3, 4] }}`, "True"},
		{"lt_not_in_false", `{{ 1 < 2 not in [2, 3] }}`, "False"},
		{"in_eq_bool", `{{ 1 in [1, 2] == true }}`, "False"},
		{"lt_eq_bool", `{{ 1 < 2 == true }}`, "False"},
		{"eval_once", `{% set l = [1, 2] %}{{ 0 < l.pop() < 3 }}:{{ l | length }}`, "True:1"},
		{"short_circuit_lookup", `{{ 5 < 3 < lookup('file', 'nonexistent') }}`, "False"},
		{"short_circuit_div0", `{{ 1 > 2 < (1 // 0) }}`, "False"},
		{"is_lhs_eq", `{{ x is defined == false }}`, "True"},
		{"eq_is_rhs", `{{ true == x is undefined }}`, "True"},
		{"not_chain", `{{ not 5 < 10 < 3 }}`, "True"},
		{"and_chain", `{{ 1 < 2 and 3 < 4 < 5 }}`, "True"},
		{"nan_first", `{{ nan < 5 < 10 }}`, "False"},
		{"nan_mid", `{{ 1 < nan < 5 }}`, "False"},
		{"undef_chain", `{{ '' == missing == '' }}`, "False"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBounded(t, tc.tpl, ctx)
			if err != nil {
				t.Fatalf("render %q: %v", tc.tpl, err)
			}
			if got != tc.want {
				t.Fatalf("render %q = %q, want %q", tc.tpl, got, tc.want)
			}
		})
	}
}

// M1-F9 + M1-F13c: RenderScoped precedence, parent-pointer scope, nil preservation.
func TestRenderScopedParentChainAndNil(t *testing.T) {
	lookup := func(name string) any {
		switch name {
		case "a":
			return "ext"
		case "loop":
			return "ext_loop"
		case "n":
			return nil
		default:
			return NewUndefined(name)
		}
	}
	cases := []struct {
		name string
		tpl  string
		want string
	}{
		{"set_shadows_lookup", `{% set a = 'local' %}{{ a }}`, "local"},
		{"for_shadows_lookup_then_restores", `{% for a in [1,2] %}{{ a }}{% endfor %}{{ a }}`, "12ext"},
		{"outer_set_shadows_lookup_in_for", `{% set a = 'outer' %}{% for i in [1] %}{{ a }}{% endfor %}`, "outer"},
		{"loop_var_shadows_lookup", `{% for i in [1] %}{{ loop.index }}{% endfor %}`, "1"},
		{"nil_preserved_as_none", `{{ n is none }}|{{ n is undefined }}|{{ n }}|{{ n | to_json }}|{{ n | default('d') }}`, "True|False|None|null|d"},
		{"undef_falls_through", `{{ missing is undefined }}|{{ range(2) | join(',') }}`, "True|0,1"},
		{"empty_and_filtered_loops", `{% for x in [] %}{{ x }}{% endfor %}|{% for x in [1,2] if x > 5 %}{{ x }}{% endfor %}`, "|"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderScoped(tc.tpl, nil, lookup)
			if err != nil {
				t.Fatalf("RenderScoped(%q): %v", tc.tpl, err)
			}
			if got != tc.want {
				t.Fatalf("RenderScoped(%q) = %q, want %q", tc.tpl, got, tc.want)
			}
		})
	}
	// Nil lookup func does not panic.
	if got, err := RenderScoped(`{% set x = 'ok' %}{{ x }}|{{ missing is undefined }}`, nil, nil); err != nil || got != "ok|True" {
		t.Fatalf("RenderScoped nil lookup = (%q, %v), want (\"ok|True\", nil)", got, err)
	}
}

// RenderScoped gives local scope ({% set %}, {% for %}, loop)
// precedence over lookup, preserves a nil return from lookup as None
// (YAML null), and falls through to builtins only on Undefined.
func TestRenderScopedLookupResolver(t *testing.T) {
	lookup := func(name string) any {
		switch name {
		case "a":
			return "A"
		case "b":
			return "EXT_B"
		case "nilval":
			return nil
		}
		return NewUndefined(name) // miss → scope var / builtin
	}
	tpl := `{% set b = 9 %}{% set c = 8 %}{{ a }}{{ b }}{{ c }}|{% for i in [1] %}{{ b }}{% endfor %}|{{ nilval is none }}:{{ nilval is undefined }}:{{ nilval }}`
	got, err := RenderScoped(tpl, nil, lookup)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if want := "A98|9|True:False:None"; got != want {
		t.Fatalf("RenderScoped = %q want %q", got, want)
	}
}

// doLookup is the lookup() plugin dispatch: fail-loud on missing
// plugin/term, no env hook, or an unsupported plugin name; 'file' and
// 'pipe' (plus their ansible.builtin aliases) route to the Env hook
// with the term Stringified.
func TestDoLookupDispatch(t *testing.T) {
	hooks := &Env{
		FileLookup: func(path string) (string, error) { return "contents-of-" + path, nil },
		PipeLookup: func(cmd string) (string, error) { return "out:" + cmd, nil },
	}
	hooked := &scope{vars: map[string]any{}, env: hooks}
	unhooked := &scope{vars: map[string]any{}, env: &Env{}}
	noEnv := &scope{vars: map[string]any{}}

	cases := []struct {
		name    string
		s       *scope
		args    []any
		want    any
		wantErr string
	}{
		{"missing plugin", hooked, nil, nil, "lookup: missing plugin name"},
		{"file missing path", hooked, []any{"file"}, nil, `lookup("file"): missing file path`},
		{"file no env", noEnv, []any{"file", "/etc/f"}, nil, `lookup("file"): no file lookup configured`},
		{"file hook nil", unhooked, []any{"file", "/etc/f"}, nil, `lookup("file"): no file lookup configured`},
		{"file ok", hooked, []any{"file", "/etc/f"}, "contents-of-/etc/f", ""},
		{"builtin file alias", hooked, []any{"ansible.builtin.file", "x.txt"}, "contents-of-x.txt", ""},
		{"pipe missing command", hooked, []any{"pipe"}, nil, `lookup("pipe"): missing command`},
		{"pipe no hook", unhooked, []any{"pipe", "date +%s"}, nil, `lookup("pipe"): no pipe lookup configured`},
		{"pipe ok", hooked, []any{"pipe", "date +%s"}, "out:date +%s", ""},
		{"builtin pipe alias", hooked, []any{"ansible.builtin.pipe", "date"}, "out:date", ""},
		{"unsupported plugin", hooked, []any{"url", "http://x"}, nil, `lookup: unsupported plugin "url"`},
	}
	for _, tc := range cases {
		got, err := doLookup(tc.args, tc.s)
		if tc.wantErr != "" {
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("%s: err = %v want %q", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s = %v want %v", tc.name, got, tc.want)
		}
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

func TestRunTestPredicates(t *testing.T) {
	cases := []struct {
		name    string
		test    string
		val     any
		args    []any
		want    bool
		wantErr bool
	}{
		{"defined_val", "defined", "x", nil, true, false},
		{"defined_none", "defined", nil, nil, true, false},
		{"defined_undef", "defined", Undefined{}, nil, false, false},
		{"undefined_true", "undefined", Undefined{}, nil, true, false},
		{"undefined_false", "undefined", 1, nil, false, false},
		{"none_true", "none", nil, nil, true, false},
		{"none_false", "none", "", nil, false, false},
		{"mapping_omap", "mapping", NewOMap(), nil, true, false},
		{"mapping_false", "mapping", []any{}, nil, false, false},
		{"iterable_list", "iterable", []string{"a"}, nil, true, false},
		{"sequence_str", "sequence", "abc", nil, true, false},
		{"iterable_int", "iterable", 42, nil, false, false},
		{"string_true", "string", "hi", nil, true, false},
		{"string_false", "string", 123, nil, false, false},
		{"number_int", "number", 10, nil, true, false},
		{"number_str", "number", "10", nil, false, false},
		{"boolean_true", "boolean", true, nil, true, false},
		{"bool_false", "bool", 1, nil, false, false},
		{"search_noargs", "search", "abc", nil, false, false},
		{"search_bad_regex", "search", "abc", []any{"["}, false, false},
		{"search_match", "search", "hello-123", []any{`\d+`}, true, false},
		{"search_nomatch", "search", "hello", []any{`\d+`}, false, false},
		{"equalto_noargs", "equalto", 1, nil, false, false},
		{"eq_match", "eq", 42, []any{int64(42)}, true, false},
		{"sameas_noargs", "sameas", 1, nil, false, false},
		{"sameas_match", "sameas", "a", []any{"a"}, true, false},
		{"changed", "changed", true, nil, false, false},
		{"failed", "failed", true, nil, false, false},
		{"succeeded", "succeeded", true, nil, false, false},
		{"skipped", "skipped", true, nil, false, false},
		{"in_noargs", "in", "a", nil, false, false},
		{"in_match", "in", "a", []any{[]any{"a", "b"}}, true, false},
		{"unknown_err", "nosuchtest", "a", nil, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runTest(tc.test, tc.val, tc.args)
			if (err != nil) != tc.wantErr {
				t.Fatalf("runTest(%q) err=%v, wantErr=%v", tc.test, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("runTest(%q) = %v, want %v", tc.test, got, tc.want)
			}
		})
	}
}

func BenchmarkEvalPostfixChain(b *testing.B) {
	ctx := map[string]any{"a": map[string]any{"b": map[string]any{"c": "hello"}}}
	for b.Loop() {
		if _, err := Render(`{{ a.b.c | upper }}`, ctx, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestShortCircuitPrecedenceAndFilterEdges(t *testing.T) {
	// Mixed and/or/arithmetic/comparison short-circuiting and precedence
	// must be identical under iterative left-spine evaluation.
	cases := []struct {
		tpl  string
		want string
	}{
		{"{{ true or (1 / 0) }}", "True"},
		{"{{ false and (1 / 0) or 'ok' }}", "ok"},
		{"{{ true or (1 / 0) and (2 / 0) }}", "True"},
		{"{{ 0 and (1 / 0) }}", "0"},
		{"{{ (false or true) and 42 }}", "42"},
		{"{{ 1 + 2 * 3 == 7 and 'a' ~ 'b' == 'ab' }}", "True"},
		{"{{ 1 in [1, 2] and false or true }}", "True"},
		{"{{ [] | zip | length }}", "0"},
		{"{{ [1, 2] | zip([]) | length }}", "0"},
		{"{{ [] | map('upper') | length }}", "0"},
		{"{{ [1, 2] | map('int') | join(',') }}", "1,2"},
	}
	for _, tc := range cases {
		out, err := Render(tc.tpl, nil, nil)
		if err != nil || out != tc.want {
			t.Fatalf("Render(%q) = (%q, %v), want (%q, nil)", tc.tpl, out, err, tc.want)
		}
	}
	if _, err := Render("{{ (1 / 0) and false }}", nil, nil); err == nil {
		t.Fatal("expected division by zero error on LHS of and")
	}
	if _, err := Render("{{ false or (1 % 0) }}", nil, nil); err == nil {
		t.Fatal("expected modulo by zero error on RHS of or")
	}
}
