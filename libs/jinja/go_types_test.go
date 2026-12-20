package jinja

import (
	"math"
	"strings"
	"testing"
)

// Context-fed plain Go values (int, uint, maps) must behave like the
// engine's native int64/OMap — they used to fall through every
// numeric/mapping branch.
func TestGoNativeTypes(t *testing.T) {
	ctx := map[string]any{
		"i":    int(41),
		"i32":  int32(-7),
		"u":    uint(9),
		"u64":  uint64(math.MaxInt64),
		"m":    map[string]any{"b": int64(2), "a": "x"},
		"ms":   map[string]string{"k": "v"},
		"big":  int64(9007199254740993), // 2^53 + 1 — float64 can't tell it from 2^53
		"big2": int64(9007199254740992),
	}
	cases := map[string]string{
		`{{ i + 1 }}`:                     "42",
		`{{ i32 }}`:                       "-7",
		`{{ u * 2 }}`:                     "18",
		`{{ u64 }}`:                       "9223372036854775807",
		`{{ m.a }}`:                       "x",
		`{{ m['b'] + 1 }}`:                "3",
		`{{ ms.k }}`:                      "v",
		`{{ ms['k'] }}`:                   "v",
		`{{ m | length }}`:                "2",
		`{{ ms | length }}`:               "1",
		`{{ m is mapping }}`:              "True",
		`{{ ms is mapping }}`:             "True",
		`{{ m is iterable }}`:             "True",
		`{{ m | list | sort }}`:           "[a, b]",
		`{{ m | dict2items | list }}`:     "[{'key': a, 'value': x}, {'key': b, 'value': 2}]",
		`{{ i is number }}`:               "True",
		`{{ i | int }}`:                   "41",
		`{{ i | float }}`:                 "41",
		`{{ -i32 }}`:                      "7",
		`{{ big == big2 }}`:               "False", // exact past 2^53
		`{{ big > big2 }}`:                "True",
		`{{ big < big2 }}`:                "False",
		`{{ [big, big2] | min }}`:         "9007199254740992",
		`{{ [big, big2] | max }}`:         "9007199254740993",
		`{{ big == '9007199254740993' }}`: "True", // numeric string still coerces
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

// NaN/±Inf must never compare as 0.0 — toFloat rejects them and the
// ordering ops fall back to deterministic string order.
func TestNonFiniteComparisons(t *testing.T) {
	ctx := map[string]any{
		"nan":  math.NaN(),
		"inf":  math.Inf(1),
		"ninf": math.Inf(-1),
	}
	cases := map[string]string{
		`{{ nan < 5 }}`:      "False", // was True (NaN→0.0)
		`{{ nan > 5 }}`:      "False",
		`{{ 5 < nan }}`:      "False",
		`{{ nan == nan }}`:   "False",
		`{{ nan <= nan }}`:   "False",
		`{{ nan | int(9) }}`: "9",
		`{{ nan | float }}`:  "0",
		`{{ nan | string }}`: "NaN",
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

// ~ binds looser than +/-: the additive operand groups first.
func TestConcatPrecedence(t *testing.T) {
	cases := map[string]string{
		`{{ "node-" ~ 1 + 2 }}`: "node-3",
		`{{ 1 + 2 ~ "-x" }}`:    "3-x",
		`{{ "a" ~ "b" ~ "c" }}`: "abc",
		`{{ "n" ~ 2 * 3 }}`:     "n6",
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

// Leading-zero integer literals are decimal, not octal/rejected;
// 0x/0o/0b prefixes keep base-0 semantics.
func TestLeadingZeroNumbers(t *testing.T) {
	cases := map[string]string{
		`{{ 08 }}`:      "8",
		`{{ 09 }}`:      "9",
		`{{ 010 }}`:     "10",
		`{{ 010 + 1 }}`: "11",
		`{{ 0x10 }}`:    "16",
		`{{ 0X1f }}`:    "31",
		`{{ 0o17 }}`:    "15",
		`{{ 0b11 }}`:    "3",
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

// YAML !!int with leading zeros parses base-10 (YAML 1.2 Core Schema,
// matching parser_expr.go); explicit 0o/0x/0b prefixes keep their base.
// Every !!null spelling decodes to nil, not the literal string.
func TestYAMLScalarEdgeCases(t *testing.T) {
	v, err := DecodeYAML([]byte("a: 08\nb: 09\nc: 010\nd: 1.5\ne: 0o10\nf: 0x10\ng: 0b101\nh: -010\ni: -0x10\n"))
	if err != nil {
		t.Fatal(err)
	}
	om, ok := v.(*OMap)
	if !ok {
		t.Fatalf("DecodeYAML = %T, want *OMap", v)
	}
	for k, want := range map[string]any{
		"a": int64(8),
		"b": int64(9),
		"c": int64(10),
		"d": 1.5,
		"e": int64(8),
		"f": int64(16),
		"g": int64(5),
		"h": int64(-10),
		"i": int64(-16),
	} {
		got, _ := om.Get(k)
		if got != want {
			t.Fatalf("yaml %s = %#v (%T) want %#v", k, got, got, want)
		}
	}

	v, err = DecodeYAML([]byte("u: 1_000\nneg: -1_000\npos: +2_500\nhex: 0x1_0\noct: 0o1_0\nbin: 0b1_0\nlead: 010\nbig: 18_446_744_073_709_551_615\nquoted: \"1_000\"\nbad1: 1__0\nbad2: 1_\n"))
	if err != nil {
		t.Fatal(err)
	}
	uom, ok := v.(*OMap)
	if !ok {
		t.Fatalf("DecodeYAML underscore ints = %T, want *OMap", v)
	}
	for k, want := range map[string]any{
		"u":      int64(1000),
		"neg":    int64(-1000),
		"pos":    int64(2500),
		"hex":    int64(16),
		"oct":    int64(8),
		"bin":    int64(2),
		"lead":   int64(10),
		"big":    uint64(math.MaxUint64),
		"quoted": "1_000",
		"bad1":   "1__0",
		"bad2":   "1_",
	} {
		got, _ := uom.Get(k)
		if got != want {
			t.Fatalf("yaml underscore %s = %#v (%T), want %#v (%T)", k, got, got, want, want)
		}
	}

	// Direct DecodeYAML callers enforce parseMaxBytes.
	oversized := make([]byte, parseMaxBytes+1)
	if _, err := DecodeYAML(oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized DecodeYAML error, got %v", err)
	}

	v, err = DecodeYAML([]byte("a: Null\nb: NULL\nc: ~\nd:\n"))
	if err != nil {
		t.Fatal(err)
	}
	om = v.(*OMap)
	for _, k := range []string{"a", "b", "c", "d"} {
		got, _ := om.Get(k)
		if got != nil {
			t.Fatalf("yaml %s = %#v want nil", k, got)
		}
	}
}

// An alias used in KEY position (*k: val) resolves to its anchor's
// value, and a non-scalar key errors instead of silently decoding as
// the empty string.
func TestYAMLAliasKeyDecode(t *testing.T) {
	v, err := DecodeYAML([]byte("base: &k anchorname\nderived: *k\n*k: fromalias\n"))
	if err != nil {
		t.Fatal(err)
	}
	om, ok := v.(*OMap)
	if !ok {
		t.Fatalf("DecodeYAML = %T, want *OMap", v)
	}
	for k, want := range map[string]any{
		"base":       "anchorname",
		"derived":    "anchorname",
		"anchorname": "fromalias",
	} {
		got, dup := om.Get(k)
		if !dup {
			t.Fatalf("decoded mapping missing key %q", k)
		}
		if got != want {
			t.Fatalf("yaml %q = %#v want %#v", k, got, want)
		}
	}

	// A mapping/sequence in key position must error, not become "".
	for _, doc := range []string{"? [a, b]\n: v\n", "? {x: 1}\n: v\n"} {
		if _, err := DecodeYAML([]byte(doc)); err == nil {
			t.Fatalf("DecodeYAML(%q) succeeded — want non-scalar-key error", doc)
		}
	}
}

// for-unpack on a mapping errors for ANY arity > 1 (previously only
// == 2 was caught up-front; >= 3 leaked a confusing item error).
func TestForUnpackMappingArity(t *testing.T) {
	ctx := map[string]any{"m": map[string]any{"a": 1, "b": 2}}
	for _, tpl := range []string{
		`{% for k, v in m %}x{% endfor %}`,
		`{% for a, b, c in m %}x{% endfor %}`,
	} {
		if _, err := Render(tpl, ctx, nil); err == nil {
			t.Fatalf("render %q succeeded — want unpack error", tpl)
		} else if !strings.Contains(err.Error(), "unpack") {
			t.Fatalf("render %q error = %v, want unpack error", tpl, err)
		}
	}
}

// |format width/precision are capped — an absurd spec must not make
// fmt.Sprintf allocate unboundedly.
func TestFormatSpecClamped(t *testing.T) {
	got, err := renderBounded(t, `{{ "%999999999s" | format("x") | length }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "10000" {
		t.Fatalf("format width clamp = %q want 10000", got)
	}
	got, err = renderBounded(t, `{{ "%.999999999f" | format(1.5) }}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	// "1." + up to 10000 fraction digits
	if len(got) < 9000 {
		t.Fatalf("format precision clamp len = %d, want ~10001", len(got))
	}
}

// uint64/uint values past MaxInt64 compare, order and negate
// exactly — they used to fail asInt64 and fall through to a float64
// (or a "not a number" bucket), flipping {{ u > 99 }} to False.
func TestUint64BeyondMaxInt64(t *testing.T) {
	ctx := map[string]any{
		"u":  uint64(math.MaxInt64) + 1,
		"ub": uint64(1) << 63,
		"i":  int64(-1),
		"f":  float64(99),
	}
	cases := map[string]string{
		`{{ u > 99 }}`:                   "True",
		`{{ u > 99.5 }}`:                 "True",
		`{{ u < 18446744073709551615 }}`: "True",
		`{{ u == ub }}`:                  "True",
		`{{ u > i }}`:                    "True",
		`{{ i < u }}`:                    "True",
		`{{ u + 1 }}`:                    "9223372036854775809",
		`{{ u - 1 }}`:                    "9223372036854775807",
		`{{ u * 3 }}`:                    "2.7670116110564327e+19", // > uint64 max → float promotion
		`{{ u - ub }}`:                   "0",
		`{{ -u }}`:                       "-9223372036854775808", // exactly -2^63
		`{{ [u, 5] | min }}`:             "5",
		`{{ [5, u] | sort | first }}`:    "5",
	}
	for tpl, want := range cases {
		got, err := Render(tpl, ctx, nil)
		if err != nil {
			t.Fatalf("render %q: %v", tpl, err)
		}
		if got != want {
			t.Fatalf("render %q = %q want %q", tpl, got, want)
		}
	}
}

// TestGoStringSlice exercises the []string fast paths added for
// YAML/Go-native values: iteration/indexing, join, sort, flatten,
// to_json and List.extend's iterable arm — the four spots that
// used to fall through to the generic any-slice handling.
func TestGoStringSlice(t *testing.T) {
	ctx := map[string]any{"ss": []string{"b", "a", "c"}}
	cases := map[string]string{
		`{{ ss | length }}`:                       "3",
		`{{ ss[0] }}`:                             "b",
		`{{ ss | join('-') }}`:                    "b-a-c",
		`{{ ss | sort | join(',') }}`:             "a,b,c",
		`{{ ss | first }}`:                        "b",
		`{{ ss is iterable }}`:                    "True",
		`{{ [ss, ['x']] | flatten | join(',') }}`: "b,a,c,x",
		`{{ ss | to_json }}`:                      `["b","a","c"]`,
		`{% set l = ['a'] %}{% set _ = l.extend(ss) %}{{ l | join(',') }}`: "a,b,a,c",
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
	// extend on a []string must fail loudly — it is immutable.
	if _, err := renderBounded(t,
		`{% set _ = ss.extend(['x']) %}`, ctx); err == nil {
		t.Fatal("extend on []string succeeded — immutability guard missing")
	}
}
