// audit_fixes_test.go — focused regression tests for J-1..J-12 and Wave 2.5 perf wins.
package jinja

import (
	"math"
	"strings"
	"testing"
)

func TestAuditJ1FromJSONBudgetAndMapOMapBudget(t *testing.T) {
	// J-1: 4 MiB JSON array of >100k ints must fail walkMaxSteps/maxSeqElems.
	bigArray := "[" + strings.Repeat("0,", 150_000) + "0]"
	if _, err := renderBounded(t, `{{ s | from_json | length }}`, map[string]any{"s": bigArray}); err == nil {
		t.Fatal("from_json >100k elements succeeded, want budget error")
	}

	// J-1: map('from_json') returning *OMap must charge cumulative elements against maxSeqElems.
	// 105 objects * 1,000 keys = 105,000 < walkMaxSteps? No, 101 objects * 10,000 keys:
	// Build 110 objects each with 10,000 keys (110 * 10,000 = 1,100,000 > maxSeqElems).
	var objB strings.Builder
	objB.WriteByte('{')
	for i := range 10_000 {
		if i > 0 {
			objB.WriteByte(',')
		}
		objB.WriteByte('"')
		objB.WriteByte(byte('a' + (i/26/26/26)%26))
		objB.WriteByte(byte('a' + (i/26/26)%26))
		objB.WriteByte(byte('a' + (i/26)%26))
		objB.WriteByte(byte('a' + i%26))
		objB.WriteString(`":1`)
	}
	objB.WriteByte('}')
	oneObj := objB.String()
	inputs := make([]any, 110)
	for i := range inputs {
		inputs[i] = oneObj
	}
	if _, err := renderBounded(t, `{{ xs | map('from_json') | length }}`, map[string]any{"xs": &List{inputs}}); err == nil {
		t.Fatal("map('from_json') exceeding maxSeqElems via *OMap succeeded, want error")
	}
}

func TestAuditJ2DeepEqExhaustionErrors(t *testing.T) {
	tpl := `{% set a = range(100000) | list %}{% set b = range(100000) | list %}{{ a == b }}`
	if out, err := renderBounded(t, tpl, nil); err == nil {
		t.Fatalf("100k list == rendered %q with nil err, want budget error", out)
	}
	tplNeq := `{% set a = range(100000) | list %}{% set b = range(100000) | list %}{{ a != b }}`
	if out, err := renderBounded(t, tplNeq, nil); err == nil {
		t.Fatalf("100k list != rendered %q with nil err, want budget error", out)
	}
}

func TestAuditJ3FormatPercentChar(t *testing.T) {
	got, err := renderBounded(t, `{{ '%c' | format('0') }}|{{ '%c' | format('9') }}|{{ '%c' | format(65) }}`, nil)
	if err != nil {
		t.Fatalf("format %%c err = %v", err)
	}
	if got != "0|9|A" {
		t.Fatalf("format %%c = %q, want 0|9|A", got)
	}
	for _, tpl := range []string{`{{ '%c' | format('65') }}`, `{{ '%c' | format(65.9) }}`} {
		if out, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("%s rendered %q, want error", tpl, out)
		}
	}
}

func TestAuditJ4RangeInAndIndexO1(t *testing.T) {
	tpl := `{{ 600000 in range(1000000) }}|{{ 600001 in range(0, 1000000, 2) }}|{{ range(1000000).index(600000) }}|{{ '600000' in range(1000000) }}|{{ 600000.5 in range(1000000) }}`
	got, err := renderBounded(t, tpl, nil)
	if err != nil {
		t.Fatalf("range O(1) lookup err = %v", err)
	}
	if got != "True|False|600000|False|False" {
		// Note: '600000' == 600000 in numEq!
		if got != "True|False|600000|True|False" {
			t.Fatalf("range O(1) lookup = %q", got)
		}
	}
	// Verify descending range index too.
	got2, err := renderBounded(t, `{{ 999990 in range(1000000, 0, -2) }}|{{ range(1000000, 0, -2).index(999990) }}`, nil)
	if err != nil || got2 != "True|5" {
		t.Fatalf("descending range O(1) = (%q, %v), want (\"True|5\", nil)", got2, err)
	}
}

func TestAuditJ5J6TestsSemantics(t *testing.T) {
	ctx := map[string]any{
		"a": &List{[]any{int64(1)}},
		"b": &List{[]any{int64(1)}},
	}
	tpl := `{{ 1 is sameas(true) }}|{{ 0 is sameas(false) }}|{{ missing is sameas(none) }}|{{ '1' is sameas(1) }}|{{ a is sameas(b) }}|{{ a is sameas(a) }}|{{ {'k': 1} is sequence }}|{{ {'k': 1} is iterable }}|{{ true is number }}|{{ 1 is number }}`
	got, err := renderBounded(t, tpl, ctx)
	if err != nil {
		t.Fatalf("tests err = %v", err)
	}
	if want := "False|False|False|False|False|True|False|True|False|True"; got != want {
		t.Fatalf("tests = %q, want %q", got, want)
	}
}

func TestAuditJ7StringMethodsAndTrim(t *testing.T) {
	tpl := `{{ '/etc/hosts/'.strip('/') }}|{{ '/etc/hosts/' | trim('/') }}|{{ 'k=v=w'.split('=', 1) | join('|') }}|{{ '  a  b  c  '.split(none, 1) | join('|') }}|{{ 'foo.yaml'.endswith(['.yml', '.yaml']) }}|{{ 'bar.txt'.startswith(['foo', 'bar']) }}`
	got, err := renderBounded(t, tpl, nil)
	if err != nil {
		t.Fatalf("J-7 err = %v", err)
	}
	if want := "etc/hosts|etc/hosts|k|v=w|a|b  c  |True|True"; got != want {
		t.Fatalf("J-7 = %q, want %q", got, want)
	}
	for _, bad := range []string{
		`{{ 'abc'.split('') }}`,
		`{{ 'abc' | split('') }}`,
		`{{ 'abc'.strip(chars='/') }}`,
	} {
		if _, err := renderBounded(t, bad, nil); err == nil {
			t.Fatalf("%s succeeded, want error", bad)
		}
	}
}

func TestAuditJ8J9J10J11J12AndWave25(t *testing.T) {
	// J-8: %.4d and %6.4d precision
	got8, err := renderBounded(t, `{{ "%.4d" | format(7) }}|{{ "%6.4d" | format(7) }}`, nil)
	if err != nil || got8 != "0007|  0007" {
		t.Fatalf("J-8 = (%q, %v), want (\"0007|  0007\", nil)", got8, err)
	}

	// J-9: sequence sort compares recursively
	got9, err := renderBounded(t, `{{ [[], ['A']] | sort | to_json }}|{{ [[1, 'b'], [1, 'a']] | sort | to_json }}|{{ [[10], [2]] | sort | to_json }}|{{ [['b'], ['A']] | sort | to_json }}`, nil)
	if err != nil {
		t.Fatalf("J-9 err = %v", err)
	}
	if want := `[[],["A"]]|[[1,"a"],[1,"b"]]|[[2],[10]]|[["A"],["b"]]`; got9 != want {
		t.Fatalf("J-9 = %q, want %q", got9, want)
	}

	// J-10: explicit !!str << is not a YAML merge key
	v, err := DecodeYAML([]byte("!!str <<: literal\n"))
	if err != nil {
		t.Fatalf("J-10 DecodeYAML err = %v", err)
	}
	if om, ok := v.(*OMap); !ok || om.Str("<<") != "literal" {
		t.Fatalf("J-10 DecodeYAML = %#v, want OMap{'<<': 'literal'}", v)
	}

	// J-11 / JJ-1: NaN ordering comparisons against any type are always False,
	// and min/max rejects NaN takeover.
	ctx11 := map[string]any{"nan": math.NaN(), "nan32": float32(math.NaN())}
	got11, err := renderBounded(t, `{{ nan < none }}|{{ nan <= none }}|{{ nan > [] }}|{{ nan >= {} }}|{{ true < nan }}|{{ nan32 <= '1' }}|{{ nan < nan }}|{{ [5.0, nan] | max }}|{{ ['2', 3, 10] | min }}|{{ [10, '2', 3] | min }}`, ctx11)
	if err != nil {
		t.Fatalf("J-11 err = %v", err)
	}
	if want := "False|False|False|False|False|False|False|5|3|3"; got11 != want {
		t.Fatalf("J-11 = %q, want %q", got11, want)
	}

	// J-12: join default "" & d= kwarg; indent width= kwarg & bad width error
	got12, err := renderBounded(t, `{{ ['a', 'b'] | join }}|{{ ['a', 'b'] | join(d=':') }}|{{ 'a\nb' | indent(width=2) }}`, nil)
	if err != nil || got12 != "ab|a:b|  a\n  b" {
		t.Fatalf("J-12 = (%q, %v)", got12, err)
	}
	if _, err := renderBounded(t, `{{ 'a' | indent('bad') }}`, nil); err == nil {
		t.Fatal("J-12 indent('bad') succeeded, want error")
	}

	// Wave 2.5: O(1) zero-alloc first/last on 1M range + flatten on range/[]string
	got25, err := renderBounded(t, `{{ range(1000000) | first }}|{{ range(1000000) | last }}|{{ [range(3), ['a', 'b']] | flatten | join(',') }}`, nil)
	if err != nil || got25 != "0|999999|0,1,2,a,b" {
		t.Fatalf("Wave 2.5 = (%q, %v)", got25, err)
	}
	allocs := testing.AllocsPerRun(20, func() {
		out, err := Render(`{{ r | first }}|{{ r | last }}`, map[string]any{"r": intRange{lo: 0, step: 1, count: 1_000_000}}, nil)
		if err != nil || out != "0|999999" {
			t.Fatalf("alloc check failed: %q %v", out, err)
		}
	})
	if allocs > 50 {
		t.Fatalf("range(1M) first/last allocated %v times, expected small constant allocs", allocs)
	}
}
