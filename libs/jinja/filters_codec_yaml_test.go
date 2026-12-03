// filters_codec_yaml_test.go — JSON/YAML codec filters, DecodeYAML merge/non-finite handling, and streaming caps.
package jinja

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	yaml3 "go.yaml.in/yaml/v3"
)

// M1-F11: YAML merge <<= *alias_to_seq, chained aliases, empty seq, and step/depth budgets.
func TestYAMLMergeAliasToSeqAndBudgets(t *testing.T) {
	v, err := DecodeYAML([]byte(`
a: &a
  k1: 1
  k2: 2
b: &b
  k2: 99
  k3: 3
c: &c
  k4: 4
seq1: &s1 [*a, *b]
seq2: &s2 [*s1]
empty_seq: &es []
merged_chain:
  <<: *s2
  k3: 30
merged_mixed:
  <<: [*s1, *c]
merged_empty:
  <<: *es
  only: 1
`))
	if err != nil {
		t.Fatalf("DecodeYAML: %v", err)
	}
	root := v.(*OMap)
	mc, _ := root.Get("merged_chain")
	mcm := mc.(*OMap)
	if mcm.Int("k1") != 1 || mcm.Int("k2") != 2 || mcm.Int("k3") != 30 {
		t.Fatalf("merged_chain mismatch: k1=%d k2=%d k3=%d", mcm.Int("k1"), mcm.Int("k2"), mcm.Int("k3"))
	}
	mm, _ := root.Get("merged_mixed")
	mmm := mm.(*OMap)
	if mmm.Int("k1") != 1 || mmm.Int("k4") != 4 {
		t.Fatalf("merged_mixed mismatch: k1=%d k4=%d", mmm.Int("k1"), mmm.Int("k4"))
	}
	me, _ := root.Get("merged_empty")
	mem := me.(*OMap)
	if mem.Int("only") != 1 || mem.Len() != 1 {
		t.Fatalf("merged_empty = %#v", mem)
	}

	// Scalar inside aliased sequence errors cleanly.
	if _, err := DecodeYAML([]byte("sc: &sc 1\ns: &s [*sc]\ntop:\n  <<: *s\n")); err == nil {
		t.Fatal("expected error for scalar inside aliased merge sequence")
	}
	// Null inside aliased sequence errors cleanly.
	if _, err := DecodeYAML([]byte("n: &n null\ns: &s [*n]\ntop:\n  <<: *s\n")); err == nil {
		t.Fatal("expected error for null inside aliased merge sequence")
	}

	// Self-referential merge anchor errors via depth/steps instead of stack overflow.
	if _, err := DecodeYAML([]byte("x: &x\n  <<: *x\n  a: 1\n")); err == nil {
		t.Fatal("expected error for self-referential merge mapping")
	}
	if _, err := DecodeYAML([]byte("s: &s [*s]\ntop:\n  <<: *s\n")); err == nil {
		t.Fatal("expected error for self-referential merge sequence")
	}

	// Billion-laughs empty-sequence merge DAG caught by stepBudgetExhausted.
	var sb strings.Builder
	sb.WriteString("l0: &l0 []\n")
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&sb, "l%d: &l%d [*l%d, *l%d]\n", i, i, i-1, i-1)
	}
	sb.WriteString("top:\n  <<: *l25\n")
	if _, err := DecodeYAML([]byte(sb.String())); err == nil || !strings.Contains(err.Error(), "steps") {
		t.Fatalf("expected step-budget error for billion-laughs merge sequence, got %v", err)
	}
}

// M1-F12 + M1-F13d: encoding/json/v2 v1 fallback options and direct jsontext.NewDecoder.
func TestJSONv2AndDirectFromJSON(t *testing.T) {
	t.Run("to_json_v1_semantics", func(t *testing.T) {
		type v1Payload struct {
			Dur     time.Duration
			Flag    bool `json:"flag,omitempty"`
			Zero    int  `json:"zero,omitempty"`
			NilList []string
			NilMap  map[string]string
			Sep     string
			BadUTF8 string
		}
		p := v1Payload{
			Dur:     5 * time.Second,
			Sep:     "a\u2028b\u2029c",
			BadUTF8: "a\xffb",
		}
		got, err := renderBounded(t, `{{ p | to_json }}`, map[string]any{"p": p})
		if err != nil {
			t.Fatalf("to_json struct failed: %v", err)
		}
		if !strings.Contains(got, `"Dur":5000000000`) {
			t.Fatalf("expected Duration ns, got %s", got)
		}
		if strings.Contains(got, `"flag"`) || strings.Contains(got, `"zero"`) {
			t.Fatalf("expected omitempty zero bool/int omitted, got %s", got)
		}
		if !strings.Contains(got, `"NilList":null`) || !strings.Contains(got, `"NilMap":null`) {
			t.Fatalf("expected nil slice/map as null, got %s", got)
		}
		if !strings.Contains(got, `"Sep":"a\u2028b\u2029c"`) {
			t.Fatalf("expected escaped U+2028/U+2029, got %s", got)
		}
		if !strings.Contains(got, `"BadUTF8":"a`+"\ufffd"+`b"`) {
			t.Fatalf("expected raw U+FFFD replacement matching writeJSONString, got %q", got)
		}
		// NaN / +Inf still error.
		if _, err := renderBounded(t, `{{ x | to_json }}`, map[string]any{"x": math.NaN()}); err == nil {
			t.Fatal("expected NaN | to_json to error")
		}
		if _, err := renderBounded(t, `{{ x | to_json }}`, map[string]any{"x": math.Inf(1)}); err == nil {
			t.Fatal("expected +Inf | to_json to error")
		}
	})

	t.Run("from_json_direct_decoder", func(t *testing.T) {
		// Preserves document key order.
		got, err := renderBounded(t, `{{ '{"z":1,"a":2,"m":3}' | from_json | to_json }}`, nil)
		if err != nil || got != `{"z":1,"a":2,"m":3}` {
			t.Fatalf("key order got (%q, %v)", got, err)
		}
		// Duplicate keys keep first-insert position and last value.
		got, err = renderBounded(t, `{{ '{"b":1,"a":2,"b":3}' | from_json | to_json }}`, nil)
		if err != nil || got != `{"b":3,"a":2}` {
			t.Fatalf("duplicate keys got (%q, %v)", got, err)
		}
		// Lone surrogate and raw invalid UTF-8 tolerated.
		v, err := decodeJSON(`{"k":"a\uD800b","raw":"x` + "\xff" + `y"}`)
		if err != nil {
			t.Fatalf("invalid UTF-8/surrogate decodeJSON failed: %v", err)
		}
		m := v.(*OMap)
		if kv, _ := m.Get("k"); kv != "a\ufffdb" {
			t.Fatalf("surrogate value = %q", kv)
		}
		if rv, _ := m.Get("raw"); rv != "x\ufffdy" {
			t.Fatalf("raw invalid UTF-8 value = %q", rv)
		}

		// Numeric precision / types.
		numVal, err := decodeJSON(`{"i64":9007199254740993,"min":-9223372036854775808,"u64":9223372036854775808,"f1":1.5,"f2":1.0,"f3":1e5,"negbig":-9223372036854775809,"bigf":1e100}`)
		if err != nil {
			t.Fatalf("numbers decodeJSON failed: %v", err)
		}
		nm := numVal.(*OMap)
		if v, _ := nm.Get("i64"); v != int64(9007199254740993) {
			t.Fatalf("i64 = %T(%#v)", v, v)
		}
		if v, _ := nm.Get("min"); v != int64(math.MinInt64) {
			t.Fatalf("min = %T(%#v)", v, v)
		}
		if v, _ := nm.Get("u64"); v != uint64(1<<63) {
			t.Fatalf("u64 = %T(%#v)", v, v)
		}
		for _, k := range []string{"f1", "f2", "f3", "negbig", "bigf"} {
			v, _ := nm.Get(k)
			if _, ok := v.(float64); !ok {
				t.Fatalf("%s = %T(%#v), want float64", k, v, v)
			}
		}

		// Float overflow (1e1000) errors instead of returning +Inf.
		if _, err := decodeJSON(`1e1000`); err == nil {
			t.Fatal("expected 1e1000 to error")
		}

		// Object depth parity with TestFromJSONDepthLimitErrors.
		atCapObj := strings.Repeat(`{"a":`, fromJSONMaxDepth) + `{}` + strings.Repeat(`}`, fromJSONMaxDepth)
		if _, err := decodeJSON(atCapObj); err != nil {
			t.Fatalf("at-cap object errored: %v", err)
		}
		overCapObj := strings.Repeat(`{"a":`, fromJSONMaxDepth+1) + `{}` + strings.Repeat(`}`, fromJSONMaxDepth+1)
		if _, err := decodeJSON(overCapObj); err == nil {
			t.Fatal("over-cap object must error")
		}

		// Empty / whitespace / trailing tokens.
		for _, bad := range []string{"", "   ", `{"a":1} 2`, `1,`, `{"a":1`} {
			if _, err := decodeJSON(bad); err == nil {
				t.Fatalf("expected decodeJSON(%q) to fail", bad)
			}
		}
		if v, err := decodeJSON("{\"a\":1} \n\t"); err != nil || v.(*OMap).Int("a") != 1 {
			t.Fatalf("trailing whitespace failed: (%v, %v)", v, err)
		}
	})
}

func TestFilterToYAMLStreamingCap(t *testing.T) {
	t.Run("limit_writer_exact_boundary", func(t *testing.T) {
		lw := yamlLimitWriter{max: 10}
		if n, err := lw.Write([]byte("1234567890")); err != nil || n != 10 || lw.overflow {
			t.Fatalf("exact max write: n=%d err=%v overflow=%v", n, err, lw.overflow)
		}
		if _, err := lw.Write([]byte("x")); !errors.Is(err, errYAMLSizeCap) || !lw.overflow {
			t.Fatalf("overflow write: err=%v overflow=%v", err, lw.overflow)
		}
	})

	t.Run("oversized_to_yaml_and_to_nice_yaml_fail_fast", func(t *testing.T) {
		chunk := strings.Repeat("a", 1<<20)
		items := make([]any, 17)
		for i := range items {
			items[i] = chunk
		}
		ctx := map[string]any{"big": &List{items}}
		for _, filt := range []string{"to_yaml", "to_nice_yaml"} {
			_, err := renderBounded(t, "{{ big | "+filt+" }}", ctx)
			if err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("%s err = %v, want output exceeds error", filt, err)
			}
		}
	})

	t.Run("matches_yaml_marshal_byte_for_byte", func(t *testing.T) {
		om := NewOMap()
		om.Set("z_first", "yes")
		om.Set("a_second", "0123")
		om.Set("flag", true)
		om.Set("nested", &List{[]any{int64(1), "two"}})

		node, err := toYAMLNode(om)
		if err != nil {
			t.Fatal(err)
		}
		wantBytes, err := yaml3.Marshal(node)
		if err != nil {
			t.Fatal(err)
		}
		for _, filt := range []string{"to_yaml", "to_nice_yaml"} {
			got, err := renderBounded(t, "{{ m | "+filt+" }}", map[string]any{"m": om})
			if err != nil {
				t.Fatalf("%s error: %v", filt, err)
			}
			if got != string(wantBytes) {
				t.Fatalf("%s mismatch:\ngot:\n%s\nwant:\n%s", filt, got, string(wantBytes))
			}
		}
	})

	t.Run("exact_16MiB_boundary_and_yaml11_parity", func(t *testing.T) {
		// Exact maxStringBytes boundary (16,777,215-byte plain scalar + "\n" == maxStringBytes).
		exactStr := strings.Repeat("a", maxStringBytes-1)
		gotExact, err := renderBounded(t, "{{ s | to_yaml }}", map[string]any{"s": exactStr})
		if err != nil {
			t.Fatalf("exact boundary to_yaml failed: %v", err)
		}
		if len(gotExact) != maxStringBytes {
			t.Fatalf("exact boundary len = %d, want %d", len(gotExact), maxStringBytes)
		}
		overStr := strings.Repeat("a", maxStringBytes)
		if _, err := renderBounded(t, "{{ s | to_yaml }}", map[string]any{"s": overStr}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("over-boundary scalar err = %v, want exceeds error", err)
		}

		// Every scalar & YAML 1.1/1.2 edge case must match yaml3.Node.Encode + yaml3.Marshal byte-for-byte.
		type customStruct struct {
			Name  string
			Count int
		}
		scalars := []struct {
			name string
			val  any
		}{
			{"nil", nil},
			{"empty_str", ""},
			{"bool_true", true},
			{"bool_false", false},
			{"int_zero", int64(0)},
			{"int_neg", int64(-42)},
			{"int_min", int64(math.MinInt64)},
			{"uint_max", uint64(math.MaxUint64)},
			{"int8", int8(-7)},
			{"uint16", uint16(512)},
			{"float_zero", 0.0},
			{"float_integral", 1.0},
			{"float_frac", 1.5},
			{"float32", float32(2.25)},
			{"float_pos_inf", math.Inf(1)},
			{"float_neg_inf", math.Inf(-1)},
			{"float_nan", math.NaN()},
			{"y", "y"},
			{"Y", "Y"},
			{"yes", "yes"},
			{"Yes", "Yes"},
			{"YES", "YES"},
			{"on", "on"},
			{"On", "On"},
			{"ON", "ON"},
			{"n", "n"},
			{"N", "N"},
			{"no", "no"},
			{"No", "No"},
			{"NO", "NO"},
			{"off", "off"},
			{"Off", "Off"},
			{"OFF", "OFF"},
			{"str_true", "true"},
			{"str_True", "True"},
			{"str_false", "false"},
			{"str_null", "null"},
			{"str_Null", "Null"},
			{"str_tilde", "~"},
			{"str_merge", "<<"},
			{"str_octal_0123", "0123"},
			{"str_int_123", "123"},
			{"str_float_1_5", "1.5"},
			{"str_hex", "0x10"},
			{"str_oct", "0o10"},
			{"str_bin", "0b10"},
			{"str_underscore", "1_000"},
			{"str_inf", ".inf"},
			{"str_nan", ".nan"},
			{"str_timestamp", "2020-01-01"},
			{"base60_1_20", "1:20"},
			{"base60_signed", "+1:20"},
			{"base60_non_base60", "1:60"},
			{"multiline_trailing_nl", "line1\nline2\n"},
			{"multiline_no_trailing_nl", "line1\nline2"},
			{"multiline_only_nl", "\n"},
			{"multiline_blank_line", "a\n\nb"},
			{"multiline_yes", "yes\n"},
			{"multiline_trailing_space", "a\nb "},
			{"colon_space", "a: b"},
			{"leading_space", " lead"},
			{"trailing_space", "trail "},
			{"hash_comment", "#comment"},
			{"dash_item", "- item"},
			{"doc_sep", "---"},
			{"doc_end", "..."},
			{"braces", "{a: 1}"},
			{"brackets", "[1, 2]"},
			{"single_quotes", "'quoted'"},
			{"double_quotes", `"double"`},
			{"tab_char", "a\tb"},
			{"nul_char", "a\x00b"},
			{"bell_char", "a\x07b"},
			{"invalid_utf8_short", "\xff"},
			{"invalid_utf8_long", strings.Repeat("\xff", 100)},
			{"time_val", time.Date(2026, 11, 22, 9, 30, 0, 123, time.UTC)},
			{"duration_val", 5 * time.Second},
			{"bytes_slice", []byte("abc")},
			{"struct_val", customStruct{Name: "yes", Count: 3}},
		}

		for _, sc := range scalars {
			t.Run("scalar_"+sc.name, func(t *testing.T) {
				var legacyNode yaml3.Node
				if err := legacyNode.Encode(sc.val); err != nil {
					t.Fatalf("legacy Node.Encode: %v", err)
				}
				wantBytes, err := yaml3.Marshal(&legacyNode)
				if err != nil {
					t.Fatalf("legacy Marshal: %v", err)
				}
				for _, filt := range []string{"to_yaml", "to_nice_yaml"} {
					got, err := renderBounded(t, "{{ v | "+filt+" }}", map[string]any{"v": sc.val})
					if err != nil {
						t.Fatalf("%s error: %v", filt, err)
					}
					if got != string(wantBytes) {
						t.Fatalf("%s mismatch for %q (%T):\ngot:  %q\nwant: %q", filt, sc.name, sc.val, got, string(wantBytes))
					}
				}
			})
		}

		// Verify string keys (including YAML 1.1 bools, numeric strings, multiline keys, colons, spaces)
		// and empty containers + Undefined match legacy Node.Encode byte-for-byte.
		keyed := NewOMap()
		keyed.Set("yes", "no")
		keyed.Set("true", "false")
		keyed.Set("null", "0123")
		keyed.Set("1:20", "")
		keyed.Set("a: b", " lead")
		keyed.Set("line1\nline2", "trail ")
		keyed.Set("", "empty-key")
		keyed.Set("undef", Undefined{"missing"})
		keyed.Set("empty_list", &List{})
		keyed.Set("empty_map", NewOMap())
		keyed.Set("str_slice", []string{"yes", "0123", "plain"})

		legacyMap := &yaml3.Node{Kind: yaml3.MappingNode, Tag: "!!map"}
		for _, k := range keyed.Keys() {
			kn := &yaml3.Node{}
			if err := kn.Encode(k); err != nil {
				t.Fatal(err)
			}
			v, _ := keyed.Get(k)
			var vn *yaml3.Node
			switch tv := v.(type) {
			case Undefined:
				vn = &yaml3.Node{}
				_ = vn.Encode(nil)
			case *List:
				vn = &yaml3.Node{Kind: yaml3.SequenceNode, Tag: "!!seq"}
			case *OMap:
				vn = &yaml3.Node{Kind: yaml3.MappingNode, Tag: "!!map"}
			case []string:
				vn = &yaml3.Node{Kind: yaml3.SequenceNode, Tag: "!!seq"}
				for _, s := range tv {
					sn := &yaml3.Node{}
					_ = sn.Encode(s)
					vn.Content = append(vn.Content, sn)
				}
			default:
				vn = &yaml3.Node{}
				if err := vn.Encode(v); err != nil {
					t.Fatal(err)
				}
			}
			legacyMap.Content = append(legacyMap.Content, kn, vn)
		}
		wantMapBytes, err := yaml3.Marshal(legacyMap)
		if err != nil {
			t.Fatal(err)
		}
		gotMap, err := renderBounded(t, "{{ m | to_yaml }}", map[string]any{"m": keyed})
		if err != nil {
			t.Fatalf("keyed OMap to_yaml failed: %v", err)
		}
		if gotMap != string(wantMapBytes) {
			t.Fatalf("keyed OMap mismatch:\ngot:\n%s\nwant:\n%s", gotMap, string(wantMapBytes))
		}
	})

	t.Run("huge_inputs_fail_fast_with_bounded_alloc", func(t *testing.T) {
		measure := func(name string, fn func() error, maxAlloc uint64, maxElapsed time.Duration) {
			t.Helper()
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			err := fn()
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded", name)
			}
			allocDelta := after.TotalAlloc - before.TotalAlloc
			if allocDelta > maxAlloc {
				t.Fatalf("%s TotalAlloc delta = %d MiB, want <= %d MiB (err=%v)",
					name, allocDelta>>20, maxAlloc>>20, err)
			}
			if elapsed > maxElapsed {
				t.Fatalf("%s elapsed = %v, want <= %v (err=%v)", name, elapsed, maxElapsed, err)
			}
		}

		// 64 MiB & 128 MiB scalar strings must fail immediately with near-zero allocs.
		for _, sizeMiB := range []int{64, 128} {
			s := strings.Repeat("A", sizeMiB<<20)
			for _, filt := range []string{"to_yaml", "to_nice_yaml"} {
				measure(fmt.Sprintf("%dMiB_scalar_%s", sizeMiB, filt), func() error {
					_, err := Render("{{ s | "+filt+" }}", map[string]any{"s": s}, nil)
					if err != nil && !strings.Contains(err.Error(), "exceeds") {
						return fmt.Errorf("unexpected error: %w", err)
					}
					return err
				}, 8<<20, 2*time.Second)
			}
		}

		// 14 MiB invalid UTF-8 string (base64 expands > 16 MiB) must fail pre-encode.
		badUTF8 := strings.Repeat("\xff", 14<<20)
		measure("14MiB_invalid_utf8_to_yaml", func() error {
			_, err := Render("{{ s | to_yaml }}", map[string]any{"s": badUTF8}, nil)
			return err
		}, 8<<20, 2*time.Second)

		// 4,000 x 8 KiB *OMap (32 MiB) must fail mid-walk without encoding/parsing all entries.
		bigMap := NewOMapCap(4000)
		chunk8K := strings.Repeat("B", 8<<10)
		for i := range 4000 {
			bigMap.Set(fmt.Sprintf("k-%04d", i), chunk8K)
		}
		measure("4000x8KiB_OMap_to_yaml", func() error {
			_, err := Render("{{ m | to_yaml }}", map[string]any{"m": bigMap}, nil)
			if err != nil && !strings.Contains(err.Error(), "exceeds") {
				return fmt.Errorf("unexpected error: %w", err)
			}
			return err
		}, 16<<20, 2*time.Second)

		// 2M-element []any / *List / []string must hit walkMaxSteps without 1+ GiB Node.Encode churn.
		hugeAny := make([]any, 2_000_000)
		hugeStr := make([]string, 2_000_000)
		for i := range hugeAny {
			hugeAny[i] = "hello"
			hugeStr[i] = "hello"
		}
		measure("2M_list_to_nice_yaml", func() error {
			_, err := Render("{{ l | to_nice_yaml }}", map[string]any{"l": &List{hugeAny}}, nil)
			if err != nil && !strings.Contains(err.Error(), "steps") {
				return fmt.Errorf("unexpected error: %w", err)
			}
			return err
		}, 64<<20, 2*time.Second)
		measure("2M_strings_to_yaml", func() error {
			_, err := Render("{{ l | to_yaml }}", map[string]any{"l": hugeStr}, nil)
			if err != nil && !strings.Contains(err.Error(), "steps") {
				return fmt.Errorf("unexpected error: %w", err)
			}
			return err
		}, 64<<20, 2*time.Second)

		// 64 MiB []byte exotic slice fallback must fail fast with minimal allocs.
		hugeBytes := make([]byte, 64<<20)
		measure("64MiB_bytes_fallback_to_yaml", func() error {
			_, err := Render("{{ b | to_yaml }}", map[string]any{"b": hugeBytes}, nil)
			return err
		}, 8<<20, 2*time.Second)
	})
}

// decodeJSON decodes JSON directly into jinja values: maps become
// insertion-ordered *OMap preserving document key order, lists become
// *List, integers decode as int64 (or uint64 past MaxInt64), floats
// stay float64, strings/bools/nil pass through.
func TestFromJSONReboxing(t *testing.T) {
	mustJSON := func(raw string) any {
		t.Helper()
		out, err := decodeJSON(raw)
		if err != nil {
			t.Fatalf("decodeJSON(%q): %v", raw, err)
		}
		return out
	}
	out := mustJSON(`{"zeta":2,"alpha":[1.5,"s",true],"mid":{"k":null},"flt":2.0}`)
	m, ok := out.(*OMap)
	if !ok {
		t.Fatalf("decodeJSON(object) = %T want *OMap", out)
	}
	if got := strings.Join(m.Keys(), ","); got != "zeta,alpha,mid,flt" {
		t.Fatalf("keys = %q want zeta,alpha,mid,flt", got)
	}
	lst, ok := m.Get("alpha")
	if !ok {
		t.Fatal("alpha missing")
	}
	al, ok := lst.(*List)
	if !ok {
		t.Fatalf("alpha = %T want *List", lst)
	}
	if !reflect.DeepEqual(al.V, []any{1.5, "s", true}) {
		t.Fatalf("alpha = %v", al.V)
	}
	midV, _ := m.Get("mid")
	mid, ok := midV.(*OMap)
	if !ok || mid.Len() != 1 {
		t.Fatalf("mid = %#v want 1-entry *OMap", midV)
	}
	if k, _ := mid.Get("k"); k != nil {
		t.Fatalf("mid.k = %v want nil", k)
	}
	if zeta, _ := m.Get("zeta"); zeta != int64(2) {
		t.Fatalf("zeta = %#v want int64(2)", zeta)
	}
	if flt, _ := m.Get("flt"); flt != float64(2.0) {
		t.Fatalf("flt = %#v want float64(2.0)", flt)
	}

	if got := mustJSON(`3.5`); got != 3.5 {
		t.Fatalf("decodeJSON(3.5) = %v want 3.5", got)
	}
	if got := mustJSON(`"x"`); got != "x" {
		t.Fatalf("decodeJSON(\"x\") = %v want x", got)
	}
	if got := mustJSON(`null`); got != nil {
		t.Fatalf("decodeJSON(null) = %v want nil", got)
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

// DecodeYAML must honor YAML merge keys: `<<: *anchor` splices the
// anchored mapping's pairs in, explicit keys always win regardless
// of position, and a sequence of anchors merges earlier-wins.
func TestYAMLMergeKeys(t *testing.T) {
	v, err := DecodeYAML([]byte(`
base: &b
  a: 1
  b: 2
extra: &extra
  c: 4
  a: 9
top:
  <<: *b
  b: 3
multi:
  <<: [*b, *extra]
`))
	if err != nil {
		t.Fatal(err)
	}
	root, ok := v.(*OMap)
	if !ok {
		t.Fatalf("root = %T, want *OMap", v)
	}

	top, _ := root.Get("top")
	topm, ok := top.(*OMap)
	if !ok {
		t.Fatalf("top = %T, want *OMap", top)
	}
	// Merged `a` lands first (merge pass runs in document order
	// before the explicit `b` overwrites the merged value).
	if got := topm.Keys(); strings.Join(got, ",") != "a,b" {
		t.Fatalf("top keys = %v, want [a b]", got)
	}
	if av, _ := topm.Get("a"); av != int64(1) {
		t.Fatalf("top.a = %v, want 1", av)
	}
	if bv, _ := topm.Get("b"); bv != int64(3) {
		t.Fatalf("top.b = %v, want 3 (explicit wins over merge)", bv)
	}

	multi, _ := root.Get("multi")
	mm, ok := multi.(*OMap)
	if !ok {
		t.Fatalf("multi = %T, want *OMap", multi)
	}
	// *b merges first: a=1, b=2; *extra then adds c=4 and its a=9
	// is skipped (earlier source wins) — plus explicit? none here.
	for k, want := range map[string]int64{"a": 1, "b": 2, "c": 4} {
		if got, _ := mm.Get(k); got != want {
			t.Fatalf("multi.%s = %v, want %d", k, got, want)
		}
	}
	if _, dup := mm.Get("a"); !dup {
		t.Fatal("multi.a missing")
	}
}

// A merge source that isn't a mapping must error, not silently
// produce a partial map.
func TestYAMLMergeKeyNonMapping(t *testing.T) {
	_, err := DecodeYAML([]byte(`
scalar: &s 5
top:
  <<: *s
`))
	if err == nil {
		t.Fatal("merge of scalar source did not error")
	}
}

// |from_json rejects oversized input before json.Unmarshal — a
// hostile multi-MB string is an unbounded CPU/memory sink.
// (parseMaxBytes is the shared cap |from_yaml applies too.)
func TestFromJSONSizeCap(t *testing.T) {
	big := `"` + strings.Repeat("x", parseMaxBytes) + `"`
	_, err := renderBounded(t, `{{ j | from_json }}`, map[string]any{"j": big})
	if err == nil {
		t.Fatal("oversized from_json input did not error")
	}
	out, err := renderBounded(t, `{{ j | from_json }}`, map[string]any{"j": `{"a": 1}`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"a": 1`) && !strings.Contains(out, "a") {
		t.Fatalf("small from_json = %q", out)
	}
}

func TestWriteJSONFloat(t *testing.T) {
	got, err := Render(`{{ [0.0, 1.5, 1e-9, 1e22] | to_json }}`, nil, &Env{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if got != `[0,1.5,1e-9,1e+22]` {
		t.Fatalf("got %q, want [0,1.5,1e-9,1e+22]", got)
	}

	var b strings.Builder
	if writeJSONFloat(&b, math.NaN()) {
		t.Fatal("NaN should return false")
	}
	if writeJSONFloat(&b, math.Inf(1)) {
		t.Fatal("+Inf should return false")
	}
	if _, err := Render(`{{ x | to_json }}`, map[string]any{"x": math.NaN()}, &Env{}); err == nil {
		t.Fatal("expected error encoding NaN to JSON")
	}
}

func TestWriteJSONStringEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "hello", `"hello"`},
		{"quotes_slash", `a\b"c`, `"a\\b\"c"`},
		{"controls", "\b\f\n\r\t\x01", `"\b\f\n\r\t\u0001"`},
		{"html", "<script>&</script>", `"\u003cscript\u003e\u0026\u003c/script\u003e"`},
		{"jsonp_seps", "a\u2028b\u2029c", `"a\u2028b\u2029c"`},
		{"invalid_utf8", "a\xffb", "\"a\ufffdb\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			writeJSONString(tc.in, &b)
			if got := b.String(); got != tc.want {
				t.Fatalf("writeJSONString(%q) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}

func TestWriteJSONStringBoundedStopsEarly(t *testing.T) {
	// Each '\x00' escapes to `\u0000` (6 bytes). A 4 MiB string of NULs
	// would expand to 24 MiB if unbounded, but must bail right after
	// crossing maxStringBytes.
	s := strings.Repeat("\x00", 4<<20)
	var b strings.Builder
	if writeJSONStringBounded(s, &b, maxStringBytes) {
		t.Fatal("expected writeJSONStringBounded to fail on >maxStringBytes escaped output")
	}
	if b.Len() > maxStringBytes+64 {
		t.Fatalf("builder grew too far past maxStringBytes: got %d", b.Len())
	}
}

func TestWriteJSONMapBoundedKeyStopsEarly(t *testing.T) {
	k := strings.Repeat("\x00", 4<<20)
	var b strings.Builder
	steps := 0
	mv, _ := asMap(map[string]any{k: 1})
	err := writeJSONMap(mv, &b, 0, &steps)
	if err == nil {
		t.Fatal("expected writeJSONMap to fail on >maxStringBytes escaped key")
	}
	if b.Len() > maxStringBytes+64 {
		t.Fatalf("builder grew too far past maxStringBytes: got %d", b.Len())
	}
}

// A deep (non-branching) value crosses the depth cap once — the
// elision leaf must be built directly, not by round-tripping a
// scalar through yaml's Encode/Parse (which is what made the
// branching-cycle case multi-second under -race).
func TestYAMLElisionLeafIsStaticNode(t *testing.T) {
	steps := 0
	n, err := yamlValueAt("payload", walkMaxDepth+1, &steps)
	if err != nil {
		t.Fatal(err)
	}
	if n.Kind != yaml3.ScalarNode || n.Tag != "!!str" ||
		n.Value != "[...]" || n.Style != 0 {
		t.Fatalf("elision leaf = {kind:%v tag:%q value:%q style:%v}, want static !!str [...] node",
			n.Kind, n.Tag, n.Value, n.Style)
	}
	if steps != 1 {
		t.Fatalf("elision walk burned %d steps, want 1", steps)
	}
}

// The |to_yaml output cap is checked on the marshaled bytes — the
// walk can stay inside its step budget while the document grows
// past maxStringBytes. Exercise the cap branch directly: building
// a 16 MiB YAML document under -race takes >10s, which would make
// an end-to-end test a suite bottleneck.
func TestToYAMLOutputCap(t *testing.T) {
	if err := outputSizeCap(maxStringBytes+1, "to_yaml"); err == nil ||
		!strings.Contains(err.Error(), "to_yaml: output exceeds") {
		t.Fatalf("oversized output: err = %v, want output-exceeds error", err)
	}
	if err := outputSizeCap(maxStringBytes, "to_yaml"); err != nil {
		t.Fatalf("at-cap output rejected: %v", err)
	}
}
