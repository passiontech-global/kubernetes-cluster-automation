package jinja

import (
	"strings"
	"testing"
)

func TestWaveAJinjaFixes(t *testing.T) {
	t.Run("string_first_last_getIndex_large_no_oom", func(t *testing.T) {
		big := "A" + strings.Repeat("b", 2<<20) + "Z"
		ctx := map[string]any{"s": big}
		got, err := renderBounded(t, `{{ s | first }}|{{ s | last }}|{{ s[0] }}|{{ s[-1] }}`, ctx)
		if err != nil || got != "A|Z|A|Z" {
			t.Fatalf("large string fast-paths = (%q, %v), want A|Z|A|Z", got, err)
		}
		// Non-ASCII rune indexing without []rune allocation.
		utf := "éàü"
		ctx2 := map[string]any{"u": utf}
		got2, err := renderBounded(t, `{{ u | first }}|{{ u | last }}|{{ u[1] }}|{{ u[-2] }}`, ctx2)
		if err != nil || got2 != "é|ü|à|à" {
			t.Fatalf("utf8 string indexing = (%q, %v), want é|ü|à|à", got2, err)
		}
	})

	t.Run("ToIter_string_bounded_against_maxSeqElems", func(t *testing.T) {
		big := strings.Repeat("x", maxSeqElems+50)
		it := ToIter(big)
		if len(it) > maxSeqElems+1 {
			t.Fatalf("ToIter(big string) len = %d > maxSeqElems+1", len(it))
		}
		if _, err := renderBounded(t, `{{ s | list | length }}`, map[string]any{"s": big}); err == nil {
			t.Fatal("expected big string | list to fail maxSeqElems")
		}
		if _, err := renderBounded(t, `{% for c in s %}{% endfor %}`, map[string]any{"s": big}); err == nil {
			t.Fatal("expected big string for-loop to fail maxSeqElems")
		}
	})

	t.Run("filterMap_bounds_cumulative_nested_elements", func(t *testing.T) {
		// 1001 items each splitting into 1000 words -> 1,001,000 > maxSeqElems.
		row := strings.Repeat("a ", 999) + "a"
		items := make([]any, 1001)
		for i := range items {
			items[i] = row
		}
		if _, err := renderBounded(t, `{{ xs | map('split', ' ') | length }}`, map[string]any{"xs": &List{items}}); err == nil {
			t.Fatal("expected map('split') exceeding cumulative maxSeqElems to fail")
		}
	})

	t.Run("DecodeYAML_and_from_yaml_empty_or_comments", func(t *testing.T) {
		for _, doc := range []string{"", "   \n  \n", "# only comment\n# second line\n"} {
			v, err := DecodeYAML([]byte(doc))
			if err != nil || v != nil {
				t.Fatalf("DecodeYAML(%q) = (%v, %v), want (nil, nil)", doc, v, err)
			}
			out, err := renderBounded(t, `{{ s | from_yaml }}`, map[string]any{"s": doc})
			if err != nil || out != "None" {
				t.Fatalf("from_yaml(%q) = (%q, %v), want (\"None\", nil)", doc, out, err)
			}
		}
		// Multi-document YAML with real second doc still errors.
		if _, err := DecodeYAML([]byte("a: 1\n---\nb: 2\n")); err == nil {
			t.Fatal("expected multi-document YAML to error")
		}
	})

	t.Run("regex_findall_single_pass_captures_and_cap", func(t *testing.T) {
		got, err := renderBounded(t, `{{ 'a1-b2' | regex_findall('^a(\d+)-b(\d+)') | to_json }}`, nil)
		if err != nil || got != `[["1","2"]]` {
			t.Fatalf("regex_findall multi-group = (%q, %v), want [[\"1\",\"2\"]]", got, err)
		}
		got1, err := renderBounded(t, `{{ 'ax' | regex_findall('^a(b)?') | to_json }}`, nil)
		if err != nil || got1 != `[""]` {
			t.Fatalf("regex_findall optional group = (%q, %v), want [\"\"]", got1, err)
		}
	})

	t.Run("binOp_numeric_string_ordering_consistency", func(t *testing.T) {
		cases := []struct {
			tpl, want string
		}{
			{`{{ 10 < "2" }}`, "False"},
			{`{{ 10 > "2" }}`, "True"},
			{`{{ 10 == "010" }}|{{ 10 > "010" }}|{{ 10 <= "010" }}`, "True|False|True"},
			{`{{ "10" < "2" }}`, "True"},
			{`{{ false == "0" }}`, "False"},
		}
		for _, tc := range cases {
			got, err := renderBounded(t, tc.tpl, nil)
			if err != nil || got != tc.want {
				t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
			}
		}
	})

	t.Run("OMap_scalarStr_cyclic_typed_slice_bounded", func(t *testing.T) {
		type recSlice []any
		s := make(recSlice, 1)
		s[0] = s
		m := NewOMap()
		m.Set("cyc", s)
		if got := m.Str("cyc"); got != "" {
			t.Fatalf("cyclic slice Str = %q, want empty", got)
		}
	})

	t.Run("format_percent_c_range_check", func(t *testing.T) {
		for _, tpl := range []string{`{{ '%c' | format(-1) }}`, `{{ '%c' | format(1114112) }}`} {
			if _, err := renderBounded(t, tpl, nil); err == nil {
				t.Fatalf("%s unexpectedly succeeded", tpl)
			}
		}
	})
}

func TestBoundedStringIterationSeqAndUnpack(t *testing.T) {
	bigMax := strings.Repeat("a", maxSeqElems+1) + "z"
	bigMin := strings.Repeat("z", maxSeqElems+1) + "a"

	cases := []struct {
		name string
		tpl  string
		ctx  map[string]any
	}{
		{"unique", `{{ s | unique | to_json }}`, map[string]any{"s": bigMax}},
		{"difference_lhs", `{{ s | difference(['a']) | to_json }}`, map[string]any{"s": bigMax}},
		{"difference_rhs", `{{ ['a'] | difference(s) | to_json }}`, map[string]any{"s": bigMax}},
		{"union_lhs", `{{ s | union(['z']) | to_json }}`, map[string]any{"s": bigMax}},
		{"union_rhs", `{{ ['a'] | union(s) | to_json }}`, map[string]any{"s": bigMax}},
		{"items2dict", `{{ s | items2dict | to_json }}`, map[string]any{"s": bigMax}},
		{"min", `{{ s | min }}`, map[string]any{"s": bigMin}},
		{"max", `{{ s | max }}`, map[string]any{"s": bigMax}},
		{"zip_lhs", `{{ s | zip(['x']) | to_json }}`, map[string]any{"s": bigMax}},
		{"zip_rhs", `{{ ['x'] | zip(s) | to_json }}`, map[string]any{"s": bigMax}},
		{"for_bind_unpack", `{% for a, b in xs %}{{ a }}{% endfor %}`, map[string]any{"xs": &List{[]any{bigMax}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderBounded(t, tc.tpl, tc.ctx)
			if err == nil || !strings.Contains(err.Error(), "exceeds max") {
				t.Fatalf("%s = (%q, %v), want error containing \"exceeds max\"", tc.name, out, err)
			}
		})
	}

	t.Run("multibyte_utf8_under_rune_cap_succeeds", func(t *testing.T) {
		// > maxSeqElems bytes (1,000,003 bytes) but <= maxSeqElems runes (500,002 runes).
		utf := strings.Repeat("é", 500_001) + "z"
		if len(utf) <= maxSeqElems {
			t.Fatalf("test setup expected len(utf) > %d, got %d", maxSeqElems, len(utf))
		}
		got, err := renderBounded(t, `{{ s | max }}`, map[string]any{"s": utf})
		if err != nil || got != "é" {
			t.Fatalf("multibyte under rune cap | max = (%q, %v), want (\"é\", nil)", got, err)
		}
	})
}
