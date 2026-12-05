// filters_regex_test.go — regex_* filters, fast-path classifications, batching, and regex cache bounds.
package jinja

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestRegexFindallNonLiteralAndCaptureCaps(t *testing.T) {
	manyMatches := strings.Repeat("a", maxSeqElems+1)
	for _, pat := range []string{`[a]`, `(a)`} {
		tpl := fmt.Sprintf(`{{ s | regex_findall(%q) | length }}`, pat)
		if _, err := renderBounded(t, tpl, map[string]any{"s": manyMatches}); err == nil {
			t.Fatalf("expected regex_findall(%q) > maxSeqElems to fail", pat)
		}
	}

	cases := []struct {
		tpl  string
		ctx  map[string]any
		want string
	}{
		{`{{ 'xyz' | regex_findall('a') | length }}`, nil, "0"},
		{`{{ 'xyz' | regex_findall('(a)') | length }}`, nil, "0"},
		{`{{ 'a1b2' | regex_findall('[a-z]\\d') | join(',') }}`, nil, "a1,b2"},
		{`{{ 'a1b2' | regex_findall('(\\d)') | join(',') }}`, nil, "1,2"},
		{`{{ 'a1b2' | regex_findall('([a-z])(\\d)') | first | join('-') }}`, nil, "a-1"},
		{`{{ 'ab\ncd' | regex_findall('(?m)^[a-z]') | join(',') }}`, nil, "a,c"},
		{`{{ 'aba' | regex_findall('a*') | join('|') }}`, nil, "a|a"},
		{`{{ 'b' | regex_findall('a*') | join('|') }}`, nil, "|"},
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

func TestRegexCachePrecomputedClassifications(t *testing.T) {
	t.Run("entry_populates_all_classifications", func(t *testing.T) {
		eLit, err := cachedRegexpEntry("foo")
		if err != nil {
			t.Fatal(err)
		}
		if !eLit.noExpand.isLit || eLit.noExpand.lit != "foo" || eLit.noExpand.mode != regexLeftFree {
			t.Fatalf("unexpected literal classification: %+v", eLit.noExpand)
		}

		ePrefix, err := cachedRegexpEntry("(?m)^bar")
		if err != nil {
			t.Fatal(err)
		}
		if !ePrefix.noExpand.isLinePrefix || ePrefix.noExpand.lit != "bar" {
			t.Fatalf("unexpected line-prefix classification: %+v", ePrefix.noExpand)
		}
		if ePrefix.withExpand.isLinePrefix {
			t.Fatalf("withExpand should not mark isLinePrefix: %+v", ePrefix.withExpand)
		}

		eCap, err := cachedRegexpEntry("(baz)")
		if err != nil {
			t.Fatal(err)
		}
		if !eCap.hasLitCap || eCap.litCapture != "baz" {
			t.Fatalf("expected singleLiteralCapture baz, got (%q, %v)", eCap.litCapture, eCap.hasLitCap)
		}
	})

	t.Run("concurrent_regex_filters_and_tests", func(t *testing.T) {
		ctx := map[string]any{"s": "a1 b2 c3 a1"}
		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 25 {
					if out, err := Render(`{{ s | regex_replace('([a-z])([0-9])', '$1=$2') }}`, ctx, nil); err != nil || out != "a=1 b=2 c=3 a=1" {
						errs <- fmt.Errorf("expand regex_replace = (%q, %w)", out, err)
						return
					}
					if out, err := Render(`{{ s | regex_replace('a1', 'X') }}`, ctx, nil); err != nil || out != "X b2 c3 X" {
						errs <- fmt.Errorf("lit regex_replace = (%q, %w)", out, err)
						return
					}
					if out, err := Render(`{{ s | regex_findall('(a1)') }}`, ctx, nil); err != nil || out != "[a1, a1]" {
						errs <- fmt.Errorf("litcap regex_findall = (%q, %w)", out, err)
						return
					}
					if out, err := Render(`{{ s | regex_search('b([0-9])') }}`, ctx, nil); err != nil || out != "[2]" {
						errs <- fmt.Errorf("regex_search = (%q, %w)", out, err)
						return
					}
					if out, err := Render(`{{ s is search('c[0-9]') }}`, ctx, nil); err != nil || out != "True" {
						errs <- fmt.Errorf("is search = (%q, %w)", out, err)
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	})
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

// The regex cache is bounded: past regexCacheCap distinct patterns
// compile per call instead of growing the map without limit.
func TestRegexCacheBounded(t *testing.T) {
	for i := 0; i < regexCacheCap+10; i++ {
		pat := fmt.Sprintf("pat-%d", i)
		if _, err := cachedRegexp(pat); err != nil {
			t.Fatalf("pattern %d: %v", i, err)
		}
	}
	regexCache.mu.RLock()
	n := len(regexCache.byKey)
	regexCache.mu.RUnlock()
	if n > regexCacheCap {
		t.Fatalf("regexCache holds %d entries, cap %d", n, regexCacheCap)
	}
	// Past the cap the clock hand evicts cold entries — the map
	// stays at cap and new patterns still compile correctly.
	re, err := cachedRegexp("pat-overflow-check")
	if err != nil || re == nil {
		t.Fatalf("overflow pattern: %v", err)
	}
}

func TestRegexFastPathsSemanticsAndCaps(t *testing.T) {
	cases := []struct {
		name string
		tpl  string
		ctx  map[string]any
		want string
	}{
		{"line_prefix_no_match", `{{ s | regex_replace('(?m)^zzz', 'X') }}`, map[string]any{"s": "a\nb\n"}, "a\nb\n"},
		{"line_prefix_matches", `{{ s | regex_replace('(?m)^a', 'X') }}`, map[string]any{"s": "\na\nba\na"}, "\nX\nba\nX"},
		{"line_prefix_crlf", `{{ s | regex_replace('(?m)^a', 'X') }}`, map[string]any{"s": "a\r\na\r\n"}, "X\r\nX\r\n"},
		{"empty_pat_with_expand", `{{ 'ab' | regex_replace('', '$$') }}`, nil, "$a$b$"},
		{"findall_batch_seam_empty", `{{ s | regex_findall('a*') | length }}`, map[string]any{"s": strings.Repeat("b", 5000)}, "5001"},
		{"findall_batch_capture_opt", `{{ s | regex_findall('(a)(b)?') | length }}`, map[string]any{"s": strings.Repeat("a", 5000)}, "5000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBounded(t, tc.tpl, tc.ctx)
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("line_prefix_output_cap", func(t *testing.T) {
		s := strings.Repeat("a\n", 1024)
		repl := strings.Repeat("b", 32768)
		if _, err := renderBounded(t, `{{ s | regex_replace('(?m)^a', r) | length }}`, map[string]any{"s": s, "r": repl}); err == nil {
			t.Fatal("expected line-prefix regex_replace output cap error")
		}
	})

	t.Run("findall_non_literal_batch_cap", func(t *testing.T) {
		s := strings.Repeat("a", maxSeqElems+1)
		for _, pat := range []string{`[ab]`, `([ab])`} {
			tpl := `{{ s | regex_findall('` + pat + `') | length }}`
			if _, err := renderBounded(t, tpl, map[string]any{"s": s}); err == nil {
				t.Fatalf("expected regex_findall(%q) > maxSeqElems to fail", pat)
			}
		}
	})
}

func TestScanRegexBatchesMultiBatch(t *testing.T) {
	// 5000 matches spans >1 batch (batchSize=4096) for both findall and replace.
	src := strings.Repeat("a1 ", 5000)

	gotFindall, err := renderBounded(t, `{{ s | regex_findall('a(\d)') | length }}`, map[string]any{"s": src})
	if err != nil {
		t.Fatalf("regex_findall multi-batch: %v", err)
	}
	if gotFindall != "5000" {
		t.Fatalf("regex_findall multi-batch len = %q, want 5000", gotFindall)
	}

	gotReplace, err := renderBounded(t, `{{ s | regex_replace('a(\d)', 'b$1') }}`, map[string]any{"s": src})
	if err != nil {
		t.Fatalf("regex_replace multi-batch: %v", err)
	}
	wantReplace := strings.Repeat("b1 ", 5000)
	if gotReplace != wantReplace {
		t.Fatalf("regex_replace multi-batch len=%d, want %d", len(gotReplace), len(wantReplace))
	}
}

func TestRegexReplaceDuplicateNamedCaptureGroups(t *testing.T) {
	cases := []struct {
		name string
		tpl  string
		want string
	}{
		{
			name: "second_alternation_matches",
			tpl:  `{{ '123' | regex_replace('(?P<x>[a-z]+)|(?P<x>\\d+)', '${x}') }}`,
			want: "123",
		},
		{
			name: "first_alternation_matches",
			tpl:  `{{ 'abc' | regex_replace('(?P<x>[a-z]+)|(?P<x>\\d+)', '$x') }}`,
			want: "abc",
		},
		{
			name: "mixed_alternations_across_multiple_matches",
			tpl:  `{{ 'abc-123' | regex_replace('(?P<x>[a-z]+)|(?P<x>\\d+)', '[$x]') }}`,
			want: "[abc]-[123]",
		},
		{
			name: "multiple_participating_same_name_picks_first",
			tpl:  `{{ 'ab' | regex_replace('(?P<x>a)(?P<x>b)', '${x}') }}`,
			want: "a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBounded(t, tc.tpl, nil)
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRegexFastPathStdlibParity(t *testing.T) {
	patterns := []string{
		`.*`, `.+`, `(?s).*`, `(?s).+`, `(.*)`, `(.+)`, `((?s).*)`, `((?s).+)`,
		`^.*`, `\A.*`, `^(?s).*`, `\A(?s).*`, `^.+`, `\A.+`, `(?P<x>.*)`,
		`.*?`, `.+?`, `(?U).*`, `(.)*`,
		`[ab]`, `([ab])`, `\d`, `\w`, `\s`, `[^a]`, `.`, `(.)`, `(?s).`, `((?s).)`,
		`(?i)a`, `(?i)s`, `\b\w`, `\b(\w)`, `\b\w+`, `\B\w`, `\Ba`, `(?m)^[a-z]`,
		`(?m)^\n`, `(?m)^\s+`, `^a`, `\Aa`, "\ufffd", "(\ufffd)", `\b.`, `\B.`,
	}
	inputs := []string{
		"",
		"a",
		"abc",
		"\n",
		"\n\n",
		"a\n",
		"\na",
		"a\nb",
		"a\n\nb",
		"abc\n\n",
		"\n\na\nb\n",
		"bar",
		"foo bar_123",
		"éa aé",
		"a\xffb",
		"a\xffb\n\xff",
		"sS\u017f",
	}
	repls := []string{
		"X",
		"",
		"[$0]",
		"[$0:$1:$2:$$:${x}]",
	}

	// Each variant is its own subtest: a Fatalf for one pattern/input/repl
	// combination no longer aborts the rest of the matrix, and the name
	// pinpoints the failing variant. All filter calls go through
	// renderBounded so a stalled scanner fails in 30s instead of hanging
	// the suite; pat/repl travel as ctx values, so the template itself is
	// a fixed string with no injection escaping to worry about.
	for pi, pat := range patterns {
		re := regexp.MustCompile(pat)
		for ii, in := range inputs {
			for ri, repl := range repls {
				t.Run(fmt.Sprintf("pat%02d/in%02d/repl%d", pi, ii, ri), func(t *testing.T) {
					var want string
					if strings.ContainsRune(repl, '$') {
						want = re.ReplaceAllString(in, repl)
					} else {
						want = re.ReplaceAllLiteralString(in, repl)
					}
					got, err := renderBounded(t, `{{ v | regex_replace(pat, repl) }}`,
						map[string]any{"v": in, "pat": pat, "repl": repl})
					if err != nil {
						t.Fatalf("regex_replace(%q, %q, %q) err: %v", in, pat, repl, err)
					}
					if got != want {
						t.Errorf("regex_replace(%q, %q, %q) = %q, want %q", in, pat, repl, got, want)
					}
				})
			}

			// findall parity: one subtest per (pattern, input). The oracle
			// only covers 0- and 1-subexp patterns; the rendered join encodes
			// the exact match list and length, and the separator bytes appear
			// in no fixture.
			t.Run(fmt.Sprintf("findall/pat%02d/in%02d", pi, ii), func(t *testing.T) {
				const sep = "\x00\x01"
				got, err := renderBounded(t, `{{ v | regex_findall(pat) | join(sep) }}`,
					map[string]any{"v": in, "pat": pat, "sep": sep})
				if err != nil {
					t.Fatalf("regex_findall(%q, %q) err: %v", in, pat, err)
				}
				var want []string
				if re.NumSubexp() == 0 {
					want = re.FindAllString(in, -1)
				} else if re.NumSubexp() == 1 {
					for _, m := range re.FindAllStringSubmatch(in, -1) {
						want = append(want, m[1])
					}
				}
				if wantStr := strings.Join(want, sep); got != wantStr {
					t.Errorf("regex_findall(%q, %q) = %q, want %q", in, pat, got, wantStr)
				}
			})
		}
	}
}

func TestReplaceLiteralExactFullMatchAndSameLiteral(t *testing.T) {
	for _, tc := range []struct {
		in, pat, repl, want string
	}{
		{"aaaa", "a", "b", "bbbb"},
		{"aaaa", "a", "a", "aaaa"},
		{"abab", "ab", "xyz", "xyzxyz"},
		{"ababa", "a", "c", "cbcbc"},
	} {
		t.Run(fmt.Sprintf("%s/%s/%s", tc.in, tc.pat, tc.repl), func(t *testing.T) {
			got, err := renderBounded(t, `{{ v | regex_replace(pat, repl) }}`,
				map[string]any{"v": tc.in, "pat": tc.pat, "repl": tc.repl})
			if err != nil {
				t.Fatalf("%v err: %v", tc, err)
			}
			if got != tc.want {
				t.Errorf("%v = %q, want %q", tc, got, tc.want)
			}
		})
	}
}

// TestRegexReplaceExpandPlanNoMatchSkipsAllocation proves the expand plan is
// compiled lazily: a huge $-reference replacement for a pattern that never
// matches must not materialize any parts.
func TestRegexReplaceExpandPlanNoMatchSkipsAllocation(t *testing.T) {
	repl := strings.Repeat("$0", 20000)
	const in = "abc"
	entry, err := cachedRegexpEntry(`zzz`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// Warm the regex cache/classifications so the measured call is pure
	// replacement work.
	if got, err := regexReplaceBounded(entry, in, repl); err != nil || got != in {
		t.Fatalf("warm-up = %q, %v; want input unchanged", got, err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := regexReplaceBounded(entry, in, repl)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != in {
		t.Fatalf("got len=%d, want input unchanged", len(got))
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta >= 1<<20 {
		t.Fatalf("no-match replacement allocated %d bytes; expand plan was materialized", delta)
	}
}

// TestRegexReplaceExpandPlanTooLargeFallsBack covers the plan-too-big path:
// compilation bails out and each match streams the template instead.
func TestRegexReplaceExpandPlanTooLargeFallsBack(t *testing.T) {
	const pat = `b`
	repl := strings.Repeat("$0", 20000)
	const in = "abc"
	entry, err := cachedRegexpEntry(pat)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got, err := regexReplaceBounded(entry, in, repl)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := regexp.MustCompile(pat).ReplaceAllString(in, repl)
	if got != want {
		t.Fatalf("got len=%d, want len=%d", len(got), len(want))
	}
}

// TestRegexReplaceExpandPlanDollarPairs checks the builder-backed literal run:
// 20000 `$$` pairs become one literal part of 20000 dollars.
func TestRegexReplaceExpandPlanDollarPairs(t *testing.T) {
	const pat = `b`
	repl := strings.Repeat("$$", 20000)
	const in = "abc"
	entry, err := cachedRegexpEntry(pat)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got, err := regexReplaceBounded(entry, in, repl)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := regexp.MustCompile(pat).ReplaceAllString(in, repl)
	if got != want {
		t.Fatalf("got len=%d, want len=%d", len(got), len(want))
	}
	if len(got) < 20000 {
		t.Fatalf("dollar-pair literal run truncated: len=%d", len(got))
	}
}

func TestRegexReplaceFallbackNamedGroupSubexpNamesHoisted(t *testing.T) {
	const pat = `(?P<a>\d+)?(?P<b>\d+)?(?P<c>\d+)?(?P<d>\d+)?(?P<e>\d+)?(?P<x>[a-z]+)`
	repl := strings.Repeat("${x}", 5000) // > expandPlanMaxParts, forces expandStringBounded fallback
	in := strings.Repeat("abc 123 ", 20)

	entry, err := cachedRegexpEntry(pat)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	want := regexp.MustCompile(pat).ReplaceAllString(in, repl)

	got, err := regexReplaceBounded(entry, in, repl)
	if err != nil {
		t.Fatalf("regexReplaceBounded err: %v", err)
	}
	if got != want {
		t.Fatalf("output mismatch: len=%d want=%d", len(got), len(want))
	}

	// Verify expandStringBounded allocates SubexpNames at most once per call
	// rather than once per ${x} reference in repl.
	src := "abc"
	match := entry.re.FindStringSubmatchIndex(src)
	var b strings.Builder
	b.Grow(len(repl))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = expandStringBounded(entry.re, &b, repl, src, match)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("expandStringBounded err: %v", err)
	}
	if b.String() != strings.Repeat("abc", 5000) {
		t.Fatalf("expandStringBounded len=%d, want %d", b.Len(), 3*5000)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta >= 4096 {
		t.Fatalf("expandStringBounded allocated %d bytes across 5000 named refs; expected < 4096", delta)
	}
}

func TestRuneClassMatchNonASCIIAtAllASCIIWidth(t *testing.T) {
	entry, err := cachedRegexpEntry(`\w+`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if !entry.runeSpec.active || !entry.runeSpec.allASCII {
		t.Fatalf("expected active allASCII runeSpec for \\w+, got %+v", entry.runeSpec)
	}

	cases := []struct {
		name  string
		input string
		wantW int
	}{
		{"two_byte_utf8", "éa", 2},
		{"three_byte_utf8", "中a", 3},
		{"four_byte_utf8", "🚀a", 4},
		{"invalid_utf8", "\xffa", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, ok := entry.runeSpec.matchNonASCIIAt(tc.input, 0)
			if ok || w != tc.wantW {
				t.Fatalf("matchNonASCIIAt(%q, 0) = (%d, %v), want (%d, false)", tc.input, w, ok, tc.wantW)
			}
		})
	}

	re := regexp.MustCompile(`\b\w+`)
	in := "aéb中c🚀d\xffe"
	got, err := renderBounded(t, `{{ v | regex_findall('\\b\\w+') | join(',') }}`, map[string]any{"v": in})
	if err != nil {
		t.Fatalf("regex_findall err: %v", err)
	}
	want := strings.Join(re.FindAllString(in, -1), ",")
	if got != want {
		t.Fatalf("regex_findall(\\b\\w+) = %q, want %q", got, want)
	}
}

func TestFilterRegexSearchFastPath(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		pat       string
		wantStr   string
		wantList  []string
		wantUndef bool
	}{
		{name: "no_subexp_match", input: "node-42-ok", pat: `node-\d+`, wantStr: "node-42"},
		{name: "no_subexp_empty_match", input: "bbb", pat: `a*`, wantStr: ""},
		{name: "no_subexp_empty_input_anchor", input: "", pat: `^$`, wantStr: ""},
		{name: "no_subexp_miss", input: "node-42", pat: `missing`, wantUndef: true},
		{name: "one_subexp_match", input: "node-42", pat: `node-(\d+)`, wantList: []string{"42"}},
		{name: "two_subexp_match", input: "a1b2", pat: `([a-z])(\d)`, wantList: []string{"a", "1"}},
		{name: "subexp_miss", input: "node-xx", pat: `node-(\d+)`, wantUndef: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := filterRegexSearch(tc.input, []any{tc.pat})
			if err != nil {
				t.Fatalf("filterRegexSearch err: %v", err)
			}
			if tc.wantUndef {
				if _, ok := got.(Undefined); !ok {
					t.Fatalf("got %T(%v), want Undefined", got, got)
				}
				return
			}
			if tc.wantList != nil {
				lst, ok := got.(*List)
				if !ok || len(lst.V) != len(tc.wantList) {
					t.Fatalf("got %#v, want list %v", got, tc.wantList)
				}
				for i, w := range tc.wantList {
					if lst.V[i] != w {
						t.Fatalf("list[%d] = %v, want %q", i, lst.V[i], w)
					}
				}
				return
			}
			s, ok := got.(string)
			if !ok || s != tc.wantStr {
				t.Fatalf("got %#v, want string %q", got, tc.wantStr)
			}
		})
	}
}
