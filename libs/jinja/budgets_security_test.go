// budgets_security_test.go — DoS/memory/step/depth/element safety budgets across walkers, parsers, loops, and filters.
package jinja

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shared step budget must stop an exponentially BRANCHING
// structure: stringify degrades to "[...]", the deepEq answers
// false, and the error-capable walkers (json/plain) error the
// filter instead of exploding to ~2^d node visits.
func TestWalkStepBudgetBranchingCycle(t *testing.T) {
	l := branchingCycle()

	// stringify: terminates with the elision marker.
	out, err := renderBounded(t, "{{ l }}", map[string]any{"l": l})
	if err != nil {
		t.Fatalf("stringify branching cycle: %v", err)
	}
	if !strings.Contains(out, "[...]") {
		t.Fatalf("stringify branching cycle = %q — want [...] elision", out)
	}

	// deepEq: two DISTINCT branching cycles compare false under the
	// budget (identical pointers short-circuit, so use a second one).
	m := branchingCycle()
	out, err = renderBounded(t, "{{ l == m }}", map[string]any{"l": l, "m": m})
	if err != nil {
		t.Fatalf("deepEq branching cycles: %v", err)
	}
	if out != "False" {
		t.Fatalf("branching cycle == = %q want False", out)
	}

	// to_json / to_yaml: the walkers CAN error — a runaway
	// structure must error the render, not silently truncate.
	for _, tpl := range []string{"{{ l | to_json }}", "{{ l | to_yaml }}"} {
		if _, err := renderBounded(t, tpl, map[string]any{"l": l}); err == nil {
			t.Fatalf("render %q succeeded — want step-budget error", tpl)
		} else if !strings.Contains(err.Error(), "steps") {
			t.Fatalf("render %q err = %v — want step-budget message", tpl, err)
		}
	}
	// Direct walker calls error the same way.
	if _, err := toJSON(l); err == nil {
		t.Fatal("toJSON(branching cycle) succeeded — want error")
	}
	if _, err := toYAMLNode(l); err == nil {
		t.Fatal("toYAMLNode(branching cycle) succeeded — want error")
	}
}

// Billion laughs: alias re-expansion multiplies node visits per
// level WITHOUT adding depth, so only the total step counter stops
// it — the decode must error, quickly.
func TestDecodeYAMLBillionLaughsStepBail(t *testing.T) {
	var b strings.Builder
	b.WriteString("a: &a [x, x, x, x, x, x, x, x, x]\n")
	levels := "abcdefgh"
	for i := 1; i < len(levels); i++ {
		prev, cur := string(levels[i-1]), string(levels[i])
		var refs []string
		for range 9 {
			refs = append(refs, "*"+prev)
		}
		b.WriteString(cur + ": &" + cur + " [" + strings.Join(refs, ", ") + "]\n")
	}
	var refs []string
	for range 9 {
		refs = append(refs, "*h")
	}
	b.WriteString("i: [" + strings.Join(refs, ", ") + "]\n")

	type res struct {
		v   any
		err error
	}
	done := make(chan res, 1)
	go func() {
		v, err := DecodeYAML([]byte(b.String()))
		done <- res{v, err}
	}()
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("billion-laughs yaml decoded — want step-budget error")
		}
		if !strings.Contains(r.err.Error(), "steps") {
			t.Fatalf("billion-laughs err = %v — want step-budget message", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("billion-laughs decode did not terminate within 10s")
	}

	// A modest alias document still decodes — the budget only
	// catches runaway expansion.
	v, err := DecodeYAML([]byte("def: &d\n  a: 1\nuse: *d\n"))
	if err != nil {
		t.Fatalf("plain alias decode: %v", err)
	}
	if _, ok := v.(*OMap); !ok {
		t.Fatalf("plain alias decode = %T want *OMap", v)
	}
}

// M1-F8: DoS / CPU / RAM caps across flatten, regex_escape, b64encode,
// b64decode, split, regex_findall, regex_replace, parseExpr, and parseTemplate.
func TestWave2CapsAndBounds(t *testing.T) {
	t.Run("flatten_empty_dag_steps", func(t *testing.T) {
		l := &List{}
		for range 30 {
			l = &List{V: []any{l, l}}
		}
		_, err := renderBounded(t, `{{ l | flatten }}`, map[string]any{"l": l})
		if err == nil || !strings.Contains(err.Error(), "steps") {
			t.Fatalf("expected step-budget error for flatten DAG, got %v", err)
		}
	})

	t.Run("flatten_depth_tail_over_max_out", func(t *testing.T) {
		big := make([]any, flattenMaxOut+1)
		cur := any(&List{V: big})
		for range flattenMaxDepth {
			cur = &List{V: []any{cur}}
		}
		_, err := renderBounded(t, `{{ l | flatten }}`, map[string]any{"l": cur})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected flatten output cap error at depth tail, got %v", err)
		}
	})

	t.Run("regex_escape_caps", func(t *testing.T) {
		tooManyDots := strings.Repeat(".", maxStringBytes/2+1)
		if _, err := renderBounded(t, `{{ s | regex_escape | length }}`, map[string]any{"s": tooManyDots}); err == nil {
			t.Fatal("expected regex_escape metachar expansion > maxStringBytes to fail")
		}
		exactPlain := strings.Repeat("a", maxStringBytes)
		got, err := renderBounded(t, `{{ s | regex_escape | length }}`, map[string]any{"s": exactPlain})
		if err != nil {
			t.Fatalf("plain maxStringBytes regex_escape failed: %v", err)
		}
		if got != fmt.Sprintf("%d", maxStringBytes) {
			t.Fatalf("got %q, want %d", got, maxStringBytes)
		}
	})

	t.Run("b64encode_caps", func(t *testing.T) {
		maxIn := (maxStringBytes / 4) * 3
		overIn := strings.Repeat("a", maxIn+1)
		if _, err := renderBounded(t, `{{ s | b64encode | length }}`, map[string]any{"s": overIn}); err == nil {
			t.Fatal("expected b64encode > maxStringBytes output to fail")
		}
		exactIn := strings.Repeat("a", maxIn)
		got, err := renderBounded(t, `{{ s | b64encode | length }}`, map[string]any{"s": exactIn})
		if err != nil {
			t.Fatalf("exact b64encode failed: %v", err)
		}
		if got != fmt.Sprintf("%d", base64.StdEncoding.EncodedLen(maxIn)) {
			t.Fatalf("b64encode len = %q", got)
		}
	})

	t.Run("b64decode_cap", func(t *testing.T) {
		overB64 := strings.Repeat("AAAA", maxStringBytes/3+4)
		if _, err := renderBounded(t, `{{ s | b64decode | length }}`, map[string]any{"s": overB64}); err == nil {
			t.Fatal("expected oversized b64decode to fail")
		}
		// Newline-bearing input above maxEnc must also be rejected cleanly via streaming limit.
		overB64NL := "AAAA\n" + strings.Repeat("AAAA", maxStringBytes/3+4)
		if _, err := renderBounded(t, `{{ s | b64decode | length }}`, map[string]any{"s": overB64NL}); err == nil {
			t.Fatal("expected oversized newline-bearing b64decode to fail")
		}
	})

	t.Run("split_caps", func(t *testing.T) {
		manyCommas := strings.Repeat("a,", maxSeqElems)
		if _, err := renderBounded(t, `{{ s | split(',') | length }}`, map[string]any{"s": manyCommas}); err == nil {
			t.Fatal("expected split(',') > maxSeqElems to fail")
		}
		manyChars := strings.Repeat("a", maxSeqElems+1)
		if _, err := renderBounded(t, `{{ s | split('') | length }}`, map[string]any{"s": manyChars}); err == nil {
			t.Fatal("expected split('') > maxSeqElems to fail")
		}
		manyFields := strings.Repeat("a ", maxSeqElems+1)
		if _, err := renderBounded(t, `{{ s.split() | length }}`, map[string]any{"s": manyFields}); err == nil {
			t.Fatal("expected method s.split() > maxSeqElems to fail")
		}
	})

	t.Run("regex_findall_cap", func(t *testing.T) {
		manyMatches := strings.Repeat("a", maxSeqElems+1)
		if _, err := renderBounded(t, `{{ s | regex_findall('a') | length }}`, map[string]any{"s": manyMatches}); err == nil {
			t.Fatal("expected regex_findall > maxSeqElems to fail")
		}
	})

	t.Run("regex_replace_semantics_and_caps", func(t *testing.T) {
		bigA := strings.Repeat("a", maxStringBytes)
		if _, err := renderBounded(t, `{{ s | regex_replace('a', 'bb') | length }}`, map[string]any{"s": bigA}); err == nil {
			t.Fatal("expected regex_replace expansion > maxStringBytes to fail")
		}
		// Non-literal regex mid-stream output cap (must error without full match slice alloc).
		if _, err := renderBounded(t, `{{ s | regex_replace('[a]', repl) | length }}`, map[string]any{
			"s":    strings.Repeat("a", 1024),
			"repl": strings.Repeat("b", 32768),
		}); err == nil || !strings.Contains(err.Error(), "output exceeds") {
			t.Fatalf("expected non-literal regex_replace output cap error, got %v", err)
		}
		if _, err := renderBounded(t, `{{ s | regex_replace('', 'x') | length }}`, map[string]any{"s": bigA}); err == nil {
			t.Fatal("expected regex_replace empty-pattern expansion > maxStringBytes to fail")
		}
		// Large input + large repl with NO match should succeed cleanly.
		bigRepl := strings.Repeat("r", maxStringBytes)
		got, err := renderBounded(t, `{{ s | regex_replace('zzz', repl) | length }}`, map[string]any{"s": bigA, "repl": bigRepl})
		if err != nil {
			t.Fatalf("no-match regex_replace failed: %v", err)
		}
		if got != fmt.Sprintf("%d", maxStringBytes) {
			t.Fatalf("no-match regex_replace len = %q", got)
		}

		cases := []struct {
			tpl  string
			want string
		}{
			{`{{ 'aba' | regex_replace('a*', 'X') }}`, "XbX"},
			{`{{ 'b' | regex_replace('a*', 'X') }}`, "XbX"},
			{`{{ 'aéb' | regex_replace('', 'X') }}`, "XaXéXbX"},
			{`{{ 'aa' | regex_replace('^a', 'X') }}`, "Xa"},
			{`{{ 'aa' | regex_replace('\Aa', 'X') }}`, "Xa"},
			{`{{ 'foo' | regex_replace('\b\w', 'X') }}`, "Xoo"},
			{`{{ s | regex_replace('(?m)^[a-z]', 'X') }}`, "Xb\nXd"},
			{`{{ 'a1' | regex_replace('([a-z])(\d)', '$2-$1') }}`, "1-a"},
		}
		for _, tc := range cases {
			out, err := renderBounded(t, tc.tpl, map[string]any{"s": "ab\ncd"})
			if err != nil {
				t.Fatalf("%s failed: %v", tc.tpl, err)
			}
			if out != tc.want {
				t.Fatalf("%s = %q, want %q", tc.tpl, out, tc.want)
			}
		}

		// Path C match cap (> maxSeqElems matches with \b).
		manyWords := strings.Repeat("a ", maxSeqElems+1)
		if _, err := renderBounded(t, `{{ s | regex_replace('\b\w', 'X') | length }}`, map[string]any{"s": manyWords}); err == nil {
			t.Fatal("expected Path C regex_replace > maxSeqElems matches to fail")
		}
	})

	t.Run("expr_depth_cap", func(t *testing.T) {
		over := exprMaxDepth + 1
		overExprs := []string{
			"{{ " + strings.Repeat("(", over) + "1" + strings.Repeat(")", over) + " }}",
			"{{ " + strings.Repeat("[", over) + "1" + strings.Repeat("]", over) + " }}",
			"{{ " + strings.Repeat("{'a':", over) + "1" + strings.Repeat("}", over) + " }}",
			"{{ " + strings.Repeat("not ", over) + "true }}",
			"{{ " + strings.Repeat("-", over) + "1 }}",
			"{{ " + strings.Repeat("+-", over/2+1) + "1 }}",
			"{{ " + strings.Repeat("1 if true else ", over) + "2 }}",
			"{{ " + strings.Repeat("f(", over) + "1" + strings.Repeat(")", over) + " }}",
			"{{ a" + strings.Repeat("[b", over) + strings.Repeat("]", over) + " }}",
			"{{ " + strings.Repeat("1 | default(", over) + "2" + strings.Repeat(")", over) + " }}",
		}
		for _, tpl := range overExprs {
			if _, err := renderBounded(t, tpl, nil); err == nil {
				t.Fatalf("expected depth error for %q", tpl[:min(len(tpl), 40)])
			}
		}

		// Right at cap passes (exprMaxDepth - 1 parens => depth == exprMaxDepth).
		atCap := "{{ " + strings.Repeat("(", exprMaxDepth-1) + "1" + strings.Repeat(")", exprMaxDepth-1) + " }}"
		if out, err := renderBounded(t, atCap, nil); err != nil || out != "1" {
			t.Fatalf("at-cap parens got (%q, %v), want (\"1\", nil)", out, err)
		}

		// Wide flat chains stay unbounded in length.
		flatAdd := "{{ " + strings.Repeat("1 + ", 500) + "1 }}"
		if out, err := renderBounded(t, flatAdd, nil); err != nil || out != "501" {
			t.Fatalf("flat add got (%q, %v), want (\"501\", nil)", out, err)
		}
		flatFilter := "{{ ' x '" + strings.Repeat(" | trim", 500) + " }}"
		if out, err := renderBounded(t, flatFilter, nil); err != nil || out != "x" {
			t.Fatalf("flat filter got (%q, %v), want (\"x\", nil)", out, err)
		}
	})

	t.Run("template_depth_cap", func(t *testing.T) {
		atCap := strings.Repeat("{% if true %}", templateMaxDepth) + "ok" + strings.Repeat("{% endif %}", templateMaxDepth)
		if out, err := renderBounded(t, atCap, nil); err != nil || out != "ok" {
			t.Fatalf("at templateMaxDepth got (%q, %v), want (\"ok\", nil)", out, err)
		}
		withElif := strings.Repeat("{% if false %}x{% elif true %}", templateMaxDepth) + "ok" + strings.Repeat("{% endif %}", templateMaxDepth)
		if out, err := renderBounded(t, withElif, nil); err != nil || out != "ok" {
			t.Fatalf("at templateMaxDepth with elif got (%q, %v), want (\"ok\", nil)", out, err)
		}
		overIf := strings.Repeat("{% if true %}", templateMaxDepth+1) + "ok" + strings.Repeat("{% endif %}", templateMaxDepth+1)
		if _, err := renderBounded(t, overIf, nil); err == nil {
			t.Fatal("expected templateMaxDepth+1 if blocks to fail")
		}
		overFor := strings.Repeat("{% for x in [1] %}", templateMaxDepth+1) + "ok" + strings.Repeat("{% endfor %}", templateMaxDepth+1)
		if _, err := renderBounded(t, overFor, nil); err == nil {
			t.Fatal("expected templateMaxDepth+1 for blocks to fail")
		}
	})
}

func TestLoopStepBudget(t *testing.T) {
	t.Run("nested_and_sequential_limits", func(t *testing.T) {
		cases := []struct {
			name    string
			tpl     string
			want    string
			wantErr bool
		}{
			{
				name:    "nested_empty_loops",
				tpl:     `{% for a in range(2000) %}{% for b in range(2000) %}{% endfor %}{% endfor %}`,
				wantErr: true,
			},
			{
				name:    "nested_filtered_out_loops",
				tpl:     `{% for a in range(2000) %}{% for b in range(2000) if false %}{% endfor %}{% endfor %}`,
				wantErr: true,
			},
			{
				name:    "sequential_loops_exceed_cumulative",
				tpl:     `{% for a in range(600000) %}{% endfor %}{% for b in range(600000) %}{% endfor %}`,
				wantErr: true,
			},
			{
				name:    "filtered_large_loop_exceeds",
				tpl:     `{% for a in range(600000) if a >= 0 %}{% endfor %}`,
				wantErr: true,
			},
			{
				name: "within_budget_ok",
				tpl:  `{% for a in range(1000) %}{% if a == 999 %}ok{% endif %}{% endfor %}`,
				want: "ok",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := renderBounded(t, tc.tpl, nil)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("expected loop budget error, got output %q", got)
					}
					if !strings.Contains(err.Error(), "exceed") {
						t.Fatalf("unexpected error: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("render_scoped_enforces_budget", func(t *testing.T) {
		_, err := RenderScoped(
			`{% for a in range(2000) %}{% for b in range(2000) %}{% endfor %}{% endfor %}`,
			nil,
			func(string) any { return Undefined{} },
		)
		if err == nil || !strings.Contains(err.Error(), "exceed") {
			t.Fatalf("RenderScoped err = %v, want loop budget error", err)
		}
	})

	t.Run("concurrent_shared_ast_race_free", func(t *testing.T) {
		tpl := `{% for a in xs %}{% for b in ys %}{{ a }}-{{ b }};{% endfor %}{% endfor %}`
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for range 20 {
					ctx := map[string]any{
						"xs": []any{int64(id), int64(id + 1)},
						"ys": []any{"x", "y"},
					}
					out, err := Render(tpl, ctx, nil)
					if err != nil {
						errs <- err
						return
					}
					want := fmt.Sprintf("%d-x;%d-y;%d-x;%d-y;", id, id, id+1, id+1)
					if out != want {
						errs <- fmt.Errorf("got %q, want %q", out, want)
						return
					}
				}
			}(g)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	})
}

func TestFilterUnionMaxSeqElems(t *testing.T) {
	t.Run("all_ints_exceeds", func(t *testing.T) {
		a := make([]any, 500_001)
		for i := range a {
			a[i] = int64(i)
		}
		b := make([]any, 500_000)
		for i := range b {
			b[i] = int64(500_001 + i)
		}
		_, err := filterUnion(&List{a}, []any{&List{b}})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("allInts union err = %v, want exceeds error", err)
		}
	})

	t.Run("all_strings_exceeds", func(t *testing.T) {
		a := make([]any, 500_001)
		for i := range a {
			a[i] = "a-" + strconv.Itoa(i)
		}
		b := make([]any, 500_000)
		for i := range b {
			b[i] = "b-" + strconv.Itoa(i)
		}
		_, err := filterUnion(&List{a}, []any{&List{b}})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("allStrings union err = %v, want exceeds error", err)
		}
	})

	t.Run("append_unique_cap_boundary", func(t *testing.T) {
		items := []any{int64(1), "a", "b", 2.5, &List{}, nil}
		out, err := appendUnique(nil, items[:5], 5, "union")
		if err != nil || len(out) != 5 {
			t.Fatalf("at limit: out=%d err=%v, want len=5 nil", len(out), err)
		}
		if _, err := appendUnique(nil, items, 5, "union"); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("over limit: err=%v, want exceeds error", err)
		}
	})

	t.Run("duplicates_collapse_within_cap", func(t *testing.T) {
		out, err := renderBounded(t, `{{ range(600000) | union(range(600000)) | length }}`, nil)
		if err != nil {
			t.Fatalf("duplicate-heavy union err: %v", err)
		}
		if out != "600000" {
			t.Fatalf("got %q, want 600000", out)
		}
	})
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

func TestFirstLastBoundedByMaxSeqElems(t *testing.T) {
	oversize := make([]any, maxSeqElems+1)
	oversize[0] = "head"
	oversize[len(oversize)-1] = "tail"
	ctx := map[string]any{"xs": oversize}
	for _, tpl := range []string{`{{ xs | first }}`, `{{ xs | last }}`} {
		if _, err := renderBounded(t, tpl, ctx); err == nil {
			t.Fatalf("render %q on len=%d succeeded — want maxSeqElems error", tpl, len(oversize))
		}
	}
}

func TestStringifyRespectsMaxStringBytesOnMapKeys(t *testing.T) {
	hugeKey := strings.Repeat("k", maxStringBytes)
	om := NewOMap()
	om.Set(hugeKey, "v")
	if got := Stringify(om); got != "{[...]}" {
		t.Fatalf("OMap huge key len=%d, got=%q want {[...]}", len(got), got)
	}

	plain := map[string]any{hugeKey: "v"}
	if got := Stringify(plain); got != "{[...]}" {
		t.Fatalf("map[string]any huge key len=%d, got=%q want {[...]}", len(got), got)
	}

	smap := map[string]string{hugeKey: "v"}
	if got := Stringify(smap); got != "{[...]}" {
		t.Fatalf("map[string]string huge key len=%d, got=%q want {[...]}", len(got), got)
	}
}

// Exponential string growth: each ~ doubles the payload. The
// maxStringBytes/maxSeqElems caps must cut the loop long before the
// result approaches memory exhaustion — the render errors instead
// of hanging or producing an unbounded string. renderBounded turns
// a hang regression into a deadline failure.
func TestConcatDoublingBounded(t *testing.T) {
	// Both templates must hit a hard budget (maxStringBytes /
	// maxSeqElems) and return an error — a silent truncation or a
	// short-but-valid render would mean the cap is not wired.
	for _, tpl := range []string{
		`{% set s = 'x' %}{% for i in range(64) %}{% set s = s ~ s %}{% endfor %}{{ s | length }}`,
		`{% set l = [1] %}{% for i in range(24) %}{% set l = l + l %}{% endfor %}{{ l | length }}`,
	} {
		if _, err := renderBounded(t, tpl, nil); err == nil {
			t.Fatalf("concat doubling completed without budget error\ntpl: %s", tpl)
		}
	}
}

// A huge join separator is one giant string allocation — capped by
// maxStringBytes, so the render errors instead of allocating
// unboundedly.
func TestJoinHugeSeparatorBounded(t *testing.T) {
	sep := strings.Repeat("s", maxStringBytes+1)
	_, err := renderBounded(t,
		`{{ ['a','b','c'] | join(sep) }}`,
		map[string]any{"sep": sep})
	if err == nil {
		t.Fatal("join with >maxStringBytes separator succeeded — cap missing")
	}
}

// range(200000) | unique exercises the all-ints fast path at scale:
// the dedup must stay O(N) and the render must finish quickly even
// though the naive quadratic path would take minutes.
func TestRangeUniqueLargeBounded(t *testing.T) {
	start := time.Now()
	out, err := renderBounded(t,
		`{{ range(200000) | unique | length }}`, nil)
	if err != nil {
		t.Fatalf("range|unique errored: %v", err)
	}
	if out != "200000" {
		t.Fatalf("range(200000)|unique|length = %q, want 200000", out)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("range|unique took %v — quadratic dedup regression?", elapsed)
	}
}

func TestIndentNewlineFloodBounded(t *testing.T) {
	// 16 MiB of '\n' with blank=true or blank=false must fail the output cap
	// without allocating a ~268 MiB []string slice from strings.Split.
	s := strings.Repeat("\n", maxStringBytes)
	for _, tpl := range []string{
		`{{ s | indent(4) | length }}`,
		`{{ s | indent(4, blank=true) | length }}`,
	} {
		if _, err := renderBounded(t, tpl, map[string]any{"s": s}); err == nil {
			t.Fatalf("expected indent cap error for %s", tpl)
		}
	}
	// Smaller newline-dense input that fits under maxStringBytes with blank=false
	// must still preserve blank-line skipping while failing when blank=true.
	dense := strings.Repeat("\n", maxStringBytes/2)
	got, err := renderBounded(t, `{{ s | indent(4) | length }}`, map[string]any{"s": dense})
	if err != nil {
		t.Fatalf("indent(4) blank=false failed: %v", err)
	}
	wantLen := strconv.Itoa(len(dense) + 4)
	if got != wantLen {
		t.Fatalf("indent(4) blank=false length = %q, want %s", got, wantLen)
	}
	if _, err := renderBounded(t, `{{ s | indent(4, blank=true) | length }}`, map[string]any{"s": dense}); err == nil {
		t.Fatal("expected indent(4, blank=true) on dense newlines to exceed maxStringBytes")
	}
}

func TestJoinSeparatorCapAndLargeCount(t *testing.T) {
	sep := strings.Repeat("s", maxStringBytes+1)
	if _, err := renderBounded(t, `{{ ['a','b'] | join(sep) }}`, map[string]any{"sep": sep}); err == nil {
		t.Fatal("expected join with >maxStringBytes separator to fail")
	}
	// Single-element join does not emit the separator.
	got, err := renderBounded(t, `{{ ['a'] | join(sep) }}`, map[string]any{"sep": sep})
	if err != nil {
		t.Fatalf("single-item join failed: %v", err)
	}
	if got != "a" {
		t.Fatalf("single-item join = %q, want %q", got, "a")
	}
	// Multiplication of (len(parts)-1)*len(sep) must fail cleanly without overflow.
	bigSep := strings.Repeat("x", 1024)
	if _, err := renderBounded(t, `{{ range(20000) | join(sep) | length }}`, map[string]any{"sep": bigSep}); err == nil {
		t.Fatal("expected join output > maxStringBytes to fail")
	}
}

// B18: equalto/eq/sameas inside select/reject/selectattr/rejectattr
// must charge deepEqAt walk steps against shared s.seqOps so
// adversarial cyclic inputs fail promptly instead of multiplying
// walkMaxSteps by len(items).
func TestSelectCyclicListChargesSeqOpsBudget(t *testing.T) {
	// Case 1: cyclic lists where each deepEqAt walks walkMaxDepth (200) -> 201 steps.
	// 5,500 items * 202 ops = 1,111,000 > maxSeqCompareOps (1,000,000).
	cyc1 := &List{}
	cyc1.V = []any{cyc1, cyc1}
	cyc2 := &List{}
	cyc2.V = []any{cyc2, cyc2}

	items := make([]any, 5500)
	maps := make([]any, 5500)
	for i := range items {
		items[i] = cyc1
		maps[i] = map[string]any{"k": cyc1}
	}
	ctx := map[string]any{
		"items": &List{items},
		"maps":  &List{maps},
		"cyc":   cyc2,
	}
	for _, tpl := range []string{
		`{{ items | select('equalto', cyc) | length }}`,
		`{{ items | reject('eq', cyc) | length }}`,
		`{{ maps | selectattr('k', 'equalto', cyc) | length }}`,
	} {
		_, err := renderBounded(t, tpl, ctx)
		if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
			t.Fatalf("render %q err = %v, want comparison budget exceeded (1000000 ops)", tpl, err)
		}
	}

	// Case 2: shallow branching DAGs (2^18 visits -> hits walkMaxSteps=100,000 per compare).
	// Just 12 items exceed maxSeqCompareOps (1,000,000).
	makeDiamond := func() *List {
		cur := &List{V: []any{int64(1), int64(1)}}
		for range 17 {
			cur = &List{V: []any{cur, cur}}
		}
		return cur
	}
	d1, d2 := makeDiamond(), makeDiamond()
	dItems := make([]any, 12)
	for i := range dItems {
		dItems[i] = d1
	}
	_, err := renderBounded(t, `{{ items | select('equalto', target) | length }}`, map[string]any{
		"items":  &List{dItems},
		"target": d2,
	})
	if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
		t.Fatalf("diamond select err = %v, want comparison budget exceeded (1000000 ops)", err)
	}
}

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

func TestStringifyAnySliceCap(t *testing.T) {
	chunk := strings.Repeat("x", 1024)
	n := maxStringBytes/1024 + 50
	s := make([]any, n)
	for i := range s {
		s[i] = chunk
	}
	got := Stringify(s)
	if !strings.Contains(got, "[...]") {
		t.Fatalf("expected truncated [...] marker in Stringify([]any), got len=%d", len(got))
	}
	if len(got) > maxStringBytes+2048 {
		t.Fatalf("Stringify([]any) exceeded cap significantly: got len=%d", len(got))
	}
}

func TestFlattenMaxOutExactBoundary(t *testing.T) {
	// At depth >= flattenMaxDepth, len(out)+len(items) == flattenMaxOut is allowed.
	exact := make([]any, flattenMaxOut)
	cur := any(&List{V: exact})
	for range flattenMaxDepth {
		cur = &List{V: []any{cur}}
	}
	res, err := applyFilter("flatten", cur, nil, nil, nil)
	if err != nil {
		t.Fatalf("expected exact flattenMaxOut (%d) to succeed, got %v", flattenMaxOut, err)
	}
	if l, ok := res.(*List); !ok || len(l.V) != flattenMaxOut {
		t.Fatalf("expected *List of len %d, got %T", flattenMaxOut, res)
	}

	// Adding 1 element before a depth-tail of flattenMaxOut makes total = flattenMaxOut + 1, which must fail.
	tail := any(&List{V: exact})
	for range flattenMaxDepth - 1 {
		tail = &List{V: []any{tail}}
	}
	over := &List{V: []any{1, tail}}
	if _, err := applyFilter("flatten", over, nil, nil, nil); err == nil {
		t.Fatal("expected flattenMaxOut+1 to fail")
	}
}

func TestWideFlatChainsEvalIteratively(t *testing.T) {
	// 10,000-term flat chains stay in O(1) Go stack space without crashing.
	wideAdd := "{{ 1" + strings.Repeat(" + 1", 10000) + " }}"
	out, err := Render(wideAdd, nil, nil)
	if err != nil || out != "10001" {
		t.Fatalf("wide flat add got (%q, %v), want (\"10001\", nil)", out, err)
	}
	wideFilter := "{{ ' x '" + strings.Repeat(" | trim", 10000) + " }}"
	out, err = Render(wideFilter, nil, nil)
	if err != nil || out != "x" {
		t.Fatalf("wide flat filter got (%q, %v), want (\"x\", nil)", out, err)
	}
	wideAttr := "{{ x" + strings.Repeat(".a", 10000) + " | default('none') }}"
	out, err = Render(wideAttr, map[string]any{"x": map[string]any{}}, nil)
	if err != nil || out != "none" {
		t.Fatalf("wide flat attr got (%q, %v), want (\"none\", nil)", out, err)
	}
	// Exceeding exprMaxChain fails cleanly at parse time.
	over := "{{ 1" + strings.Repeat(" + 1", exprMaxChain+1) + " }}"
	if _, err := Render(over, nil, nil); err == nil {
		t.Fatal("expected parse error for chain exceeding exprMaxChain")
	}
	for _, tc := range []struct {
		name string
		expr string
	}{
		{"is_test_args", "x is in(1" + strings.Repeat(", 1", exprMaxChain) + ")"},
		{"call_args", "f(1" + strings.Repeat(", 1", exprMaxChain) + ")"},
		{"list_literal", "[1" + strings.Repeat(", 1", exprMaxChain) + "]"},
		{"dict_literal", "{'a': 1" + strings.Repeat(", 'b': 1", exprMaxChain) + "}"},
	} {
		if _, err := parseExpr(tc.expr); err == nil {
			t.Fatalf("%s: expected parse error exceeding exprMaxChain", tc.name)
		}
	}
}

func TestFilterZipAndMapBudgets(t *testing.T) {
	big := make([]any, 50000)
	for i := range big {
		big[i] = "x"
	}
	args := make([]any, 24)
	for i := range args {
		args[i] = big
	}
	if _, err := filterZip(big, args); err == nil {
		t.Fatal("expected zip element-cap error, got nil")
	}

	chunk := strings.Repeat("a", 1<<20) // 1 MiB
	items := make([]any, 20)            // 20 MiB > 16 MiB maxStringBytes
	for i := range items {
		items[i] = chunk
	}
	if _, err := Render(`{{ items | map('upper') }}`, map[string]any{"items": items}, nil); err == nil {
		t.Fatal("expected map output-byte cap error, got nil")
	}
}

// The in-loop |format cap runs only AFTER a % conversion: an
// all-literal format writes every byte through the `continue` path
// and would otherwise return unbounded output. The final check at
// the end of pyFormat closes that gap.
func TestFormatLiteralOnlyOutputCap(t *testing.T) {
	if _, err := pyFormat(strings.Repeat("x", maxStringBytes+1), nil); err == nil {
		t.Fatal("all-literal format over cap succeeded — end-of-buffer check missing")
	}
}

// F1: regex_replace $0 backreference amplification must fail cleanly at
// maxStringBytes without allocating the unbounded expanded output first.
func TestRegexReplaceBackrefAmplification(t *testing.T) {
	s64k := strings.Repeat("a", 64<<10)
	// Exact boundary: 256 * 64 KiB == 16 MiB == maxStringBytes succeeds.
	exactRepl := strings.Repeat("$0", 256)
	out, err := renderBounded(t, `{{ s | regex_replace('.*', repl) | length }}`, map[string]any{
		"s":    s64k,
		"repl": exactRepl,
	})
	if err != nil || out != strconv.Itoa(maxStringBytes) {
		t.Fatalf("exact 16MiB backref expand = (%q, %v), want (%d, nil)", out, err, maxStringBytes)
	}

	// 4096 * 1 MiB == 4 GiB if expanded eagerly; must error cleanly with low allocation.
	s1M := strings.Repeat("a", 1<<20)
	ampRepl := strings.Repeat("$0", 4096)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = renderBounded(t, `{{ s | regex_replace('.*', repl) | length }}`, map[string]any{
		"s":    s1M,
		"repl": ampRepl,
	})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "output exceeds") {
		t.Fatalf("expected output exceeds error on $0 amplification, got %v", err)
	}
	allocMiB := float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
	if allocMiB > 128 {
		t.Fatalf("$0 amplification (4 GiB potential) allocated %.2f MiB, expected bounded < 128 MiB", allocMiB)
	}

	// Exact maxStringBytes input with "$0$0" must reject the second $0 before copying.
	sMax := strings.Repeat("a", maxStringBytes)
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = renderBounded(t, `{{ s | regex_replace('.*', '$0$0') | length }}`, map[string]any{"s": sMax})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "output exceeds") {
		t.Fatalf("expected output exceeds error on maxStringBytes $0$0, got %v", err)
	}
	allocMiB = float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
	if allocMiB > 64 {
		t.Fatalf("maxStringBytes $0$0 allocated %.2f MiB, expected bounded < 64 MiB", allocMiB)
	}

	// Parity check of expandStringBounded against regexp.ExpandString across edge cases.
	re := regexp.MustCompile(`(?P<word>[a-z]+)(\d+)?`)
	src := "abc12"
	match := re.FindStringSubmatchIndex(src)
	for _, tmpl := range []string{
		"$$", "$0", "$1", "$2", "$99", "${word}", "$word", "$01", "${1x}", "$", "${", "${}", "$(x)", "$1-$2-$$-${word}",
	} {
		want := string(re.ExpandString(nil, tmpl, src, match))
		var b strings.Builder
		if err := expandStringBounded(re, &b, tmpl, src, match); err != nil {
			t.Fatalf("expandStringBounded(%q) unexpected err: %v", tmpl, err)
		}
		if b.String() != want {
			t.Fatalf("expandStringBounded(%q) = %q, want %q", tmpl, b.String(), want)
		}
	}

	dupRe := regexp.MustCompile(`(?P<x>[a-z]+)|(?P<x>\d+)`)
	for _, s := range []string{"123", "abc"} {
		m := dupRe.FindStringSubmatchIndex(s)
		for _, tmpl := range []string{"${x}", "$x", "[$x]"} {
			want := string(dupRe.ExpandString(nil, tmpl, s, m))
			var b strings.Builder
			if err := expandStringBounded(dupRe, &b, tmpl, s, m); err != nil {
				t.Fatalf("expandStringBounded dup(%q, %q) unexpected err: %v", s, tmpl, err)
			}
			if b.String() != want {
				t.Fatalf("expandStringBounded dup(%q, %q) = %q, want %q", s, tmpl, b.String(), want)
			}
		}
	}
}

// F2: in, not in, ==, !=, and list.index() must enforce renderBudget.seqOps
// across O(N*M) scans and cyclic/diamond DAG comparisons.
func TestComparisonMembershipIndexSeqOpsBudget(t *testing.T) {
	cyc1 := &List{}
	cyc1.V = []any{cyc1, cyc1}
	cyc2 := &List{}
	cyc2.V = []any{cyc2, cyc2}

	makeDiamond := func() *List {
		cur := &List{V: []any{int64(1), int64(1)}}
		for range 17 {
			cur = &List{V: []any{cur, cur}}
		}
		return cur
	}
	d1, d2 := makeDiamond(), makeDiamond()

	cycItems := make([]any, 5500)
	cycMaps := make([]any, 5500)
	for i := range cycItems {
		cycItems[i] = cyc1
		cycMaps[i] = map[string]any{"k": cyc1}
	}
	dItems := make([]any, 12)
	dMaps := make([]any, 12)
	for i := range dItems {
		dItems[i] = d1
		dMaps[i] = map[string]any{"k": d1}
	}
	// Quadratic O(N*M) non-plain-scalar maps (not eligible for scalar hash-set fast path).
	nQuad := 1500
	quadA := make([]any, nQuad)
	quadB := make([]any, nQuad)
	for i := range nQuad {
		quadA[i] = map[string]any{"id": int64(i)}
		quadB[i] = map[string]any{"id": int64(nQuad + i)}
	}
	// For list.index(), elements must be found so the loop doesn't stop on
	// "index: not found"; placing each element at the tail of quadIdxB scans
	// nQuad items per lookup.
	quadIdxB := make([]any, nQuad+1)
	for i := range nQuad {
		quadIdxB[i] = map[string]any{"id": int64(nQuad + i)}
	}
	quadIdxB[nQuad] = map[string]any{"id": int64(0)}
	quadIdxTarget := make([]any, nQuad)
	for i := range nQuad {
		quadIdxTarget[i] = map[string]any{"id": int64(0)}
	}

	ctx := map[string]any{
		"cycItems":      &List{cycItems},
		"cycMaps":       &List{cycMaps},
		"cycList":       &List{[]any{cyc2}},
		"cyc":           cyc2,
		"dItems":        &List{dItems},
		"dMaps":         &List{dMaps},
		"dList":         &List{[]any{d2}},
		"d":             d2,
		"quadA":         &List{quadA},
		"quadB":         &List{quadB},
		"quadIdxB":      &List{quadIdxB},
		"quadIdxTarget": &List{quadIdxTarget},
	}

	for _, tc := range []struct {
		name string
		tpl  string
	}{
		{"select_in_cyclic", `{{ cycItems | select('in', cycList) | length }}`},
		{"reject_in_diamond", `{{ dItems | reject('in', dList) | length }}`},
		{"selectattr_in_diamond", `{{ dMaps | selectattr('k', 'in', dList) | length }}`},
		{"loop_in_diamond", `{% for x in dItems %}{% if x in dList %}y{% endif %}{% endfor %}`},
		{"loop_not_in_diamond", `{% for x in dItems %}{% if x not in dList %}y{% endif %}{% endfor %}`},
		{"loop_eq_diamond", `{% for x in dItems %}{% if x == d %}y{% endif %}{% endfor %}`},
		{"loop_ne_diamond", `{% for x in dItems %}{% if x != d %}y{% endif %}{% endfor %}`},
		{"index_diamond", `{{ dItems.index(d) }}`},
		{"select_in_quadratic_maps", `{{ quadA | select('in', quadB) | length }}`},
		{"loop_in_quadratic_maps", `{% for x in quadA %}{% if x in quadB %}y{% endif %}{% endfor %}`},
		{"loop_index_quadratic_maps", `{% for x in quadIdxTarget %}{{ quadIdxB.index(x) }}{% endfor %}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := renderBounded(t, tc.tpl, ctx)
			if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
				t.Fatalf("%s err = %v, want comparison budget exceeded (1000000 ops)", tc.name, err)
			}
			if time.Since(start) > budgetBailCeiling {
				t.Fatalf("%s took %s, expected bounded bailout (<%s)", tc.name, time.Since(start), budgetBailCeiling)
			}
		})
	}
}

func TestFilterMapNestedBudgetsAndSortMinMaxSharedSteps(t *testing.T) {
	t.Run("map_from_json_nested_elements_capped", func(t *testing.T) {
		doc := `{"a":[` + strings.Repeat("0,", 4999) + `0]}` // 5000 nested ints per item
		items := make([]any, 250)                            // 250 * 5002 > maxSeqElems (1,000,000)
		for i := range items {
			items[i] = doc
		}
		_, err := renderBounded(t, `{{ items | map('from_json') | length }}`, map[string]any{"items": items})
		if err == nil || !strings.Contains(err.Error(), "exceed") {
			t.Fatalf("expected nested element budget error for map('from_json'), got %v", err)
		}
	})

	t.Run("map_from_json_nested_string_bytes_capped", func(t *testing.T) {
		doc := `["` + strings.Repeat("a", 3<<20) + `"]` // 3 MiB nested string
		items := make([]any, 8)                         // 24 MiB > 16 MiB maxStringBytes
		for i := range items {
			items[i] = doc
		}
		_, err := renderBounded(t, `{{ items | map('from_json') | length }}`, map[string]any{"items": items})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected nested byte budget error for map('from_json'), got %v", err)
		}
	})

	t.Run("map_from_yaml_nested_elements_capped", func(t *testing.T) {
		// Compact anchor/alias tree: 10 * 10 * 10 * 50 = 50,000 leaf ints
		// (~56,784 decoded elements in ~61k node steps < walkMaxSteps=100k),
		// so 21 items (>1,000,000 nested elements) hit chargeMapValue's
		// cumulative element cap without 5k-token YAML parser overhead.
		doc := "a: &a [0,0,0,0,0,0,0,0,0,0]\n" +
			"b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n" +
			"c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n" +
			"d: [" + strings.Repeat("*c,", 49) + "*c]\n"
		items := make([]any, 21)
		for i := range items {
			items[i] = doc
		}
		_, err := renderBounded(t, `{{ items | map('from_yaml') | length }}`, map[string]any{"items": items})
		if err == nil || !strings.Contains(err.Error(), "cumulative nested elements exceed") {
			t.Fatalf("expected nested element budget error for map('from_yaml'), got %v", err)
		}
	})

	t.Run("sort_shared_step_budget_across_items", func(t *testing.T) {
		// 4 copies of range(30000) => 120,000 steps > walkMaxSteps (100,000).
		_, err := renderBounded(t, `{{ [range(30000), range(30000), range(30000), range(30000)] | sort | length }}`, nil)
		if err == nil || !strings.Contains(err.Error(), "steps") {
			t.Fatalf("expected sort shared step budget error, got %v", err)
		}
	})

	t.Run("min_max_shared_step_budget_and_error_propagation", func(t *testing.T) {
		for _, filt := range []string{"min", "max"} {
			_, err := renderBounded(t, `{{ [range(30000), range(30000), range(30000), range(30000)] | `+filt+` | length }}`, nil)
			if err == nil || !strings.Contains(err.Error(), "steps") {
				t.Fatalf("%s expected shared step budget error, got %v", filt, err)
			}
		}
	})
}
