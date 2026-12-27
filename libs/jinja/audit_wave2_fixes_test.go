// audit_wave2_fixes_test.go — focused unit tests for regex pattern-length
// cap, |hash algorithm argument, pre-write maxStringBytes guards, shared
// render-scoped sort/min/max step budget, empty-match expand replacement,
// and list.append arity.
package jinja

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"
)

type hugeStringer struct{ n int }

func (h hugeStringer) String() string { return strings.Repeat("x", h.n) }

func TestRegexPatternLengthCap(t *testing.T) {
	exact := strings.Repeat("a", maxRegexPatternBytes)
	if _, err := cachedRegexpEntry(exact); err != nil {
		t.Fatalf("pattern at exact cap (%d) failed: %v", maxRegexPatternBytes, err)
	}
	over := strings.Repeat("a", maxRegexPatternBytes+1)
	if _, err := cachedRegexpEntry(over); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("cachedRegexpEntry(>maxRegexPatternBytes) err = %v, want exceeds error", err)
	}
	for _, filt := range []string{
		`{{ 'abc' | regex_replace(pat, 'x') }}`,
		`{{ 'abc' | regex_findall(pat) }}`,
		`{{ 'abc' | regex_search(pat) }}`,
	} {
		if _, err := renderBounded(t, filt, map[string]any{"pat": over}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("%s err = %v, want exceeds error", filt, err)
		}
	}
	// `is search` treats uncompilable/oversized pattern as no match without error.
	got, err := renderBounded(t, `{{ 'abc' is search(pat) }}`, map[string]any{"pat": over})
	if err != nil || got != "False" {
		t.Fatalf("is search(oversized) = (%q, %v), want (\"False\", nil)", got, err)
	}
}

func TestFilterHashAlgorithms(t *testing.T) {
	data := []byte("abc")
	h256 := sha256.Sum256(data)
	h384 := sha512.Sum384(data)
	h512 := sha512.Sum512(data)
	h1 := sha1.Sum(data)
	hm5 := md5.Sum(data)

	cases := []struct {
		tpl  string
		want string
	}{
		{`{{ 'abc' | hash }}`, hex.EncodeToString(h256[:])},
		{`{{ 'abc' | hash('sha256') }}`, hex.EncodeToString(h256[:])},
		{`{{ 'abc' | hash('sha384') }}`, hex.EncodeToString(h384[:])},
		{`{{ 'abc' | hash('sha512') }}`, hex.EncodeToString(h512[:])},
		{`{{ 'abc' | hash('sha1') }}`, hex.EncodeToString(h1[:])},
		{`{{ 'abc' | hash('SHA1') }}`, hex.EncodeToString(h1[:])},
		{`{{ 'abc' | hash('md5') }}`, hex.EncodeToString(hm5[:])},
		{`{{ 'abc' | hash(hashtype='sha1') }}`, hex.EncodeToString(h1[:])},
		{`{{ 'abc' | hash(hashtype='md5') }}`, hex.EncodeToString(hm5[:])},
		{`{{ 'abc' | hash(none) }}`, hex.EncodeToString(h256[:])},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, tc.tpl, nil)
		if err != nil || got != tc.want {
			t.Fatalf("%s = (%q, %v), want (%q, nil)", tc.tpl, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		`{{ 'abc' | hash('unknown') }}`,
		`{{ 'abc' | hash('') }}`,
		`{{ 'abc' | hash(hashtype='blake2b') }}`,
	} {
		if got, err := renderBounded(t, bad, nil); err == nil || !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Fatalf("%s = (%q, %v), want unsupported algorithm error", bad, got, err)
		}
	}
}

func TestMaxStringBytesPreWriteGuards(t *testing.T) {
	t.Run("textNode_rejects_before_write", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(strings.Repeat("a", maxStringBytes-4))
		preLen := b.Len()
		err := textNode("12345").render(nil, &b)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("textNode.render err = %v, want exceeds error", err)
		}
		if b.Len() != preLen {
			t.Fatalf("textNode.render modified builder on overflow: len=%d, want %d", b.Len(), preLen)
		}
	})

	t.Run("writeStringifyAt_fmtSprint_fallback_elides_before_write", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(strings.Repeat("a", maxStringBytes-4))
		preLen := b.Len()
		steps := 0
		writeStringifyAt(hugeStringer{n: 32}, &b, 0, &steps)
		if got := b.String()[preLen:]; got != "[...]" {
			t.Fatalf("fmt.Sprint fallback wrote %q, want \"[...]\"", got)
		}
	})

	t.Run("render_oversized_textNode_fails_cleanly", func(t *testing.T) {
		bigTpl := strings.Repeat("z", maxStringBytes+1)
		if _, err := renderBounded(t, bigTpl, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("Render(>maxStringBytes text) err = %v, want exceeds error", err)
		}
	})
}

func TestSharedSortMinMaxStepBudget(t *testing.T) {
	// Each individual |sort/min/max sees 30,000 steps (< walkMaxSteps=100,000),
	// but 4 calls across a single render consume 120,000 > walkMaxSteps.
	t.Run("loop_sort_exhausts_shared_budget", func(t *testing.T) {
		tpl := `{% set xs = [range(30000)] %}{% for _ in range(4) %}{{ xs | sort | length }}{% endfor %}`
		if _, err := renderBounded(t, tpl, nil); err == nil || !strings.Contains(err.Error(), "steps") {
			t.Fatalf("loop |sort expected shared step budget error, got %v", err)
		}
	})

	t.Run("loop_min_max_exhaust_shared_budget", func(t *testing.T) {
		for _, filt := range []string{"min", "max"} {
			tpl := `{% set xs = [range(15000), range(15000)] %}{% for _ in range(4) %}{{ xs | ` + filt + ` | length }}{% endfor %}`
			if _, err := renderBounded(t, tpl, nil); err == nil || !strings.Contains(err.Error(), "steps") {
				t.Fatalf("loop |%s expected shared step budget error, got %v", filt, err)
			}
		}
	})

	t.Run("mixed_sort_min_max_share_budget", func(t *testing.T) {
		tpl := `{% set one = [range(30000)] %}{% set two = [range(30000), range(30000)] %}` +
			`{{ one | sort | length }}{{ two | min | length }}{{ two | max | length }}`
		if _, err := renderBounded(t, tpl, nil); err == nil || !strings.Contains(err.Error(), "steps") {
			t.Fatalf("mixed sort/min/max expected shared step budget error, got %v", err)
		}
	})

	t.Run("nil_budget_fallback_works", func(t *testing.T) {
		if _, err := filterSort([]any{int64(2), int64(1)}, nil, nil, nil); err != nil {
			t.Fatalf("filterSort with nil budget err = %v", err)
		}
		if _, err := filterMinMax([]any{int64(2), int64(1)}, "min", false, nil); err != nil {
			t.Fatalf("filterMinMax with nil budget err = %v", err)
		}
	})
}

func TestRegexReplaceEmptyPatternWithExpand(t *testing.T) {
	cases := []struct {
		in   string
		repl string
		want string
	}{
		{"", "$$", "$"},
		{"ab", "$$", "$a$b$"},
		{"ab", "$0", "ab"},
		{"ab", "$1", "ab"},
		{"ab", "$foo", "ab"},
		{"ab", "x$", "x$ax$bx$"},
	}
	for _, tc := range cases {
		got, err := renderBounded(t, `{{ s | regex_replace('', r) }}`, map[string]any{"s": tc.in, "r": tc.repl})
		if err != nil || got != tc.want {
			t.Fatalf("regex_replace(%q, '', %q) = (%q, %v), want (%q, nil)", tc.in, tc.repl, got, err, tc.want)
		}
	}
}

func TestListAppendRequiresOneArg(t *testing.T) {
	for _, bad := range []string{
		`{% set l = [] %}{% set _ = l.append() %}`,
		`{% set l = [] %}{% set _ = l.append(1, 2) %}`,
	} {
		if _, err := renderBounded(t, bad, nil); err == nil || !strings.Contains(err.Error(), "exactly one argument") {
			t.Fatalf("%s err = %v, want exactly one argument error", bad, err)
		}
	}
	got, err := renderBounded(t, `{% set l = [] %}{% set _ = l.append(1) %}{{ l | join(',') }}`, nil)
	if err != nil || got != "1" {
		t.Fatalf("single-arg append = (%q, %v), want (\"1\", nil)", got, err)
	}
}
