// refactor1a_test.go — tests for batched regex scanner (>4096 matches),
// pyRepr control-char escaping, and pre-sized lex tokenization.
package jinja

import (
	"strings"
	"testing"
)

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

func TestPyReprControlCharsHexLookup(t *testing.T) {
	ctx := map[string]any{
		"s": "a\x00\x07\x1f\x7f\n\r\t'b",
	}
	got, err := renderBounded(t, `{{ '%r' | format(s) }}`, ctx)
	if err != nil {
		t.Fatalf("pyRepr format: %v", err)
	}
	want := `"a\x00\x07\x1f\x7f\n\r\t'b"`
	if got != want {
		t.Fatalf("pyRepr = %q, want %q", got, want)
	}
}
