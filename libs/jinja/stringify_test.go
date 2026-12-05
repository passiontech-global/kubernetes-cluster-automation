// stringify_test.go — tests for Stringify map key escaping and byte budgets.
package jinja

import (
	"strings"
	"testing"
)

func TestStringifyMapKeyEscaping(t *testing.T) {
	cases := []struct {
		name string
		key  string
		want string
	}{
		{"plain", "plain", "{'plain': 1}"},
		{"single_quote", "a'b", `{'a\'b': 1}`},
		{"backslash", `a\b`, `{'a\\b': 1}`},
		{"backslash_and_quote", `a\'b`, `{'a\\\'b': 1}`},
		{"quotes_only", `'''`, `{'\'\'\'': 1}`},
		{"trailing_backslash", `k\`, `{'k\\': 1}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			om := NewOMap()
			om.Set(tc.key, int64(1))
			if got := Stringify(om); got != tc.want {
				t.Fatalf("Stringify(OMap) = %q, want %q", got, tc.want)
			}

			plain := map[string]any{tc.key: int64(1)}
			if got := Stringify(plain); got != tc.want {
				t.Fatalf("Stringify(map[string]any) = %q, want %q", got, tc.want)
			}

			smap := map[string]string{tc.key: "1"}
			if got := Stringify(smap); got != tc.want {
				t.Fatalf("Stringify(map[string]string) = %q, want %q", got, tc.want)
			}

			rendered, err := renderBounded(t, `{{ m }}`, map[string]any{"m": om})
			if err != nil {
				t.Fatalf("renderBounded: %v", err)
			}
			if rendered != tc.want {
				t.Fatalf("Render({{ m }}) = %q, want %q", rendered, tc.want)
			}
		})
	}
}

func TestStringifyMapKeyEscapedMaxStringBytesCap(t *testing.T) {
	// Escaping doubles each '\'' into '\''\', so a key of maxStringBytes/2+1
	// single quotes would exceed maxStringBytes if checked only by raw len(k).
	quoteKey := strings.Repeat("'", maxStringBytes/2+1)
	om := NewOMap()
	om.Set(quoteKey, "v")
	if got := Stringify(om); got != "{[...]}" {
		t.Fatalf("OMap escaped quoteKey len=%d, got=%q want {[...]}", len(got), got)
	}
}
