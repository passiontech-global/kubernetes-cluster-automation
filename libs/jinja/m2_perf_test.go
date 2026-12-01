package jinja

import (
	"strings"
	"testing"
)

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
	err := writeJSONMap([]string{k}, func(string) any { return 1 }, &b, 0, &steps)
	if err == nil {
		t.Fatal("expected writeJSONMap to fail on >maxStringBytes escaped key")
	}
	if b.Len() > maxStringBytes+64 {
		t.Fatalf("builder grew too far past maxStringBytes: got %d", b.Len())
	}
}

func TestPyFormatPrecisionUTF8(t *testing.T) {
	cases := []struct {
		tpl  string
		ctx  map[string]any
		want string
	}{
		{`{{ "%.0s" | format(s) }}`, map[string]any{"s": "héllo世界"}, ""},
		{`{{ "%.3s" | format(s) }}`, map[string]any{"s": "héllo世界"}, "hél"},
		{`{{ "%.6s" | format(s) }}`, map[string]any{"s": "héllo世界"}, "héllo世"},
		{`{{ "%-5.3s" | format(s) }}`, map[string]any{"s": "héllo"}, "hél  "},
		{`{{ "%5.3s" | format(s) }}`, map[string]any{"s": "héllo"}, "  hél"},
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

func TestFilterDict2ItemsSortedMaps(t *testing.T) {
	gotAny, err := renderBounded(t, `{% for i in m | dict2items %}{{ i.key }}={{ i.value }},{% endfor %}`,
		map[string]any{"m": map[string]any{"b": 2, "a": 1}})
	if err != nil {
		t.Fatalf("dict2items map[string]any failed: %v", err)
	}
	if gotAny != "a=1,b=2," {
		t.Fatalf("got %q, want %q", gotAny, "a=1,b=2,")
	}

	gotStr, err := renderBounded(t, `{% for i in m | dict2items %}{{ i.key }}={{ i.value }},{% endfor %}`,
		map[string]any{"m": map[string]string{"z": "last", "a": "first"}})
	if err != nil {
		t.Fatalf("dict2items map[string]string failed: %v", err)
	}
	if gotStr != "a=first,z=last," {
		t.Fatalf("got %q, want %q", gotStr, "a=first,z=last,")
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

func BenchmarkPyFormatPrecision(b *testing.B) {
	ctx := map[string]any{"s": "abcdefghij"}
	for b.Loop() {
		if _, err := Render(`{{ "%.4s" | format(s) }}`, ctx, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDict2Items(b *testing.B) {
	m := map[string]string{"k1": "v1", "k2": "v2", "k3": "v3", "k4": "v4"}
	for b.Loop() {
		if _, err := filterDict2Items(m); err != nil {
			b.Fatal(err)
		}
	}
}
