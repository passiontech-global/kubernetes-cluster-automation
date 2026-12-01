package envx

import (
	"testing"
	"time"
)

func TestDurationTrimsWhitespace(t *testing.T) {
	def := 5 * time.Second
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{" 30s ", 30 * time.Second},
		{"\t15\n", 15 * time.Second},
		{"   ", def},
	}
	for _, tc := range cases {
		t.Setenv("HOSTKIT_TEST_DUR", tc.raw)
		if got := Duration("HOSTKIT_TEST_DUR", def); got != tc.want {
			t.Fatalf("Duration(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
