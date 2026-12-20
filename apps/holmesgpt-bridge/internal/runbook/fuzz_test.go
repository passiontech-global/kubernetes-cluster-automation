package runbook

import (
	"strings"
	"testing"
)

func FuzzParseSections(f *testing.F) {
	f.Add("## 1. Title\nbody\n### 1.1 Sub\ntext")
	f.Add("````\n## ignored\n```\nstill ignored\n````\n## real")
	f.Add("~~~\n## ignored\n~~~\n## real")
	f.Add("| a | b | c | d |\n| --- | --- | --- | --- |")

	f.Fuzz(func(t *testing.T, input string) {
		lines := strings.Split(input, "\n")
		secs := ParseSections(lines)
		for _, s := range secs {
			if s.StartLine < 1 || s.EndLine < s.StartLine-1 {
				t.Fatalf("invalid section line range: %+v", s)
			}
		}
	})
}
