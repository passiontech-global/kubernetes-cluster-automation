package envdoc

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDocCoverageWholeTokenAndFindings(t *testing.T) {
	res := Result{
		Referenced: map[string]string{
			"FOO":        "a.go:10",
			"FOO_BAR":    "a.go:11",
			"EXEMPT_VAR": "b.go:20",
			"ANCHOR_VAR": "c.go:5",
		},
		Unresolved: []string{"d.go:30 (dynKey)"},
		RawReads:   []string{"e.go:40"},
	}

	// Doc mentions FOO_BAR and ANCHOR_VAR, NOT standalone FOO — whole-token
	// matching must still flag FOO as missing.
	doc := []byte("| `FOO_BAR` | bar |\n| `ANCHOR_VAR` | anchor |\n")
	rep := CheckDocCoverage(res, doc, DocCheckOptions{
		DocLabel: "docs/env.md",
		KnownGaps: map[string]string{
			"EXEMPT_VAR": "internal test hook",
		},
		Required:        []string{"ANCHOR_VAR", "MISSING_ANCHOR"},
		RequireNonEmpty: true,
	})

	if rep.ScannedCount != 4 {
		t.Fatalf("ScannedCount = %d, want 4", rep.ScannedCount)
	}
	if len(rep.Exempted) != 1 || !strings.Contains(rep.Exempted[0], "EXEMPT_VAR") {
		t.Fatalf("Exempted = %v, want 1 entry for EXEMPT_VAR", rep.Exempted)
	}
	if len(rep.MissingAnchors) != 1 || !strings.Contains(rep.MissingAnchors[0], "MISSING_ANCHOR") {
		t.Fatalf("MissingAnchors = %v, want 1 entry for MISSING_ANCHOR", rep.MissingAnchors)
	}
	if len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], "FOO (read at a.go:10)") {
		t.Fatalf("Missing = %v, want 1 entry for standalone FOO", rep.Missing)
	}
	if len(rep.Unresolved) != 1 || !strings.Contains(rep.Unresolved[0], "d.go:30 (dynKey)") {
		t.Fatalf("Unresolved = %v, want 1 entry", rep.Unresolved)
	}
	if len(rep.RawReads) != 1 || !strings.Contains(rep.RawReads[0], "e.go:40") {
		t.Fatalf("RawReads = %v, want 1 entry", rep.RawReads)
	}
	if got := len(rep.Failures()); got != 4 {
		t.Fatalf("Failures() count = %d, want 4 (%v)", got, rep.Failures())
	}
}

func TestCheckDocCoverageRequireNonEmpty(t *testing.T) {
	rep := CheckDocCoverage(Result{}, []byte(""), DocCheckOptions{RequireNonEmpty: true})
	if len(rep.MissingAnchors) != 1 {
		t.Fatalf("MissingAnchors = %v, want 1", rep.MissingAnchors)
	}
}

func TestAssertDocCoveragePassing(t *testing.T) {
	dir := t.TempDir()
	docPath := filepath.Join(dir, "env.md")
	writeFile(t, docPath, "| `MY_ENV_KNOB` | desc |\n")

	res := Result{
		Referenced: map[string]string{
			"MY_ENV_KNOB": "main.go:12",
		},
	}
	AssertDocCoverage(t, res, docPath, DocCheckOptions{
		DocLabel:        "docs/env.md",
		Required:        []string{"MY_ENV_KNOB"},
		RequireNonEmpty: true,
	})
}
