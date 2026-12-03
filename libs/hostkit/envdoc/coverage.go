// coverage.go — shared docs/env.md coverage verification helpers for
// app internal/envdoc tests (whole-token \b<NAME>\b matching plus
// reporting missing, Unresolved, and RawReads findings).
package envdoc

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"testing"
)

// DocCheckOptions configures CheckDocCoverage and AssertDocCoverage.
type DocCheckOptions struct {
	// DocLabel names the documentation file in messages (defaults to "docs/env.md").
	DocLabel string
	// KnownGaps maps env-var names intentionally omitted from the doc to
	// the reason for the exemption.
	KnownGaps map[string]string
	// Required lists anchor env-var names that must appear in
	// Result.Referenced (guards against silent scanner regressions).
	Required []string
	// RequireNonEmpty fails if Result.Referenced is empty.
	RequireNonEmpty bool
}

// DocReport holds the sorted scan counts, exemptions, and failure
// messages produced by CheckDocCoverage.
type DocReport struct {
	ScannedCount   int
	MissingAnchors []string
	Exempted       []string
	Missing        []string
	Unresolved     []string
	RawReads       []string
	Stragglers     []string
	DupDecls       []string
}

// Failures returns all failure messages across MissingAnchors, Missing,
// Unresolved, RawReads, Stragglers, and DupDecls in deterministic order.
func (r DocReport) Failures() []string {
	out := make([]string, 0, len(r.MissingAnchors)+len(r.Missing)+len(r.Unresolved)+len(r.RawReads)+len(r.Stragglers)+len(r.DupDecls))
	out = append(out, r.MissingAnchors...)
	out = append(out, r.Missing...)
	out = append(out, r.Unresolved...)
	out = append(out, r.RawReads...)
	out = append(out, r.Stragglers...)
	out = append(out, r.DupDecls...)
	return out
}

// CheckDocCoverage verifies a ScanTree Result against doc bytes using
// whole-token `\b<NAME>\b` matching and collects any missing docs,
// missing anchor keys, Unresolved expressions, and RawReads sites.
func CheckDocCoverage(res Result, doc []byte, opts DocCheckOptions) DocReport {
	label := opts.DocLabel
	if label == "" {
		label = "docs/env.md"
	}

	rep := DocReport{
		ScannedCount: len(res.Referenced),
	}

	if opts.RequireNonEmpty && len(res.Referenced) == 0 {
		rep.MissingAnchors = append(rep.MissingAnchors,
			"env scan collected 0 names — the scanner is broken")
	}
	for _, anchor := range opts.Required {
		if _, ok := res.Referenced[anchor]; !ok {
			rep.MissingAnchors = append(rep.MissingAnchors,
				anchor+" missing from scan results — env scanner regressed")
		}
	}

	names := make([]string, 0, len(res.Referenced))
	for name := range res.Referenced {
		names = append(names, name)
	}
	slices.Sort(names)

	tokens := docWordTokens(doc)
	for _, name := range names {
		if reason, exempt := opts.KnownGaps[name]; exempt {
			rep.Exempted = append(rep.Exempted,
				fmt.Sprintf("%s: exempted from %s coverage — %s", name, label, reason))
			continue
		}
		// Whole-token match: a bare strings.Contains would let FOO
		// pass on the strength of FOO_BAR's row.
		if !docContainsWholeToken(tokens, doc, name) {
			rep.Missing = append(rep.Missing,
				fmt.Sprintf("env var %s (read at %s) is not documented in %s", name, res.Referenced[name], label))
		}
	}

	for _, u := range res.Unresolved {
		rep.Unresolved = append(rep.Unresolved,
			fmt.Sprintf("unresolvable env key at %s — pass a string literal or a package-level string const so the coverage test can see it", u))
	}

	for _, r := range res.RawReads {
		rep.RawReads = append(rep.RawReads,
			fmt.Sprintf("raw env read at %s — read the knob through an envx.* helper so envdoc coverage (and %s) applies", r, label))
	}

	for _, s := range res.Stragglers {
		rep.Stragglers = append(rep.Stragglers,
			fmt.Sprintf("raw contract literal at %s — reference the contract constant instead", s))
	}

	for _, d := range res.DupDecls {
		rep.DupDecls = append(rep.DupDecls,
			fmt.Sprintf("duplicate contract constant declaration at %s — declare env constants only in the contract package", d))
	}

	return rep
}

// AssertDocCoverage reads docPath, runs CheckDocCoverage, logs the
// scanned count and exemptions, and fails t on any missing,
// unresolved, or raw-read findings.
func AssertDocCoverage(t testing.TB, res Result, docPath string, opts DocCheckOptions) {
	t.Helper()
	doc, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}
	rep := CheckDocCoverage(res, doc, opts)
	t.Logf("scanned source: %d distinct env vars", rep.ScannedCount)
	for _, ex := range rep.Exempted {
		t.Logf("%s", ex)
	}
	for _, msg := range rep.Failures() {
		t.Error(msg)
	}
}

func isWordByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isAllWordBytes(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isWordByte(s[i]) {
			return false
		}
	}
	return true
}

func docWordTokens(doc []byte) map[string]struct{} {
	tokens := make(map[string]struct{})
	start := -1
	for i, b := range doc {
		if isWordByte(b) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tokens[string(doc[start:i])] = struct{}{}
			start = -1
		}
	}
	if start >= 0 {
		tokens[string(doc[start:])] = struct{}{}
	}
	return tokens
}

func docContainsWholeToken(tokens map[string]struct{}, doc []byte, name string) bool {
	if name == "" {
		return false
	}
	if isAllWordBytes(name) {
		_, ok := tokens[name]
		return ok
	}
	needle := []byte(name)
	firstWord := isWordByte(needle[0])
	lastWord := isWordByte(needle[len(needle)-1])
	off := 0
	for {
		idx := bytes.Index(doc[off:], needle)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(needle)
		leftOK := (firstWord && (start == 0 || !isWordByte(doc[start-1]))) ||
			(!firstWord && start > 0 && isWordByte(doc[start-1]))
		rightOK := (lastWord && (end == len(doc) || !isWordByte(doc[end]))) ||
			(!lastWord && end < len(doc) && isWordByte(doc[end]))
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
}
