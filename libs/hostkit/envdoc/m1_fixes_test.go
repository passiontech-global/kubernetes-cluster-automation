package envdoc

import "testing"

func TestDocContainsWholeTokenNonWordChars(t *testing.T) {
	doc := []byte("Configure FOO-BAR and BAZ.QUX, not XFOO-BAR or FOO-BARZ.")
	tokens := docWordTokens(doc)

	if !docContainsWholeToken(tokens, doc, "FOO-BAR") {
		t.Fatal("expected FOO-BAR to match")
	}
	if !docContainsWholeToken(tokens, doc, "BAZ.QUX") {
		t.Fatal("expected BAZ.QUX to match")
	}
	if docContainsWholeToken(tokens, doc, "XFOO-BA") {
		t.Fatal("unexpected match for XFOO-BA")
	}
	if docContainsWholeToken(tokens, doc, "OO-BAR") {
		t.Fatal("unexpected partial match for OO-BAR")
	}
	if docContainsWholeToken(tokens, doc, "") {
		t.Fatal("unexpected match for empty name")
	}
}
