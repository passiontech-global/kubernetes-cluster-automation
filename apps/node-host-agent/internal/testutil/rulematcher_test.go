package testutil

import "testing"

func TestRuleMatcherLongestMatchAndTieBreak(t *testing.T) {
	var m RuleMatcher[string]
	m.Set("rule list", "generic")
	m.Set("rule list pref 1500", "specific")
	m.Set("pref 1500", "equal-len-first")
	m.Set("list pref", "equal-len-second")

	if got, ok := m.Lookup("ip rule list pref 1500"); !ok || got != "specific" {
		t.Fatalf("Lookup specific = (%q, %v), want (specific, true)", got, ok)
	}
	if got, ok := m.Lookup("ip rule list"); !ok || got != "generic" {
		t.Fatalf("Lookup generic = (%q, %v), want (generic, true)", got, ok)
	}
	if got, ok := m.Lookup("pref 1500 list pref"); !ok || got != "equal-len-first" {
		t.Fatalf("Lookup tie-break = (%q, %v), want (equal-len-first, true)", got, ok)
	}
	if _, ok := m.Lookup("unmatched"); ok {
		t.Fatal("Lookup unmatched = true, want false")
	}

	m.Set("rule list", "updated-generic")
	if got, ok := m.Lookup("ip rule list"); !ok || got != "updated-generic" {
		t.Fatalf("Lookup after replace = (%q, %v), want (updated-generic, true)", got, ok)
	}

	m.Clear("rule list")
	if _, ok := m.Lookup("ip rule list"); ok {
		t.Fatal("Lookup after Clear = true, want false")
	}

	m.Reset()
	if _, ok := m.Lookup("ip rule list pref 1500"); ok {
		t.Fatal("Lookup after Reset = true, want false")
	}
}
