// rulematcher.go — generic longest-substring rule matcher shared by
// FakeExec and FakeRunner.
package testutil

import "strings"

type ruleEntry[T any] struct {
	substr string
	val    T
}

// RuleMatcher stores ordered substring-keyed rules and resolves inputs
// by longest matching substring (first-declared wins on equal length).
// The zero value is ready to use; callers synchronize externally.
type RuleMatcher[T any] struct {
	rules []ruleEntry[T]
}

// Set adds or replaces the rule keyed on substr, preserving position on
// replace.
func (m *RuleMatcher[T]) Set(substr string, val T) {
	for i := range m.rules {
		if m.rules[i].substr == substr {
			m.rules[i].val = val
			return
		}
	}
	m.rules = append(m.rules, ruleEntry[T]{substr: substr, val: val})
}

// Clear drops every rule keyed on substr.
func (m *RuleMatcher[T]) Clear(substr string) {
	kept := m.rules[:0]
	for _, r := range m.rules {
		if r.substr != substr {
			kept = append(kept, r)
		}
	}
	m.rules = kept
}

// Reset drops every rule.
func (m *RuleMatcher[T]) Reset() {
	m.rules = nil
}

// Lookup returns the rule whose substr is the longest match in input
// (first-declared wins on ties), or the zero value and false on miss.
func (m *RuleMatcher[T]) Lookup(input string) (T, bool) {
	var best T
	bestLen := -1
	for _, r := range m.rules {
		if len(r.substr) > bestLen && strings.Contains(input, r.substr) {
			best, bestLen = r.val, len(r.substr)
		}
	}
	return best, bestLen >= 0
}
