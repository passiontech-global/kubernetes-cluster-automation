package httpx

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ForensicMaxBytes caps the cumulative size of all snippet values in a
// ForensicBundle at 16 KiB so pre-heal diagnostic capture remains bounded.
const ForensicMaxBytes = 16 * 1024

// ForensicMaxKeys caps the number of distinct snippet entries in a
// ForensicBundle so callers cannot bypass ForensicMaxBytes via many tiny keys.
const ForensicMaxKeys = 64

// ForensicMaxKeyBytes caps the UTF-8 byte length of each snippet key.
const ForensicMaxKeyBytes = 128

const summaryLineMaxBytes = 160

// ForensicBundle carries bounded, pre-heal diagnostic context attached to
// self-healing escalations (e.g. dmesg tail, wchan/stack, pod previous logs,
// etcd member table).
type ForensicBundle struct {
	Kind       string            `json:"kind"`
	Target     string            `json:"target,omitempty"`
	Node       string            `json:"node,omitempty"`
	CapturedAt time.Time         `json:"captured_at"`
	Snippets   map[string]string `json:"snippets,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
}

// NewForensicBundle constructs a ForensicBundle with the given metadata.
func NewForensicBundle(kind, target, node string, now time.Time) *ForensicBundle {
	return &ForensicBundle{
		Kind:       kind,
		Target:     target,
		Node:       node,
		CapturedAt: now,
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// AddSnippet adds or replaces key in b.Snippets while enforcing a rune-safe
// cumulative ForensicMaxBytes cap across all snippet values. If the snippet
// must be trimmed (or dropped because the budget is exhausted), Truncated is
// set to true. Nil receivers and empty keys/values are safe no-ops.
func (b *ForensicBundle) AddSnippet(key, val string) {
	if b == nil || strings.TrimSpace(key) == "" || val == "" {
		return
	}
	if len(key) > ForensicMaxKeyBytes {
		b.Truncated = true
		key = truncateUTF8Bytes(key, ForensicMaxKeyBytes)
		if strings.TrimSpace(key) == "" {
			return
		}
	}
	_, exists := b.Snippets[key]
	if !exists && len(b.Snippets) >= ForensicMaxKeys {
		b.Truncated = true
		return
	}
	used := 0
	for k, existing := range b.Snippets {
		if k != key {
			used += len(existing)
		}
	}
	remaining := max(0, ForensicMaxBytes-used)
	if len(val) > remaining {
		b.Truncated = true
		val = truncateUTF8Bytes(val, remaining)
		if val == "" {
			delete(b.Snippets, key)
			if len(b.Snippets) == 0 {
				b.Snippets = nil
			}
			return
		}
	}
	if b.Snippets == nil {
		b.Snippets = map[string]string{}
	}
	b.Snippets[key] = val
}

// Clamp enforces ForensicMaxBytes, ForensicMaxKeys, and ForensicMaxKeyBytes
// across pre-populated Snippets (such as bundles unmarshaled from external
// JSON), trimming or dropping entries in deterministic key order and setting
// Truncated when any byte or entry is trimmed.
func (b *ForensicBundle) Clamp() {
	if b == nil || len(b.Snippets) == 0 {
		return
	}
	keys := b.sortedKeys()
	used := 0
	clamped := make(map[string]string, min(len(keys), ForensicMaxKeys))
	for _, k := range keys {
		v := b.Snippets[k]
		if strings.TrimSpace(k) == "" || v == "" {
			continue
		}
		if len(clamped) >= ForensicMaxKeys {
			b.Truncated = true
			continue
		}
		ck := k
		if len(ck) > ForensicMaxKeyBytes {
			b.Truncated = true
			ck = truncateUTF8Bytes(ck, ForensicMaxKeyBytes)
			if strings.TrimSpace(ck) == "" {
				continue
			}
		}
		remaining := max(0, ForensicMaxBytes-used)
		if len(v) > remaining {
			b.Truncated = true
			v = truncateUTF8Bytes(v, remaining)
			if v == "" {
				continue
			}
		}
		if prev, dup := clamped[ck]; dup {
			b.Truncated = true
			used -= len(prev)
		}
		clamped[ck] = v
		used += len(v)
	}
	if len(clamped) == 0 {
		b.Snippets = nil
		return
	}
	b.Snippets = clamped
}

// Clone returns a deep copy of b (including a cloned Snippets map), or nil if
// b is nil.
func (b *ForensicBundle) Clone() *ForensicBundle {
	if b == nil {
		return nil
	}
	cp := *b
	cp.Snippets = maps.Clone(b.Snippets)
	return &cp
}

// Redact applies fn in place to every snippet value in deterministic key order.
func (b *ForensicBundle) Redact(fn func(string) string) {
	if b == nil || fn == nil || len(b.Snippets) == 0 {
		return
	}
	for _, k := range b.sortedKeys() {
		b.Snippets[k] = fn(b.Snippets[k])
	}
}

func (b *ForensicBundle) sortedKeys() []string {
	keys := make([]string, 0, len(b.Snippets))
	for k := range b.Snippets {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func maxBacktickRun(s string) int {
	best, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

// FormatPrompt renders b as a clean, deterministic Markdown block suitable for
// LLM root-cause triage prompts. Returns "" when b is nil or empty.
func (b *ForensicBundle) FormatPrompt() string {
	if b == nil {
		return ""
	}
	kind := collapseWS(b.Kind)
	target := collapseWS(b.Target)
	node := collapseWS(b.Node)
	if kind == "" && target == "" && node == "" && b.CapturedAt.IsZero() && len(b.Snippets) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### Forensic Bundle\n")
	if kind != "" {
		fmt.Fprintf(&sb, "- Kind: %s\n", kind)
	}
	if target != "" {
		fmt.Fprintf(&sb, "- Target: %s\n", target)
	}
	if node != "" {
		fmt.Fprintf(&sb, "- Node: %s\n", node)
	}
	if !b.CapturedAt.IsZero() {
		fmt.Fprintf(&sb, "- CapturedAt: %s\n", b.CapturedAt.UTC().Format(time.RFC3339))
	}
	if b.Truncated {
		sb.WriteString("- Truncated: true\n")
	}
	for _, k := range b.sortedKeys() {
		v := strings.TrimRight(b.Snippets[k], "\r\n")
		if v == "" {
			continue
		}
		cleanKey := collapseWS(k)
		if cleanKey == "" {
			continue
		}
		fence := strings.Repeat("`", max(3, maxBacktickRun(v)+1))
		fmt.Fprintf(&sb, "\n#### %s\n%s\n%s\n%s\n", cleanKey, fence, v, fence)
	}
	return strings.TrimRight(sb.String(), "\n")
}

// SummaryLines returns up to maxLines compact single-line previews (sorted by
// snippet key) suitable for fast-path Telegram notifications without spamming
// raw multi-line logs.
func (b *ForensicBundle) SummaryLines(maxLines int) []string {
	if b == nil || maxLines <= 0 || len(b.Snippets) == 0 {
		return nil
	}
	keys := b.sortedKeys()
	lines := make([]string, 0, min(maxLines, len(keys)))
	for _, k := range keys {
		if len(lines) >= maxLines {
			break
		}
		cleanKey := collapseWS(k)
		compact := collapseWS(b.Snippets[k])
		if cleanKey == "" || compact == "" {
			continue
		}
		if len(compact) > summaryLineMaxBytes {
			compact = truncateUTF8Bytes(compact, summaryLineMaxBytes-3) + "..."
		}
		lines = append(lines, cleanKey+": "+compact)
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}
