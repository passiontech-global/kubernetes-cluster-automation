// logscan.go — shared per-target log-scan watermark helpers so
// overlapping pod log tails across sweeps never re-flag or double-count
// log lines already scanned in a previous sweep.
package probefw

import (
	"strings"
	"time"
)

// ReadLogScanAt returns the previously recorded scan watermark for key
// without modifying the map.
func ReadLogScanAt(m map[string]time.Time, key string) (prev time.Time, scanned bool) {
	if m == nil {
		return time.Time{}, false
	}
	prev, scanned = m[key]
	return prev, scanned
}

// AdvanceLogScanAt reads the previous scan boundary for key and
// advances the stored watermark to streamNewest (or fallbackNow when
// streamNewest is zero — e.g., when a tail carried no parseable
// timestamp). Call only after a successful log fetch so outages do
// not advance the watermark past unread log lines.
func AdvanceLogScanAt(m *map[string]time.Time, key string, streamNewest, fallbackNow time.Time) (prev time.Time, scanned bool) {
	if *m == nil {
		*m = map[string]time.Time{}
	}
	prev, scanned = (*m)[key]
	if streamNewest.IsZero() {
		(*m)[key] = fallbackNow
	} else {
		(*m)[key] = streamNewest
	}
	return prev, scanned
}

// PruneLogScanAt drops watermarks for keys no longer present in keep.
func PruneLogScanAt(m map[string]time.Time, keep map[string]bool) {
	for k := range m {
		if !keep[k] {
			delete(m, k)
		}
	}
}

// LogLineFresh reports whether a matched log line timestamp post-dates
// prevScan (or cannot be proven stale because scanned is false or
// lineTS is zero, failing toward alerting).
func LogLineFresh(scanned bool, lineTS, prevScan time.Time) bool {
	return !scanned || lineTS.IsZero() || lineTS.After(prevScan)
}

// HTTPStatusScanOpts customizes domain-specific false-positive nouns and
// surrounding prefix/suffix context cues for LogHasHTTPStatus.
type HTTPStatusScanOpts struct {
	NonHTTPNouns []string
	PrefixCues   []string
	SuffixCues   []string
}

// LogHasHTTPStatus scans lowercase log line low for a standalone HTTP status
// code token (not embedded inside numbers, identifiers, or dotted versions)
// accompanied by HTTP/error context cues and not immediately followed by a
// domain metric/counter noun in opts.NonHTTPNouns.
func LogHasHTTPStatus(low, code string, opts HTTPStatusScanOpts) bool {
	for idx := 0; idx < len(low); {
		pos := strings.Index(low[idx:], code)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs + len(code)
		prevOK := abs == 0 || !isHTTPStatusBoundaryChar(low[abs-1])
		nextOK := end == len(low) || !isHTTPStatusBoundaryChar(low[end])
		if prevOK && nextOK && hasHTTPStatusContext(low, abs, end, opts) {
			return true
		}
		idx = end
	}
	return false
}

func isHTTPStatusBoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || b == '.'
}

func hasHTTPStatusContext(low string, start, end int, opts HTTPStatusScanOpts) bool {
	after := strings.TrimLeft(low[end:], " :=")
	for _, noun := range opts.NonHTTPNouns {
		if strings.HasPrefix(after, noun) {
			return false
		}
	}
	prefixStart := max(0, start-32)
	prefix := low[prefixStart:start]
	for _, cue := range opts.PrefixCues {
		if strings.Contains(prefix, cue) {
			return true
		}
	}
	suffixEnd := min(len(low), end+32)
	suffix := low[end:suffixEnd]
	for _, cue := range opts.SuffixCues {
		if strings.Contains(suffix, cue) {
			return true
		}
	}
	return false
}
