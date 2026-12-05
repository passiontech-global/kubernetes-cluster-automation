// ratelimit.go — word/digit-boundary safe HTTP status code and rate-limit
// message classifiers shared across rate-limit anti-storm guards.
package httpx

import "strings"

func isHTTPCodeBoundaryStop(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// ContainsHTTPCodeToken reports whether lower contains code as a standalone
// token not bounded on either side by an ASCII letter or digit. For example,
// ContainsHTTPCodeToken(lower, "429") matches "status=429", "(429)", and
// "429 Too Many Requests", while rejecting substrings embedded inside larger
// numbers or identifiers like "14290", "4291", "429ms", or "v429".
func ContainsHTTPCodeToken(lower, code string) bool {
	if lower == "" || code == "" {
		return false
	}
	for idx := 0; idx <= len(lower)-len(code); {
		pos := strings.Index(lower[idx:], code)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		prevBlocked := abs > 0 && isHTTPCodeBoundaryStop(lower[abs-1])
		nextIdx := abs + len(code)
		nextBlocked := nextIdx < len(lower) && isHTTPCodeBoundaryStop(lower[nextIdx])
		if !prevBlocked && !nextBlocked {
			return true
		}
		idx = abs + 1
	}
	return false
}

// IsRateLimitMessage reports whether msg indicates an HTTP 429 / provider
// rate-limit or throttling error without false-positiving on substrings such
// as "14290" or "4291".
func IsRateLimitMessage(msg string) bool {
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "ratelimit") ||
		strings.Contains(lower, "rate-limit") ||
		strings.Contains(lower, "rate_limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "toomanyrequests") ||
		strings.Contains(lower, "throttlingexception") {
		return true
	}
	return ContainsHTTPCodeToken(lower, "429")
}
