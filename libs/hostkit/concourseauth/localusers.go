// localusers.go — Concourse LOCAL_USERS credential parser shared across
// Concourse ATC clients.
package concourseauth

import (
	"errors"
	"strings"
)

var errInvalidLocalUsers = errors.New("concourseauth: local users must be in 'user:password' form")

// ParseLocalUsers resolves a Concourse LOCAL_USERS string, which the
// Concourse web node accepts as a comma-separated "user:password" list.
// Each entry is split on the FIRST colon so passwords containing colons
// (e.g. bcrypt hashes) survive intact, and a comma inside a password
// ("user:pa,ss") is preserved unless the following non-empty segment
// itself carries a colon.
//
// The first valid entry wins; multi reports whether more than one
// non-empty entry was present. Empty user or password parts are
// rejected.
func ParseLocalUsers(raw string) (user, pass string, multi bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false, errInvalidLocalUsers
	}
	var parts []string
	for _, entry := range splitLocalUsers(trimmed) {
		// Trim each entry and drop empties — "u:p, ,v:q" or a
		// trailing comma must not produce a phantom second user.
		if entry = strings.TrimSpace(entry); entry != "" {
			parts = append(parts, entry)
		}
	}
	if len(parts) == 0 {
		return "", "", false, errInvalidLocalUsers
	}
	multi = len(parts) > 1
	for _, entry := range parts {
		if u, p, ok := parseLocalUserEntry(entry); ok {
			return u, p, multi, nil
		}
	}
	return "", "", false, errInvalidLocalUsers
}

func parseLocalUserEntry(s string) (user, pass string, ok bool) {
	user, pass, ok = strings.Cut(s, ":")
	return user, pass, ok && user != "" && pass != ""
}

// splitLocalUsers cuts LOCAL_USERS on commas — but ONLY at commas
// that actually separate entries. A comma is a separator when the
// segment after it carries the "user:pass" shape (contains ':'), so
// a password containing a comma ("user:pa,ss") is not silently
// truncated to "pa".
func splitLocalUsers(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != ',' || !usersSeparatorAhead(s, i) {
			continue
		}
		parts = append(parts, s[start:i])
		start = i + 1
	}
	return append(parts, s[start:])
}

// usersSeparatorAhead reports whether the comma at s[i] separates
// entries: either the next non-empty comma-delimited segment carries
// the "user:pass" marker ':', or only empty/whitespace segments
// remain (trailing comma).
func usersSeparatorAhead(s string, i int) bool {
	rest := s[i+1:]
	for {
		seg, after, hasComma := strings.Cut(rest, ",")
		if strings.TrimSpace(seg) != "" {
			return strings.Contains(seg, ":")
		}
		if !hasComma {
			return true
		}
		rest = after
	}
}
