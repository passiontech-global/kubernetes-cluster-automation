// Package k8sname provides DNS-1123 63-byte label and 253-byte subdomain
// sanitizers and bounded truncators with deterministic short SHA-256 suffixes
// for Kubernetes object, Job, Backup, and Event names.
//
// Like the rest of libs/hostkit, k8sname is stdlib-only (depguard:
// hostkit-stdlib-only).
package k8sname

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxLabelLen is the RFC-1123 maximum byte length for a single DNS label.
	MaxLabelLen = 63
	// MaxSubdomainLen is the RFC-1123 maximum byte length for a DNS subdomain.
	MaxSubdomainLen = 253

	defaultFallback = "item"
)

// ShortHash8 returns the first 8 lowercase hex characters of the SHA-256
// digest of s for deterministic collision-avoidance suffixes.
func ShortHash8(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// SanitizeLabelRaw lowercases s and replaces runs of non-DNS-1123 characters
// with a single hyphen, trimming leading and trailing hyphens. Returns "" when
// s contains no ASCII alphanumeric characters.
func SanitizeLabelRaw(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if isLowerAlnum(c) {
			b.WriteByte(c)
			prevDash = false
			continue
		}
		if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// IsValidDNS1123Label reports whether s is a valid RFC-1123 DNS label
// (1..63 lowercase ASCII alphanumeric or '-' bytes, starting and ending with
// an alphanumeric byte).
func IsValidDNS1123Label(s string) bool {
	if len(s) == 0 || len(s) > MaxLabelLen {
		return false
	}
	if !isLowerAlnum(s[0]) || !isLowerAlnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

// IsValidDNS1123Subdomain reports whether s is a valid RFC-1123 DNS subdomain
// (1..253 bytes consisting of dot-separated valid DNS-1123 labels).
func IsValidDNS1123Subdomain(s string) bool {
	if len(s) == 0 || len(s) > MaxSubdomainLen {
		return false
	}
	for lbl := range strings.SplitSeq(s, ".") {
		if !IsValidDNS1123Label(lbl) {
			return false
		}
	}
	return true
}

// SanitizeLabel converts s into a lowercase DNS-1123 label (without length
// truncation), replacing invalid characters with collapsed hyphens and falling
// back to fallback (or "item") when empty.
func SanitizeLabel(s, fallback string) string {
	if clean := SanitizeLabelRaw(s); clean != "" {
		return clean
	}
	if fb := SanitizeLabelRaw(fallback); fb != "" {
		return fb
	}
	return defaultFallback
}

// DNSLabelWithHash sanitizes name to a valid DNS-1123 label bounded to maxLen
// bytes (clamped to [1, MaxLabelLen], with <=0 defaulting to MaxLabelLen). If
// truncation is needed, a deterministic 8-hex SHA-256 suffix of the original
// name is appended so distinct overlong inputs do not collide.
func DNSLabelWithHash(name string, maxLen int) string {
	return TruncateLabelWithHash(SanitizeLabel(name, defaultFallback), name, maxLen)
}

// TruncateLabelWithHash bounds an already-sanitized DNS-1123 label clean to
// maxLen bytes (<=0 or >MaxLabelLen clamps to MaxLabelLen). If len(clean)
// exceeds maxLen, a deterministic ShortHash8(hashInput) suffix is appended.
func TruncateLabelWithHash(clean, hashInput string, maxLen int) string {
	if maxLen <= 0 || maxLen > MaxLabelLen {
		maxLen = MaxLabelLen
	}
	if len(clean) <= maxLen {
		return clean
	}
	hash := ShortHash8(hashInput)
	if maxLen <= len(hash) {
		return hash[:maxLen]
	}
	if maxLen == len(hash)+1 {
		return hash
	}
	budget := maxLen - len(hash) - 1
	cut := strings.TrimRight(clean[:budget], "-")
	if cut == "" {
		return hash
	}
	return cut + "-" + hash
}

// TruncateLabel combines prefix and name into a valid DNS-1123 label bounded
// to maxLen bytes (<=0 or >63 clamps to MaxLabelLen), appending a deterministic
// short SHA-256 suffix when truncated.
func TruncateLabel(prefix, name string, maxLen int) string {
	p := SanitizeLabelRaw(prefix)
	n := SanitizeLabelRaw(name)
	switch {
	case p == "" && n == "":
		return DNSLabelWithHash(defaultFallback, maxLen)
	case p == "":
		return DNSLabelWithHash(name, maxLen)
	case n == "":
		return DNSLabelWithHash(prefix, maxLen)
	default:
		return TruncateLabelWithHash(p+"-"+n, prefix+"\x00"+name, maxLen)
	}
}

// TruncateLabelWithSuffix formats "<sanitized-name>-<sanitized-suffix>" as a
// valid DNS-1123 label bounded to maxLen bytes (<=0 or >63 clamps to MaxLabelLen),
// preserving suffix intact and truncating name with a deterministic short
// SHA-256 hash when the combined length exceeds maxLen.
func TruncateLabelWithSuffix(name, suffix string, maxLen int) string {
	if maxLen <= 0 || maxLen > MaxLabelLen {
		maxLen = MaxLabelLen
	}
	suf := SanitizeLabelRaw(suffix)
	if suf == "" {
		return DNSLabelWithHash(name, maxLen)
	}
	cleanName := SanitizeLabel(name, defaultFallback)
	if len(cleanName)+1+len(suf) <= maxLen {
		return cleanName + "-" + suf
	}
	avail := maxLen - len(suf) - 1
	if avail <= 0 {
		return TruncateLabelWithHash(cleanName+"-"+suf, name+"\x00"+suffix, maxLen)
	}
	return TruncateLabelWithHash(cleanName, name, avail) + "-" + suf
}

func sanitizeSubdomainRaw(s string) string {
	var labels []string
	for raw := range strings.SplitSeq(s, ".") {
		clean := SanitizeLabelRaw(raw)
		if clean == "" {
			continue
		}
		if len(clean) > MaxLabelLen {
			clean = TruncateLabelWithHash(clean, raw, MaxLabelLen)
		}
		labels = append(labels, clean)
	}
	return strings.Join(labels, ".")
}

// SanitizeSubdomain converts s into a lowercase DNS-1123 subdomain, sanitizing
// each dot-separated segment and capping any overlong segment to MaxLabelLen
// via DNSLabelWithHash. Falls back to fallback (or "item") if empty.
func SanitizeSubdomain(s, fallback string) string {
	if out := sanitizeSubdomainRaw(s); out != "" {
		return out
	}
	if out := sanitizeSubdomainRaw(fallback); out != "" {
		return out
	}
	return defaultFallback
}

// TruncateSubdomain sanitizes name to a valid DNS-1123 subdomain bounded to
// maxLen bytes (<=0 or >253 clamps to MaxSubdomainLen), enforcing the 63-byte
// per-label limit and appending a deterministic short SHA-256 label suffix when
// the overall subdomain exceeds maxLen.
func TruncateSubdomain(name string, maxLen int) string {
	if maxLen <= 0 || maxLen > MaxSubdomainLen {
		maxLen = MaxSubdomainLen
	}
	clean := SanitizeSubdomain(name, defaultFallback)
	if len(clean) <= maxLen {
		return clean
	}
	hash := ShortHash8(name)
	if maxLen <= len(hash) {
		return hash[:maxLen]
	}
	if maxLen == len(hash)+1 {
		return hash
	}
	budget := maxLen - len(hash) - 1
	cut := strings.TrimRight(clean[:budget], ".-")
	if cut == "" {
		return hash
	}
	return cut + "." + hash
}

// EventName formats an RFC-1123 valid Kubernetes Event metadata.name of the
// form "<sanitized-prefix>.<8-hex-hash>.<unix-nano-hex>" guaranteed to stay
// within 253 bytes total and 63 bytes per DNS label.
func EventName(prefix, uniqueKey string, now time.Time) string {
	keyInput := uniqueKey
	if keyInput == "" {
		keyInput = prefix
	}
	suffix := "." + ShortHash8(keyInput) + "." + strconv.FormatUint(uint64(now.UnixNano()), 16)
	budget := MaxSubdomainLen - len(suffix)
	clean := SanitizeSubdomain(prefix, "event")
	if len(clean) > budget {
		clean = strings.TrimRight(clean[:budget], ".-")
		if clean == "" {
			clean = "event"
		}
	}
	return clean + suffix
}
