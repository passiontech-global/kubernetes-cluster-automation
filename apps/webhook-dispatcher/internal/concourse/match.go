// match.go — the repo-identity half of the index: NormalizeRepo
// (every GitHub repo spelling -> lowercase "org/repo"), the source
// decode fetchIndex runs per resource, and the O(1)
// (type, repo) -> resources lookup Match serves per delivery.
// See fetch.go for the pipeline/config fetch and instance_vars query encoding.
package concourse

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"slices"
	"strings"
	"unicode/utf8"
)

// indexKey keys the lookup map: one entry per (resource type, repo)
// pair. A delivery's match is then a handful of map hits instead of a
// linear scan of every resource in the team on every webhook.
type indexKey struct {
	typ  string
	repo string
}

// newLookup builds the (type, repo) -> resources map for a freshly
// fetched index. Called once per publish, not once per delivery.
func newLookup(index []Resource) map[indexKey][]Resource {
	lookup := make(map[indexKey][]Resource, len(index))
	for _, r := range index {
		k := indexKey{r.Type, r.Repo}
		lookup[k] = append(lookup[k], r)
	}
	return lookup
}

// Match returns the current index's resources of wantType whose repo
// is one of repos — the O(1) lookup the handler's per-delivery match
// runs on, over the map newLookup built at the last fetch publish.
// Returned Resource values are copies: callers cannot reach the
// client's snapshot. Repos are visited in sorted order so the result
// order is deterministic (equal inputs, equal output — helps logs and
// tests; the fan-out itself is order-insensitive).
func (c *Client) Match(wantType string, repos []string) []Resource {
	if len(repos) == 0 {
		return nil
	}
	if len(repos) == 1 {
		c.mu.RLock()
		res := slices.Clone(c.lookup[indexKey{wantType, repos[0]}])
		c.mu.RUnlock()
		return res
	}
	ordered := repos
	if !isStrictlySorted(repos) {
		var stackBuf [8]string
		if len(repos) <= len(stackBuf) {
			ordered = stackBuf[:len(repos)]
			copy(ordered, repos)
		} else {
			ordered = slices.Clone(repos)
		}
		slices.Sort(ordered)
		ordered = slices.Compact(ordered)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var matched []Resource
	for _, repo := range ordered {
		matched = append(matched, c.lookup[indexKey{wantType, repo}]...)
	}
	return matched
}

func isStrictlySorted(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}

// source is the slice of a resource's source config the index needs:
// git-type resources carry the repo in "uri", github-pr resources in
// "repository". A struct rather than map[string]any: the decode keeps
// encoding/json's tolerance for every other key a resource type
// carries (interval, check_every, ...) and skips the per-resource map
// allocation — a whole-team index decode used to build a map per
// resource only to fish out one string.
type source struct {
	URI        string `json:"uri"`
	Repository string `json:"repository"`
}

// UnmarshalJSONFrom decodes Concourse resource source configs without
// failing the team index when a custom resource stores a non-string
// value (object, array, number, bool, null) under "uri" or
// "repository", or carries arbitrary extra keys.
func (s *source) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	switch dec.PeekKind() {
	case jsontext.KindNull:
		*s = source{}
		_, err := dec.ReadToken()
		return err
	case jsontext.KindBeginObject:
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
	default:
		// PeekKind returns KindInvalid on syntactic/IO errors;
		// ReadToken surfaces that error instead of a SemanticError.
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		return &json.SemanticError{JSONKind: tok.Kind()}
	}
	*s = source{}
	for dec.PeekKind() != jsontext.KindEndObject {
		key, err := dec.ReadToken()
		if err != nil {
			return err
		}
		switch key.String() {
		case "uri":
			if dec.PeekKind() == jsontext.KindString {
				val, err := dec.ReadToken()
				if err != nil {
					return err
				}
				s.URI = val.String()
				continue
			}
		case "repository":
			if dec.PeekKind() == jsontext.KindString {
				val, err := dec.ReadToken()
				if err != nil {
					return err
				}
				s.Repository = val.String()
				continue
			}
		}
		if err := dec.SkipValue(); err != nil {
			return err
		}
	}
	_, err := dec.ReadToken()
	return err
}

// sourceRepo pulls the repo identity out of a resource's source;
// "uri" wins when both keys are present (a github-pr resource with a
// git uri checks out via the uri), the same precedence the map-based
// decode had.
func sourceRepo(s source) string {
	if s.URI != "" {
		return s.URI
	}
	return s.Repository
}

// NormalizeRepo reduces a GitHub repo identifier — scp-like SSH
// (git@github.com:org/repo.git), ssh:// or HTTPS URL
// (ssh://git@github.com[:port]/org/repo[.git],
// https://github.com[:port]/org/repo[.git]) or bare "org/repo" — to
// the lowercase "org/repo" form used for equality matching.
//
// The "github.com" prefix is stripped only where github.com can
// actually be the host: at the start of the string, or immediately
// after "://" (scheme separator) or "@" (scp user marker), AND only
// when "/" or ":" follows (path or scp separator). Anywhere else —
// "git.github.com", "notgithub.com", "github.com.evil.com", a mention
// inside a path — the match is part of a longer hostname or of the
// path, and the input must NOT collapse to "org/repo" or it would
// match resources it has no business matching.
func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || c >= utf8.RuneSelf {
			return strings.ToLower(s)
		}
	}
	return s
}

func NormalizeRepo(s string) string {
	// Lowercase and strip the trailing ".git" up front: the host
	// match and the suffix strip are both case-sensitive, and an
	// upper-cased "GitHub.COM"/"Repo.GIT" must still normalize.
	// TrimRight (not a single TrimSuffix) so "org/repo//" does not
	// keep a stray trailing slash past the host strip below.
	s = toLowerFast(strings.TrimSpace(s))
	s = strings.TrimRight(s, "/")
	s = strings.TrimSuffix(s, ".git")
	// "org/repo/.git" leaves a trailing "/" behind the ".git" strip —
	// trim again so the path tail does not carry a stray slash.
	s = strings.TrimRight(s, "/")
	// Scan every occurrence of "github.com": the FIRST literal match
	// is not necessarily the host — "github.com.evil.com/git@github.com:org/repo"
	// has a lookalike in front of a real host. The first occurrence
	// that passes the boundary check wins; if none does, every match
	// was part of a longer hostname or of a path, and the input must
	// NOT collapse to "org/repo".
	for i := strings.Index(s, "github.com"); i >= 0; {
		// Host boundary: start of string, or right after the scheme
		// separator or a user marker — and the host must be followed
		// by the path separator ("/") or the scp separator (":").
		atHost := i == 0 ||
			strings.HasSuffix(s[:i], "://") || strings.HasSuffix(s[:i], "@")
		rest := s[i+len("github.com"):]
		if atHost && hostInAuthority(s[:i]) && rest != "" &&
			(rest[0] == '/' || rest[0] == ':') {
			return normalizeRepoRest(s[:i], rest)
		}
		next := i + len("github.com")
		j := strings.Index(s[next:], "github.com")
		if j < 0 {
			break
		}
		i = next + j
	}
	if !strings.Contains(s, "://") && !strings.ContainsRune(s, '@') && !strings.Contains(s, "github.com") {
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(s[:i], "/"), ".git"), "/")
		}
	}
	return s
}

// hostInAuthority reports whether a "github.com" match at the end of
// prefix sits in the URL authority component — no '/' between the
// last "://" (or the string start) and the match. The "@" boundary
// check alone is not enough: "https://evil.com/git@github.com:org/repo"
// has a literal "git@" right before the match, but that "@" lives in
// the URL PATH, not the userinfo — without this guard the lookalike
// host collapses the whole URL to "org/repo" and matches resources
// it has no business matching.
func hostInAuthority(prefix string) bool {
	auth := prefix
	if k := strings.Index(auth, "://"); k >= 0 && !strings.ContainsAny(auth[:k], "/?#") {
		auth = auth[k+3:]
	}
	return !strings.ContainsAny(auth, "/?#")
}

// normalizeRepoRest strips the host's separator (scp colon, or an
// embedded :port on URL forms) and returns the trailing path.
// prefix is everything before the host match; rest starts at the
// "/" or ":" that confirmed the host boundary.
func normalizeRepoRest(prefix, rest string) string {
	if rest[0] == ':' {
		rest = rest[1:]
		// What the colon means depends on the syntax around the
		// host:
		//   scheme://[user@]host:port/path — a :<digits>/ segment
		//     is a TCP port to drop;
		//   host:port/path with no user part — likewise a port;
		//   user@host:path (scp-like, "git@github.com:…") — the
		//     colon IS the path separator, so an all-numeric
		//     first segment is an org, not a port.
		// Scp-like = a user@ part ahead of the host with no "//"
		// authority marker before it.
		scpLike := strings.ContainsRune(prefix, '@') &&
			!strings.Contains(prefix, "//")
		if !scpLike {
			j := 0
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j > 0 && j < len(rest) && rest[j] == '/' {
				rest = rest[j:]
			}
		}
	}
	rest = strings.TrimLeft(rest, "/")
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(rest[:i], "/"), ".git"), "/")
	}
	return rest
}
