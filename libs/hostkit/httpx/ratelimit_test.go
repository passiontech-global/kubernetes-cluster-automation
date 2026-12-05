package httpx

import "testing"

func TestContainsHTTPCodeToken(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		lower string
		code  string
		want  bool
	}{
		{name: "exact", lower: "429", code: "429", want: true},
		{name: "prefix space", lower: "http 429", code: "429", want: true},
		{name: "suffix space", lower: "429 too many requests", code: "429", want: true},
		{name: "equals delimiter", lower: "status=429, retry", code: "429", want: true},
		{name: "parens", lower: "upstream error (429)", code: "429", want: true},
		{name: "underscore", lower: "err_429_throttled", code: "429", want: true},
		{name: "reject prefix digit", lower: "code 14290", code: "429", want: false},
		{name: "reject suffix digit", lower: "code 4291", code: "429", want: false},
		{name: "reject both digits", lower: "id 14291", code: "429", want: false},
		{name: "reject suffix letter", lower: "latency 429ms", code: "429", want: false},
		{name: "reject prefix letter", lower: "version v429", code: "429", want: false},
		{name: "second occurrence valid", lower: "id=14290 status=429", code: "429", want: true},
		{name: "empty lower", lower: "", code: "429", want: false},
		{name: "empty code", lower: "status 429", code: "", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ContainsHTTPCodeToken(tc.lower, tc.code); got != tc.want {
				t.Fatalf("ContainsHTTPCodeToken(%q, %q) = %v, want %v", tc.lower, tc.code, got, tc.want)
			}
		})
	}
}

func TestIsRateLimitMessage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		msg  string
		want bool
	}{
		{"", false},
		{"transient network timeout", false},
		{"request id 14290 timed out", false},
		{"error code 4291 invalid", false},
		{"latency 429ms exceeded", false},
		{"429 Too Many Requests from vault", true},
		{"provider returned status 429", true},
		{"429 urn:ietf:params:acme:error:rateLimited", true},
		{"API rate limit exceeded", true},
		{"ACME rate-limit reached", true},
		{"upstream rate_limit hit", true},
		{"RateLimitExceeded", true},
		{"TooManyRequests: slow down", true},
		{"ThrottlingException: Rate exceeded", true},
	}
	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			t.Parallel()
			if got := IsRateLimitMessage(tc.msg); got != tc.want {
				t.Fatalf("IsRateLimitMessage(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}
