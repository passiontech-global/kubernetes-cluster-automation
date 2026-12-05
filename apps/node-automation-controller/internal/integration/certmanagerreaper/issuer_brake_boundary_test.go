package certmanagerreaper

import (
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestACMERateLimitTokenBoundary(t *testing.T) {
	t.Run("rejects unrelated numeric substrings containing 429", func(t *testing.T) {
		for _, msg := range []string{
			"dial tcp 10.0.0.5:14290: connection refused",
			"error code 4291 while probing solver",
			"port=4290 timed out",
		} {
			if hasACMERateLimitSignal(msg) {
				t.Fatalf("hasACMERateLimitSignal(%q) = true, want false (false positive on 429 substring)", msg)
			}
			ch := testutil.Unstructured(challengeGVR.GroupVersion().WithKind("Challenge"), "apps", "ch-num", map[string]any{
				"status": map[string]any{"reason": msg},
			})
			if objectHasACMERateLimit(ch) {
				t.Fatalf("objectHasACMERateLimit(%q) = true, want false", msg)
			}
		}
	})

	t.Run("accepts bounded 429 token and ACME rate limit phrases", func(t *testing.T) {
		for _, msg := range []string{
			"429 Too Many Requests",
			"urn:ietf:params:acme:error:rateLimited",
			"HTTP status=429 from directory",
		} {
			if !hasACMERateLimitSignal(msg) {
				t.Fatalf("hasACMERateLimitSignal(%q) = false, want true", msg)
			}
		}
	})
}
