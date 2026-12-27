// escalate_redact_test.go — regression tests for P2 compound-key secret
// redaction in forensic escalation bundles.
package escalate

import (
	"strings"
	"testing"
)

func TestRedactCompoundSecretKeys(t *testing.T) {
	cases := []struct {
		in     string
		secret string
		keep   string
	}{
		{
			in:     "env PGPASSWORD=s3cr3tPGpass host=db.local",
			secret: "s3cr3tPGpass",
			keep:   "host=db.local",
		},
		{
			in:     `R2_SECRET_ACCESS_KEY="r2topsecretvalue" bucket=kine`,
			secret: "r2topsecretvalue",
			keep:   "bucket=kine",
		},
		{
			in:     "TELEGRAM_BOT_TOKEN=123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11 chat=42",
			secret: "ABC-DEF1234ghIkl",
			keep:   "chat=42",
		},
		{
			in:     `{"access_token": "eyJhbGciOiJSUzI1NiJ9.payload.sig", "status": "ok"}`,
			secret: "eyJhbGciOiJSUzI1NiJ9",
			keep:   `"status": "ok"`,
		},
		{
			in:     "aws_access_key_id=AKIAIOSFODNN7EXAMPLE private_key=deadbeef1234",
			secret: "deadbeef1234",
			keep:   "aws_access_key_id=",
		},
	}

	for _, tc := range cases {
		got := Redact(tc.in)
		if strings.Contains(got, tc.secret) {
			t.Errorf("Redact(%q) leaked secret %q -> %q", tc.in, tc.secret, got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Errorf("Redact(%q) missing [REDACTED] marker -> %q", tc.in, got)
		}
		if !strings.Contains(got, tc.keep) {
			t.Errorf("Redact(%q) dropped non-secret %q -> %q", tc.in, tc.keep, got)
		}
	}
}
