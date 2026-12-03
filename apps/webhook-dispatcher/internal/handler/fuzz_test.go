// fuzz_test.go — fuzz tests for pre-verification log sanitization and pre-auth limits.
package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func FuzzLogSafe(f *testing.F) {
	seeds := []string{
		"",
		"12345678-1234-1234-1234-1234567890ab",
		"abc\n\r\t\x00def",
		strings.Repeat("a", 128),
		"user@host/path?query=1",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		out := logSafe(raw)
		if len(out) > 64 {
			t.Fatalf("logSafe(%q) len=%d > 64", raw, len(out))
		}
		for i := 0; i < len(out); i++ {
			c := out[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' || c == '-' || c == '.' || c == '_') {
				t.Fatalf("logSafe(%q) emitted unsafe byte %q at %d", raw, c, i)
			}
		}
	})
}

func TestPreAuthPerIPLimitAndCleanup(t *testing.T) {
	h := New(testSecret, &fakeBackend{})
	validSig := "sha256=" + strings.Repeat("a", 64)

	// Hold DefaultMaxPreAuthPerIP (128) concurrent pre-auth slots for 192.0.2.10.
	releases := make([]func(), 0, DefaultMaxPreAuthPerIP)
	for i := range DefaultMaxPreAuthPerIP {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
		req.RemoteAddr = "192.0.2.10:12345"
		rel, ok := h.acquirePreAuth(rec, req, "del", "push")
		if !ok {
			t.Fatalf("slot %d rejected unexpectedly", i)
		}
		releases = append(releases, rel)
	}

	// Next request from the same IP (different port) must be refused with 503.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", strings.NewReader(`{}`))
	req.RemoteAddr = "192.0.2.10:54321"
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-Hub-Signature-256", validSig)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("same-IP 9th request status=%d want 503", rec.Code)
	}

	// A different IP must still be admitted.
	recOther := httptest.NewRecorder()
	reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	reqOther.RemoteAddr = "192.0.2.11:12345"
	relOther, ok := h.acquirePreAuth(recOther, reqOther, "del", "push")
	if !ok {
		t.Fatalf("different IP rejected unexpectedly")
	}
	relOther()

	// Release all slots and verify map cleanup (idempotent double release too).
	for _, rel := range releases {
		rel()
		rel()
	}
	h.preAuth.ipMu.Lock()
	remaining := len(h.preAuth.byIP)
	h.preAuth.ipMu.Unlock()
	if remaining != 0 {
		t.Fatalf("preAuth.byIP len=%d want 0 after release", remaining)
	}
}

func TestPreAuthReadDeadline(t *testing.T) {
	h := New(testSecret, &fakeBackend{})
	h.preAuth.deadline = 40 * time.Millisecond

	srv := httptest.NewServer(h)
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pw.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/webhook", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("a", 64))

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("slow pre-auth body status=%d want 400", resp.StatusCode)
	}
}
