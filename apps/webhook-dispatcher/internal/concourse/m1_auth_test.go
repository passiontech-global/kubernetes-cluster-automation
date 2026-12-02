package concourse

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthRefreshAtClampsNegativeHalfTTL(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	var mints atomic.Int32
	var calls atomic.Int32
	nowFn := func() time.Time {
		switch calls.Add(1) {
		case 1:
			// First clock read at line 386 (computing expires = t0 + 1s).
			return t0
		case 2:
			// Second clock read after mint (computing half-TTL margin)
			// jumps past expires = t0 + 1s.
			return t0.Add(5 * time.Second)
		default:
			// Subsequent calls sit at t0 + 2s: past expires (t0 + 1s),
			// before the unclamped negative-half-TTL refreshAt (t0 + 3s).
			return t0.Add(2 * time.Second)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sky/issuer/token":
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-short-" + string(rune('0'+n)),
				"token_type":   "bearer",
				"expires_in":   1,
			})
		case "/api/v1/teams/main/x":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, Team: "main", User: "u", Password: "p", now: nowFn}
	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.getJSON(t.Context(), "/api/v1/teams/main/x", &out); err != nil {
		t.Fatalf("getJSON failed: %v", err)
	}
	if c.authPtr.Load() == nil {
		t.Fatal("expected authenticator to be initialized")
	}
	// At t0 + 2s (> expires = t0 + 1s), clamped margin=0 forces a re-mint
	// instead of serving an expired token until t0 + 3s.
	if err := c.getJSON(t.Context(), "/api/v1/teams/main/x", &out); err != nil {
		t.Fatalf("second getJSON failed: %v", err)
	}
	if got := mints.Load(); got != 2 {
		t.Fatalf("mints=%d, want 2 (negative half-TTL must clamp margin to 0)", got)
	}
}
