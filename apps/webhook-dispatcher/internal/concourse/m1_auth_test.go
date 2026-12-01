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
	var minted atomic.Bool
	var calls atomic.Int32
	nowFn := func() time.Time {
		if minted.Load() && calls.Add(1) >= 2 {
			// Second clock read after mint (computing half-TTL margin)
			// jumps past expires = t0 + 1s.
			return t0.Add(5 * time.Second)
		}
		return t0
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sky/issuer/token":
			minted.Store(true)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-short",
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
	a := c.authPtr.Load()
	if a == nil {
		t.Fatal("expected authenticator to be initialized")
	}
	wantExpires := t0.Add(1 * time.Second)
	if !a.refreshAt.Equal(wantExpires) {
		t.Fatalf("refreshAt=%v, want %v (negative half-TTL must clamp margin to 0)", a.refreshAt, wantExpires)
	}
}
