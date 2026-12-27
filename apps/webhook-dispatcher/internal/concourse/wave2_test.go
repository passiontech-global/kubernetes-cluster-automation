package concourse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestNormalizeRepoStripsQueryAndFragment(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://github.com/Org/Repo.git?ref=main#readme", "org/repo"},
		{"https://github.com/Org/Repo/?token=secret", "org/repo"},
		{"git@github.com:Org/Repo.git#frag", "org/repo"},
		{"Org/Repo?foo=bar", "org/repo"},
	}
	for _, tc := range cases {
		if got := NormalizeRepo(tc.in); got != tc.want {
			t.Fatalf("NormalizeRepo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIndexTeamsFailedGaugeTracksPartialAndRecovery(t *testing.T) {
	var failTeamB atomic.Bool
	failTeamB.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/teams/team-a/pipelines":
			_, _ = w.Write([]byte(`[{"name":"p1","archived":false}]`))
		case r.URL.Path == "/api/v1/teams/team-a/pipelines/p1/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[{"name":"r1","type":"git","source":{"uri":"https://github.com/org/a.git"}}]}}`))
		case r.URL.Path == "/api/v1/teams/team-b/pipelines":
			if failTeamB.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`[{"name":"p2","archived":false}]`))
		case r.URL.Path == "/api/v1/teams/team-b/pipelines/p2/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[{"name":"r2","type":"git","source":{"uri":"https://github.com/org/b.git"}}]}}`))
		case strings.HasPrefix(r.URL.Path, "/sky/"):
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Config{
		BaseURL:      srv.URL,
		Teams:        []string{"team-a", "team-b"},
		User:         "u",
		Password:     "p",
		WebhookToken: "tok",
		HTTP:         srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if err := c.EnsureIndex(t.Context()); err != nil {
		t.Fatalf("EnsureIndex partial failure should succeed: %v", err)
	}
	if got := testutil.ToFloat64(indexTeamsFailed); got != 1 {
		t.Fatalf("indexTeamsFailed after partial failure = %v, want 1", got)
	}

	failTeamB.Store(false)
	c.mu.Lock()
	c.lastFullFetchedAt = c.lastFullFetchedAt.Add(-c.minRefreshInterval())
	c.lastForceRefreshAt = c.lastForceRefreshAt.Add(-c.minRefreshInterval())
	c.mu.Unlock()
	if err := c.RefreshIndex(t.Context()); err != nil {
		t.Fatalf("RefreshIndex recovery: %v", err)
	}
	if got := testutil.ToFloat64(indexTeamsFailed); got != 0 {
		t.Fatalf("indexTeamsFailed after recovery = %v, want 0", got)
	}
}

type panicRoundTripper struct{}

func (panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	panic("synthetic roundtripper panic")
}

func TestIndexTeamsFailedGaugeUpdatedOnPanic(t *testing.T) {
	indexTeamsFailed.Set(0)
	c, err := NewClient(Config{
		BaseURL:      "http://concourse.example.invalid",
		Teams:        []string{"team-a", "team-b"},
		User:         "u",
		Password:     "p",
		WebhookToken: "tok",
		HTTP:         &http.Client{Transport: panicRoundTripper{}},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	err = c.RefreshIndex(t.Context())
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("RefreshIndex err = %v, want panic error", err)
	}
	if got := testutil.ToFloat64(indexTeamsFailed); got != 2 {
		t.Fatalf("indexTeamsFailed after panic = %v, want 2", got)
	}
}

func TestClientCloseCancelsInFlightFetch(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sky/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/api/v1/teams/main/pipelines" {
			select {
			case <-started:
			default:
				close(started)
			}
			<-r.Context().Done()
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c, err := NewClient(Config{
		BaseURL:      srv.URL,
		Team:         "main",
		User:         "u",
		Password:     "p",
		WebhookToken: "tok",
		HTTP:         srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	callerCtx, callerCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer callerCancel()
	if err := c.EnsureIndex(callerCtx); err == nil {
		t.Fatal("expected cold-start EnsureIndex deadline error")
	}
	<-started

	closeCtx, closeCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer closeCancel()
	if err := c.Close(closeCtx); err != nil {
		t.Fatalf("Client.Close: %v", err)
	}
	// Closing is idempotent and subsequent fetches fail fast with context.Canceled.
	if err := c.Close(closeCtx); err != nil {
		t.Fatalf("second Client.Close: %v", err)
	}
	if err := c.EnsureIndex(t.Context()); err == nil {
		t.Fatal("expected EnsureIndex after Close to fail")
	}
}

func TestZeroValueClientCloseAndEnsureShutdownCtxNoRace(t *testing.T) {
	for range 50 {
		var c Client
		var wg sync.WaitGroup
		wg.Add(2)
		ctxCh := make(chan context.Context, 1)
		go func() {
			defer wg.Done()
			ctxCh <- c.ensureShutdownCtx()
		}()
		go func() {
			defer wg.Done()
			_ = c.Close(t.Context())
		}()
		wg.Wait()
		gotCtx := <-ctxCh
		if gotCtx == nil {
			t.Fatal("ensureShutdownCtx returned nil")
		}
		select {
		case <-gotCtx.Done():
		default:
			t.Fatal("expected shutdown context to be canceled after Close")
		}
	}
}
