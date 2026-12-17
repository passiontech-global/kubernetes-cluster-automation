// multiteam_test.go — unit tests for multi-team indexing, cross-team
// CheckWebhook routing, shared bearer auth across teams, per-team
// incremental cache isolation, and partial-team failure resilience.
package concourse

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestNewClientTeamsConfigAndImmutability(t *testing.T) {
	t.Run("teams_takes_precedence_and_dedups_in_order", func(t *testing.T) {
		input := []string{" gsw ", "", "main", "gsw", "  ", "platform"}
		c := mustNewClient(t, Config{
			BaseURL: "https://ci.example.com",
			Team:    "ignored",
			Teams:   input,
		})
		// Mutating caller's slice must not affect the client.
		input[0] = "mutated"

		want := []string{"gsw", "main", "platform"}
		got := c.Teams()
		if !slices.Equal(got, want) {
			t.Fatalf("Teams() = %v, want %v", got, want)
		}
		if c.Team() != "gsw" {
			t.Fatalf("Team() = %q, want %q", c.Team(), "gsw")
		}
		// Mutating returned slice must not affect the client.
		got[0] = "tampered"
		if !slices.Equal(c.Teams(), want) {
			t.Fatalf("Teams() mutated via returned slice: %v", c.Teams())
		}
	})

	t.Run("falls_back_to_single_team_when_teams_empty", func(t *testing.T) {
		c := mustNewClient(t, Config{
			BaseURL: "https://ci.example.com",
			Team:    "platform",
			Teams:   []string{"  ", ""},
		})
		if !slices.Equal(c.Teams(), []string{"platform"}) {
			t.Fatalf("Teams() = %v, want [platform]", c.Teams())
		}
		if c.Team() != "platform" {
			t.Fatalf("Team() = %q, want platform", c.Team())
		}
	})

	t.Run("defaults_to_main_when_both_unset", func(t *testing.T) {
		c := mustNewClient(t, Config{BaseURL: "https://ci.example.com"})
		if !slices.Equal(c.Teams(), []string{"main"}) {
			t.Fatalf("Teams() = %v, want [main]", c.Teams())
		}
		if c.Team() != "main" {
			t.Fatalf("Team() = %q, want main", c.Team())
		}
	})
}

func TestMultiTeamIndexSharedBearerAuthAndCrossTeamDispatch(t *testing.T) {
	var tokenMints atomic.Int32
	var mu sync.Mutex
	var authHeaders []string
	var checkPaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sky/issuer/token" {
			tokenMints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"shared-admin-jwt","expires_in":3600}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/check/webhook") {
			mu.Lock()
			checkPaths = append(checkPaths, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			return
		}

		// Record Authorization header for every ATC GET across all teams.
		mu.Lock()
		authHeaders = append(authHeaders, r.URL.EscapedPath()+"="+r.Header.Get("Authorization"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case "/api/v1/teams/main/pipelines":
			_, _ = w.Write([]byte(`[
				{"name":"pt-app"},
				{"name":"shared-ci"},
				{"name":"old-archived","archived":true}
			]`))
		case "/api/v1/teams/main/pipelines/pt-app/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:passiontech-global/app.git"}}
			]}}`))
		case "/api/v1/teams/main/pipelines/shared-ci/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"shared-repo","type":"git","source":{"uri":"https://github.com/gsw-org/shared.git"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines":
			_, _ = w.Write([]byte(`[
				{"name":"gsw-nx-monorepo"},
				{"name":"shared-ci"},
				{"name":"pr-instanced","instance_vars":{"pr":"42"}}
			]`))
		case "/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:gsw-org/gsw-nx-monorepo.git"}},
				{"name":"pr","type":"github-pr","source":{"repository":"gsw-org/gsw-nx-monorepo"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines/shared-ci/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"shared-repo","type":"git","source":{"uri":"git@github.com:gsw-org/shared.git"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines/pr-instanced/config":
			if r.URL.RawQuery != "vars.pr=%2242%22" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"pr-src","type":"git","source":{"uri":"git@github.com:gsw-org/gsw-nx-monorepo.git"}}
			]}}`))
		case "/api/v1/teams/team%2Falpha/pipelines":
			_, _ = w.Write([]byte(`[{"name":"alpha-pipe"}]`))
		case "/api/v1/teams/team%2Falpha/pipelines/alpha-pipe/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"https://github.com/org/alpha"}}
			]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := mustNewClient(t, Config{
		BaseURL:      srv.URL,
		Teams:        []string{"main", "gsw", "team/alpha"},
		User:         "admin",
		Password:     "secret",
		WebhookToken: "whtok",
		IndexTTL:     time.Hour,
	})

	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("Resources() err = %v", err)
	}
	if len(index) != 7 {
		t.Fatalf("index len = %d (%+v), want 7", len(index), index)
	}
	// One cluster-scoped admin bearer token serves all teams.
	if got := tokenMints.Load(); got != 1 {
		t.Fatalf("token mints = %d, want 1 (shared across all teams)", got)
	}
	mu.Lock()
	for _, h := range authHeaders {
		if !strings.HasSuffix(h, "=Bearer shared-admin-jwt") {
			t.Errorf("unexpected auth header: %s", h)
		}
	}
	mu.Unlock()

	// Both teams watching the SAME repo must BOTH match and dispatch to their own team URLs.
	sharedMatches := c.Match("git", []string{"gsw-org/shared"})
	if len(sharedMatches) != 2 {
		t.Fatalf("shared matches = %+v, want 2 (main + gsw)", sharedMatches)
	}
	for _, r := range sharedMatches {
		if code, err := c.CheckWebhook(t.Context(), r); err != nil || code != http.StatusCreated {
			t.Fatalf("CheckWebhook(%+v) = (%d, %v), want (201, nil)", r, code, err)
		}
	}

	// Instanced pipeline in gsw and path-escaped team/alpha also route to their exact team URLs.
	gswMatches := c.Match("git", []string{"gsw-org/gsw-nx-monorepo"})
	if len(gswMatches) != 2 {
		t.Fatalf("gsw matches = %+v, want 2", gswMatches)
	}
	for _, r := range gswMatches {
		if code, err := c.CheckWebhook(t.Context(), r); err != nil || code != http.StatusCreated {
			t.Fatalf("CheckWebhook(%+v) = (%d, %v), want (201, nil)", r, code, err)
		}
	}
	alphaMatches := c.Match("git", []string{"org/alpha"})
	if len(alphaMatches) != 1 || alphaMatches[0].Team != "team/alpha" {
		t.Fatalf("alpha matches = %+v, want 1 in team/alpha", alphaMatches)
	}
	if code, err := c.CheckWebhook(t.Context(), alphaMatches[0]); err != nil || code != http.StatusCreated {
		t.Fatalf("CheckWebhook(alpha) = (%d, %v), want (201, nil)", code, err)
	}

	mu.Lock()
	gotChecks := slices.Clone(checkPaths)
	mu.Unlock()
	slices.Sort(gotChecks)
	wantChecks := []string{
		"/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/resources/repo/check/webhook?webhook_token=whtok",
		"/api/v1/teams/gsw/pipelines/pr-instanced/resources/pr-src/check/webhook?webhook_token=whtok&vars.pr=%2242%22",
		"/api/v1/teams/gsw/pipelines/shared-ci/resources/shared-repo/check/webhook?webhook_token=whtok",
		"/api/v1/teams/main/pipelines/shared-ci/resources/shared-repo/check/webhook?webhook_token=whtok",
		"/api/v1/teams/team%2Falpha/pipelines/alpha-pipe/resources/repo/check/webhook?webhook_token=whtok",
	}
	if !slices.Equal(gotChecks, wantChecks) {
		t.Fatalf("check webhook URLs:\n got: %v\nwant: %v", gotChecks, wantChecks)
	}
}

func TestMultiTeamIncrementalCacheIsolatesSamePipelineName(t *testing.T) {
	clk := &fakeClock{now: time.Unix(5000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":           `[{"name":"ci","last_updated":100}]`,
		"/api/v1/teams/main/pipelines/ci/config": `{"config":{"resources":[{"name":"r","type":"git","source":{"uri":"org/main-repo"}}]}}`,
		"/api/v1/teams/gsw/pipelines":            `[{"name":"ci","last_updated":100}]`,
		"/api/v1/teams/gsw/pipelines/ci/config":  `{"config":{"resources":[{"name":"r","type":"git","source":{"uri":"org/gsw-repo-v1"}}]}}`,
	})
	c := mustNewClient(t, Config{
		BaseURL:  stub.srv.URL,
		Teams:    []string{"main", "gsw"},
		IndexTTL: time.Minute,
		now:      clk.Now,
	})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("initial Resources: %v", err)
	}
	if stub.hitCount("/api/v1/teams/main/pipelines/ci/config") != 1 ||
		stub.hitCount("/api/v1/teams/gsw/pipelines/ci/config") != 1 {
		t.Fatal("expected initial config fetch for both teams")
	}

	// Expire TTL: main/ci stays at last_updated=100 (cache hit),
	// gsw/ci bumps to 200 (must re-fetch even though pipeline name matches main/ci).
	clk.Advance(2 * time.Minute)
	stub.setRoute("/api/v1/teams/gsw/pipelines", `[{"name":"ci","last_updated":200}]`)
	stub.setRoute("/api/v1/teams/gsw/pipelines/ci/config",
		`{"config":{"resources":[{"name":"r","type":"git","source":{"uri":"org/gsw-repo-v2"}}]}}`)

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("incremental Resources: %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/ci/config"); got != 1 {
		t.Fatalf("main/ci config hits = %d, want 1 (unchanged cache hit)", got)
	}
	if got := stub.hitCount("/api/v1/teams/gsw/pipelines/ci/config"); got != 2 {
		t.Fatalf("gsw/ci config hits = %d, want 2 (re-fetched on last_updated bump)", got)
	}
	if m := c.Match("git", []string{"org/main-repo"}); len(m) != 1 || m[0].Team != "main" {
		t.Fatalf("main match = %+v, want 1 in main", m)
	}
	if m := c.Match("git", []string{"org/gsw-repo-v2"}); len(m) != 1 || m[0].Team != "gsw" {
		t.Fatalf("gsw v2 match = %+v, want 1 in gsw", m)
	}
	if m := c.Match("git", []string{"org/gsw-repo-v1"}); len(m) != 0 {
		t.Fatalf("gsw v1 still matched: %+v", m)
	}
}

func TestMultiTeamPartialFailureColdStartAndRecovery(t *testing.T) {
	origLogger := slog.Default()
	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	clk := &fakeClock{now: time.Unix(6000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":              `[{"name":"pt-ci","last_updated":100}]`,
		"/api/v1/teams/main/pipelines/pt-ci/config": `{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"passiontech-global/app"}}]}}`,
	})
	// gsw does not exist yet on Concourse -> 404.
	stub.fail("/api/v1/teams/gsw/pipelines", http.StatusNotFound)

	c := mustNewClient(t, Config{
		BaseURL:  stub.srv.URL,
		Teams:    []string{"main", "gsw"},
		IndexTTL: time.Minute,
		now:      clk.Now,
	})

	errBefore := testutil.ToFloat64(indexFetchErrorsTotal)
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("cold-start Resources with missing gsw team failed: %v", err)
	}
	if len(index) != 1 || index[0].Team != "main" || index[0].Repo != "passiontech-global/app" {
		t.Fatalf("cold-start index = %+v, want main resource only", index)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal) - errBefore; got != 1 {
		t.Fatalf("indexFetchErrorsTotal delta = %v, want 1 (partial failure recorded)", got)
	}
	if got := testutil.ToFloat64(indexLastRefreshSeconds); got != float64(clk.Now().Unix()) {
		t.Fatalf("indexLastRefreshSeconds = %v, want %v", got, float64(clk.Now().Unix()))
	}
	if !strings.Contains(logBuf.String(), `"team":"gsw"`) {
		t.Fatalf("expected warning log mentioning team gsw, got: %s", logBuf.String())
	}

	// Now gsw is created and populated; after TTL it joins the index cleanly.
	stub.unfail("/api/v1/teams/gsw/pipelines")
	stub.setRoute("/api/v1/teams/gsw/pipelines", `[{"name":"gsw-ci","last_updated":150}]`)
	stub.setRoute("/api/v1/teams/gsw/pipelines/gsw-ci/config",
		`{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"gsw-org/gsw-nx-monorepo"}}]}}`)

	clk.Advance(2 * time.Minute)
	errBeforeRecovery := testutil.ToFloat64(indexFetchErrorsTotal)
	index, err = c.Resources(t.Context())
	if err != nil {
		t.Fatalf("recovery Resources failed: %v", err)
	}
	if len(index) != 2 {
		t.Fatalf("recovery index = %+v, want 2 resources (main + gsw)", index)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal) - errBeforeRecovery; got != 0 {
		t.Fatalf("recovery indexFetchErrorsTotal delta = %v, want 0", got)
	}
	if m := c.Match("git", []string{"gsw-org/gsw-nx-monorepo"}); len(m) != 1 || m[0].Team != "gsw" {
		t.Fatalf("gsw match after recovery = %+v, want 1 in gsw", m)
	}
}

func TestMultiTeamPartialFailurePreservesLastKnownResources(t *testing.T) {
	clk := &fakeClock{now: time.Unix(7000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":              `[{"name":"pt-ci","last_updated":100}]`,
		"/api/v1/teams/main/pipelines/pt-ci/config": `{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"passiontech-global/app"}}]}}`,
		"/api/v1/teams/gsw/pipelines":               `[{"name":"gsw-ci","last_updated":100}]`,
		"/api/v1/teams/gsw/pipelines/gsw-ci/config": `{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"gsw-org/gsw-app"}}]}}`,
	})
	c := mustNewClient(t, Config{
		BaseURL:  stub.srv.URL,
		Teams:    []string{"main", "gsw"},
		IndexTTL: time.Minute,
		now:      clk.Now,
	})

	if idx, err := c.Resources(t.Context()); err != nil || len(idx) != 2 {
		t.Fatalf("initial Resources = (%+v, %v), want 2 resources", idx, err)
	}

	// Across consecutive gsw failures (500 then 403), main refreshes new pipelines
	// while gsw's last-known resources stay intact in the index.
	for i, status := range []int{http.StatusInternalServerError, http.StatusForbidden} {
		clk.Advance(2 * time.Minute)
		stub.fail("/api/v1/teams/gsw/pipelines", status)
		newRepo := fmt.Sprintf("passiontech-global/app-v%d", i+2)
		stub.setRoute("/api/v1/teams/main/pipelines", fmt.Sprintf(`[{"name":"pt-ci","last_updated":%d}]`, 200+i))
		stub.setRoute("/api/v1/teams/main/pipelines/pt-ci/config",
			fmt.Sprintf(`{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":%q}}]}}`, newRepo))

		idx, err := c.Resources(t.Context())
		if err != nil {
			t.Fatalf("status %d: Resources failed: %v", status, err)
		}
		if len(idx) != 2 {
			t.Fatalf("status %d: index = %+v, want 2 (fresh main + carried gsw)", status, idx)
		}
		if m := c.Match("git", []string{newRepo}); len(m) != 1 || m[0].Team != "main" {
			t.Fatalf("status %d: main fresh match = %+v", status, m)
		}
		if m := c.Match("git", []string{"gsw-org/gsw-app"}); len(m) != 1 || m[0].Team != "gsw" {
			t.Fatalf("status %d: gsw carried match = %+v", status, m)
		}
	}

	// Also verify partial failure when gsw's /pipelines succeeds but gsw's /config 500s.
	clk.Advance(2 * time.Minute)
	stub.unfail("/api/v1/teams/gsw/pipelines")
	stub.setRoute("/api/v1/teams/gsw/pipelines", `[{"name":"gsw-ci","last_updated":300}]`)
	stub.fail("/api/v1/teams/gsw/pipelines/gsw-ci/config", http.StatusInternalServerError)
	if idx, err := c.Resources(t.Context()); err != nil || len(idx) != 2 {
		t.Fatalf("gsw config-500 Resources = (%+v, %v), want 2 resources", idx, err)
	}
}

func TestMultiTeamAllTeamsFailReturnsErrorAndServesStale(t *testing.T) {
	clk := &fakeClock{now: time.Unix(8000, 0)}

	t.Run("cold_start_all_fail_errors", func(t *testing.T) {
		stub := newATCStub(t, map[string]string{})
		stub.fail("/api/v1/teams/main/pipelines", http.StatusInternalServerError)
		stub.fail("/api/v1/teams/gsw/pipelines", http.StatusNotFound)

		c := mustNewClient(t, Config{
			BaseURL:     stub.srv.URL,
			Teams:       []string{"main", "gsw"},
			IndexTTL:    time.Minute,
			NegCacheTTL: 3 * time.Second,
			now:         clk.Now,
		})

		errBefore := testutil.ToFloat64(indexFetchErrorsTotal)
		if _, err := c.Resources(t.Context()); err == nil {
			t.Fatal("cold-start Resources with all teams failing = nil, want error")
		} else if !strings.Contains(err.Error(), "main") || !strings.Contains(err.Error(), "gsw") {
			t.Fatalf("error = %q, want both team names mentioned", err.Error())
		}
		if got := testutil.ToFloat64(indexFetchErrorsTotal) - errBefore; got != 1 {
			t.Fatalf("indexFetchErrorsTotal delta = %v, want 1", got)
		}
	})

	t.Run("warm_start_all_fail_serves_stale_and_refresh_errors", func(t *testing.T) {
		stub := newATCStub(t, map[string]string{
			"/api/v1/teams/main/pipelines":              `[{"name":"pt-ci"}]`,
			"/api/v1/teams/main/pipelines/pt-ci/config": `{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"passiontech-global/app"}}]}}`,
			"/api/v1/teams/gsw/pipelines":               `[{"name":"gsw-ci"}]`,
			"/api/v1/teams/gsw/pipelines/gsw-ci/config": `{"config":{"resources":[{"name":"repo","type":"git","source":{"uri":"gsw-org/gsw-app"}}]}}`,
		})
		c := mustNewClient(t, Config{
			BaseURL:            stub.srv.URL,
			Teams:              []string{"main", "gsw"},
			IndexTTL:           time.Minute,
			MinRefreshInterval: 30 * time.Second,
			now:                clk.Now,
		})

		if _, err := c.Resources(t.Context()); err != nil {
			t.Fatalf("warm Resources: %v", err)
		}
		warmRefreshTS := testutil.ToFloat64(indexLastRefreshSeconds)

		clk.Advance(2 * time.Minute)
		stub.fail("/api/v1/teams/main/pipelines", http.StatusInternalServerError)
		stub.fail("/api/v1/teams/gsw/pipelines", http.StatusInternalServerError)

		errBefore := testutil.ToFloat64(indexFetchErrorsTotal)
		idx, err := c.Resources(t.Context())
		if err != nil {
			t.Fatalf("Resources stale fallback err = %v, want nil", err)
		}
		if len(idx) != 2 {
			t.Fatalf("stale index = %+v, want 2 resources", idx)
		}
		if got := testutil.ToFloat64(indexFetchErrorsTotal) - errBefore; got != 1 {
			t.Fatalf("indexFetchErrorsTotal delta = %v, want 1", got)
		}
		if got := testutil.ToFloat64(indexLastRefreshSeconds); got != warmRefreshTS {
			t.Fatalf("indexLastRefreshSeconds moved on total failure: got %v want %v", got, warmRefreshTS)
		}

		// Forced Refresh surfaces the total failure error instead of hiding it.
		clk.Advance(time.Minute)
		if _, err := c.Refresh(t.Context()); err == nil {
			t.Fatal("Refresh with all teams failing = nil, want error")
		}
	})
}
