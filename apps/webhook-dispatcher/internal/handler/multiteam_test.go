// multiteam_test.go — handler-level integration tests verifying webhook
// fan-out across multiple Concourse teams, team-attributed structured logs,
// and partial-team failure resilience on the HTTP delivery path.
package handler

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
)

func TestHandlerMultiTeamFanoutAndTeamLogging(t *testing.T) {
	origLogger := slog.Default()
	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	var mu sync.Mutex
	var checks []string

	atc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sky/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/check/webhook") {
			mu.Lock()
			checks = append(checks, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/teams/main/pipelines":
			_, _ = w.Write([]byte(`[{"name":"pt-monorepo"},{"name":"shared-ci"}]`))
		case "/api/v1/teams/main/pipelines/pt-monorepo/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:passiontech-global/pt-monorepo.git"}}
			]}}`))
		case "/api/v1/teams/main/pipelines/shared-ci/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:gsw-org/shared-repo.git"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines":
			_, _ = w.Write([]byte(`[{"name":"gsw-nx-monorepo"},{"name":"shared-ci"}]`))
		case "/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:gsw-org/gsw-nx-monorepo.git"}}
			]}}`))
		case "/api/v1/teams/gsw/pipelines/shared-ci/config":
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"git@github.com:gsw-org/shared-repo.git"}}
			]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer atc.Close()

	client, err := concourse.NewClient(concourse.Config{
		BaseURL:      atc.URL,
		Teams:        []string{"main", "gsw"},
		User:         "admin",
		Password:     "pw",
		WebhookToken: "whtok",
		IndexTTL:     time.Hour,
	})
	if err != nil {
		t.Fatalf("concourse.NewClient: %v", err)
	}
	h := New(testSecret, client)

	sendPush := func(repoFullName, deliveryID string) int {
		body := `{"repository":{"full_name":"` + repoFullName + `"}}`
		req := signedRequest(t, "push", body)
		req.Header.Set("X-GitHub-Delivery", deliveryID)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}

	// 1. Delivery for main-only repo.
	if code := sendPush("passiontech-global/pt-monorepo", "11111111-1111-1111-1111-111111111111"); code != http.StatusAccepted {
		t.Fatalf("main push status = %d, want 202", code)
	}
	// 2. Delivery for gsw-only repo.
	if code := sendPush("gsw-org/gsw-nx-monorepo", "22222222-2222-2222-2222-222222222222"); code != http.StatusAccepted {
		t.Fatalf("gsw push status = %d, want 202", code)
	}
	// 3. Delivery for repo watched by BOTH main and gsw.
	if code := sendPush("gsw-org/shared-repo", "33333333-3333-3333-3333-333333333333"); code != http.StatusAccepted {
		t.Fatalf("shared push status = %d, want 202", code)
	}

	if dropped := h.Wait(t.Context()); dropped != 0 {
		t.Fatalf("Wait dropped %d fan-outs, want 0", dropped)
	}

	mu.Lock()
	gotChecks := slices.Clone(checks)
	mu.Unlock()
	slices.Sort(gotChecks)
	wantChecks := []string{
		"/api/v1/teams/gsw/pipelines/gsw-nx-monorepo/resources/repo/check/webhook",
		"/api/v1/teams/gsw/pipelines/shared-ci/resources/repo/check/webhook",
		"/api/v1/teams/main/pipelines/pt-monorepo/resources/repo/check/webhook",
		"/api/v1/teams/main/pipelines/shared-ci/resources/repo/check/webhook",
	}
	if !slices.Equal(gotChecks, wantChecks) {
		t.Fatalf("dispatched paths:\n got: %v\nwant: %v", gotChecks, wantChecks)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"team":"main"`) || !strings.Contains(logs, `"team":"gsw"`) {
		t.Fatalf("expected structured logs with team=main and team=gsw, got:\n%s", logs)
	}
}

func TestHandlerAcceptsDeliveryWhenOneTeamMissing(t *testing.T) {
	var mu sync.Mutex
	var checks []string

	atc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sky/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/check/webhook") {
			mu.Lock()
			checks = append(checks, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			return
		}
		switch r.URL.Path {
		case "/api/v1/teams/main/pipelines":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"name":"pt-ci"}]`))
		case "/api/v1/teams/main/pipelines/pt-ci/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"config":{"resources":[
				{"name":"repo","type":"git","source":{"uri":"passiontech-global/app"}}
			]}}`))
		default:
			// gsw team does not exist yet -> 404.
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer atc.Close()

	client, err := concourse.NewClient(concourse.Config{
		BaseURL:      atc.URL,
		Teams:        []string{"main", "gsw"},
		User:         "admin",
		Password:     "pw",
		WebhookToken: "whtok",
		IndexTTL:     time.Hour,
	})
	if err != nil {
		t.Fatalf("concourse.NewClient: %v", err)
	}
	h := New(testSecret, client)

	req := signedRequest(t, "push", `{"repository":{"full_name":"passiontech-global/app"}}`)
	req.Header.Set("X-GitHub-Delivery", "44444444-4444-4444-4444-444444444444")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (healthy main team must still dispatch when gsw 404s)", rr.Code)
	}
	if dropped := h.Wait(t.Context()); dropped != 0 {
		t.Fatalf("Wait dropped %d fan-outs", dropped)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(checks, []string{"/api/v1/teams/main/pipelines/pt-ci/resources/repo/check/webhook"}) {
		t.Fatalf("checks = %v", checks)
	}
}
