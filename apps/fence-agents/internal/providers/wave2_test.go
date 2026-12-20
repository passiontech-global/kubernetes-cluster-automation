package providers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
)

func TestContaboHidesErrorBodyAndEscapesID(t *testing.T) {
	const secretMarker = "SECRET_CONTABO_WAF_ECHO_TOKEN"
	var mu sync.Mutex
	var gotEscapedPath string
	var statusToReturn = http.StatusForbidden

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/instances":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"instanceId": "inst/1?x=2#frag", "name": "node-a", "status": "running"},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/compute/instances/"):
			mu.Lock()
			gotEscapedPath = r.URL.EscapedPath()
			st := statusToReturn
			mu.Unlock()
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"error":"echoed ` + secretMarker + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess, err := connectContabo(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"auth-url":      srv.URL + "/token",
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "u",
		"password":      "p",
	})
	if err != nil {
		t.Fatalf("connectContabo: %v", err)
	}
	defer func() { _ = sess.Close() }()

	err = sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "node-a", "off")
	if err == nil {
		t.Fatal("expected error from HTTP 403")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("contabo error leaked response body: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 in error, got: %v", err)
	}

	wantPath := "/compute/instances/" + url.PathEscape("inst/1?x=2#frag") + "/actions/stop"
	mu.Lock()
	got := gotEscapedPath
	mu.Unlock()
	if got != wantPath {
		t.Fatalf("escaped path = %q, want %q", got, wantPath)
	}
}

func TestDatahubHidesErrorBodyAndEscapesID(t *testing.T) {
	const secretMarker = "SECRET_DATAHUB_WAF_ECHO_TOKEN"
	var mu sync.Mutex
	var gotEscapedPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/portal/vps/services":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "svc/9?a=b#c", "hostname": "node-b", "status": "running"},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/portal/vps/services/"):
			mu.Lock()
			gotEscapedPath = r.URL.EscapedPath()
			mu.Unlock()
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html>` + secretMarker + `</html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess, err := connectDatahub(t.Context(), map[string]string{
		"api-url": srv.URL,
		"api-key": "dk",
		"action":  "off",
	})
	if err != nil {
		t.Fatalf("connectDatahub: %v", err)
	}
	defer func() { _ = sess.Close() }()

	err = sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "node-b", "off")
	if err == nil {
		t.Fatal("expected error from HTTP 502")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("datahub error leaked response body: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("expected HTTP 502 in error, got: %v", err)
	}

	wantPath := "/portal/vps/services/" + url.PathEscape("svc/9?a=b#c") + "/action"
	mu.Lock()
	got := gotEscapedPath
	mu.Unlock()
	if got != wantPath {
		t.Fatalf("escaped path = %q, want %q", got, wantPath)
	}
}
