package providers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
)

// TestContaboPostThenGetNotSticky verifies that issuing a POST power action
// (stop/start) followed by GET instance status polls sends exact POST then GET
// HTTP methods — proving zero sticky-POST pycurl regression.
func TestContaboPostThenGetNotSticky(t *testing.T) {
	var mu sync.Mutex
	var reqLog []string
	instanceStatus := "running"

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "want POST", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-123"}`))
	}))
	defer authSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqLog = append(reqLog, r.Method+" "+r.URL.Path)
		st := instanceStatus
		mu.Unlock()

		switch {
		case r.URL.Path == "/compute/instances" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_pagination": map[string]any{"totalPages": 1},
				"data": []map[string]any{
					{
						"instanceId":  3507437,
						"name":        "vmi3507437",
						"displayName": "vmi3507437",
						"status":      st,
						"ipConfig":    map[string]any{"v4": map[string]any{"ip": "147.93.159.10"}},
					},
				},
			})
		case r.URL.Path == "/compute/instances/3507437" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"instanceId": 3507437, "name": "vmi3507437", "status": st},
				},
			})
		case r.URL.Path == "/compute/instances/3507437/actions/stop" && r.Method == http.MethodPost:
			mu.Lock()
			instanceStatus = "stopped"
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.URL.Path == "/compute/instances/3507437/actions/start" && r.Method == http.MethodPost:
			mu.Lock()
			instanceStatus = "running"
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer apiSrv.Close()

	sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
		"api-url":       apiSrv.URL,
		"auth-url":      authSrv.URL,
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "user",
		"password":      "pw",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Contabo connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "vmi3507437", "off"); err != nil {
		t.Fatalf("SetPowerStatus off: %v", err)
	}
	st, err := sess.GetPowerStatus(t.Context(), "3507437")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after off = (%q, %v)", st, err)
	}
	if err := sess.SetPowerStatus(t.Context(), "147.93.159.10", "on"); err != nil {
		t.Fatalf("SetPowerStatus on by IP: %v", err)
	}
	st, err = sess.GetPowerStatus(t.Context(), "vmi3507437")
	if err != nil || st != fencing.PowerOn {
		t.Fatalf("GetPowerStatus after on = (%q, %v)", st, err)
	}

	mu.Lock()
	logJoined := strings.Join(reqLog, " | ")
	mu.Unlock()
	if !strings.Contains(logJoined, "POST /compute/instances/3507437/actions/stop | GET /compute/instances/3507437") {
		t.Fatalf("expected non-sticky POST then GET, got: %s", logJoined)
	}
}

func TestDatahubPostThenGetAndIPResolution(t *testing.T) {
	var mu sync.Mutex
	var reqLog []string
	powerState := "running"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tmc-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		reqLog = append(reqLog, r.Method+" "+r.URL.Path)
		ps := powerState
		mu.Unlock()

		switch {
		case r.URL.Path == "/portal/vps/services" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"vpsid":       52,
						"hostname":    "datahub-gsw-worker-nonprod-01",
						"ips":         []string{"103.186.101.23"},
						"power_state": ps,
						"status":      1,
					},
				},
				"total": 1,
			})
		case r.URL.Path == "/portal/vps/services/52" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vpsid":       52,
				"hostname":    "datahub-gsw-worker-nonprod-01",
				"ips":         []string{"103.186.101.23"},
				"power_state": ps,
			})
		case r.URL.Path == "/portal/vps/services/52/action" && r.Method == http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if body["action"] == "stop" {
				powerState = "stopped"
			} else if body["action"] == "start" {
				powerState = "running"
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.Error(w, "bad "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	sess, err := DatahubSpec().Connect(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"api-key":       "tmc-secret",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Datahub connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "103.186.101.23", "off"); err != nil {
		t.Fatalf("SetPowerStatus off: %v", err)
	}
	st, err := sess.GetPowerStatus(t.Context(), "52")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after off = (%q, %v)", st, err)
	}

	mu.Lock()
	logJoined := strings.Join(reqLog, " | ")
	mu.Unlock()
	if !strings.Contains(logJoined, "POST /portal/vps/services/52/action | GET /portal/vps/services/52") {
		t.Fatalf("expected non-sticky POST then GET, got: %s", logJoined)
	}
}

func TestVirtualizorLifecycle(t *testing.T) {
	status := "1"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("apikey") != "vk" || q.Get("apipass") != "vp" || q.Get("api") != "json" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch q.Get("act") {
		case "listvs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vs": map[string]any{
					"54": map[string]any{
						"vpsid":    "54",
						"hostname": "datahub-gsw-controller-nonprod-01",
						"ips":      map[string]any{"0": "103.186.101.25"},
					},
				},
			})
		case "start":
			if q.Get("do") == "1" {
				status = "1"
				_, _ = w.Write([]byte(`{"done":true}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": status})
		case "poweroff":
			if q.Get("do") == "1" {
				status = "0"
				_, _ = w.Write([]byte(`{"done":true}`))
				return
			}
			http.Error(w, "missing do=1", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"api-key":       "vk",
		"api-pass":      "vp",
		"insecure":      "true",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Virtualizor connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "datahub-gsw-controller-nonprod-01", "off"); err != nil {
		t.Fatalf("poweroff: %v", err)
	}
	st, err := sess.GetPowerStatus(t.Context(), "103.186.101.25")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after poweroff = (%q, %v)", st, err)
	}
	outlets, err := sess.List(t.Context())
	if err != nil || len(outlets) != 1 || outlets[0].ID != "54" {
		t.Fatalf("List = (%+v, %v)", outlets, err)
	}
}
