package hostctx

import (
	json "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
)

func TestDepsFromEnvEscalateDisabledAndEnabled(t *testing.T) {
	for _, k := range []string{
		envnames.EnvEscalateWebhookURL,
		envnames.EnvEscalateWebhookToken,
		envnames.EnvEscalateTimeout,
		envnames.EnvEscalateCooldown,
	} {
		t.Setenv(k, "")
	}
	dOff := DepsFromEnv(EnvParams{NodeName: "n1"})
	defer dOff.Close()
	if dOff.Escalate.Enabled() {
		t.Fatal("expected Escalate disabled when URL env unset")
	}

	var mu sync.Mutex
	var got []escalate.SelfHealPayload
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p escalate.SelfHealPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		got = append(got, p)
		auth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	t.Setenv(envnames.EnvEscalateWebhookURL, srv.URL+"/webhook/selfheal")
	t.Setenv(envnames.EnvEscalateWebhookToken, "tok-123")
	t.Setenv(envnames.EnvEscalateTimeout, "2s")
	t.Setenv(envnames.EnvEscalateCooldown, "1m")

	dOn := DepsFromEnv(EnvParams{NodeName: "n1"})
	if !dOn.Escalate.Enabled() {
		t.Fatal("expected Escalate enabled when URL env set")
	}
	if !dOn.Escalate.ReportLatch("hostmetrics", "HardwareCorrupted", "n1", "edac ue=1", "cordon node") {
		t.Fatal("expected ReportLatch to enqueue")
	}
	dOn.Close()

	mu.Lock()
	defer mu.Unlock()
	if auth != "Bearer tok-123" {
		t.Fatalf("auth=%q want Bearer tok-123", auth)
	}
	if len(got) != 1 || got[0].GuardrailReason != "HardwareCorrupted" || got[0].TargetName != "n1" {
		t.Fatalf("unexpected payloads: %+v", got)
	}
}
