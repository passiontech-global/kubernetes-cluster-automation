package kernelfail

import (
	json "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
)

func TestHardwareCorruptedAndFSReadonlyTriggerEscalation(t *testing.T) {
	var mu sync.Mutex
	var reasons []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p escalate.SelfHealPayload
		if err := json.Unmarshal(body, &p); err == nil {
			mu.Lock()
			reasons = append(reasons, p.GuardrailReason)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	proc := filepath.Join(tmp, "proc")
	stateDir := filepath.Join(tmp, "state")
	_ = os.MkdirAll(filepath.Join(proc, "1"), 0o755)
	_ = os.MkdirAll(stateDir, 0o755)
	_ = os.WriteFile(filepath.Join(proc, "meminfo"), []byte("MemTotal: 1024 kB\nHardwareCorrupted: 64 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(proc, "1", "mounts"), []byte("/dev/sda1 / ext4 ro,relatime 0 0\n"), 0o644)

	esc := escalate.New(escalate.Config{WebhookURL: srv.URL, NodeName: "worker-1"})
	st := hoststate.New(stateDir, "", nil, nil)
	r := New(Deps{
		StateDir: stateDir,
		ProcRoot: proc,
		HostRoot: filepath.Join(tmp, "host"),
		NodeName: "worker-1",
		Store:    st,
		Escalate: esc,
	})

	r.updateHardwareHealth()
	r.updateFSReadonlyEvidence()
	esc.Close()

	mu.Lock()
	defer mu.Unlock()
	slices.Sort(reasons)
	want := []string{"FilesystemReadOnly", "HardwareCorrupted"}
	if !slices.Equal(reasons, want) {
		t.Fatalf("escalated reasons=%v want %v", reasons, want)
	}
}
