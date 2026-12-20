package kernelfail

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
)

func TestKernelHungTasksCapturesTop5DStateAndWchanClass(t *testing.T) {
	var (
		mu       sync.Mutex
		received []escalate.SelfHealPayload
	)
	gotCh := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p escalate.SelfHealPayload
		if err := json.UnmarshalRead(r.Body, &p); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		select {
		case gotCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := kfixture(t)
	procRoot := t.TempDir()
	f.r.deps.ProcRoot = procRoot

	// Seed 6 D-state tasks (5 remote_storage + 1 kernel_other) and 1 healthy S task.
	for _, pid := range []int{101, 102, 103, 104, 105, 106, 107} {
		dir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		state := "D"
		wchan := "nfs_wait_on_request"
		if pid == 106 {
			wchan = "futex_wait_queue"
		}
		if pid == 107 {
			state = "S"
		}
		stat := fmt.Sprintf("%d (worker-%d) %s 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n", pid, pid, state)
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "wchan"), []byte(wchan+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stack"), []byte("[<0>] "+wchan+"+0x10/0x20\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	esc := escalate.New(escalate.Config{
		WebhookURL: srv.URL,
		NodeName:   "node-a",
	})
	defer esc.Close()
	f.r.deps.Escalate = esc

	f.r.deps.Store.Enter(latchdefs.LatchDStateStorm, "count=6 runtime=0 wchan_class=remote_storage")
	f.r.updateHungTasks(context.Background())

	select {
	case <-gotCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for escalation payload")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("got %d payloads, want 1", len(received))
	}
	p := received[0]
	if p.GuardrailReason != "KernelHungTasks" {
		t.Fatalf("reason = %q, want KernelHungTasks", p.GuardrailReason)
	}
	if !strings.Contains(p.EvidenceSummary, "wchan_class=remote_storage") {
		t.Fatalf("missing wchan_class=remote_storage in summary: %q", p.EvidenceSummary)
	}
	if p.Forensics == nil {
		t.Fatal("expected ForensicBundle")
	}
	if len(p.Forensics.Snippets) != 5 {
		t.Fatalf("got %d pid snippets, want top 5: %+v", len(p.Forensics.Snippets), p.Forensics.Snippets)
	}
	if got := p.Forensics.Snippets["pid-101-worker-101"]; !strings.Contains(got, "nfs_wait_on_request") {
		t.Fatalf("unexpected snippet pid-101-worker-101: %q", got)
	}
	if meta := f.r.deps.Store.LatchMeta(latchdefs.LatchDStateStorm); meta != "wchan_class=remote_storage" {
		t.Fatalf("LatchMeta = %q, want wchan_class=remote_storage", meta)
	}
}

func TestKernelHungTasksPersistsWchanClassWithoutEscalateAndClearsOnExit(t *testing.T) {
	f := kfixture(t)
	procRoot := t.TempDir()
	f.r.deps.ProcRoot = procRoot
	f.r.deps.Escalate = nil

	dir := filepath.Join(procRoot, "201")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte("201 (worker) D 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wchan"), []byte("rpc_wait_bit\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f.r.deps.Store.Enter(latchdefs.LatchDStateStorm, "")
	f.r.updateHungTasks(context.Background())

	if meta := f.r.deps.Store.LatchMeta(latchdefs.LatchDStateStorm); meta != "wchan_class=remote_storage" {
		t.Fatalf("LatchMeta without Escalate = %q, want wchan_class=remote_storage", meta)
	}
	f.r.deps.Store.Exit(latchdefs.LatchDStateStorm, nil)
	if meta := f.r.deps.Store.LatchMeta(latchdefs.LatchDStateStorm); meta != "" {
		t.Fatalf("LatchMeta after Exit = %q, want empty", meta)
	}
}
