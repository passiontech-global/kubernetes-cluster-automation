package kubelet_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/kubelet"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestPreRestartCapturesSIGUSR1AndDmesgTailOnEscalation(t *testing.T) {
	var mu sync.Mutex
	var got []escalate.SelfHealPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p escalate.SelfHealPayload
		if err := json.Unmarshal(body, &p); err == nil {
			mu.Lock()
			got = append(got, p)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	e := fixture(t)
	esc := escalate.New(escalate.Config{WebhookURL: srv.URL + "/webhook/selfheal", NodeName: "worker-01"})
	defer esc.Close()
	e.H.Cfg.NodeName = "worker-01"
	e.H.Cfg.Escalate = esc

	// Seed a running containerd PID under ProcDir.
	const ctrPID = 4242
	e.MkStatProc(t, ctrPID, "containerd", "S", "")

	// Seed 45 dmesg lines; capture must keep only the bounded last-30-line tail.
	var dmesgLines []string
	for i := 1; i <= 45; i++ {
		dmesgLines = append(dmesgLines, fmt.Sprintf("[Thu Oct 30 12:00:%02d 2026] dmesg line %02d", i%60, i))
	}
	e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		if name == "dmesg" {
			return strings.Join(dmesgLines, "\n"), nil
		}
		return "", errors.New("unexpected exec")
	}

	// Trigger CtrsockCheck (2 consecutive failures -> restart k0sworker).
	e.SockErrs[e.H.Cfg.CtrSocket] = errors.New("socket timeout")
	chk := wdepstest.Check[*kubelet.CtrsockCheck](e.H, wdeps.CheckCtrSock)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	esc.Close()

	// Verify SIGUSR1 was sent to containerd before k0sworker restart.
	sawUSR1 := false
	for _, k := range e.Kills {
		if k.PID == ctrPID && k.Sig == syscall.SIGUSR1 {
			sawUSR1 = true
			break
		}
	}
	if !sawUSR1 {
		t.Fatalf("expected SIGUSR1 to containerd pid=%d, got kills=%+v", ctrPID, e.Kills)
	}
	if !e.SDRan("restart k0sworker.service") {
		t.Fatalf("expected k0sworker.service restart, got sd cmds=%v", e.SDCmds)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Forensics == nil {
		t.Fatalf("expected 1 escalation payload with forensics, got %+v", got)
	}
	snips := got[0].Forensics.Snippets
	sigSnip := snips["containerd_sigusr1"]
	if !strings.Contains(sigSnip, "/tmp/containerd.4242.stacks.log") {
		t.Fatalf("expected containerd dump path in snippet, got %q", sigSnip)
	}
	dm := snips["dmesg_tail"]
	if strings.Contains(dm, "dmesg line 01") || strings.Contains(dm, "dmesg line 15") {
		t.Fatalf("expected bounded 30-line tail (lines 16..45), got early lines in %q", dm)
	}
	if !strings.Contains(dm, "dmesg line 16") || !strings.Contains(dm, "dmesg line 45") {
		t.Fatalf("expected dmesg lines 16..45 in tail, got %q", dm)
	}
}

func TestPreRestartCaptureFailureNeverBlocksRestart(t *testing.T) {
	e := fixture(t)
	e.HostExec = func(context.Context, time.Duration, string, ...string) (string, error) {
		return "", errors.New("dmesg failed")
	}
	// Make KillFn return error on SIGUSR1 too — restart must still proceed!
	origKill := e.H.Cfg.Seams.Host.KillFn
	e.H.Cfg.Seams.Host.KillFn = func(pid int, sig syscall.Signal) error {
		if sig == syscall.SIGUSR1 {
			return errors.New("eperm")
		}
		return origKill(pid, sig)
	}
	e.MkStatProc(t, 4242, "containerd", "S", "")
	e.SockErrs[e.H.Cfg.CtrSocket] = errors.New("socket timeout")

	chk := wdepstest.Check[*kubelet.CtrsockCheck](e.H, wdeps.CheckCtrSock)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})

	if !e.SDRan("restart k0sworker.service") {
		t.Fatalf("capture failure must NEVER block emergency k0sworker restart; sd cmds=%v", e.SDCmds)
	}
}
