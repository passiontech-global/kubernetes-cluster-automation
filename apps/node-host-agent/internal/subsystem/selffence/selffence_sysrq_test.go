// selffence_sysrq_test.go — tests for P1 #6: enabling kernel.sysrq (| 0x80)
// before /proc/sysrq-trigger, reboot(2) fallback, and InNetNS(1) wrapping.
package selffence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

func TestTriggerFenceEnablesSysRqAndFallsBackToReboot(t *testing.T) {
	t.Run("enables kernel.sysrq bit 0x80 when 0 and writes b", func(t *testing.T) {
		proc := t.TempDir()
		ctl := filepath.Join(proc, "sys", "kernel", "sysrq")
		trig := filepath.Join(proc, "sysrq-trigger")
		if err := os.MkdirAll(filepath.Dir(ctl), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ctl, []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(trig, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		var rebootCalled atomic.Bool
		sf, err := New(Config{
			Base:     subframe.Base{HostRoot: t.TempDir(), ProcRoot: proc},
			NodeName: "worker-1",
			Enabled:  true,
			RebootFn: func(int) error {
				rebootCalled.Store(true)
				return nil
			},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		if err := sf.triggerFence(context.Background()); err != nil {
			t.Fatalf("triggerFence: %v", err)
		}
		if rebootCalled.Load() {
			t.Fatal("reboot(2) fallback should not run when SysRq succeeds")
		}
		gotCtl, _ := os.ReadFile(ctl)
		if strings.TrimSpace(string(gotCtl)) != "128" {
			t.Fatalf("kernel.sysrq = %q, want 128", strings.TrimSpace(string(gotCtl)))
		}
		gotTrig, _ := os.ReadFile(trig)
		if string(gotTrig) != "b" {
			t.Fatalf("sysrq-trigger = %q, want b", string(gotTrig))
		}
	})

	t.Run("falls back to unix.Reboot(LINUX_REBOOT_CMD_RESTART) when sysrq missing", func(t *testing.T) {
		proc := t.TempDir()
		var gotCmd int
		sf, err := New(Config{
			Base:     subframe.Base{HostRoot: t.TempDir(), ProcRoot: proc},
			NodeName: "worker-1",
			Enabled:  true,
			RebootFn: func(cmd int) error {
				gotCmd = cmd
				return nil
			},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		if err := sf.triggerFence(context.Background()); err != nil {
			t.Fatalf("triggerFence fallback: %v", err)
		}
		if gotCmd != unix.LINUX_REBOOT_CMD_RESTART {
			t.Fatalf("RebootFn cmd = %#x, want LINUX_REBOOT_CMD_RESTART (%#x)", gotCmd, unix.LINUX_REBOOT_CMD_RESTART)
		}
	})
}

func TestSelfFenceInNetNSWrapsPeerDialAndListener(t *testing.T) {
	var netnsCalls atomic.Int32
	var healthy atomic.Bool
	healthy.Store(true)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"node":"peer-1","api_healthy":true,"checked_at":"2026-12-07T11:00:00Z"}`))
	}))
	defer peer.Close()

	sf, err := New(Config{
		Base:     subframe.Base{HostRoot: t.TempDir()},
		NodeName: "worker-1",
		Enabled:  true,
		Peers:    []string{peer.URL},
		InNetNSFn: func(pid int, fn func() error) error {
			if pid != 1 {
				t.Errorf("InNetNS pid = %d, want 1", pid)
			}
			netnsCalls.Add(1)
			return fn()
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sf.queryOnePeer(context.Background(), peer.URL)
	if netnsCalls.Load() == 0 {
		t.Fatal("expected peer dial to execute inside InNetNS(1)")
	}
}
