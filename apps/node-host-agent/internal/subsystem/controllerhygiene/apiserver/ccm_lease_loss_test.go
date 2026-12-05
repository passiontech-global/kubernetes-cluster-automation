// ccm_lease_loss_test.go — unit tests for CheckCCMLeaseLoss (journal window
// counting, observe vs enforce HAProxy drain + companion backends + shutdown
// sessions, last-standing fence, fail-closed journal/missing-socket handling,
// and 2-clean-cycle recovery).
package apiserver_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

func ccmFailLine(i int) string {
	return "Nov 30 12:00:00 ctl-01 k0s[123]: component=cloud-controller-manager msg=\"Failed to renew lease kube-system/cloud-controller-manager: timeout #" + string(rune('0'+i)) + "\""
}

type fakeHAProxy struct {
	mu       sync.Mutex
	statCSV  string
	commands []string
}

func (f *fakeHAProxy) dial(_ context.Context, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c2.Close() }()
		rd := bufio.NewReader(c2)
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		f.mu.Lock()
		f.commands = append(f.commands, cmd)
		stat := f.statCSV
		f.mu.Unlock()
		if cmd == "show stat" {
			_, _ = c2.Write([]byte(stat))
		}
	}()
	return c1, nil
}

func (f *fakeHAProxy) snapshotCmds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func runCCMCheck(e *env) {
	apiserver.NewCCMLeaseLoss(e.H.Deps).Run(context.Background())
}

func TestCCMLeaseLossThresholdAndObserveOnly(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.CCMLeaseLoss.Enabled = true
	e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeObserve
	e.H.Cfg.CCMLeaseLoss.MaxFailures = 3
	dialed := false
	e.H.Cfg.HAProxyDialFn = func(context.Context, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("unexpected dial in observe mode")
	}

	// 2 hits + 1 unrelated "Failed to renew lease" (wrong component) => clean.
	e.Journal = strings.Join([]string{
		ccmFailLine(1),
		ccmFailLine(2),
		`Nov 30 12:00:01 ctl-01 k0s[123]: component=kube-scheduler msg="Failed to renew lease"`,
	}, "\n")
	check := apiserver.NewCCMLeaseLoss(e.H.Deps)
	check.Run(context.Background())
	if e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("unexpected latch below MaxFailures=3")
	}
	if v := promtest.ToFloat64(e.H.CCMLeaseLoss); v != 0 {
		t.Fatalf("CCMLeaseLoss gauge = %v, want 0", v)
	}

	// 3 hits => latch + gauge=1, observe-only never dials HAProxy or restarts k0scontroller.
	e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")
	check.Run(context.Background())
	if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("expected StateCCMLeaseLoss latch at 3 hits")
	}
	if v := promtest.ToFloat64(e.H.CCMLeaseLoss); v != 1 {
		t.Fatalf("CCMLeaseLoss gauge = %v, want 1", v)
	}
	if dialed {
		t.Fatal("observe mode must not dial HAProxy")
	}
	if len(e.Rst) != 0 {
		t.Fatalf("ccm-lease-loss must never restart k0scontroller, got %v", e.Rst)
	}
}

func TestCCMLeaseLossEnforceDrainAndTwoCycleRecovery(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Hub.SelfAPI = "10.10.0.11:6443"
	e.H.Cfg.Hub.PeerAPI = "10.10.0.12:6443"
	e.H.Cfg.CCMLeaseLoss.Enabled = true
	e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeEnforce
	e.H.Cfg.CCMLeaseLoss.MaxFailures = 3
	e.H.Cfg.CCMLeaseLoss.RecoverCycles = 2
	e.H.Cfg.CCMLeaseLoss.BackendName = "api_local_back"
	e.H.Cfg.CCMLeaseLoss.CompanionBackends = []string{"konnectivity_local_back", "k0sjoin_local_back"}
	e.H.Cfg.CCMLeaseLoss.Servers = []watchdogconf.APIBackend{
		{Name: "ctl-01", Addr: "10.10.0.11:6443"},
		{Name: "ctl-02", Addr: "10.10.0.12:6443"},
	}

	hp := &fakeHAProxy{
		statCSV: "# pxname,svname,status,addr,\n" +
			"api_local_back,ctl-01,UP,10.10.0.11:6443,\n" +
			"api_local_back,ctl-02,UP,10.10.0.12:6443,\n" +
			"api_local_back,ctl-03,MAINT,10.10.0.13:6443,\n" +
			"api_local_back,BACKEND,UP,,\n",
	}
	e.H.Cfg.HAProxyDialFn = hp.dial

	e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")
	check := apiserver.NewCCMLeaseLoss(e.H.Deps)
	check.Run(context.Background())

	if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("expected StateCCMLeaseLoss latch")
	}
	if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "ctl-01" {
		t.Fatalf("FileCCMLeaseDrained = %q, want ctl-01", got)
	}
	if len(e.Rst) != 0 {
		t.Fatalf("ccm-lease-loss must never restart k0scontroller, got %v", e.Rst)
	}

	cmds := strings.Join(hp.snapshotCmds(), "\n")
	for _, want := range []string{
		"show stat",
		"disable server api_local_back/ctl-01",
		"shutdown sessions server api_local_back/ctl-01",
		"disable server konnectivity_local_back/ctl-01",
		"shutdown sessions server konnectivity_local_back/ctl-01",
		"disable server k0sjoin_local_back/ctl-01",
		"shutdown sessions server k0sjoin_local_back/ctl-01",
	} {
		if !strings.Contains(cmds, want) {
			t.Fatalf("missing HAProxy command %q in:\n%s", want, cmds)
		}
	}
	if strings.Contains(cmds, "ctl-02") || strings.Contains(cmds, "ctl-03") {
		t.Fatalf("must not touch peer or unrelated server in:\n%s", cmds)
	}

	// Clean cycle 1: still latched + still drained (need 2 clean cycles).
	e.Journal = "healthy log line\n"
	check.Run(context.Background())
	if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("latch cleared after only 1 clean cycle, want 2")
	}
	if v := promtest.ToFloat64(e.H.CCMLeaseLoss); v != 1 {
		t.Fatalf("gauge during recovering = %v, want 1", v)
	}
	if strings.Contains(strings.Join(hp.snapshotCmds(), "\n"), "enable server") {
		t.Fatal("re-enabled server after only 1 clean cycle")
	}

	// Clean cycle 2: re-enable ctl-01 only, clear marker + latch + gauge.
	check.Run(context.Background())
	if e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("expected StateCCMLeaseLoss cleared after 2 clean cycles")
	}
	if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "" {
		t.Fatalf("expected FileCCMLeaseDrained cleared, got %q", got)
	}
	if v := promtest.ToFloat64(e.H.CCMLeaseLoss); v != 0 {
		t.Fatalf("gauge after recovery = %v, want 0", v)
	}
	cmds = strings.Join(hp.snapshotCmds(), "\n")
	for _, want := range []string{
		"enable server api_local_back/ctl-01",
		"enable server konnectivity_local_back/ctl-01",
		"enable server k0sjoin_local_back/ctl-01",
	} {
		if !strings.Contains(cmds, want) {
			t.Fatalf("missing HAProxy enable %q in:\n%s", want, cmds)
		}
	}
	if strings.Contains(cmds, "enable server api_local_back/ctl-03") {
		t.Fatalf("must not re-enable unrelated server ctl-03:\n%s", cmds)
	}
}

func TestCCMLeaseLossLastStandingFenceAndFailClosed(t *testing.T) {
	t.Run("last_standing_peer_down_fences_drain", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.SelfAPI = "10.10.0.11:6443"
		e.H.Cfg.Hub.PeerAPI = "10.10.0.12:6443"
		e.H.Cfg.CCMLeaseLoss.Enabled = true
		e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeEnforce
		hp := &fakeHAProxy{
			statCSV: "# pxname,svname,status,addr,\n" +
				"api_local_back,ctl-01,UP,10.10.0.11:6443,\n" +
				"api_local_back,ctl-02,DOWN,10.10.0.12:6443,\n",
		}
		e.H.Cfg.HAProxyDialFn = hp.dial
		e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")

		runCCMCheck(e)
		if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
			t.Fatal("latch should still enter when fenced")
		}
		if e.H.State.ReadString(cdeps.FileCCMLeaseDrained) != "" {
			t.Fatal("must not write FileCCMLeaseDrained when fenced")
		}
		if strings.Contains(strings.Join(hp.snapshotCmds(), "\n"), "disable server") {
			t.Fatal("last-standing fence failed: issued disable server")
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "fence_skip")); v != 1 {
			t.Fatalf("fence_skip action = %v, want 1", v)
		}
	})

	t.Run("missing_socket_and_journal_error_fail_safe", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.SelfAPI = "10.10.0.11:6443"
		e.H.Cfg.Hub.PeerAPI = "10.10.0.12:6443"
		e.H.Cfg.CCMLeaseLoss.Enabled = true
		e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeEnforce
		e.H.Cfg.CCMLeaseLoss.RecoverCycles = 1
		e.H.Cfg.HAProxyDialFn = func(context.Context, string) (net.Conn, error) {
			return nil, os.ErrNotExist
		}
		e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")

		check := apiserver.NewCCMLeaseLoss(e.H.Deps)
		check.Run(context.Background())
		if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
			t.Fatal("expected latch even when HAProxy socket missing")
		}
		if e.H.State.ReadString(cdeps.FileCCMLeaseDrained) != "" {
			t.Fatal("unexpected drain marker when socket missing")
		}

		// Now simulate unreadable journal: must fail closed and keep latch.
		e.JErr = errors.New("journald unavailable")
		check.Run(context.Background())
		if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
			t.Fatal("unreadable journal cleared active latch")
		}
		if v := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "aborted")); v != 1 {
			t.Fatalf("aborted cycles = %v, want 1", v)
		}
	})

	t.Run("transient_recover_failure_keeps_latch_and_gauge", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.SelfAPI = "10.10.0.11:6443"
		e.H.Cfg.Hub.PeerAPI = "10.10.0.12:6443"
		e.H.Cfg.CCMLeaseLoss.Enabled = true
		e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeEnforce
		e.H.Cfg.CCMLeaseLoss.MaxFailures = 3
		e.H.Cfg.CCMLeaseLoss.RecoverCycles = 1
		e.H.Cfg.CCMLeaseLoss.BackendName = "api_local_back"
		e.H.Cfg.CCMLeaseLoss.Servers = []watchdogconf.APIBackend{
			{Name: "ctl-01", Addr: "10.10.0.11:6443"},
			{Name: "ctl-02", Addr: "10.10.0.12:6443"},
		}
		hp := &fakeHAProxy{
			statCSV: "# pxname,svname,status,addr,\n" +
				"api_local_back,ctl-01,UP,10.10.0.11:6443,\n" +
				"api_local_back,ctl-02,UP,10.10.0.12:6443,\n" +
				"api_local_back,BACKEND,UP,,\n",
		}
		e.H.Cfg.HAProxyDialFn = hp.dial
		e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")

		check := apiserver.NewCCMLeaseLoss(e.H.Deps)
		check.Run(context.Background())
		if e.H.State.ReadString(cdeps.FileCCMLeaseDrained) != "ctl-01" {
			t.Fatalf("expected drain marker ctl-01")
		}

		// Clear journal so recovery is attempted, but fail HAProxy dial transiently.
		e.Journal = "healthy log line\n"
		e.H.Cfg.HAProxyDialFn = func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		check.Run(context.Background())
		if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
			t.Fatal("latch cleared while HAProxy backend re-enable failed")
		}
		if v := promtest.ToFloat64(e.H.CCMLeaseLoss); v != 1 {
			t.Fatalf("gauge cleared while backend still drained: got %v, want 1", v)
		}
		if e.H.State.ReadString(cdeps.FileCCMLeaseDrained) != "ctl-01" {
			t.Fatal("drain marker cleared on transient HAProxy error")
		}
	})

	t.Run("uses_JournalTextGrep", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.CCMLeaseLoss.Enabled = true
		var gotArgs []string
		orig := e.H.Cfg.HostExecFn
		e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, timeout time.Duration,
			name string, args ...string) (string, error) {
			if name == "journalctl" && len(args) > 0 && args[0] == "-u" {
				gotArgs = append([]string(nil), args...)
			}
			return orig(ctx, combined, timeout, name, args...)
		}
		check := apiserver.NewCCMLeaseLoss(e.H.Deps)
		check.Run(context.Background())
		joined := strings.Join(gotArgs, " ")
		if !strings.Contains(joined, "--grep=Failed to renew lease") {
			t.Fatalf("ccm_lease_loss did not use JournalTextGrep: args=%v", gotArgs)
		}
	})

	t.Run("named_lb_vip_row_excluded_from_peer_quorum_and_pickLocalServer", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Hub.SelfAPI = "10.10.0.11:6443"
		e.H.Cfg.Hub.PeerAPI = "10.10.0.12:6443"
		e.H.Cfg.CCMLeaseLoss.Enabled = true
		e.H.Cfg.CCMLeaseLoss.Mode = cdeps.ModeEnforce
		e.H.Cfg.CCMLeaseLoss.MaxFailures = 3
		e.H.Cfg.CCMLeaseLoss.BackendName = "api_local_back"
		e.H.Cfg.CCMLeaseLoss.Servers = []watchdogconf.APIBackend{
			// Listed before real local server with same SelfAPI host IP in HAProxy VIP setups.
			{Name: "api_datahub_lb", Addr: "10.10.0.11:6443"},
			{Name: "ctl-01", Addr: "10.10.0.11:6443"},
			{Name: "ctl-02", Addr: "10.10.0.12:6443"},
		}
		// Only api_datahub_lb (VIP row ending in _lb) and local ctl-01 are UP; ctl-02 is DOWN.
		// Last-standing fence MUST still block drain because api_datahub_lb is NOT a real peer,
		// and pickLocalServer MUST NOT select api_datahub_lb even if PeerAPI were UP.
		hp := &fakeHAProxy{
			statCSV: "# pxname,svname,status,addr,\n" +
				"api_local_back,api_datahub_lb,UP,10.10.0.11:6443,\n" +
				"api_local_back,ctl-01,UP,10.10.0.11:6443,\n" +
				"api_local_back,ctl-02,DOWN,10.10.0.12:6443,\n" +
				"api_local_back,BACKEND,UP,,\n",
		}
		e.H.Cfg.HAProxyDialFn = hp.dial
		e.Journal = strings.Join([]string{ccmFailLine(1), ccmFailLine(2), ccmFailLine(3)}, "\n")

		check := apiserver.NewCCMLeaseLoss(e.H.Deps)
		check.Run(context.Background())

		if e.H.State.ReadString(cdeps.FileCCMLeaseDrained) != "" {
			t.Fatalf("named VIP row api_datahub_lb fooled last-standing fence into draining: commands=%v", hp.commands)
		}
		if v := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "fence_skip")); v != 1 {
			t.Fatalf("fence_skip=%v want 1 when only _lb VIP row + local server are UP", v)
		}

		// When ctl-02 is UP alongside api_datahub_lb, drain must target ctl-01 (not api_datahub_lb).
		hp.statCSV = "# pxname,svname,status,addr,\n" +
			"api_local_back,api_datahub_lb,UP,10.10.0.11:6443,\n" +
			"api_local_back,ctl-01,UP,10.10.0.11:6443,\n" +
			"api_local_back,ctl-02,UP,10.10.0.12:6443,\n" +
			"api_local_back,BACKEND,UP,,\n"
		check.Run(context.Background())
		if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "ctl-01" {
			t.Fatalf("drained server=%q want ctl-01 (must skip api_datahub_lb)", got)
		}
	})
}
