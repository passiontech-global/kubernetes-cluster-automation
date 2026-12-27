package apiserver_test

import (
	"bufio"
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
)

func TestCCMLeaseLossDrainArbitrationRespectsOtherOwner(t *testing.T) {
	e := fixture(t)
	ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
	e.H.DrainLedger = ledger

	var mu sync.Mutex
	var cmds []string
	csv := "# pxname,svname,status,addr\n" +
		"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
		"api_local_back,ctl-02,UP,10.0.0.2:6443\n"
	dialFn := func(_ context.Context, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			buf := make([]byte, 512)
			n, _ := c2.Read(buf)
			cmd := strings.TrimSpace(string(buf[:n]))
			mu.Lock()
			cmds = append(cmds, cmd)
			mu.Unlock()
			if cmd == "show stat" {
				_, _ = c2.Write([]byte(csv))
			} else if strings.Contains(cmd, "k0sjoin_local_back") {
				_, _ = c2.Write([]byte("No such server\n"))
			}
		}()
		return c1, nil
	}

	e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
		Enabled:           true,
		Window:            30 * time.Minute,
		MaxFailures:       2,
		Mode:              "enforce",
		RecoverCycles:     1,
		SocketPath:        "/unused",
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back", "k0sjoin_local_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
	}
	e.H.Cfg.HAProxyDialFn = dialFn
	e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"

	chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
	e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
		"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"
	chk.Run(context.Background())

	if got := ledger.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("primary owners=%v want [ccm_lease_loss]", got)
	}
	// k0sjoin_local_back replied "No such server" -> must not be recorded in ledger!
	if got := ledger.Owners("k0sjoin_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("missing companion should not enter ledger: %v", got)
	}

	// Simulate apiprober also claiming ctl-01 on api_local_back (but not companion).
	if err := ledger.EnterFrom("api_local_back", "ctl-01", hoststate.HAProxyOwnerAPIProber); err != nil {
		t.Fatal(err)
	}

	e.Now = e.Now.Add(35 * time.Minute)
	e.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean"
	chk.Run(context.Background())

	mu.Lock()
	gotCmds := strings.Join(cmds, "\n")
	mu.Unlock()
	if strings.Contains(gotCmds, "enable server api_local_back/ctl-01") {
		t.Fatalf("must NOT enable primary while apiprober owns lock:\n%s", gotCmds)
	}
	if strings.Contains(gotCmds, "enable server konnectivity_local_back/ctl-01") {
		t.Fatalf("must NOT enable companion while apiprober still holds primary:\n%s", gotCmds)
	}
	// Because apiprober did NOT claim konnectivity_local_back, ccm_lease_loss
	// keeps its sole-owned companion claim so konnectivity_local_back/ctl-01
	// is never orphaned in MAINT.
	if got := ledger.Owners("konnectivity_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("sole-owned companion claim must remain tracked, got %v", got)
	}
	if got := ledger.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("remaining primary owners=%v want [apiprober]", got)
	}
}

func TestCCMLeaseLossMissingCompanionNoSuchBackendNoPhantomOwner(t *testing.T) {
	e := fixture(t)
	ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
	e.H.DrainLedger = ledger

	csv := "# pxname,svname,status,addr\n" +
		"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
		"api_local_back,ctl-02,UP,10.0.0.2:6443\n"
	dialFn := func(_ context.Context, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			line, err := bufio.NewReader(c2).ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			switch {
			case cmd == "show stat":
				_, _ = c2.Write([]byte(csv))
			case strings.Contains(cmd, "k0sjoin_local_back"):
				_, _ = c2.Write([]byte("No such backend.\n"))
			}
		}()
		return c1, nil
	}

	e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
		Enabled:           true,
		Window:            30 * time.Minute,
		MaxFailures:       2,
		Mode:              "enforce",
		RecoverCycles:     1,
		SocketPath:        "/unused",
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back", "k0sjoin_local_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
	}
	e.H.Cfg.HAProxyDialFn = dialFn
	e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"

	chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
	e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
		"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"
	chk.Run(context.Background())

	if got := ledger.Owners("k0sjoin_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("missing backend must not enter ledger: %v", got)
	}

	e.Now = e.Now.Add(35 * time.Minute)
	e.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean"
	chk.Run(context.Background())

	if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "" {
		t.Fatalf("FileCCMLeaseDrained=%q want empty after clean recovery", got)
	}
	if snap := ledger.Snapshot(); len(snap) != 0 {
		t.Fatalf("missing backend fabricated phantom claim on recovery: %v", snap)
	}
}

func TestCCMLeaseLossPrimaryOKCompanionFailKeepsMarkerAndRetries(t *testing.T) {
	e := fixture(t)
	ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
	e.H.DrainLedger = ledger

	var mu sync.Mutex
	var cmds []string
	failCompEnable := true
	csv := "# pxname,svname,status,addr\n" +
		"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
		"api_local_back,ctl-02,UP,10.0.0.2:6443\n"
	dialFn := func(_ context.Context, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			line, err := bufio.NewReader(c2).ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			mu.Lock()
			cmds = append(cmds, cmd)
			shouldFail := failCompEnable && cmd == "enable server konnectivity_local_back/ctl-01"
			mu.Unlock()
			switch {
			case cmd == "show stat":
				_, _ = c2.Write([]byte(csv))
			case shouldFail:
				_, _ = c2.Write([]byte("socket temporarily busy\n"))
			}
		}()
		return c1, nil
	}

	e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
		Enabled:           true,
		Window:            30 * time.Minute,
		MaxFailures:       2,
		Mode:              "enforce",
		RecoverCycles:     1,
		SocketPath:        "/unused",
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
	}
	e.H.Cfg.HAProxyDialFn = dialFn
	e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"

	chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
	e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
		"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"
	chk.Run(context.Background())

	// Recovery cycle 1: primary enables, companion fails -> FileCCMLeaseDrained & StateCCMLeaseLoss MUST remain!
	e.Now = e.Now.Add(35 * time.Minute)
	e.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean"
	chk.Run(context.Background())

	if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "ctl-01" {
		t.Fatalf("FileCCMLeaseDrained=%q want ctl-01 while companion enable failed", got)
	}
	if !e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("StateCCMLeaseLoss cleared despite failed companion enable")
	}
	if got := ledger.Owners("api_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("primary should be released, got %v", got)
	}
	if got := ledger.Owners("konnectivity_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("companion ownership lost before retry: %v", got)
	}

	// Recovery cycle 2: companion fault clears -> retries companion ONLY and clears marker + latch!
	mu.Lock()
	failCompEnable = false
	before := len(cmds)
	mu.Unlock()
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background())

	mu.Lock()
	retryCmds := cmds[before:]
	mu.Unlock()
	if !slices.Contains(retryCmds, "enable server konnectivity_local_back/ctl-01") {
		t.Fatalf("expected companion enable retry, got %v", retryCmds)
	}
	if slices.Contains(retryCmds, "enable server api_local_back/ctl-01") {
		t.Fatalf("should not re-enable primary on companion-only retry, got %v", retryCmds)
	}
	if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "" {
		t.Fatalf("FileCCMLeaseDrained=%q want empty after companion retry", got)
	}
	if e.H.State.Exists(cdeps.StateCCMLeaseLoss) {
		t.Fatal("StateCCMLeaseLoss still latched after full recovery")
	}
	if snap := ledger.Snapshot(); len(snap) != 0 {
		t.Fatalf("expected empty ledger after full recovery, got %v", snap)
	}
}

func TestCCMLeaseLossPreS1UpgradeReseedIncludesPresentCompanions(t *testing.T) {
	e := fixture(t)
	ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
	e.H.DrainLedger = ledger
	// Pre-seed FileCCMLeaseDrained simulating pre-S1 state without ledger claims.
	if err := e.H.State.WriteString(cdeps.FileCCMLeaseDrained, "ctl-01"); err != nil {
		t.Fatal(err)
	}

	csv := "# pxname,svname,status,addr\n" +
		"api_local_back,ctl-01,MAINT,10.0.0.1:6443\n" +
		"api_local_back,ctl-02,UP,10.0.0.2:6443\n" +
		"konnectivity_local_back,ctl-01,MAINT,\n"
	dialFn := func(_ context.Context, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			line, err := bufio.NewReader(c2).ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(line) == "show stat" {
				_, _ = c2.Write([]byte(csv))
			}
		}()
		return c1, nil
	}

	e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
		Enabled:           true,
		Window:            30 * time.Minute,
		MaxFailures:       2,
		Mode:              "enforce",
		RecoverCycles:     1,
		SocketPath:        "/unused",
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back", "k0sjoin_local_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
	}
	e.H.Cfg.HAProxyDialFn = dialFn

	chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
	e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
		"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"
	chk.Run(context.Background())

	if got := ledger.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("primary pre-S1 re-seed=%v want [ccm_lease_loss]", got)
	}
	if got := ledger.Owners("konnectivity_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("present companion pre-S1 re-seed=%v want [ccm_lease_loss]", got)
	}
	if got := ledger.Owners("k0sjoin_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("absent companion must not be seeded, got %v", got)
	}
}

// M-21: enforceDrain must verify live HAProxy `show stat` before short-circuiting
// or reseeding DrainLedger — post-reboot stale FileCCMLeaseDrained or HAProxy restarts
// leave the server UP and must not record phantom MAINT claims.
func TestCCMLeaseLossPostRebootAndHAProxyRestartLiveStatCheck(t *testing.T) {
	t.Run("post_reboot_stale_marker_with_UP_server_and_fence_leaves_ledger_empty", func(t *testing.T) {
		e := fixture(t)
		ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
		e.H.DrainLedger = ledger
		// Pre-reboot stale FileCCMLeaseDrained on disk while ctl-01 is UP in HAProxy
		// and peer ctl-02 is DOWN (last-standing fence blocks draining).
		if err := e.H.State.WriteString(cdeps.FileCCMLeaseDrained, "ctl-01"); err != nil {
			t.Fatal(err)
		}
		csv := "# pxname,svname,status,addr\n" +
			"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
			"api_local_back,ctl-02,DOWN,10.0.0.2:6443\n"
		e.H.Cfg.HAProxyDialFn = func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				line, err := bufio.NewReader(c2).ReadString('\n')
				if err == nil && strings.TrimSpace(line) == "show stat" {
					_, _ = c2.Write([]byte(csv))
				}
			}()
			return c1, nil
		}
		e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
			Enabled:     true,
			Window:      30 * time.Minute,
			MaxFailures: 2,
			Mode:        "enforce",
			SocketPath:  "/unused",
			BackendName: "api_local_back",
			ServerName:  "ctl-01",
			DrainLedger: ledger,
		}
		e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
			"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"

		chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
		chk.Run(context.Background())

		if got := e.H.State.ReadString(cdeps.FileCCMLeaseDrained); got != "" {
			t.Fatalf("stale FileCCMLeaseDrained=%q was not cleared when server is UP", got)
		}
		if got := ledger.Snapshot(); len(got) != 0 {
			t.Fatalf("phantom MAINT reseeded into DrainLedger on UP server: %v", got)
		}
	})

	t.Run("primary_owned_re_drains_after_haproxy_restart", func(t *testing.T) {
		e := fixture(t)
		ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
		e.H.DrainLedger = ledger
		var mu sync.Mutex
		var cmds []string
		maint := false
		e.H.Cfg.HAProxyDialFn = func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				line, err := bufio.NewReader(c2).ReadString('\n')
				if err != nil {
					return
				}
				cmd := strings.TrimSpace(line)
				mu.Lock()
				cmds = append(cmds, cmd)
				if strings.HasPrefix(cmd, "disable server api_local_back/ctl-01") {
					maint = true
				}
				status := "UP"
				if maint {
					status = "MAINT"
				}
				mu.Unlock()
				if cmd == "show stat" {
					_, _ = c2.Write([]byte("# pxname,svname,status,addr\n" +
						"api_local_back,ctl-01," + status + ",10.0.0.1:6443\n" +
						"api_local_back,ctl-02,UP,10.0.0.2:6443\n"))
				}
			}()
			return c1, nil
		}
		e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
			Enabled:     true,
			Window:      30 * time.Minute,
			MaxFailures: 2,
			Mode:        "enforce",
			SocketPath:  "/unused",
			BackendName: "api_local_back",
			ServerName:  "ctl-01",
			DrainLedger: ledger,
		}
		e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
			"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"

		chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
		chk.Run(context.Background())

		// Simulate HAProxy restart dropping MAINT back to UP while primaryOwned==true.
		mu.Lock()
		maint = false
		before := len(cmds)
		mu.Unlock()

		chk.Run(context.Background())

		mu.Lock()
		afterCmds := cmds[before:]
		mu.Unlock()
		if !slices.Contains(afterCmds, "disable server api_local_back/ctl-01") {
			t.Fatalf("expected re-disable after HAProxy restart cleared MAINT, cmds=%v", afterCmds)
		}
	})

	t.Run("primary_held_by_foreign_owner_keeps_sole_owned_companion_claim", func(t *testing.T) {
		e := fixture(t)
		ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
		e.H.DrainLedger = ledger
		e.H.Cfg.HAProxyDialFn = func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				line, err := bufio.NewReader(c2).ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(line) == "show stat" {
					_, _ = c2.Write([]byte("# pxname,svname,status,addr\n" +
						"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
						"api_local_back,ctl-02,UP,10.0.0.2:6443\n"))
				}
			}()
			return c1, nil
		}
		e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
			Enabled:           true,
			Window:            30 * time.Minute,
			MaxFailures:       2,
			Mode:              "enforce",
			RecoverCycles:     1,
			SocketPath:        "/unused",
			BackendName:       "api_local_back",
			CompanionBackends: []string{"konn_back", "join_back"},
			ServerName:        "ctl-01",
			DrainLedger:       ledger,
		}
		e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"

		chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
		e.Journal = "cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n" +
			"cloud-controller-manager: Failed to renew lease kube-system/cloud-controller-manager: err\n"
		chk.Run(context.Background())

		// Foreign owner claims primary + konn_back, but NOT join_back.
		if err := ledger.EnterFrom("api_local_back", "ctl-01", hoststate.HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}
		if err := ledger.EnterFrom("konn_back", "ctl-01", hoststate.HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}

		// CCM recovers while primary is held by apiprober.
		e.Now = e.Now.Add(35 * time.Minute)
		e.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean"
		chk.Run(context.Background())

		// Shared companion konn_back releases ccm-lease-loss claim.
		if got := ledger.Owners("konn_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
			t.Fatalf("shared companion owners=%v want [apiprober]", got)
		}
		// Sole-owned companion join_back keeps ccm-lease-loss claim so it is not orphaned in MAINT.
		if got := ledger.Owners("join_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
			t.Fatalf("sole-owned companion orphaned: owners=%v want [ccm_lease_loss]", got)
		}
	})
}
