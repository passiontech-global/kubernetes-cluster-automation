package apiserver_test

import (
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
	if !strings.Contains(gotCmds, "enable server konnectivity_local_back/ctl-01") {
		t.Fatalf("expected companion with 0 remaining owners to re-enable:\n%s", gotCmds)
	}
	if got := ledger.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("remaining primary owners=%v want [apiprober]", got)
	}
}
