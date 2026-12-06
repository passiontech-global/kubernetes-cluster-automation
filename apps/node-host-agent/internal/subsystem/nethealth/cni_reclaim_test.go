// cni_reclaim_test.go — unit tests for W10-6 systemd-networkd CNI interface reclaim guard.
package nethealth

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type cniReclaimEnv struct {
	*env
	procRoot string
	kills    []int
	hostIP   string
	hostCarr string
	netCarr  string
	journal  string
	jErr     error
	ciliumUp bool
}

func newCNIReclaimEnv(t *testing.T) *cniReclaimEnv {
	t.Helper()
	e := fixture(t, nil)
	procRoot := filepath.Join(t.TempDir(), "proc")
	c := &cniReclaimEnv{
		env:      e,
		procRoot: procRoot,
		hostIP:   "10.244.0.1",
		hostCarr: "1",
		netCarr:  "1",
		ciliumUp: true,
	}
	e.n.cfg.procRoot = procRoot
	c.writeCiliumProc(t, 4242)
	c.writeIface(t, ciliumHostIface, "1")
	c.writeIface(t, ciliumNetIface, "1")

	e.n.cfg.killFn = func(pid int, sig syscall.Signal) error {
		if sig != syscall.SIGKILL {
			return fmt.Errorf("unexpected signal %v", sig)
		}
		c.kills = append(c.kills, pid)
		return nil
	}
	e.n.cfg.linkAddrsFn = func(_ int, name string) ([]netlink.Addr, error) {
		switch name {
		case ciliumHostIface:
			if c.hostIP == "" {
				return nil, nil
			}
			ip := net.ParseIP(c.hostIP)
			return []netlink.Addr{{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}}}, nil
		case ciliumNetIface:
			return nil, nil
		default:
			return nil, netlink.LinkNotFoundError{}
		}
	}
	e.n.cfg.journalExecFn = func(_ context.Context, _ ...string) (string, error) {
		return c.journal, c.jErr
	}
	return c
}

func (c *cniReclaimEnv) writeIface(t *testing.T, iface, carrier string) {
	t.Helper()
	dir := filepath.Join(c.n.cfg.sysClassNet, iface)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(dir, "carrier"), carrier+"\n")
}

func (c *cniReclaimEnv) writeCiliumProc(t *testing.T, pid int) {
	t.Helper()
	c.writeProcEntry(t, pid, "cilium-agent", "0",
		"0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-cilium.scope\n",
		"/usr/bin/cilium-agent", "net:[4026531992]")
}

func (c *cniReclaimEnv) writeProcEntry(t *testing.T, pid int, comm, uid, cgroup, exeTarget, netNS string) {
	t.Helper()
	pid1Net := filepath.Join(c.procRoot, "1", "ns", "net")
	if _, err := os.Lstat(pid1Net); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(pid1Net), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("net:[4026531992]", pid1Net); err != nil {
			t.Fatal(err)
		}
	}
	pdir := filepath.Join(c.procRoot, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(filepath.Join(pdir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(pdir, "comm"), comm+"\n")
	testutil.WriteFile(t, filepath.Join(pdir, "stat"),
		fmt.Sprintf("%d (%s) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0 0\n", pid, comm))
	testutil.WriteFile(t, filepath.Join(pdir, "status"),
		fmt.Sprintf("Name:\t%s\nUid:\t%s\t%s\t%s\t%s\n", comm, uid, uid, uid, uid))
	testutil.WriteFile(t, filepath.Join(pdir, "cgroup"), cgroup)
	if exeTarget != "" {
		_ = os.Remove(filepath.Join(pdir, "exe"))
		if err := os.Symlink(exeTarget, filepath.Join(pdir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if netNS != "" {
		_ = os.Remove(filepath.Join(pdir, "ns", "net"))
		if err := os.Symlink(netNS, filepath.Join(pdir, "ns", "net")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCNIReclaimGatedWithoutCiliumIfaces(t *testing.T) {
	e := fixture(t, nil)
	e.n.checkCNIInterfaceReclaimed(context.Background())
	if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(checkCNIReclaim, "gated")); got != 1 {
		t.Fatalf("gated cycles = %v, want 1", got)
	}
	if e.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("latch unexpectedly set when cilium interfaces absent")
	}
}

func TestCNIReclaimHealthyAndUnrelatedDropNoop(t *testing.T) {
	c := newCNIReclaimEnv(t)
	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) || len(c.kills) != 0 {
		t.Fatalf("unexpected latch/kill on healthy node: exists=%v kills=%v",
			c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed), c.kills)
	}

	// Drop cilium_host IP WITHOUT systemd-networkd reload/reexec evidence:
	// must NOT raise state-cni-interface-reclaimed or kill cilium-agent.
	c.hostIP = ""
	c.sd.On("show systemd-networkd.service -p ActiveEnterTimestampMonotonic --value", "0\n")
	c.journal = "link eth0 configured\n"
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("latch set without systemd-networkd reload/reexec evidence")
	}
	if len(c.kills) != 0 {
		t.Fatalf("unexpected kills=%v without networkd reload evidence", c.kills)
	}
}

func TestCNIReclaimReloadSetsLatchKillsCiliumAndClearsOnRecovery(t *testing.T) {
	c := newCNIReclaimEnv(t)
	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.n.checkCNIInterfaceReclaimed(context.Background())

	// systemd-networkd reloads + cilium_host loses IP -> latch + SIGKILL + cooldown.
	c.hostIP = ""
	c.journal = "Reloading\ncilium_host: Lost carrier\n"
	c.n.checkCNIInterfaceReclaimed(context.Background())

	if !c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("expected state-cni-interface-reclaimed latch after networkd reload + IP drop")
	}
	if len(c.kills) != 1 || c.kills[0] != 4242 {
		t.Fatalf("kills = %v, want [4242]", c.kills)
	}
	if got := promtest.ToFloat64(c.n.actions.WithLabelValues(checkCNIReclaim, "sigkill")); got != 1 {
		t.Fatalf("sigkill actions = %v, want 1", got)
	}
	if !strings.Contains(logLines(t, c.env), "STATE-ENTER: "+latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatalf("missing STATE-ENTER in log:\n%s", logLines(t, c.env))
	}

	// Second cycle inside 30m cooldown while still reclaimed -> latch held, NO second kill.
	c.now = c.now.Add(5 * time.Minute)
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if !c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("latch dropped prematurely while IP still missing")
	}
	if len(c.kills) != 1 {
		t.Fatalf("expected cooldown to prevent second kill, kills=%v", c.kills)
	}

	// Advance past MinRestart (30m) while still dropped -> kills again.
	c.now = c.now.Add(31 * time.Minute)
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if len(c.kills) != 2 {
		t.Fatalf("expected kill after cooldown expiry, kills=%v", c.kills)
	}

	// cilium_host regains IP -> latch clears cleanly.
	c.hostIP = "10.244.0.1"
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("latch remained set after cilium_host IP recovered")
	}
	if !strings.Contains(logLines(t, c.env), "STATE-EXIT: "+latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatalf("missing STATE-EXIT in log:\n%s", logLines(t, c.env))
	}
}

func TestCNIReclaimMainPIDChangeAndCarrierDropWithMaintenanceHold(t *testing.T) {
	c := newCNIReclaimEnv(t)
	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.n.checkCNIInterfaceReclaimed(context.Background())

	held := true
	stamped := 0
	c.n.cfg.Coord = &nodecoord.Coord{
		GetNode: func(context.Context) (map[string]string, []string, error) {
			if held {
				return nil, []string{nodecond.KuredRebootTaintKey}, nil
			}
			return nil, nil, nil
		},
		PatchNodeStatus: func(_ context.Context, cond nodecoord.StatusCondition) error {
			if cond.Type == nodecond.CondLocalRemediation && cond.Status == "True" {
				stamped++
			}
			return nil
		},
		Now: func() time.Time { return c.now },
	}

	// MainPID changes (reexec/restart) + cilium_net carrier drops to 0.
	c.sd.On("show systemd-networkd.service -p MainPID --value", "205\n")
	c.writeIface(t, ciliumNetIface, "0")
	c.n.checkCNIInterfaceReclaimed(context.Background())

	if !c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("expected latch on networkd MainPID change + cilium_net carrier=0")
	}
	if len(c.kills) != 0 {
		t.Fatalf("cilium-agent killed under maintenance hold: %v", c.kills)
	}
	if _, err := os.Stat(filepath.Join(c.state, ciliumRestartBudget)); err == nil {
		t.Fatal("cooldown budget spent while held by maintenance")
	}

	// Lift maintenance hold and advance past Coord CacheTTL -> kill fires and stamps remediation.
	held = false
	c.now = c.now.Add(nodecoord.CacheTTL + time.Second)
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if len(c.kills) != 1 || c.kills[0] != 4242 {
		t.Fatalf("expected kill after maintenance lifted, kills=%v", c.kills)
	}
	if stamped != 1 {
		t.Fatalf("LocalRemediationInProgress stamped %d times, want 1", stamped)
	}
}

func TestCNIReclaimCarrierEINVALFallsBackToOperstateDown(t *testing.T) {
	c := newCNIReclaimEnv(t)
	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.n.checkCNIInterfaceReclaimed(context.Background())

	// Administratively down (!IFF_UP) cilium_net returns EINVAL on carrier read;
	// operstate="down" must still be detected alongside networkd reload evidence.
	testutil.WriteFile(t, filepath.Join(c.n.cfg.sysClassNet, ciliumNetIface, "operstate"), "down\n")
	c.n.cfg.readFileFn = func(path string) ([]byte, error) {
		if path == filepath.Join(c.n.cfg.sysClassNet, ciliumNetIface, "carrier") {
			return nil, &os.PathError{Op: "read", Path: path, Err: syscall.EINVAL}
		}
		return os.ReadFile(path)
	}
	c.journal = "Reloading\ncilium_net: unmanaged\n"
	c.n.checkCNIInterfaceReclaimed(context.Background())

	if !c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("expected state-cni-interface-reclaimed latch when carrier returns EINVAL and operstate=down")
	}
	if len(c.kills) != 1 || c.kills[0] != 4242 {
		t.Fatalf("kills = %v, want [4242]", c.kills)
	}
	if !strings.Contains(logLines(t, c.env), "cilium_net operstate=down") {
		t.Fatalf("missing cilium_net operstate=down in log:\n%s", logLines(t, c.env))
	}
}

func TestCNIReclaimColdBootUptimeUnder10mDoesNotLatchOrKill(t *testing.T) {
	c := newCNIReclaimEnv(t)
	// Cold boot: uptime = 120s (< 10m networkdReloadWindow), cilium_host has no IP yet,
	// networkd ActiveAge is small and journal has boot-time enumeration lines.
	testutil.WriteFile(t, c.uptime, "120.00 200.00\n")
	c.hostIP = ""
	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.sd.On("show systemd-networkd.service -p ActiveEnterTimestampMonotonic --value", "1000000\n")
	c.journal = "Enumeration completed\nStarted network configuration\n"

	// Cycle must gate checkCNIReclaim under uptime_gate and never latch or kill.
	c.n.Cycle(context.Background())
	if got := promtest.ToFloat64(c.n.cycles.WithLabelValues(checkCNIReclaim, "uptime_gate")); got != 1 {
		t.Fatalf("uptime_gate cycles = %v, want 1", got)
	}
	if c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("cold boot Cycle unexpectedly set state-cni-interface-reclaimed")
	}
	if len(c.kills) != 0 {
		t.Fatalf("cold boot Cycle unexpectedly killed cilium-agent: %v", c.kills)
	}

	// Direct invocation during cold boot (< 10m) must also suppress reload classification.
	c.n.checkCNIInterfaceReclaimed(context.Background())
	if c.n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed) {
		t.Fatal("cold boot direct check unexpectedly set state-cni-interface-reclaimed")
	}
	if len(c.kills) != 0 {
		t.Fatalf("cold boot direct check unexpectedly killed cilium-agent: %v", c.kills)
	}
}

func TestCNIReclaimRejectsSpoofedCiliumAgentAndKillsVerifiedPID(t *testing.T) {
	c := newCNIReclaimEnv(t)
	// Remove default 4242 and plant lower-PID decoys plus verified PID 5000.
	if err := os.RemoveAll(filepath.Join(c.procRoot, "4242")); err != nil {
		t.Fatal(err)
	}
	// PID 100: non-root UID 1000.
	c.writeProcEntry(t, 100, "cilium-agent", "1000",
		"0::/kubepods.slice/pod1/ctr1\n", "/usr/bin/cilium-agent", "net:[4026531992]")
	// PID 200: user.slice cgroup.
	c.writeProcEntry(t, 200, "cilium-agent", "0",
		"0::/user.slice/user-0.slice/session-1.scope\n", "/usr/bin/cilium-agent", "net:[4026531992]")
	// PID 300: untrusted /tmp binary.
	c.writeProcEntry(t, 300, "cilium-agent", "0",
		"0::/kubepods.slice/pod2/ctr1\n", "/tmp/cilium-agent", "net:[4026531992]")
	// PID 400: tenant pod network namespace (not host netns).
	c.writeProcEntry(t, 400, "cilium-agent", "0",
		"0::/kubepods.slice/pod3/ctr1\n", "/usr/bin/cilium-agent", "net:[4026539999]")
	// PID 5000: real verified cilium-agent.
	c.writeCiliumProc(t, 5000)

	c.sd.On("show systemd-networkd.service -p MainPID --value", "100\n")
	c.n.checkCNIInterfaceReclaimed(context.Background())

	c.hostIP = ""
	c.journal = "Reloading\ncilium_host: Lost carrier\n"
	c.n.checkCNIInterfaceReclaimed(context.Background())

	if len(c.kills) != 1 || c.kills[0] != 5000 {
		t.Fatalf("kills = %v, want [5000] (decoys skipped)", c.kills)
	}
}

func TestFindVerifiedCiliumAgentPIDCapturesStartTime(t *testing.T) {
	c := newCNIReclaimEnv(t)
	pfs := procfs.New(c.procRoot)
	pid, startTime := findVerifiedCiliumAgentPID(pfs)
	if pid != 4242 {
		t.Fatalf("pid = %d, want 4242", pid)
	}
	if startTime == "" {
		t.Fatal("expected non-empty startTime captured during verification")
	}
}

func TestCNIReclaimJournalSinceUsesExplicitUTC(t *testing.T) {
	c := newCNIReclaimEnv(t)
	loc := time.FixedZone("UTC+7", 7*3600)
	c.now = time.Date(2026, 12, 6, 10, 30, 0, 0, loc) // 03:30:00 UTC

	var gotArgs []string
	c.n.cfg.journalExecFn = func(_ context.Context, args ...string) (string, error) {
		gotArgs = append([]string(nil), args...)
		return "Reloading\ncilium_host: Lost carrier\n", nil
	}

	ev := c.n.detectNetworkdReload(context.Background())
	if !ev {
		t.Fatal("expected detectNetworkdReload to match fixture output")
	}
	wantSince := "2026-12-06 03:20:00 UTC"
	for i := 0; i+1 < len(gotArgs); i++ {
		if gotArgs[i] == "--since" {
			if gotArgs[i+1] != wantSince {
				t.Fatalf("--since = %q, want %q (args=%v)", gotArgs[i+1], wantSince, gotArgs)
			}
			return
		}
	}
	t.Fatalf("--since flag missing in journalctl args: %v", gotArgs)
}
