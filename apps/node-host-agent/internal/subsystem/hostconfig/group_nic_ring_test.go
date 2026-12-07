package hostconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedNetIface(t *testing.T, r *Reconciler, name string, physical bool) {
	t.Helper()
	dir := filepath.Join(r.hp("/sys/class/net"), name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if physical {
		if err := os.MkdirAll(filepath.Join(dir, "device"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNICRingSizingGuardSkipsVirtualAndActivePods(t *testing.T) {
	t.Run("opt-out by default", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-w", HostRoot: t.TempDir(), VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		seedNetIface(t, r, "eth0", true)
		c := loadCyc(t, r, vars, "node-w")
		c.convergeNICRing()
		if hostExists(r, nicRingUnitPath) {
			t.Fatal("unit written while NICRingTuneEnabled=false")
		}
		if len(sr.CallsMatching("ethtool")) > 0 {
			t.Fatalf("ethtool ran while disabled: %v", sr.Calls())
		}
	})

	t.Run("writes boot unit, skips lo and CNI ifaces, never live-flaps active pods", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"systemctl is-active k0sworker": "active\n",
			"ethtool -g eth0":               "Ring parameters for eth0:\nPre-set maximums:\nRX:\t\t4096\nCurrent hardware settings:\nRX:\t\t512\n",
		}, nil)
		r, err := New(Config{
			NodeName:           "node-w",
			HostRoot:           t.TempDir(),
			VarsDir:            vars,
			Runner:             sr,
			NICRingTuneEnabled: true,
			NICRingRxMin:       2048,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		seedNetIface(t, r, "lo", true)
		seedNetIface(t, r, "cali1234", true)
		seedNetIface(t, r, "cilium_host", false)
		seedNetIface(t, r, "eth0", true)
		if err := os.MkdirAll(filepath.Join(r.hp("/var/lib/kubelet/pods"), "pod-uid-1"), 0o755); err != nil {
			t.Fatal(err)
		}

		c := loadCyc(t, r, vars, "node-w")
		c.convergeNICRing()

		unit := hostRead(t, r, nicRingUnitPath)
		if !strings.Contains(unit, "ExecStart=-/usr/sbin/ethtool -G eth0 rx 2048") {
			t.Fatalf("missing eth0 ExecStart in unit:\n%s", unit)
		}
		for _, forbidden := range []string{"lo ", "cali1234", "cilium_host"} {
			if strings.Contains(unit, forbidden) {
				t.Fatalf("virtual/loopback iface %q leaked into unit:\n%s", forbidden, unit)
			}
		}
		if calls := sr.CallsMatching("ethtool -G"); len(calls) != 0 {
			t.Fatalf("live ethtool -G must NEVER run while k0sworker/pods active: %v", calls)
		}
	})

	t.Run("runs live ethtool -G when no worker/pods active and below target", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"ethtool -g eth0": "Ring parameters for eth0:\nPre-set maximums:\nRX:\t\t1024\nCurrent hardware settings:\nRX:\t\t512\n",
		}, map[string]bool{
			"systemctl is-active k0sworker":  true,
			"systemctl is-active containerd": true,
		})
		r, err := New(Config{
			NodeName:           "node-w",
			HostRoot:           t.TempDir(),
			VarsDir:            vars,
			Runner:             sr,
			NICRingTuneEnabled: true,
			NICRingRxMin:       2048, // capped to presetMax=1024
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		seedNetIface(t, r, "eth0", true)

		c := loadCyc(t, r, vars, "node-w")
		c.convergeNICRing()

		if calls := sr.CallsMatching("ethtool -G eth0 rx 1024"); len(calls) != 1 {
			t.Fatalf("expected capped ethtool -G rx 1024, got calls: %v", sr.Calls())
		}
	})
}
