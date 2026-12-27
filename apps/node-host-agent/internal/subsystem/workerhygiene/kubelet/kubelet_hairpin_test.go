package kubelet_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestKubeletHairpinModeAudit(t *testing.T) {
	e := fixture(t)
	sysNet := t.TempDir()
	e.H.Cfg.SysClassNet = sysNet

	// veth0 disabled (counted), veth1 enabled (ignored), lo disabled (ignored), eth0 not a bridge port (ignored).
	wdepstest.WriteFile(t, filepath.Join(sysNet, "veth0", "brport", "hairpin_mode"), "0\n")
	wdepstest.WriteFile(t, filepath.Join(sysNet, "veth1", "brport", "hairpin_mode"), "1\n")
	wdepstest.WriteFile(t, filepath.Join(sysNet, "lo", "brport", "hairpin_mode"), "0\n")
	if err := os.MkdirAll(filepath.Join(sysNet, "eth0"), 0o755); err != nil {
		t.Fatal(err)
	}

	chk := e.H.Check(wdeps.CheckKubeletHairpin)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk.Run(context.Background(), ce)

	if got := promtest.ToFloat64(e.H.Deps.BridgeHairpinDisabledPorts); got != 1 {
		t.Fatalf("BridgeHairpinDisabledPorts=%v want 1", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ServiceHairpinModeDisabled" {
		t.Fatalf("events=%+v want ServiceHairpinModeDisabled", evs.Items)
	}

	// Enable hairpin_mode on veth0 -> gauge drops to 0.
	wdepstest.WriteFile(t, filepath.Join(sysNet, "veth0", "brport", "hairpin_mode"), "1\n")
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.BridgeHairpinDisabledPorts); got != 0 {
		t.Fatalf("BridgeHairpinDisabledPorts=%v want 0 after enabling hairpin_mode", got)
	}
}
