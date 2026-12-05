package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestConntrackLiberalWriteFailureAborts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0444 does not block root")
	}
	d, f := rtDeps(t)
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.SysClassNet, d.Cfg.NebulaIface), "")
	sysctl := filepath.Join(d.Cfg.ProcRoot, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl, "0\n")
	if err := os.Chmod(sysctl, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sysctl, 0o644) })

	NewConntrackLiberal(d).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

	if d.ConntrackLiberalFixes != 0 {
		t.Fatalf("ConntrackLiberalFixes = %d, want 0", d.ConntrackLiberalFixes)
	}
	if !strings.Contains(rtLog(t, f), "suspect: conntrack-tcp-liberal-guard write") {
		t.Fatalf("expected suspect write-failure log:\n%s", rtLog(t, f))
	}
	if got := testutil.ToFloat64(d.Cycles.WithLabelValues(wdeps.CheckConntrackLiberal, "ok")); got != 0 {
		t.Fatalf("failed sysctl write recorded ok=%v, want 0", got)
	}
	if got := testutil.ToFloat64(d.Cycles.WithLabelValues(wdeps.CheckConntrackLiberal, "abort")); got != 1 {
		t.Fatalf("failed sysctl write recorded abort=%v, want 1", got)
	}
}
