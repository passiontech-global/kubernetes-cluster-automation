// round2_fixes_test.go — Round 2 regression tests for workerhygiene/pods (Item 14):
// explicit kubelet --resolv-conf="" (or YAML resolvConf: "") disables host
// resolv.conf inheritance and must report HostResolvLoopRisk=0.
package pods_test

import (
	"context"
	"path/filepath"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestHostResolvLoopExplicitEmptyResolvConfIsSafe(t *testing.T) {
	t.Run("cli_explicit_empty_resolv_conf", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, e.ResolvConf, "nameserver 127.0.0.53\n")
		e.MkProc(t, 901, "S", "", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "901", "stat"),
			"901 (kubelet) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "901", "cmdline"),
			"/usr/bin/kubelet\x00--resolv-conf=\x00")

		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			PidsOnce:     wdepstest.PidsOf(901),
		}
		e.H.Check(wdeps.CheckHostResolvLoop).Run(context.Background(), ce)
		if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
			t.Fatalf("HostResolvLoopRisk = %v for explicit --resolv-conf=\"\", want 0", got)
		}
	})

	t.Run("yaml_explicit_empty_resolv_conf", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, e.ResolvConf, "nameserver 127.0.0.53\n")
		cfgPath := filepath.Join(t.TempDir(), "kubelet-config.yaml")
		wdepstest.WriteFile(t, cfgPath, "apiVersion: kubelet.config.k8s.io/v1beta1\nresolvConf: \"\"\n")
		e.H.Cfg.Kubelet.KubeletConfigPath = cfgPath

		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
		e.H.Check(wdeps.CheckHostResolvLoop).Run(context.Background(), ce)
		if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
			t.Fatalf("HostResolvLoopRisk = %v for explicit YAML resolvConf: \"\", want 0", got)
		}
	})
}
