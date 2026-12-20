// cilium_ct_gc_observe_test.go — Wave 19 (#1) lightweight observe-only Cilium
// runtime config posture test.
package cilium_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestCiliumConfigObserveSocketLBNoTerminate(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*cilium.CiliumConfigObserveCheck](e.H, wdeps.CheckCiliumConfigObserve)
	ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}

	// Absent file -> clean no-op.
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 0 {
		t.Fatalf("absent config should yield 0, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}

	// Real Cilium agent-runtime-config.json uses Go PascalCase keys at Cilium.RuntimeConfig.
	customCfg := filepath.Join(t.TempDir(), "custom-agent-runtime-config.json")
	e.H.Cfg.Cilium.RuntimeConfig = customCfg
	realCiliumBad := `{
		"EnableIPv4": true,
		"EnableIPv4Masquerade": true,
		"KubeProxyReplacement": "true",
		"EnableSocketLB": true,
		"EnableSocketLBPodConnectionTermination": false,
		"MTU": 1450
	}`
	if err := os.WriteFile(customCfg, []byte(realCiliumBad), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 1 {
		t.Fatalf("real PascalCase Cilium JSON should yield CiliumSocketLBNoTerminate=1, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}
	if !strings.Contains(e.LogLines(t), "bpf-lb-sock=true") {
		t.Fatalf("expected suspect log, got:\n%s", e.LogLines(t))
	}

	// Fixed PascalCase config clears gauge.
	realCiliumGood := `{
		"EnableSocketLB": true,
		"EnableSocketLBPodConnectionTermination": true
	}`
	if err := os.WriteFile(customCfg, []byte(realCiliumGood), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 0 {
		t.Fatalf("clean PascalCase config should yield 0, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}

	// Kebab-case fallback still works when PascalCase keys are absent.
	if err := os.WriteFile(customCfg, []byte(`{"bpf-lb-sock":true,"bpf-lb-sock-terminate-pod-connections":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 1 {
		t.Fatalf("kebab-case fallback should yield 1, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}

	// Fallback to HostRoot when Cilium.RuntimeConfig is empty.
	e.H.Cfg.Cilium.RuntimeConfig = ""
	e.H.Cfg.HostRoot = t.TempDir()
	hostCfgPath := filepath.Join(e.H.Cfg.HostRoot, "run", "cilium", "state", "agent-runtime-config.json")
	if err := os.MkdirAll(filepath.Dir(hostCfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostCfgPath, []byte(realCiliumBad), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 1 {
		t.Fatalf("HostRoot fallback should yield 1, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}
}
