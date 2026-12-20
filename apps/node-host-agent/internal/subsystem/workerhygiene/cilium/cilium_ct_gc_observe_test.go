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
	e.H.Cfg.HostRoot = t.TempDir()
	chk := wdepstest.Check[*cilium.CiliumConfigObserveCheck](e.H, wdeps.CheckCiliumConfigObserve)
	ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}

	// Absent file -> clean no-op.
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 0 {
		t.Fatalf("absent config should yield 0, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}

	cfgPath := filepath.Join(e.H.Cfg.HostRoot, "run", "cilium", "state", "agent-runtime-config.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"bpf-lb-sock":true,"bpf-lb-sock-terminate-pod-connections":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 1 {
		t.Fatalf("expected CiliumSocketLBNoTerminate=1, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}
	if !strings.Contains(e.LogLines(t), "bpf-lb-sock=true") {
		t.Fatalf("expected suspect log, got:\n%s", e.LogLines(t))
	}

	// Fixed config clears gauge.
	if err := os.WriteFile(cfgPath, []byte(`{"bpf-lb-sock":true,"bpf-lb-sock-terminate-pod-connections":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.Series.CiliumSocketLBNoTerminate != 0 {
		t.Fatalf("clean config should yield 0, got %d", e.H.Series.CiliumSocketLBNoTerminate)
	}
}
