// hostconfig_freeze_test.go — unit tests verifying hostconfig holds mutating
// converge cycles when AnnoClusterMaintenanceUntil / nodecoord freeze is active
// and resumes cleanly once cleared (W17-P0-4).
package hostconfig

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestHostconfigCycleWithErrorsHeldByEmergencyFreeze(t *testing.T) {
	vars := t.TempDir()
	// Write broken defaults.yaml: if CycleWithErrors did NOT hold, topology.Load
	// or groups would execute commands/writes or return topology errors.
	if err := os.WriteFile(filepath.Join(vars, "defaults.yaml"), []byte("cp_endpoint: api.test.internal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vars, "cluster.yaml"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vars, "interdc_nodes.yaml"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hostRoot := t.TempDir()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })
	var frozen atomic.Bool
	frozen.Store(true)

	coord := &nodecoord.Coord{
		Now: clk.Now,
		GetAnnos: func(context.Context) (map[string]string, error) {
			if frozen.Load() {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
				}, nil
			}
			return map[string]string{}, nil
		},
	}

	sr := testutil.NewFakeRunner(
		testutil.RunnerRule{Substr: "systemctl", Out: "inactive"},
	)
	reg := prometheus.NewRegistry()
	r, err := New(Config{
		NodeName:           "node-b",
		HostRoot:           hostRoot,
		VarsDir:            vars,
		NebulaCertsDir:     t.TempDir(),
		WatchdogScriptsDir: t.TempDir(),
		Runner:             sr,
		Coord:              coord,
		Clock:              clk,
	}, reg)
	if err != nil {
		t.Fatal(err)
	}

	// While freeze annotation is active, CycleWithErrors returns 0 and executes
	// ZERO host commands or file writes.
	if errs := r.CycleWithErrors(context.Background()); errs != 0 {
		t.Fatalf("frozen CycleWithErrors = %d, want 0", errs)
	}
	if len(sr.Calls()) != 0 {
		t.Fatalf("hostconfig executed commands while frozen: %v", sr.Calls())
	}
	if got := promtestutil.ToFloat64(r.cycles.WithLabelValues("all", "held")); got != 1 {
		t.Fatalf("cycles{group=all,result=held} = %v, want 1", got)
	}

	// Unfreeze and advance past nodecoord CacheTTL (30s) -> converge resumes.
	frozen.Store(false)
	now = now.Add(nodecoord.CacheTTL + time.Second)
	_ = r.CycleWithErrors(context.Background())
	if len(sr.Calls()) == 0 {
		t.Fatal("expected hostconfig to resume executing converge after freeze cleared")
	}
}
