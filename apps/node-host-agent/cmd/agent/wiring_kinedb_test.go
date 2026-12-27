// wiring_kinedb_test.go — regression test for P1 #18: kinedb must be gated
// standalone-only so DaemonSet pods on hosts with /opt/apps/postgres/.env do
// not auto-enable broken container-CLI kinedb probes.
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
)

func TestKinedbGatedStandaloneOnly(t *testing.T) {
	hostRoot := t.TempDir()
	pgEnv := filepath.Join(hostRoot, "opt", "apps", "postgres", ".env")
	if err := os.MkdirAll(filepath.Dir(pgEnv), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pgEnv, []byte("POSTGRES_USER=kine\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	probeWiring := &wiring{
		reg:      prometheus.NewRegistry(),
		resolved: map[string]bool{},
		built:    map[string]bool{},
		Deps:     hostctx.Deps{HostRoot: hostRoot},
	}
	var kinedbDesc Descriptor
	found := false
	for _, d := range probeWiring.descriptors() {
		if d.Name == "kinedb" {
			kinedbDesc = d
			found = true
			break
		}
	}
	if !found {
		t.Fatal("kinedb descriptor not found")
	}

	// Pod mode (!standalone) under default ModeAuto must resolve kinedb=false
	// even when /opt/apps/postgres/.env exists on the host.
	podWiring := &wiring{
		reg:        prometheus.NewRegistry(),
		resolved:   map[string]bool{},
		built:      map[string]bool{},
		standalone: false,
		Deps:       hostctx.Deps{HostRoot: hostRoot},
	}
	podWiring.resolveAndBuild(kinedbDesc)
	if podWiring.resolved["kinedb"] || podWiring.built["kinedb"] {
		t.Fatalf("kinedb unexpectedly auto-enabled in pod mode: resolved=%t built=%t",
			podWiring.resolved["kinedb"], podWiring.built["kinedb"])
	}

	// Standalone mode under ModeAuto resolves kinedb=true when .env exists.
	standaloneWiring := &wiring{
		reg:        prometheus.NewRegistry(),
		resolved:   map[string]bool{},
		built:      map[string]bool{},
		standalone: true,
		Deps:       hostctx.Deps{HostRoot: hostRoot},
	}
	standaloneWiring.resolveAndBuild(kinedbDesc)
	if !standaloneWiring.resolved["kinedb"] {
		t.Fatal("kinedb should resolve enabled in standalone mode when postgres .env exists")
	}

	// Explicit NODE_HOST_AGENT_ENABLE_KINEDB=true MUST still resolve false in
	// pod mode (standalone=false) because kinedb requires Needs.StandaloneOnly.
	t.Setenv(envnames.EnvEnableKinedb, "true")
	podExplicitWiring := &wiring{
		reg:        prometheus.NewRegistry(),
		resolved:   map[string]bool{},
		built:      map[string]bool{},
		standalone: false,
		Deps:       hostctx.Deps{HostRoot: hostRoot},
	}
	podExplicitWiring.resolveAndBuild(kinedbDesc)
	if podExplicitWiring.resolved["kinedb"] || podExplicitWiring.built["kinedb"] {
		t.Fatalf("kinedb unexpectedly enabled with explicit env=true in pod mode: resolved=%t built=%t",
			podExplicitWiring.resolved["kinedb"], podExplicitWiring.built["kinedb"])
	}
}
