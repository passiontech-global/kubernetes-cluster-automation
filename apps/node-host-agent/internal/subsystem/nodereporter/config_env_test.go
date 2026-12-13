package nodereporter

import (
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(envnames.EnvReporterInterval, "45s")
	t.Setenv(envnames.EnvEventNamespace, "node-ops")
	t.Setenv(envnames.EnvConditionMode, "sparse")
	t.Setenv(envnames.EnvHealthLeaseEnabled, "true")
	t.Setenv(envnames.EnvHealthLeaseNamespace, "custom-ops")

	cs := testutil.FakeKube()
	cfg := ConfigFromEnv(EnvDeps{
		Client:           cs,
		NodeName:         "node-1",
		WatchdogStateDir: "/host/var/lib/node-watchdog",
		WatchdogLogFile:  "/host/var/log/node-watchdog.log",
	})
	if cfg.Client != cs {
		t.Fatal("ConfigFromEnv did not pass the client through")
	}
	if cfg.NodeName != "node-1" {
		t.Fatalf("NodeName=%q", cfg.NodeName)
	}
	if cfg.WatchdogStateDir != "/host/var/lib/node-watchdog" {
		t.Fatalf("WatchdogStateDir=%q", cfg.WatchdogStateDir)
	}
	if cfg.WatchdogLogFile != "/host/var/log/node-watchdog.log" {
		t.Fatalf("WatchdogLogFile=%q", cfg.WatchdogLogFile)
	}
	if cfg.Interval != 45*time.Second {
		t.Fatalf("Interval=%v", cfg.Interval)
	}
	if cfg.EventNamespace != "node-ops" {
		t.Fatalf("EventNamespace=%q", cfg.EventNamespace)
	}
	if cfg.ConditionMode != ConditionModeSparse {
		t.Fatalf("ConditionMode=%q, want %q", cfg.ConditionMode, ConditionModeSparse)
	}
	if !cfg.HealthLeaseEnabled {
		t.Fatal("HealthLeaseEnabled=false, want true")
	}
	if cfg.HealthLeaseNamespace != "custom-ops" {
		t.Fatalf("HealthLeaseNamespace=%q, want %q", cfg.HealthLeaseNamespace, "custom-ops")
	}
}
