// setup.go — configuration, StatefulDrainSafe hook wiring, and periodic
// registration for the coordinated graceful drain & maintenance reboot
// orchestrator (P13).
package rebootorchestrator

import (
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	defaultLeaseNamespace = "node-ops"
	defaultLeaseName      = "node-reboot-orchestrator"
	defaultPollInterval   = 1 * time.Minute
	defaultTriggerMinAge  = 2 * time.Minute
	defaultCooldown       = 24 * time.Hour
	defaultDrainTimeout   = 15 * time.Minute
	defaultRebootTimeout  = 30 * time.Minute
	defaultSoakDuration   = 5 * time.Minute
)

var defaultStatefulDrainSafe atomic.Pointer[func() bool]

// SetStatefulDrainSafeHook installs the cluster-wide stateful-drain safety
// predicate (wired by Sprint 3B to P07's IsClusterStatefulDrainSafe). When
// unset, StatefulDrainSafe defaults to true.
func SetStatefulDrainSafeHook(fn func() bool) {
	if fn == nil {
		defaultStatefulDrainSafe.Store(nil)
		return
	}
	defaultStatefulDrainSafe.Store(&fn)
}

// Hooks allows callers (tests or Sprint 3B wiring) to inject optional seams
// beyond shared.Deps.
type Hooks struct {
	StatefulDrainSafe func() bool
	Now               shared.Clock
	Policy            *heal.Policy
	Maintenance       *maintenance.Verdict
}

type config struct {
	AllowCP       bool
	Cooldown      time.Duration
	DrainTimeout  time.Duration
	RebootTimeout time.Duration
	SoakDuration  time.Duration
	TriggerMinAge time.Duration
	LeaseNS       string
}

func configFromEnv() config {
	return config{
		AllowCP:       envx.Gate("NODE_REBOOT_ORCHESTRATOR_ALLOW_CP", false),
		Cooldown:      envx.GetenvDuration("NODE_REBOOT_ORCHESTRATOR_COOLDOWN", defaultCooldown),
		DrainTimeout:  envx.GetenvDuration("NODE_REBOOT_ORCHESTRATOR_DRAIN_TIMEOUT", defaultDrainTimeout),
		RebootTimeout: envx.GetenvDuration("NODE_REBOOT_ORCHESTRATOR_REBOOT_TIMEOUT", defaultRebootTimeout),
		SoakDuration:  envx.GetenvDuration("NODE_REBOOT_ORCHESTRATOR_SOAK", defaultSoakDuration),
		TriggerMinAge: envx.GetenvDuration("NODE_REBOOT_ORCHESTRATOR_TRIGGER_MIN_AGE", defaultTriggerMinAge),
		LeaseNS:       envx.Getenv("NODE_REBOOT_ORCHESTRATOR_LEASE_NAMESPACE", defaultLeaseNamespace),
	}
}

// Setup registers the 1-minute reboot orchestrator periodic loop when enabled
// in the registry (NODE_REBOOT_ORCHESTRATOR_ENABLED=false by default).
func Setup(d shared.Deps) error {
	return SetupWithHooks(d, Hooks{})
}

// SetupWithHooks is Setup with explicit optional hook injection.
func SetupWithHooks(d shared.Deps, hooks Hooks) error {
	return shared.SetupWithConfig(d, configFromEnv, func(cfg config) error {
		o := newOrchestrator(d, cfg, hooks)
		return shared.AddPeriodic(d.Mgr, o.queue, defaultPollInterval, o.run)
	})
}
