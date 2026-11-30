// config_ccm_lease.go — the ccm-lease-loss guard domain knobs
// (CCM_LEASE_LOSS_ENABLED / WINDOW / MAX_FAILURES / AUTOFIX plus
// local HAProxy drain target settings) and its applyDefaults block.
package cdeps

import (
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
)

const (
	// ModeObserve is the observe-only autofix mode for ccm-lease-loss:
	// latch + metric + Event without mutating HAProxy.
	ModeObserve = "observe"

	defaultCCMLeaseLossWindow        = 30 * time.Minute
	defaultCCMLeaseLossMaxFailures   = 3
	defaultCCMLeaseLossRecoverCycles = 2
	defaultCCMLeaseLossSocket        = "/host/run/api-local-lb-admin.sock"
	defaultCCMLeaseLossBackend       = "api_local_back"
)

var defaultCCMLeaseLossCompanions = []string{
	"konnectivity_local_back",
	"k0sjoin_local_back",
}

// CCMLeaseLossConfig configures the k0s embedded CCM leader-lease
// loss restart-loop detector and optional local HAProxy drain.
type CCMLeaseLossConfig struct {
	Enabled           bool
	Window            time.Duration
	MaxFailures       int
	Mode              string // observe | dry-run | enforce | off
	RecoverCycles     int
	SocketPath        string
	BackendName       string
	CompanionBackends []string
	ServerName        string
	Servers           []watchdogconf.APIBackend

	enabledEnvSet     bool
	windowEnvSet      bool
	maxFailuresEnvSet bool
	modeEnvSet        bool
	companionsSet     bool
}

func (c *Config) applyCCMLeaseLossDefaults() {
	g := &c.CCMLeaseLoss
	if g.Window <= 0 {
		g.Window = defaultCCMLeaseLossWindow
	}
	if g.MaxFailures <= 0 {
		g.MaxFailures = defaultCCMLeaseLossMaxFailures
	}
	if g.Mode == "" {
		g.Mode = ModeObserve
	}
	if g.RecoverCycles <= 0 {
		g.RecoverCycles = defaultCCMLeaseLossRecoverCycles
	}
	if g.SocketPath == "" {
		g.SocketPath = defaultCCMLeaseLossSocket
	}
	if g.BackendName == "" {
		g.BackendName = defaultCCMLeaseLossBackend
	}
	if !g.companionsSet && len(g.CompanionBackends) == 0 {
		g.CompanionBackends = append([]string(nil), defaultCCMLeaseLossCompanions...)
	}
}
