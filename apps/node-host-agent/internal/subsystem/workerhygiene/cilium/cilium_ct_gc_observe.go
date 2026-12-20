// cilium_ct_gc_observe.go — Wave 19 (#1) lightweight host-agent observe-only
// complement: reads /run/cilium/state/agent-runtime-config.json (bounded read,
// zero subprocess forks) to flag socket-LB without pod connection termination
// (stale UDP/TCP sockets after backend deletion).
package cilium

import (
	"context"
	json "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	ciliumRuntimeConfigRelPath    = "run/cilium/state/agent-runtime-config.json"
	ciliumRuntimeConfigMaxBytes   = 2 << 20 // 2 MiB bounded read
	ciliumConfigObserveLogCadence = 30 * time.Minute
)

// CiliumConfigObserveCheck is a lightweight observe-only reader of Cilium's
// local runtime config snapshot. Never mutates Cilium state or restarts pods.
type CiliumConfigObserveCheck struct {
	d *wdeps.Deps
}

// NewCiliumConfigObserve constructs the observe-only Cilium config check.
func NewCiliumConfigObserve(d *wdeps.Deps) *CiliumConfigObserveCheck {
	return &CiliumConfigObserveCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CiliumConfigObserveCheck) Name() string { return wdeps.CheckCiliumConfigObserve }

// Run reads <HostRoot>/run/cilium/state/agent-runtime-config.json (if present)
// and flags bpf-lb-sock enabled without bpf-lb-sock-terminate-pod-connections.
func (c *CiliumConfigObserveCheck) Run(_ context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumConfigObserve) {
		return
	}
	c.d.Series.CiliumSocketLBNoTerminate = 0
	hostRoot := c.d.Cfg.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}
	cfgPath := filepath.Join(hostRoot, ciliumRuntimeConfigRelPath)
	f, err := os.Open(cfgPath) // #nosec G304 -- fixed relative path under configured HostRoot
	if err != nil {
		c.d.CycleResult(wdeps.CheckCiliumConfigObserve, "ok")
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, ciliumRuntimeConfigMaxBytes))
	if err != nil || len(data) == 0 {
		c.d.CycleResult(wdeps.CheckCiliumConfigObserve, "ok")
		return
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		c.d.CycleResult(wdeps.CheckCiliumConfigObserve, "ok")
		return
	}
	bpfLBSock, hasSockLB := cfg["bpf-lb-sock"].(bool)
	termPodConns, hasTerm := cfg["bpf-lb-sock-terminate-pod-connections"].(bool)
	if hasSockLB && bpfLBSock && hasTerm && !termPodConns {
		c.d.Series.CiliumSocketLBNoTerminate = 1
		c.d.State.SuspectLog("cilium-socklb-no-terminate",
			"suspect: cilium runtime config has bpf-lb-sock=true with bpf-lb-sock-terminate-pod-connections=false (stale socket-LB connections after backend churn; observe-only)",
			ciliumConfigObserveLogCadence)
	}
	c.d.CycleResult(wdeps.CheckCiliumConfigObserve, "ok")
}
