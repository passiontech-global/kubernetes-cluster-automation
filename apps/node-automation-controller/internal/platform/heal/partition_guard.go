// partition_guard.go — centralized Cluster Partition Guard in
// platform/heal: tracks worker Node transitions across sweeps and freezes
// destructive heals cluster-wide whenever >=30% of workers (configurable)
// transition to NotReady or share a newly asserted NodeCondition within
// 5m, with hysteresis clearing once the affected ratio drops below 15%.
package heal

import (
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// partitionFaultConditions enumerates every NodeCondition=True treated as a
// shared fault/pressure signal by PartitionGuard. Positive readiness/health
// conditions (KernelReady, NetworkReady, etc.) and L1 cooperative coordination
// signals (LocalRemediationInProgress) are intentionally excluded so benign
// node-agent/kernel rollouts cannot trigger a cluster-wide heal freeze.
var partitionFaultConditions = func() map[corev1.NodeConditionType]bool {
	m := make(map[corev1.NodeConditionType]bool, len(nodecond.HeartbeatSweptNames)+16)
	for _, name := range nodecond.HeartbeatSweptNames {
		m[corev1.NodeConditionType(name)] = true
	}
	for _, name := range []string{
		nodecond.KernelDeadlock,
		nodecond.ReadonlyFilesystem,
		nodecond.InodePressure,
		nodecond.HostNetworkProblems,
		nodecond.ClusterNetworkProblems,
		nodecond.HostNetworkProblem,
		nodecond.ClusterNetworkProblem,
		nodecond.SpotTerminationPending,
	} {
		m[corev1.NodeConditionType(name)] = true
	}
	for _, ct := range []corev1.NodeConditionType{
		corev1.NodeMemoryPressure,
		corev1.NodeDiskPressure,
		corev1.NodePIDPressure,
		corev1.NodeNetworkUnavailable,
	} {
		m[ct] = true
	}
	delete(m, corev1.NodeReady)
	delete(m, corev1.NodeConditionType(nodecond.CondLocalRemediation))
	return m
}()

func isPartitionFaultCondition(ct corev1.NodeConditionType) bool {
	return partitionFaultConditions[ct]
}

// Default PartitionGuard thresholds — pinned by unit tests.
const (
	DefaultPartitionTripRatio  = 0.30
	DefaultPartitionClearRatio = 0.15
	DefaultPartitionWindow     = 5 * time.Minute
	DefaultPartitionMinNodes   = 2
)

// PartitionGuardConfig configures the centralized cluster partition
// freeze guard.
type PartitionGuardConfig struct {
	Enabled    bool
	TripRatio  float64
	ClearRatio float64
	Window     time.Duration
	MinNodes   int
}

// DefaultPartitionGuardConfig returns the default-on configuration.
func DefaultPartitionGuardConfig() PartitionGuardConfig {
	return PartitionGuardConfig{
		Enabled:    true,
		TripRatio:  DefaultPartitionTripRatio,
		ClearRatio: DefaultPartitionClearRatio,
		Window:     DefaultPartitionWindow,
		MinNodes:   DefaultPartitionMinNodes,
	}
}

func normalizePartitionConfig(cfg PartitionGuardConfig) PartitionGuardConfig {
	if cfg.TripRatio <= 0 || cfg.TripRatio > 1 {
		cfg.TripRatio = DefaultPartitionTripRatio
	}
	if cfg.ClearRatio < 0 || cfg.ClearRatio >= cfg.TripRatio {
		cfg.ClearRatio = min(DefaultPartitionClearRatio, cfg.TripRatio/2)
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultPartitionWindow
	}
	if cfg.MinNodes < 1 {
		cfg.MinNodes = DefaultPartitionMinNodes
	}
	return cfg
}

// PartitionGuardSignal describes a partition guard state transition
// delivered to the boot-wired metrics/event hook.
type PartitionGuardSignal struct {
	Frozen   bool
	Reason   string
	Ratio    float64
	Affected int
	Total    int
}

type workerObs struct {
	ready      bool
	trueConds  map[corev1.NodeConditionType]bool
	notReadyAt time.Time
	condTrueAt map[corev1.NodeConditionType]time.Time
}

// PartitionGuard tracks worker Node Ready and NodeCondition transitions
// across sweeps to detect correlated cluster partitions/outages.
type PartitionGuard struct {
	obsMu    sync.Mutex // serializes ObserveNodes (transition + outside-lock hook delivery)
	mu       sync.Mutex
	cfg      PartitionGuardConfig
	workers  map[string]*workerObs
	frozen   bool
	reason   string
	tripCond corev1.NodeConditionType // empty when tripped by NotReady
	hook     func(PartitionGuardSignal)
}

// NewPartitionGuard constructs a PartitionGuard from cfg.
func NewPartitionGuard(cfg PartitionGuardConfig) *PartitionGuard {
	return &PartitionGuard{
		cfg:     normalizePartitionConfig(cfg),
		workers: make(map[string]*workerObs),
	}
}

// SetHook registers fn to be invoked outside the mutex on freeze trip
// and clear transitions. Passing nil clears it.
func (g *PartitionGuard) SetHook(fn func(PartitionGuardSignal)) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hook = fn
}

// IsFrozen reports whether destructive heals are currently frozen.
func (g *PartitionGuard) IsFrozen() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.Enabled && g.frozen
}

// Status returns the current frozen state and trip reason.
func (g *PartitionGuard) Status() (frozen bool, reason string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.Enabled && g.frozen, g.reason
}

// ObserveNodes evaluates a fresh cluster node snapshot against prior
// worker observations, tripping or clearing the cluster-wide heal freeze.
func (g *PartitionGuard) ObserveNodes(nodes []corev1.Node, now time.Time) {
	if g == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}

	g.obsMu.Lock()
	defer g.obsMu.Unlock()

	g.mu.Lock()
	if !g.cfg.Enabled {
		wasFrozen := g.frozen
		g.frozen = false
		g.reason = ""
		g.tripCond = ""
		hook := g.hook
		g.mu.Unlock()
		if wasFrozen && hook != nil {
			hook(PartitionGuardSignal{Frozen: false, Reason: "disabled"})
		}
		return
	}

	cut := now.Add(-g.cfg.Window)
	liveWorkers := make([]*corev1.Node, 0, len(nodes))
	liveSet := make(map[string]struct{}, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) {
			continue
		}
		liveWorkers = append(liveWorkers, n)
		liveSet[n.Name] = struct{}{}
	}

	// Prune vanished workers so stale nodes cannot skew transitions.
	for name := range g.workers {
		if _, ok := liveSet[name]; !ok {
			delete(g.workers, name)
		}
	}

	total := len(liveWorkers)
	notReadyNow := 0
	notReadyInWindow := 0
	condNowCount := make(map[corev1.NodeConditionType]int)
	condInWindowCount := make(map[corev1.NodeConditionType]int)

	for _, n := range liveWorkers {
		ready := kube.NodeReady(n)
		if !ready {
			notReadyNow++
		}
		obs, seen := g.workers[n.Name]
		if !seen {
			obs = &workerObs{
				ready:      ready,
				trueConds:  make(map[corev1.NodeConditionType]bool),
				condTrueAt: make(map[corev1.NodeConditionType]time.Time),
			}
			// On initial observation, honor recent condition transition
			// timestamps that fall inside the active window (covers
			// controller restart mid-partition).
			if !ready {
				if rc := kube.NodeCondition(n, corev1.NodeReady); rc != nil &&
					!rc.LastTransitionTime.IsZero() &&
					rc.LastTransitionTime.Time.After(cut) &&
					!rc.LastTransitionTime.Time.After(now.Add(time.Minute)) {
					obs.notReadyAt = rc.LastTransitionTime.Time
				}
			}
			for _, c := range n.Status.Conditions {
				if c.Status != corev1.ConditionTrue || !isPartitionFaultCondition(c.Type) {
					continue
				}
				obs.trueConds[c.Type] = true
				if !c.LastTransitionTime.IsZero() &&
					c.LastTransitionTime.Time.After(cut) &&
					!c.LastTransitionTime.Time.After(now.Add(time.Minute)) {
					obs.condTrueAt[c.Type] = c.LastTransitionTime.Time
				}
			}
			g.workers[n.Name] = obs
		} else {
			if obs.ready && !ready {
				ts := now
				if rc := kube.NodeCondition(n, corev1.NodeReady); rc != nil &&
					!rc.LastTransitionTime.IsZero() &&
					rc.LastTransitionTime.Time.After(cut) &&
					!rc.LastTransitionTime.Time.After(now.Add(time.Minute)) {
					ts = rc.LastTransitionTime.Time
				}
				obs.notReadyAt = ts
			} else if ready {
				obs.notReadyAt = time.Time{}
			}
			obs.ready = ready

			currTrue := make(map[corev1.NodeConditionType]bool)
			for _, c := range n.Status.Conditions {
				if c.Status != corev1.ConditionTrue || !isPartitionFaultCondition(c.Type) {
					continue
				}
				currTrue[c.Type] = true
				if !obs.trueConds[c.Type] {
					ts := now
					if !c.LastTransitionTime.IsZero() &&
						c.LastTransitionTime.Time.After(cut) &&
						!c.LastTransitionTime.Time.After(now.Add(time.Minute)) {
						ts = c.LastTransitionTime.Time
					}
					obs.condTrueAt[c.Type] = ts
				}
			}
			for ct := range obs.trueConds {
				if !currTrue[ct] {
					delete(obs.condTrueAt, ct)
				}
			}
			obs.trueConds = currTrue
		}

		// Expire transition timestamps outside the trailing window.
		if !obs.notReadyAt.IsZero() && !obs.notReadyAt.After(cut) {
			obs.notReadyAt = time.Time{}
		}
		for ct, ts := range obs.condTrueAt {
			if !ts.After(cut) {
				delete(obs.condTrueAt, ct)
			}
		}

		if !ready && !obs.notReadyAt.IsZero() {
			notReadyInWindow++
		}
		for ct := range obs.trueConds {
			condNowCount[ct]++
			if ts, ok := obs.condTrueAt[ct]; ok && !ts.IsZero() {
				condInWindowCount[ct]++
			}
		}
	}

	var sig *PartitionGuardSignal
	hook := g.hook

	if total < g.cfg.MinNodes {
		if g.frozen {
			g.frozen = false
			g.reason = ""
			g.tripCond = ""
			sig = &PartitionGuardSignal{Frozen: false, Reason: "below_min_nodes", Total: total}
		}
		g.mu.Unlock()
		if sig != nil && hook != nil {
			hook(*sig)
		}
		return
	}

	if g.frozen {
		// Hysteresis clear: evaluate only the condition/signal that tripped
		// the guard so unrelated pre-existing NotReady nodes cannot pin a
		// condition:<X> freeze after X clears.
		activeCount := notReadyNow
		if g.tripCond != "" {
			activeCount = condNowCount[g.tripCond]
		}
		activeRatio := float64(activeCount) / float64(total)
		if activeRatio < g.cfg.ClearRatio {
			prevReason := g.reason
			g.frozen = false
			g.reason = ""
			g.tripCond = ""
			sig = &PartitionGuardSignal{
				Frozen:   false,
				Reason:   prevReason,
				Ratio:    activeRatio,
				Affected: activeCount,
				Total:    total,
			}
		}
	}
	if !g.frozen {
		notReadyRatio := float64(notReadyInWindow) / float64(total)
		if notReadyInWindow >= g.cfg.MinNodes && notReadyRatio >= g.cfg.TripRatio {
			g.frozen = true
			g.reason = "not_ready"
			g.tripCond = ""
			sig = &PartitionGuardSignal{
				Frozen:   true,
				Reason:   g.reason,
				Ratio:    notReadyRatio,
				Affected: notReadyInWindow,
				Total:    total,
			}
		} else {
			// Check newly asserted shared NodeConditions in deterministic order.
			var bestCond corev1.NodeConditionType
			var bestCount int
			for ct, cnt := range condInWindowCount {
				if cnt >= g.cfg.MinNodes && float64(cnt)/float64(total) >= g.cfg.TripRatio {
					if cnt > bestCount || (cnt == bestCount && string(ct) < string(bestCond)) {
						bestCond = ct
						bestCount = cnt
					}
				}
			}
			if bestCond != "" {
				g.frozen = true
				g.tripCond = bestCond
				g.reason = fmt.Sprintf("condition:%s", bestCond)
				sig = &PartitionGuardSignal{
					Frozen:   true,
					Reason:   g.reason,
					Ratio:    float64(bestCount) / float64(total),
					Affected: bestCount,
					Total:    total,
				}
			}
		}
	}
	g.mu.Unlock()

	if sig != nil && hook != nil {
		hook(*sig)
	}
}

// ConfigurePartitionGuard installs the centralized partition guard on DefaultPolicy().
func ConfigurePartitionGuard(cfg PartitionGuardConfig) {
	defaultPolicy.ConfigurePartitionGuard(cfg)
}

// SetPartitionGuardHook registers fn to run on DefaultPolicy()'s partition guard transitions.
func SetPartitionGuardHook(fn func(PartitionGuardSignal)) {
	defaultPolicy.SetPartitionGuardHook(fn)
}

// ObserveClusterNodes feeds a fresh node list into DefaultPolicy()'s partition guard.
func ObserveClusterNodes(nodes []corev1.Node, now time.Time) {
	defaultPolicy.ObserveClusterNodes(nodes, now)
}
