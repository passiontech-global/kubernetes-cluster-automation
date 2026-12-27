// recovery_pacer.go — RecoveryPacer prevents post-recovery thundering herd
// by pacing multi-node untaint/uncordon waves in deterministic alphabetical
// order while preserving zero-latency pass-through for routine 1–2 node
// recoveries and immediately bypassing during <50% Ready capacity blackouts.
package heal

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	defaultRecoveryWaveInterval         = 5 * time.Minute
	defaultRecoveryWavePct              = 10
	defaultRecoverySmallBatchMaxNodes   = 2
	defaultRecoverySmallBatchMaxPct     = 15
	defaultRecoveryEmergencyMinReadyPct = 50
	defaultRecoveryMaxTrackedNodes      = 4096

	// StormSignalAPIServerRelist is the canonical storm signal name for
	// apiserver-relist-storm-breaker.
	StormSignalAPIServerRelist = "apiserver-relist-storm"
	// StormSignalImagePull is the canonical storm signal name for
	// image-pull-storm.
	StormSignalImagePull = "image-pull-storm"
	// StormSignalCoreDNSForwardSat is the canonical storm signal name for
	// coredns-forward-saturation.
	StormSignalCoreDNSForwardSat = "coredns-forward-saturation"
)

// RecoveryPacerConfig configures a RecoveryPacer instance. Zero-valued fields
// take safe production defaults (5m waves, 10% per wave, <=2 nodes & <=15%
// immediate, <50% Ready emergency bypass).
type RecoveryPacerConfig struct {
	Clock                timex.Clock
	WaveInterval         time.Duration
	WavePct              int
	SmallBatchMaxNodes   int
	SmallBatchMaxPct     int
	EmergencyMinReadyPct int
	MaxTrackedNodes      int
	StormCheck           func() []string
}

// RecoveryPaceInput describes the recovery-eligible nodes and cluster capacity
// snapshot for one pacing evaluation.
type RecoveryPaceInput struct {
	Eligible         []string
	WorkerFleet      int
	ReadySchedulable int
	ActiveStorms     []string
}

// RecoveryPaceResult describes which recovery-eligible nodes may proceed in
// this wave and which are deferred.
type RecoveryPaceResult struct {
	Allowed         []string
	Deferred        []string
	EmergencyBypass bool
	StormPaused     bool
	ActiveStorms    []string
	Paced           bool
}

// RecoveryPacer coordinates multi-node recovery untaint/uncordon pacing across
// sweeps. Safe for concurrent use.
type RecoveryPacer struct {
	clock                timex.Clock
	waveInterval         time.Duration
	wavePct              int
	smallBatchMaxNodes   int
	smallBatchMaxPct     int
	emergencyMinReadyPct int
	maxTrackedNodes      int
	stormCheck           func() []string

	mu            sync.Mutex
	pacingActive  bool
	waveStartedAt time.Time
	waveGranted   map[string]struct{}
}

// NewRecoveryPacer builds a RecoveryPacer from cfg.
func NewRecoveryPacer(cfg RecoveryPacerConfig) *RecoveryPacer {
	if cfg.WaveInterval <= 0 {
		cfg.WaveInterval = defaultRecoveryWaveInterval
	}
	if cfg.WavePct <= 0 || cfg.WavePct > 100 {
		cfg.WavePct = defaultRecoveryWavePct
	}
	if cfg.SmallBatchMaxNodes <= 0 {
		cfg.SmallBatchMaxNodes = defaultRecoverySmallBatchMaxNodes
	}
	if cfg.SmallBatchMaxPct <= 0 || cfg.SmallBatchMaxPct > 100 {
		cfg.SmallBatchMaxPct = defaultRecoverySmallBatchMaxPct
	}
	if cfg.EmergencyMinReadyPct <= 0 || cfg.EmergencyMinReadyPct > 100 {
		cfg.EmergencyMinReadyPct = defaultRecoveryEmergencyMinReadyPct
	}
	if cfg.MaxTrackedNodes <= 0 {
		cfg.MaxTrackedNodes = defaultRecoveryMaxTrackedNodes
	}
	return &RecoveryPacer{
		clock:                cfg.Clock,
		waveInterval:         cfg.WaveInterval,
		wavePct:              cfg.WavePct,
		smallBatchMaxNodes:   cfg.SmallBatchMaxNodes,
		smallBatchMaxPct:     cfg.SmallBatchMaxPct,
		emergencyMinReadyPct: cfg.EmergencyMinReadyPct,
		maxTrackedNodes:      cfg.MaxTrackedNodes,
		stormCheck:           cfg.StormCheck,
		waveGranted:          make(map[string]struct{}),
	}
}

// FleetCapacityFromNodes counts total physical/VM worker nodes and how many of
// them are currently Ready and schedulable (not unschedulable and carrying no
// remediation or out-of-service taint).
func FleetCapacityFromNodes(nodes []corev1.Node) (workerFleet, readySchedulable int) {
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) {
			continue
		}
		workerFleet++
		if kube.NodeReady(n) && !n.Spec.Unschedulable && !kube.HasRemediationOrOutOfServiceTaint(n) {
			readySchedulable++
		}
	}
	return workerFleet, readySchedulable
}

// ActiveStormSignals returns active cluster storm signals from local
// Prometheus gauges combined with synced cross-process auditor verdicts (and
// fails closed with StormSignalSafetyVerdictsStale in -mode=healer when
// verdicts are stale or unreadable).
func ActiveStormSignals() []string {
	return defaultPolicy.ActiveStormSignals(time.Now())
}

// LocalActiveStormSignals inspects controller-runtime's Prometheus registry
// for active storm gauges (apiserver-relist-storm, image-pull-storm,
// coredns-forward-saturation) without creating circular package imports.
func LocalActiveStormSignals() []string {
	fams, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		return nil
	}
	active := make(map[string]bool)
	for _, fam := range fams {
		var sig string
		switch fam.GetName() {
		case "node_automation_apiserver_relist_storm":
			sig = StormSignalAPIServerRelist
		case "node_automation_registry_pull_outage",
			"node_automation_image_pull_ratelimit",
			"node_automation_registry_auth_freeze":
			sig = StormSignalImagePull
		case "node_automation_coredns_forward_saturation":
			sig = StormSignalCoreDNSForwardSat
		default:
			continue
		}
		for _, m := range fam.GetMetric() {
			if g := m.GetGauge(); g != nil && g.GetValue() > 0 {
				active[sig] = true
				break
			}
		}
	}
	if len(active) == 0 {
		return nil
	}
	out := make([]string, 0, len(active))
	for s := range active {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// Plan evaluates which recovery-eligible nodes may be untainted/uncordoned in
// this cycle.
func (p *RecoveryPacer) Plan(_ context.Context, log logr.Logger, in RecoveryPaceInput) RecoveryPaceResult {
	if p == nil {
		return RecoveryPaceResult{Allowed: normalizeSortedNames(in.Eligible)}
	}

	eligible := normalizeSortedNames(in.Eligible)
	now := p.clock.Now()

	if len(eligible) == 0 {
		p.mu.Lock()
		p.pacingActive = false
		if !p.waveStartedAt.IsZero() && (now.Sub(p.waveStartedAt) >= p.waveInterval || now.Before(p.waveStartedAt)) {
			p.waveStartedAt = time.Time{}
			clear(p.waveGranted)
		}
		p.mu.Unlock()
		return RecoveryPaceResult{}
	}

	storms := p.collectStorms(in.ActiveStorms)

	p.mu.Lock()
	if p.waveGranted == nil {
		p.waveGranted = make(map[string]struct{})
	}
	if !p.waveStartedAt.IsZero() && (now.Sub(p.waveStartedAt) >= p.waveInterval || now.Before(p.waveStartedAt)) {
		p.waveStartedAt = time.Time{}
		clear(p.waveGranted)
	}

	// Emergency capacity override: whenever schedulable Ready worker capacity
	// drops below 50%, bypass wave pacing and storm holds so the cluster can
	// recover from a total blackout.
	if in.WorkerFleet > 0 && in.ReadySchedulable*100 < in.WorkerFleet*p.emergencyMinReadyPct {
		p.pacingActive = false
		p.waveStartedAt = time.Time{}
		clear(p.waveGranted)
		p.mu.Unlock()
		log.Info("EMERGENCY BYPASS: schedulable Ready worker capacity below threshold — releasing all recovery-eligible nodes",
			"readySchedulable", in.ReadySchedulable, "workerFleet", in.WorkerFleet,
			"thresholdPct", p.emergencyMinReadyPct, "releasing", eligible, "activeStorms", storms)
		return RecoveryPaceResult{
			Allowed:         eligible,
			EmergencyBypass: true,
			ActiveStorms:    storms,
		}
	}

	waveActive := !p.waveStartedAt.IsZero() && now.Sub(p.waveStartedAt) < p.waveInterval
	withinSmallPct := in.WorkerFleet <= 0 || len(eligible)*100 <= in.WorkerFleet*p.smallBatchMaxPct
	if !p.pacingActive && !waveActive && len(eligible) <= p.smallBatchMaxNodes && withinSmallPct {
		p.mu.Unlock()
		return RecoveryPaceResult{Allowed: eligible}
	}

	p.pacingActive = true
	if len(storms) > 0 {
		p.mu.Unlock()
		log.Info("DEFER: pausing recovery untaint/uncordon wave while cluster storm signal active",
			"activeStorms", storms, "deferredCount", len(eligible), "deferred", eligible,
			"workerFleet", in.WorkerFleet, "readySchedulable", in.ReadySchedulable)
		return RecoveryPaceResult{
			Deferred:     eligible,
			StormPaused:  true,
			ActiveStorms: storms,
			Paced:        true,
		}
	}

	waveSize := 1
	if in.WorkerFleet > 0 {
		waveSize = max(1, (in.WorkerFleet*p.wavePct+99)/100)
	}
	if !waveActive {
		p.waveStartedAt = now
		clear(p.waveGranted)
	}

	var allowed, deferred []string
	for _, name := range eligible {
		if _, already := p.waveGranted[name]; already {
			allowed = append(allowed, name)
			continue
		}
		if len(p.waveGranted) < waveSize && len(p.waveGranted) < p.maxTrackedNodes {
			p.waveGranted[name] = struct{}{}
			allowed = append(allowed, name)
			continue
		}
		deferred = append(deferred, name)
	}
	if len(deferred) == 0 {
		p.pacingActive = false
	}
	p.mu.Unlock()

	if len(deferred) > 0 {
		log.Info("PACE: pacing multi-node recovery wave — deferring remaining nodes",
			"allowed", allowed, "deferred", deferred, "waveSize", waveSize,
			"waveInterval", p.waveInterval, "workerFleet", in.WorkerFleet,
			"readySchedulable", in.ReadySchedulable)
	}

	return RecoveryPaceResult{
		Allowed:  allowed,
		Deferred: deferred,
		Paced:    true,
	}
}

func (p *RecoveryPacer) collectStorms(explicit []string) []string {
	seen := make(map[string]struct{}, len(explicit))
	for _, s := range explicit {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}
	if p.stormCheck != nil {
		for _, s := range p.stormCheck() {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				seen[trimmed] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func normalizeSortedNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
