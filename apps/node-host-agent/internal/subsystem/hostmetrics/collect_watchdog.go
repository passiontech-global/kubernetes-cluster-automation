// collect_watchdog.go — watchdog state-* latch scan: the
// node_host_agent_watchdog_state family plus the emit-0 bookkeeping
// that keeps cleared latches emitting 0 until seenStateTTL. Split
// out of hostmetrics.go — see that file for the package contract.
package hostmetrics

import (
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	// seenStateTTL bounds how long a cleared dynamic latch keeps
	// emitting an explicit 0 — long enough for any Prometheus
	// for:/auto-resolve window, then the bookkeeping entry is dropped
	// so the map cannot grow forever.
	seenStateTTL = 6 * time.Hour
	// maxSeenStates hard-bounds the seenStates map — the
	// longest-cleared entries are evicted first when it overflows.
	maxSeenStates = 256
)

type seenStateEntry struct {
	active    bool
	clearedAt time.Time
}

// latchSeenBook is the emit-0 bookkeeping behind the watchdog_state
// family — one slice of what used to be the Collector's shared
// mu-guarded fields. active records whether the latch was actually
// active on the last good scrape (kept separate from clearedAt so a
// zero-pinned healthy series like nebula-cert-expiring keeps active=false
// and never false-alerts on a ReadDir error); a non-zero clearedAt
// stamp is the scrape that first saw it cleared — the entry emits 0
// until seenStateTTL then drops. The mutex is private.
type latchSeenBook struct {
	mu sync.Mutex
	m  map[string]seenStateEntry
}

// prev snapshots the last-known active flags for the degraded path —
// an unreadable state dir serves the previous values unchanged so no
// false cleared-0s or false active-1s are emitted.
func (b *latchSeenBook) prev() map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev := make(map[string]bool, len(b.m))
	for s, e := range b.m {
		prev[s] = e.active
	}
	return prev
}

func (b *latchSeenBook) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.m))
	for k := range b.m {
		out = append(out, k)
	}
	return out
}

// update folds this scrape's present set into the bookkeeping —
// first-cleared stamps, TTL drops, the cert-owned series (certOK
// keeps nebula-cert-expiring emitting 0 when healthy without marking
// active=true) and the maxSeenStates eviction — then returns every
// state name that emits this scrape. The caller maps present[name] onto 1/0.
func (b *latchSeenBook) update(present map[string]bool, certOK bool,
	now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Cleared-state bookkeeping: an entry absent from this scrape's
	// latches is stamped with now on the first cleared scrape and
	// dropped once it has emitted 0 for seenStateTTL. The cert-owned
	// series stays pinned at 0 while the cert parses — the signal
	// must emit an explicit 0 from then on (alert contract), even
	// if the cert later disappears.
	for s, e := range b.m {
		if present[s] {
			continue
		}
		if certOK && s == latchdefs.LatchNebulaCertExpiring {
			b.m[s] = seenStateEntry{active: false}
			continue
		}
		if e.clearedAt.IsZero() {
			b.m[s] = seenStateEntry{active: false, clearedAt: now}
		} else if now.Sub(e.clearedAt) >= seenStateTTL {
			delete(b.m, s)
		} else if e.active {
			b.m[s] = seenStateEntry{active: false, clearedAt: e.clearedAt}
		}
	}
	for name := range present {
		b.m[name] = seenStateEntry{active: true}
	}
	if certOK && !present[latchdefs.LatchNebulaCertExpiring] {
		b.m[latchdefs.LatchNebulaCertExpiring] = seenStateEntry{active: false}
	}
	// Hard bound: a latch storm must not grow the map without
	// limit — evict the longest-cleared entries first (active and
	// cert-pinned entries, zero clearedAt, are never evicted). Single
	// pass: collect the cleared entries, sort oldest-first, delete the
	// overflow — if the map is still over-cap afterwards it is
	// all-pinned and stays so.
	if len(b.m) > maxSeenStates {
		type clearedState struct {
			state string
			at    time.Time
		}
		var evictable []clearedState
		for s, e := range b.m {
			if !e.clearedAt.IsZero() {
				evictable = append(evictable, clearedState{s, e.clearedAt})
			}
		}
		slices.SortFunc(evictable, func(a, b clearedState) int { return a.at.Compare(b.at) })
		over := min(len(b.m)-maxSeenStates, len(evictable))
		for _, e := range evictable[:over] {
			delete(b.m, e.state)
		}
	}
	seen := make([]string, 0, len(b.m))
	for name := range b.m {
		seen = append(seen, name)
	}
	return seen
}

var (
	descWatchdog = prometheus.NewDesc(
		"node_host_agent_watchdog_state",
		"node-watchdog state-* latch present (1) or previously seen and cleared (0).",
		[]string{"node", "state"}, nil)
	// descWatchdogLegacy is the prom_emit node_watchdog_state{signal}
	// alias — the fluxcd PrometheusRules still alert on it. Emitted
	// alongside the node_host_agent_* name so the same registry
	// serves pods AND the standalone textfile writer keeps the
	// node-exporter contract on out-of-cluster hosts.
	descWatchdogLegacy = prometheus.NewDesc(
		"node_watchdog_state",
		"Signal currently active on node-watchdog (1 = state file exists).",
		[]string{"signal"}, nil)
)

// collectWatchdog scans state-* latch files. sc.certDays/sc.certOK
// fold the agent-computed nebula cert expiry into the latch
// bookkeeping: the shell module 13 used to own the
// state-nebula-cert-expiring file — now the series is driven by
// cert parsing whenever the cert reads.
func (c *Collector) collectWatchdog(ch chan<- prometheus.Metric, sc scrapeCtx) {
	present := map[string]bool{}
	entries, err := os.ReadDir(c.cfg.WatchdogStateDir)
	switch {
	case err == nil:
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			if name, ok := strings.CutPrefix(e.Name(),
				latchdefs.LatchFilePrefix); ok && name != "" {
				present[sanitizeMetricLabel(name)] = true
			}
		}
	case os.IsNotExist(err):
		// The dir is gone — the latches really are absent, so the
		// emit-0 cleared bookkeeping below is honest (a node
		// without node-watchdog keeps exporting 0s).
	default:
		// A ReadDir error other than NotExist leaves `present`
		// empty — letting it fall through would stamp every latched
		// state cleared and emit a false 0 for the whole family
		// despite on-disk latches. Serve the last-known values
		// unchanged instead (active entries keep 1, cleared
		// entries keep their emit-0 state); the bookkeeping map
		// is left untouched so no TTL eviction is manufactured.
		logger().Debug("hostmetrics: watchdog state dir unreadable — "+
			"serving previous watchdog_state values",
			"dir", c.cfg.WatchdogStateDir, "error", err)
		seenPrev := make(map[string]bool)
		for name, active := range c.seen.prev() {
			name = sanitizeMetricLabel(name)
			if seenPrev[name] {
				continue
			}
			seenPrev[name] = true
			v := 0.0
			if active {
				v = 1
			}
			emitConstMetric(ch, descWatchdog,
				prometheus.GaugeValue, v, c.cfg.NodeName, name)
			emitConstMetric(ch, descWatchdogLegacy,
				prometheus.GaugeValue, v, name)
		}
		return
	}
	if sc.certOK && sc.certDays < nebulaCertWarnDays {
		present[latchdefs.LatchNebulaCertExpiring] = true
	}
	// Fold RAM-only ramEpochs latches (ENOSPC/EROFS fallback in hoststate.Store)
	// into present so Prometheus watchdog metrics reflect active latches even
	// when no state-* file could be written to WatchdogStateDir.
	// When latchExistsFn is nil, c.state.RAMLatches() below already enumerates
	// every fixed and prefix RAM latch under WatchdogStateDir without N os.Stats.
	if existsFn := c.cfg.latchExistsFn; existsFn != nil {
		for _, d := range latchdefs.LatchDefs {
			if !d.Prefix && !present[d.Name] && existsFn(d.Name) {
				present[d.Name] = true
			}
		}
		for _, name := range c.seen.keys() {
			if !present[name] && existsFn(name) {
				present[name] = true
			}
		}
	}
	// Enumerate ALL RAM-only latches from hoststate.Store.ramEpochs —
	// including Prefix: true parameterized families (cilium-ipam-*,
	// apiserver-backend-stale-*) never yet seen on disk.
	ramLatchesFn := c.cfg.ramLatchesFn
	if ramLatchesFn == nil && c.cfg.latchExistsFn == nil && c.state != nil && c.state.Dir == c.cfg.WatchdogStateDir {
		ramLatchesFn = c.state.RAMLatches
	}
	if ramLatchesFn != nil {
		for _, name := range ramLatchesFn() {
			if name != "" {
				present[sanitizeMetricLabel(name)] = true
			}
		}
	}
	seenOut := make(map[string]bool)
	for _, name := range c.seen.update(present, sc.certOK, c.cfg.Clock.Now()) {
		label := sanitizeMetricLabel(name)
		if seenOut[label] {
			continue
		}
		seenOut[label] = true
		v := 0.0
		if present[name] {
			v = 1
		}
		emitConstMetric(ch, descWatchdog,
			prometheus.GaugeValue, v, c.cfg.NodeName, label)
		// Legacy alias: prom_emit's node_watchdog_state{signal} —
		// the fluxcd PrometheusRules query this exact series.
		emitConstMetric(ch, descWatchdogLegacy,
			prometheus.GaugeValue, v, label)
	}
}
