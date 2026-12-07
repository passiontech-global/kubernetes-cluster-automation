// netstack.go — Wave-9 #16B: NetstackDropPressure latch from netstat TcpExt deltas.
//
// Tracks per-tick deltas of TcpExt ListenDrops, ListenOverflows, and
// TCPSynRetrans from /proc/1/net/netstat. A sustained delta surge for >= 3
// consecutive ticks enters state-netstack-drop-pressure (NetstackDropPressure),
// clearing with hysteresis once all three drop below clear thresholds for 2
// consecutive clean ticks.
package kernelfail

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	// DefaultNetstackListenDropsSurge is the per-tick ListenDrops or
	// ListenOverflows delta threshold that counts as a surge.
	DefaultNetstackListenDropsSurge = 10
	// DefaultNetstackSynRetransSurge is the per-tick TCPSynRetrans delta
	// threshold that counts as a surge.
	DefaultNetstackSynRetransSurge = 100

	netstackConfirmTicks = 3
	netstackClearTicks   = 2
)

type netstackState struct {
	prevOK             bool
	prevDrops          uint64
	prevOverflows      uint64
	prevSynRetran      uint64
	softnetPrevOK      bool
	softnetPrevDropped uint64
	softnetPrevSqueeze uint64
	surgeTicks         int
	cleanTicks         int
}

func (r *Runner) updateNetstackDropPressure() {
	drops, overflows, synRetrans, netstatOK := readTCPExtDropCounters(r.deps.NetstatFile)
	snDrops, snSqueeze, softnetOK := readSoftnetStat(r.deps.ProcRoot)
	if !netstatOK && !softnetOK {
		r.netstack.prevOK = false
		r.netstack.softnetPrevOK = false
		return
	}

	var dDrops, dOverflows, dSyn uint64
	hasNetstatDelta := false
	if netstatOK {
		if r.netstack.prevOK {
			dDrops = counterDelta(drops, r.netstack.prevDrops)
			dOverflows = counterDelta(overflows, r.netstack.prevOverflows)
			dSyn = counterDelta(synRetrans, r.netstack.prevSynRetran)
			hasNetstatDelta = true
		}
		r.netstack.prevDrops = drops
		r.netstack.prevOverflows = overflows
		r.netstack.prevSynRetran = synRetrans
		r.netstack.prevOK = true
	} else {
		r.netstack.prevOK = false
	}

	var dSnDrops, dSnSqueeze uint64
	hasSoftnetDelta := false
	if softnetOK {
		if r.netstack.softnetPrevOK {
			dSnDrops = counterDelta(snDrops, r.netstack.softnetPrevDropped)
			dSnSqueeze = counterDelta(snSqueeze, r.netstack.softnetPrevSqueeze)
			hasSoftnetDelta = true
		}
		r.netstack.softnetPrevDropped = snDrops
		r.netstack.softnetPrevSqueeze = snSqueeze
		r.netstack.softnetPrevOK = true
	} else {
		r.netstack.softnetPrevOK = false
	}

	if !hasNetstatDelta && !hasSoftnetDelta {
		return
	}

	listenSurge := r.deps.NetstackListenDropsSurge
	if listenSurge <= 0 {
		listenSurge = DefaultNetstackListenDropsSurge
	}
	synSurge := r.deps.NetstackSynRetransSurge
	if synSurge <= 0 {
		synSurge = DefaultNetstackSynRetransSurge
	}
	clearListen := max(1, listenSurge/5)
	clearSyn := max(1, synSurge/5)

	tcpSurging := hasNetstatDelta && (dDrops >= uint64(listenSurge) ||
		dOverflows >= uint64(listenSurge) ||
		dSyn >= uint64(synSurge))
	softnetSurging := hasSoftnetDelta && (dSnDrops >= defaultSoftnetDropSurge ||
		dSnSqueeze >= defaultSoftnetSqueezeSurge)
	surging := tcpSurging || softnetSurging

	tcpClean := !hasNetstatDelta || (dDrops < uint64(clearListen) &&
		dOverflows < uint64(clearListen) &&
		dSyn < uint64(clearSyn))
	softnetClean := !hasSoftnetDelta || (dSnDrops < softnetClearFloor &&
		dSnSqueeze < softnetClearFloor)
	clean := tcpClean && softnetClean

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchNetstackDropPressure
	latchPath := r.statePath(latchName)

	switch {
	case surging:
		r.netstack.cleanTicks = 0
		r.netstack.surgeTicks++
		if r.netstack.surgeTicks >= netstackConfirmTicks {
			ev := fmt.Sprintf(
				"listen_drops_delta=%d listen_overflows_delta=%d syn_retrans_delta=%d",
				dDrops, dOverflows, dSyn)
			if hasSoftnetDelta {
				ev = fmt.Sprintf("%s softnet_dropped_delta=%d softnet_time_squeeze_delta=%d",
					ev, dSnDrops, dSnSqueeze)
			}
			r.ensureStateLatch(latchPath, latchName, ev)
		} else {
			r.touchHeldLatch(latchdefs.LatchNetstackDropPressure)
		}
	case clean:
		r.netstack.surgeTicks = 0
		r.netstack.cleanTicks++
		if r.netstack.cleanTicks >= netstackClearTicks {
			if r.deps.Store != nil {
				r.deps.Store.Exit(latchdefs.LatchNetstackDropPressure, nil)
			}
			r.netstack.cleanTicks = 0
		} else {
			r.touchHeldLatch(latchdefs.LatchNetstackDropPressure)
		}
	default:
		// Inside the hysteresis band: reset streaks and keep an active latch alive.
		r.netstack.surgeTicks = 0
		r.netstack.cleanTicks = 0
		r.touchHeldLatch(latchdefs.LatchNetstackDropPressure)
	}
}

func counterDelta(cur, prev uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}

func readTCPExtDropCounters(path string) (drops, overflows, synRetrans uint64, ok bool) {
	if path == "" {
		return 0, 0, 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, false
	}
	var pendingKeys []string
	var inTCPExt bool
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		sect := strings.TrimSuffix(f[0], ":")
		if sect != "TcpExt" {
			inTCPExt = false
			pendingKeys = nil
			continue
		}
		if inTCPExt && len(f) == len(pendingKeys)+1 {
			var found int
			for i, k := range pendingKeys {
				switch k {
				case "ListenDrops":
					if v, perr := strconv.ParseUint(f[i+1], 10, 64); perr == nil {
						drops = v
						found++
					} else {
						return 0, 0, 0, false
					}
				case "ListenOverflows":
					if v, perr := strconv.ParseUint(f[i+1], 10, 64); perr == nil {
						overflows = v
						found++
					} else {
						return 0, 0, 0, false
					}
				case "TCPSynRetrans":
					if v, perr := strconv.ParseUint(f[i+1], 10, 64); perr == nil {
						synRetrans = v
						found++
					} else {
						return 0, 0, 0, false
					}
				}
			}
			if found > 0 {
				return drops, overflows, synRetrans, true
			}
			inTCPExt = false
			pendingKeys = nil
			continue
		}
		inTCPExt = true
		pendingKeys = f[1:]
	}
	return 0, 0, 0, false
}
