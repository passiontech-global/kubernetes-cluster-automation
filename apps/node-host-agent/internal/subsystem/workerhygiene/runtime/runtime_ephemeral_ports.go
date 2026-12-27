// runtime_ephemeral_ports.go — the ephemeral-port-pressure check
// (wdeps.CheckEphemeralPorts, P0.3): per-destination ephemeral port
// exhaustion and CLOSE_WAIT socket leaks on a churn-heavy node.
//
// Evidence comes from ONE netlink sock-diag census per cycle
// (netlinkx.TCPTables on pid 1 — the host netns): the per-state
// histogram gives CLOSE_WAIT and SYN_SENT counts without forking
// ss/conntrack, and the socket total bounds ephemeral-port usage
// against /proc/sys/net/ipv4/ip_local_port_range. Two remedies ride
// the same verdict:
//
//   - SYN_SENT reaper (Wave2.SynSentKillEnabled): sockets wedged in
//     SYN_SENT hold an ephemeral local port until the kernel's
//     retransmit timeout gives up (minutes); past the floor the
//     check SOCK_DESTROYs them via netlinkx.DestroyStuckSynSent —
//     the in-process `ss -K` equivalent, no fork.
//   - CLOSE_WAIT pod evictor (Wave2.PortEvictRunawayPod): CLOSE_WAIT
//     inodes are mapped back to pods through /proc/<pid>/fd →
//     cgroup → pod UID; a pod holding >= PortLeakMinPct of the
//     node's leaking sockets for >= PortLeakWindowSec (the
//     Store.ConfirmMarker two-phase window) is evicted through the
//     shared rails — protection maps, maintenance hold, per-pod
//     cooldown — with a UID-preconditioned delete.
//
// Pressure (tuple ratio >= PortTupleRatioThreshold OR CLOSE_WAIT >=
// PortCloseWaitMax) latches state-ephemeral-port-pressure →
// NodeCondition EphemeralPortPressure after ConsecNeeded cycles and
// releases only on the clear path (<= 0.65 AND <= 2048 — the
// hysteresis band between warn and clear keeps the latch stable).
//
// Pure /proc helpers and CLOSE_WAIT inode attribution live in
// runtime_ephemeral_ports_proc.go; SYN_SENT and CLOSE_WAIT remediation live
// in runtime_ephemeral_ports_reap.go.
package runtime

import (
	"context"
	"fmt"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// tcpStateCloseWait / tcpStateSynSent are the idiag_state ids
	// (include/net/tcp_states.h) the census histogram keys on.
	tcpStateSynSent   = 2
	tcpStateCloseWait = 8
	// synSentKillFloor is the minimum SYN_SENT census before the
	// reaper fires — below it the kernel's own retransmit timeout
	// drains the table faster than a destroy storm would help.
	synSentKillFloor = 32
	// portRangePath is the proc sysctl bounding ephemeral ports.
	portRangeRel = "sys/net/ipv4/ip_local_port_range"
	// P0.3 clear hysteresis: the pressure latch arms at
	// PortTupleRatioThreshold/PortCloseWaitMax but only releases
	// once BOTH signals fall to the clear bounds — the band
	// between the two keeps the latch state so a borderline node
	// cannot flap the condition every cycle.
	portClearRatio     = 0.65
	portClearCloseWait = 2048
	// minCloseWaitFloor prevents evicting a pod over 1-10 CLOSE_WAIT sockets
	// when a node is healthy or portRangeCeiling is small in tests.
	minCloseWaitFloor = 1000
)

// EphemeralPortsCheck is the P0.3 guard as a Check; it owns the
// pressure pending streak and the per-pod leak-window markers.
type EphemeralPortsCheck struct {
	d            *wdeps.Deps
	fails        int
	dumpTCPUDPFn func(pid int) (netlinkx.TCPCensus, error, []netlinkx.ConnectedUDPSocket, map[uint16]bool, error)
}

// NewEphemeralPorts builds the check.
func NewEphemeralPorts(d *wdeps.Deps) *EphemeralPortsCheck {
	return &EphemeralPortsCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *EphemeralPortsCheck) Name() string { return wdeps.CheckEphemeralPorts }

// Run executes one ephemeral-port-pressure round.
func (c *EphemeralPortsCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckEphemeralPorts) {
		return
	}
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "inconclusive")
		return
	}
	repEntries, netnsErr := c.netnsRepEntriesChecked(pids)
	if netnsErr {
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "abort")
		return
	}
	reps := make([]int, len(repEntries))
	repNetns := make(map[int]string, len(repEntries))
	for i, ent := range repEntries {
		reps[i] = ent.pid
		repNetns[ent.pid] = ent.link
	}

	loPort, hiPort, ceiling, ceilingOK := c.portRangeBounds()
	if !ceilingOK || ceiling <= 0 {
		ceiling = c.d.Cfg.Wave2.MaxConcurrent
		loPort, hiPort = 0, 0
	}

	// Evaluate per network namespace (never sum sockets across 50+
	// independent pod netns against one host ephemeral port range).
	tcpTables := c.d.Cfg.Seams.Host.TCPTablesFn
	if tcpTables == nil {
		tcpTables = netlinkx.TCPTables
	}
	defaultTCP := sameFuncPtr(tcpTables, netlinkx.TCPTables)
	canShareNetns := e != nil && e.MemoPodCgroup && defaultTCP &&
		(c.d.Cfg.Seams.Host.DumpConnectedUDPFn == nil || sameFuncPtr(c.d.Cfg.Seams.Host.DumpConnectedUDPFn, netlinkx.DumpConnectedUDP)) &&
		(c.d.Cfg.Seams.Host.UDPBoundPortsFn == nil || sameFuncPtr(c.d.Cfg.Seams.Host.UDPBoundPortsFn, netlinkx.UDPBoundPorts))

	synSentByRep := map[int]int{}
	ok := 0
	maxUsed := 0
	maxCloseWait := 0
	totalSynSent := 0
	maxRatio := 0.0
	for _, ent := range repEntries {
		rep := ent.pid
		var cen netlinkx.TCPCensus
		var err error
		if canShareNetns && rep != 1 && ent.link != "" {
			var socks []netlinkx.ConnectedUDPSocket
			var bound map[uint16]bool
			var udpErr error
			if c.dumpTCPUDPFn != nil {
				cen, err, socks, bound, udpErr = c.dumpTCPUDPFn(rep)
			} else {
				cen, err, socks, bound, udpErr = netlinkx.DumpTCPAndUDPWithPortRange(rep, loPort, hiPort)
			}
			if e.NetnsDiagCache == nil {
				e.NetnsDiagCache = make(map[string]wdeps.NetnsUDPDiag, len(repEntries))
			}
			e.NetnsDiagCache[ent.link] = wdeps.NetnsUDPDiag{
				Socks: socks,
				Bound: bound,
				Err:   udpErr,
			}
		} else if defaultTCP {
			cen, err = netlinkx.TCPTablesWithPortRange(rep, loPort, hiPort)
		} else {
			cen, err = tcpTables(rep)
		}
		if err != nil {
			continue // per-netns inconclusive — the rest still count
		}
		ok++
		nsCloseWait := cen.States[tcpStateCloseWait]
		nsSynSent := cen.States[tcpStateSynSent]
		synSentByRep[rep] = nsSynSent
		totalSynSent += nsSynSent
		nsUsed := 0
		for _, n := range cen.OutboundPerTuple {
			if n > nsUsed {
				nsUsed = n
			}
		}
		if nsUsed > maxUsed {
			maxUsed = nsUsed
		}
		if nsCloseWait > maxCloseWait {
			maxCloseWait = nsCloseWait
		}
		if ceiling > 0 {
			if r := float64(nsUsed) / float64(ceiling); r > maxRatio {
				maxRatio = r
			}
		}
	}
	if ok == 0 {
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "inconclusive")
		return
	}
	pressured := maxRatio >= c.d.Cfg.Wave2.PortTupleRatioThreshold ||
		maxCloseWait >= c.d.Cfg.Wave2.PortCloseWaitMax
	cleared := maxRatio <= portClearRatio && maxCloseWait <= portClearCloseWait

	// Remedies run on evidence, not on the latch — a SYN_SENT pile
	// or a leaking pod is actionable even below the warn ratio.
	c.reapSynSent(ctx, e, synSentByRep, repNetns)
	evictOK := c.evictPortLeakers(ctx, e, maxCloseWait, ceiling, reps, pids)

	if cleared {
		if !evictOK {
			c.d.CycleResult(wdeps.CheckEphemeralPorts, "abort")
			return
		}
		c.fails = 0
		c.d.State.Exit(latchdefs.LatchEphemeralPortPressure, nil)
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "ok")
		return
	}
	if !pressured {
		// Hysteresis band: pressure eased below the warn bounds but
		// not to the clear bounds — keep the latch state and the
		// pending streak untouched so the boundary cannot flap.
		if !evictOK {
			c.d.CycleResult(wdeps.CheckEphemeralPorts, "abort")
			return
		}
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "ok")
		return
	}
	if c.d.StreakPending(&c.fails, fmt.Sprintf(
		"suspect: ephemeral-port-pressure used=%d/%d (%.0f%%) close_wait=%d syn_sent=%d",
		maxUsed, ceiling, maxRatio*100, maxCloseWait, totalSynSent)) {
		if !evictOK {
			c.d.CycleResult(wdeps.CheckEphemeralPorts, "abort")
			return
		}
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "ok")
		return
	}
	c.d.State.Enter(latchdefs.LatchEphemeralPortPressure,
		fmt.Sprintf("used=%d/%d close_wait=%d syn_sent=%d",
			maxUsed, ceiling, maxCloseWait, totalSynSent))
	if !evictOK {
		c.d.CycleResult(wdeps.CheckEphemeralPorts, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckEphemeralPorts, "ok")
}
