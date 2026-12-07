// kernel.go — the kernel-monitor port (upstream
// kernel-monitor.json, kmsg plugin): drains the host kernel ring
// buffer — the DaemonSet bind-mounts host /dev/kmsg at /dev/kmsg
// (CharDevice, ro), with <HostRoot>/dev/kmsg as the fallback path —
// via O_NONBLOCK reads through the shared platform/kmsg Tailer
// (lazy open over the device candidates, byte-capped drain,
// partial-line carry, and the first-scan backlog gates). When kmsg
// cannot be opened the monitor falls back to `journalctl -k` for
// the process lifetime. kmsg records carry µs-since-boot
// timestamps, so the backlog replays through the same 5m lookback
// converted via /proc/uptime (hostPID -> host uptime) — kept armed
// across drains until the ring is drained to EAGAIN (the 4MiB
// per-cycle cap can slice a big backlog); the journald fallback is
// already cursor-bounded. KernelDeadlock is a PERMANENT condition:
// once latched it stays True for the agent lifetime (NPD parity —
// permanent conditions never clear). The
// kernel-softlockup-monitor additions extend the deadlock class to
// the watchdog soft-lockup and RCU-stall signatures — each is also
// a temporary rule (counter + Event) and Enters an evidence latch
// KernelHungTasks' altStateKeys probe (the parent's
// conditions.go).
package npd

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kmsg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// kernelSoftLockupRe / kernelRCUStallRe are the
// kernel-softlockup-monitor signatures — a CPU spinning inside a
// kernel critical section (watchdog soft lockup) or an RCU grace
// period that never completes. Both feed a temporary rule
// (counter + Event), the permanent KernelDeadlock latch (the
// signatures are compiled into kernelDeadlockRe too) and the
// KernelHungTasks evidence latches below.
var (
	kernelSoftLockupRe = kmsg.SoftLockupRe
	kernelRCUStallRe   = kmsg.RCUStallRe
)

// kernel-monitor.json temporary rules (the upstream set, trimmed to
// the reasons kept by this deployment's alert rules), plus the
// kernel-softlockup-monitor pair at the tail.
var kernelTempRules = []rule{
	{"OOMKilling", regexp.MustCompile(`Killed process \d+ .* out of memory|Out of memory: Killed process`)},
	{"TaskHung", regexp.MustCompile(`task [\S ]+:\w+ blocked for more than \w+ seconds`)},
	{"KernelOops", regexp.MustCompile(`BUG: unable to handle kernel|kernel BUG at|Oops:`)},
	{"Ext4Error", kmsg.Ext4ErrorRe},
	{"Ext4Warning", regexp.MustCompile(`EXT4-fs warning`)},
	{"ConntrackTableFull", kmsg.ConntrackTableFullRe},
	{"FilesystemIOError", kmsg.FilesystemIOErrorRe},
	{"KernelSoftLockup", kernelSoftLockupRe},
	{"KernelRCUStall", kernelRCUStallRe},
	// kernel-pressure additions — the fragmentation/neighbour/NIC/TCP
	// signatures hostmetrics' kmsg drain also classifies into
	// state-dir latches; here they are temporary rules (counter +
	// Event) like the upstream kernel-monitor set.
	{"PageAllocFailure", kmsg.PageAllocFailRe},
	{"NeighborTableOverflow", kmsg.NeighOverflowRe},
	{"NetdevTxTimeout", kmsg.NetdevTxTimeoutRe},
	{"TCPMemoryPressure", regexp.MustCompile(`TCP: out of memory -- consider tuning tcp_mem`)},
	// Self-healing wave: the hardware-error signatures the kernelfail
	// hardware guard also classifies into state latches — here they
	// are temporary rules (counter + Event) like the upstream set.
	{"HardwareMemoryError", kmsg.HWCorruptRe},
	{"PCIeBusError", kmsg.PCIeNVMeResetRe},
	{"GPUXidError", kmsg.GPUXidRe},
	// Xid 63 signals ECC page retirement / row-remapping pending reboot (G4).
	{nodecond.GPURowRemapPending, kmsg.GPURowRemapPendingXidRe},
	// Non-fatal Xids 31/43 stay in GPUXidError per the plan's code
	// set — they surface as warning Events without latching
	// GPUHardwareError (kernelfail's gpuFatalXidRe keeps the fatal
	// subset only). The uvm hang is the driver-side signature of the
	// same condition class.
	{"GPUUVHang", kmsg.GPUUVHangRe},
}

// kernelDeadlockRe is the permanent KernelDeadlock rule — the
// hung-task watcher's "INFO: task ... blocked" output plus the
// soft-lockup/RCU-stall signatures: all three are the same deadlock
// class (a CPU wedged in kernel or a stalled RCU grace period blocks
// every task queued behind it).
var kernelDeadlockRe = regexp.MustCompile(`INFO: task .* blocked for more than|` +
	kernelSoftLockupRe.String() + `|` +
	kernelRCUStallRe.String())

// kernelSoftLockupLatch / kernelRCUStallLatch are the KernelHungTasks
// evidence latches the kernel monitor Enters on a soft-lockup /
// RCU-stall signature — the same hang class as the workerhygiene
// D-state storm, surfaced through KernelHungTasks' altStateKeys in
// the parent's conditions.go. The reporter owns the latch names (no
// hygiene check produces kmsg lines) and never Exits them: a
// lockup/stall is permanent-class evidence, so only the janitor's
// max-age reaper clears a latch whose signature stopped recurring.
const (
	kernelSoftLockupLatch = latchdefs.LatchKernelSoftLockup
	kernelRCUStallLatch   = latchdefs.LatchKernelRCUStall
)

// kernelHungLatchRules map a kernel-hang signature regex to the
// evidence latch it Enters — evaluated in processKernelLine after
// the temporary rules, same table shape as the rule sets above.
var kernelHungLatchRules = []struct {
	re    *regexp.Regexp
	latch string
}{
	{kernelSoftLockupRe, kernelSoftLockupLatch},
	{kernelRCUStallRe, kernelRCUStallLatch},
}

const (
	// maxKmsgReadBytes bounds one kmsg drain per cycle — a printk
	// flood is sliced across cycles instead of slurping the whole
	// ring.
	maxKmsgReadBytes = 4 << 20
	// maxKmsgPendingBytes bounds the carried partial record — a
	// line that never terminates cannot grow the carry forever
	// (same bound the watchdog filelog tail uses).
	maxKmsgPendingBytes = 64 << 10
)

// The KernelDeadlock NodeCondition and its upstream strings
// (kernel-monitor.json conditions[]).
const (
	condKernelDeadlock corev1.NodeConditionType = nodecond.KernelDeadlock

	kernelDeadlockDefaultReason = "KernelHasNoDeadlock"
	kernelDeadlockDefaultMsg    = "kernel has no deadlock"
	kernelDeadlockProblemReason = "KernelDeadlock"
)

// kernelLine is one drained kernel record — msg is the payload text,
// usec the µs-since-boot timestamp (-1 when unknown, e.g. the
// journald path where the lookback age filter already bounded the
// window), entry the mux Entry the record came from (nil on the
// kmsg path — ring reads have no cursor to requeue against).
type kernelLine struct {
	msg   string
	usec  int64
	entry *journalwatch.Entry
}

// kernelLines returns new kernel records and whether they must pass
// the first-scan lookback filter. kmsg path: the tailer lazily opens
// the device (a reopen after a read error re-arms the lookback
// replay so the ring backlog isn't re-emitted live). The filter
// stays armed until the ring is drained to EAGAIN — the 4MiB
// per-drain cap can slice a big backlog across cycles, and backlog
// past the cap is still replay, not live history (a stale hung-task
// line would otherwise latch a PERMANENT KernelDeadlock on a fresh
// agent start). Journald fallback: permanent once kmsg cannot be
// opened, fed by the dedicated kernelJournal mux — the pending
// queue's lookback age filter below is the replay bound.
func (m *Monitor) kernelLines(ctx context.Context) ([]kernelLine, bool, error) {
	for {
		if m.kmsgJournalMode {
			entries, err := m.pollKernelJournal(ctx)
			if err != nil {
				return nil, false, err
			}
			lines := make([]kernelLine, 0, len(entries))
			now := m.deps.Now()
			lookback := m.cfg().LogLookback
			for i := range entries {
				e := &entries[i]
				// The mux pending queue can hold kernel entries
				// fetched while kmsg still owned the source — or
				// ones a stalled consumer never drained. Age-filter
				// them exactly like the kmsg replay path so an
				// ancient oops never fires live rules on fallback
				// activation; a missing timestamp is processed
				// (unknown age is not proof of staleness).
				if e.TSUS > 0 &&
					now.Sub(time.UnixMicro(e.TSUS)) > lookback {
					continue
				}
				lines = append(lines, kernelLine{
					msg: e.Msg, usec: -1, entry: e})
			}
			return lines, false, nil
		}
		raw, res, err := m.kmsgTail.Read()
		switch {
		case errors.Is(err, kmsg.ErrNoDevice):
			// No openable kmsg device — permanent journalctl -k
			// fallback for the process lifetime.
			m.kmsgJournalMode = true
			logger().Warn("nodereporter: /dev/kmsg unreadable, kernel monitor "+
				"falls back to the shared journal tail for the process lifetime",
				"kmsg", m.cfg().KmsgFile, "hostRoot", m.cfg().HostRoot)
			continue
		case err != nil:
			m.closeKmsg() // reopen next cycle → lookback re-armed
			return nil, false, fmt.Errorf("read %s: %w", m.cfg().KmsgFile, err)
		}
		replay := res.Backlog
		// kmsgScanned is "caught up at least once on this handle"
		// (the field name predates the EAGAIN semantics); the
		// tailer's post-read flag mirrors it.
		m.kmsgScanned = res.CaughtUp
		lines := make([]kernelLine, 0, len(raw))
		for _, l := range raw {
			rec := kmsg.ParseRecord(l)
			lines = append(lines, kernelLine{msg: rec.Msg, usec: rec.Usec})
		}
		return lines, replay, nil
	}
}

// closeKmsg releases the lazily-opened kmsg handle — the read-error
// path above uses it to force a fresh open next cycle (the
// partial-line carry survives inside the tailer; only the handle is
// dropped).
func (m *Monitor) closeKmsg() {
	m.kmsgTail.Close()
}

// SyncKernelMonitor is the kernel-monitor port: new kernel lines →
// temporary rules (counter + Event) plus the permanent KernelDeadlock
// latch.
func (m *Monitor) SyncKernelMonitor(ctx context.Context, s Sink) error {
	lines, replay, err := m.kernelLines(ctx)
	if err != nil {
		return err
	}
	uptime := float64(-1)
	if replay {
		// hostUptimeSeconds read the first field of /proc/uptime —
		// under hostPID this is the HOST uptime, which converts kmsg
		// µs-since-boot timestamps into ages for the first-scan
		// lookback (procfs.UptimeSeconds is the shared parser).
		if u, e := procfs.UptimeSeconds(m.cfg().ProcUptimeFile); e == nil {
			uptime = u
		}
	}
	var failed []journalwatch.Entry
	var errs []error
	for i, l := range lines {
		if ctx.Err() != nil {
			for _, rem := range lines[i:] {
				if rem.entry != nil {
					failed = append(failed, *rem.entry)
				}
			}
			errs = append(errs, ctx.Err())
			break
		}
		if replay {
			// kmsg records: age = uptime - usec. Unknown ts or an
			// unreadable uptime → drop the backlog line rather than
			// replay ancient ring history as live (filelog parity).
			if l.usec <= 0 || uptime < 0 {
				continue
			}
			if uptime-float64(l.usec)/1e6 > m.cfg().LogLookback.Seconds() {
				continue
			}
		}
		var key string
		var done map[string]bool
		if l.entry != nil {
			key = entryEmitKey(journalSubKernel, *l.entry)
			done = m.requeueDone(key)
		}
		if err := m.processKernelLineErr(ctx, s, l.msg, &done); err != nil {
			errs = append(errs, err)
			if l.entry != nil {
				failed = append(failed, *l.entry)
				m.saveRequeueDone(key, done)
			}
		} else if key != "" {
			m.clearRequeueDone(key)
		}
	}
	if len(failed) == 0 {
		m.clearSubscriberRequeueDone(journalSubKernel)
	}
	// Journal-mode emit failures requeue their entries — the shared
	// cursor advanced at fetch, so the pending queue is the
	// per-consumer retry position (the filelog offset rollback's
	// journal-side equivalent). kmsg records have entry==nil: ring
	// reads carry no cursor, so a failed emit there is best-effort
	// loss, same as before the mux.
	if err := m.kernelJournal.Requeue(journalSubKernel, failed); err != nil {
		logger().Error("nodereporter: journal requeue failed",
			"subscriber", journalSubKernel, "error", err)
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("kernel monitor sync: %w", errors.Join(errs...))
	}
	return nil
}

// processKernelLine applies the temporary kernel rules plus the
// permanent KernelDeadlock latch to one kernel message and reports
// whether every matched Event write succeeded — false tells the
// caller to requeue the journal entry for retry. The
// soft-lockup/RCU-stall signatures additionally Enter their
// KernelHungTasks evidence latches — the sink's state store carries
// an empty LogFile, so the STATE-ENTER never circles back into the
// filelog rules the reporter tails.
func (m *Monitor) processKernelLine(ctx context.Context, s Sink, msg string) bool {
	return m.processKernelLineErr(ctx, s, msg, nil) == nil
}

func (m *Monitor) processKernelLineErr(ctx context.Context, s Sink, msg string, done *map[string]bool) error {
	var errs []error
	if err := m.matchEventRulesDone(ctx, s, kernelTempRules, msg, done); err != nil {
		errs = append(errs, err)
	}
	if kernelDeadlockRe.MatchString(msg) {
		if !m.kernelDeadlock {
			// Permanent: latch True for the agent lifetime (NPD
			// permanent-rule parity). The CONDITION must not wait
			// on the Events API — a refused emit retries through
			// kernelDeadlockEventSent below, it never blocks the
			// latch.
			m.kernelDeadlock = true
			m.kernelDeadlockMsg = msg
		}
		alreadyBumped := done != nil && (*done)[kernelDeadlockProblemReason]
		if !alreadyBumped {
			if !m.kernelDeadlockEventSent {
				// The transition Event is emit-once — a refused write
				// returns false so the journal entry requeues and the
				// emit retries (kmsg records retry on the next matching
				// line instead — ring reads carry no cursor). Bump the
				// counter only once EmitEvent lands so requeued lines
				// do not inflate problem_counter during API outages.
				if err := s.EmitEvent(ctx, kernelDeadlockProblemReason,
					m.kernelDeadlockMsg); err != nil {
					logger().Error("nodereporter: event emit failed",
						"reason", kernelDeadlockProblemReason, "error", err)
					errs = append(errs, err)
				} else {
					m.kernelDeadlockEventSent = true
					if done != nil {
						if *done == nil {
							*done = make(map[string]bool)
						}
						(*done)[kernelDeadlockProblemReason] = true
					}
					s.BumpCounter(kernelDeadlockProblemReason)
				}
			} else {
				if done != nil {
					if *done == nil {
						*done = make(map[string]bool)
					}
					(*done)[kernelDeadlockProblemReason] = true
				}
				s.BumpCounter(kernelDeadlockProblemReason)
			}
		}
	}
	for _, hr := range kernelHungLatchRules {
		if hr.re.MatchString(msg) {
			s.EnterLatch(hr.latch, msg)
		}
	}
	return errors.Join(errs...)
}
