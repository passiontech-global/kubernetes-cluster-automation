// Package npd holds the node-problem-detector monitor ports —
// kernel-monitor (the kmsg ring tail with the journalctl -k
// fallback), the kubelet-stale journald monitor and the readonly
// mounts monitor — split out of nodereporter's conditions/events
// core (the hostmetrics/kernelfail wdeps precedent). Monitor owns
// only the sources' tail state — the kmsg Tailer, the journald µs
// cursors and the monitor-computed condition latches; reporting
// goes through the parent-supplied Sink (Events, problem_counter,
// evidence latches) and the late-bound Deps (cfg snapshot, journald
// exec, clock), both crossed as fields the parent wires in New so
// config reads and test stubs swapped onto the parent Config after
// construction still land.
package npd

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kmsg"
)

// Config is the monitor half of nodereporter.Config — the
// NPD-monitor knobs. None of them are env-driven (the parent's
// applyDefaults owns the values; ConfigFromEnv never touches them).
// The DaemonSet runs hostPID and bind-mounts host /dev/kmsg at
// /dev/kmsg, so /proc/1/mounts and /proc/uptime are already the
// HOST tables (a container procfs would only see the pod's mount
// ns).
type Config struct {
	KmsgFile           string        // kernel ring source; <HostRoot>/dev/kmsg is the fallback
	HostRoot           string        // host fs root for the kmsg fallback + journalctl boundary
	ProcMountsFile     string        // host mount table (hostPID → /proc/1/mounts)
	ProcUptimeFile     string        // host uptime for the kmsg first-scan lookback
	KubeletJournalUnit string        // journald unit the kubelet-stale monitor tails
	ReadonlyTargets    []string      // mountpoints watched for unexpected ro
	ReadonlyFSTypes    []string      // fstypes the ro check applies to
	LogLookback        time.Duration // first-scan replay window (NPD lookback parity)
}

// Deps is everything the Monitor needs from the parent reporter —
// the seams crossed as late-bound closures (kernelfail's Deps
// precedent) so the parent's test stubs swapped onto its Config
// post-New still land.
type Deps struct {
	// Cfg returns the current monitor config — bound over the
	// parent Config and re-read per sync so cfg edits land live.
	Cfg func() Config
	// JournalFetch runs `journalctl <args>` against the host
	// journal — the parent's journalFetch seam (the nsenter wrapper
	// when HostRoot != "/"). Bound over the Config field so a
	// post-New stub swap still lands.
	JournalFetch journalwatch.ExecFunc
	// Now reads the shared clock cell.
	Now func() time.Time
}

// Sink is the reporter side the monitors report into — Kubernetes
// Events, problem_counter increments and watchdog-state evidence
// latches. The parent adapts its emitEvent/problemCounter/
// hoststate.Store to it.
type Sink interface {
	// EmitEvent creates or aggregates one Warning Event on the node.
	EmitEvent(ctx context.Context, reason, note string) error
	// BumpCounter increments problem_counter{reason} — one
	// increment per matched line, NPD parity.
	BumpCounter(reason string)
	// EnterLatch records a state-<name> evidence latch via the
	// shared watchdog-state contract.
	EnterLatch(name, evidence string)
}

// Cond is one evaluated NPD-monitor NodeCondition — same
// type/default/True reason+message contract as the upstream
// conditions[] declarations; GaugeReason is the problem_gauge
// reason label for the True state (the NPD permanent-rule reason).
type Cond struct {
	Type        corev1.NodeConditionType
	Status      corev1.ConditionStatus
	Reason      string
	Message     string
	GaugeReason string
}

// Monitor owns the three NPD monitor ports and their tail state —
// the kmsg Tailer (handle, carry, backlog gates), the shared
// journalwatch Multiplexer cursors and the monitor-computed
// condition latches. Not goroutine-safe — the parent's Cycle loop
// is the only driver.
type Monitor struct {
	deps Deps

	// journal is the kubelet-stale monitor's journal tail — unit
	// lines only. Kernel transport entries are deliberately NOT
	// fetched here: while /dev/kmsg owns the kernel source they
	// would be pure waste (kernel logs are the journal's volume),
	// so the kernel fallback rides its own lighter stream below.
	journal *journalwatch.Multiplexer
	// kernelJournal is the journalctl -k fallback's OWN mux —
	// created at New but only polled once kmsgJournalMode latches,
	// so its first fetch's --since lookback IS the replay window
	// the old birth-subscription pending queue used to provide.
	// Separate cursor = no gap and no double-delivery against the
	// unit stream.
	kernelJournal *journalwatch.Multiplexer

	kmsgTail        *kmsg.Tailer // the /dev/kmsg tail — handle, carry, backlog gates
	kmsgScanned     bool         // mirrors the tail's caught-up flag (kernelLines)
	kmsgJournalMode bool         // permanent fallback once kmsg can't be opened

	// Permanent-condition bookkeeping — KernelDeadlock latches True
	// for the process lifetime (NPD permanent parity);
	// ReadonlyFilesystem follows the live mounts.
	// kernelDeadlockEventSent tracks the transition Event separately
	// from the latch: the latch sets unconditionally on the first
	// signature (the CONDITION must not wait on the Events API) while
	// a refused emit stays pending and retries — journal entries
	// requeue, kmsg records retry on the next matching line.
	kernelDeadlock          bool
	kernelDeadlockMsg       string
	kernelDeadlockEventSent bool
	readonlyFS              bool
	readonlyFSMsg           string
	readonlyEventSent       bool
	// seeded marks the ONE startup seed pass SeedConditions runs —
	// the parent's syncConditions calls it every cycle, but only the
	// first may fold the live conditions in. Re-seeding each pass
	// would re-assert ReadonlyFilesystem=True from a STALE api
	// snapshot every cycle, permanently masking the live mount scan
	// that is supposed to clear it after a remount-rw. KernelDeadlock
	// is permanent-class so a one-shot seed is also all it needs.
	seeded bool

	// requeueEmitted tracks reasons whose Event + BumpCounter already
	// succeeded for a partially-failed journal entry across requeues, so
	// multi-rule lines never double-emit or double-count on retry.
	requeueEmitted map[string]map[string]bool
}

func entryEmitKey(sub string, e journalwatch.Entry) string {
	if e.Cursor != "" {
		return sub + "\x00c\x00" + e.Cursor
	}
	return fmt.Sprintf("%s\x00t\x00%d\x00%s", sub, e.TSUS, e.Msg)
}

func (m *Monitor) requeueDone(key string) map[string]bool {
	if key == "" || m.requeueEmitted == nil {
		return nil
	}
	return m.requeueEmitted[key]
}

func (m *Monitor) saveRequeueDone(key string, done map[string]bool) {
	if key == "" || len(done) == 0 {
		return
	}
	if m.requeueEmitted == nil {
		m.requeueEmitted = make(map[string]map[string]bool)
	}
	m.requeueEmitted[key] = done
}

func (m *Monitor) clearRequeueDone(key string) {
	if key != "" {
		delete(m.requeueEmitted, key)
	}
}

func (m *Monitor) clearSubscriberRequeueDone(sub string) {
	prefix := sub + "\x00"
	for k := range m.requeueEmitted {
		if strings.HasPrefix(k, prefix) {
			delete(m.requeueEmitted, k)
		}
	}
}

// New returns the monitor set. The kmsg Tailer opens its device
// lazily on the first kernel sync — Paths re-reads the config per
// (re)open so cfg/test re-points stay live.
func New(d Deps) *Monitor {
	m := &Monitor{deps: d}
	m.journal = journalwatch.New(d.JournalFetch)
	m.journal.Now = d.Now
	// nodereporter's outer cycle.Every already enforces the 30s poll
	// cadence; disable journalwatch's internal PollEvery throttle so
	// exec duration never causes alternating-tick skips.
	m.journal.PollEvery = -1
	m.kernelJournal = journalwatch.New(d.JournalFetch)
	m.kernelJournal.Now = d.Now
	m.kernelJournal.PollEvery = -1
	m.kernelJournal.Args = []string{"_TRANSPORT=kernel"}
	// The kernel subscriber lives on the fallback mux from birth —
	// subscribing costs nothing (no fetch until Poll), and the
	// first journal-mode Poll's cursor-less --since lookback fetch
	// replays exactly the window the old shared-queue accumulation
	// covered.
	// Subscribe cannot fail on a constant non-empty id.
	_ = m.kernelJournal.Subscribe(journalSubKernel, func(e journalwatch.Entry) bool {
		return e.Transport == "kernel"
	})
	m.kmsgTail = kmsg.NewTailer(kmsg.TailerOptions{
		Paths: func() []string {
			c := m.cfg()
			return kmsg.DevicePaths(c.KmsgFile, c.HostRoot)
		},
		DrainCap:   maxKmsgReadBytes,
		PendingCap: maxKmsgPendingBytes,
		// A never-terminated record keeps its tail — same carry
		// policy as the watchdog filelog tail.
		PendingTrimTail: true,
	})
	return m
}

// Close releases the lazily-opened kmsg handle — the parent's Run
// defers it so subsystem shutdown doesn't leak the descriptor.
func (m *Monitor) Close() {
	m.kmsgTail.Close()
}

// SeedConditions folds the node's LIVE conditions into the monitor
// latches ONCE — the first syncConditions pass after startup (the
// parent's per-cycle call is a no-op after that via the seeded
// flag). Without it a restarted agent evaluates kernelDeadlock/
// readonlyFS as False and PATCHES the node's True values away:
// KernelDeadlock is permanent-class (NPD parity — it must survive
// an agent restart), and ReadonlyFilesystem would flap False for
// one cycle before the next mount scan recomputes it. Seeding is
// set-only — a condition the monitors themselves cleared stays
// cleared — and it must run exactly once: a per-cycle re-seed
// re-reads the apiserver's LAST-WRITTEN condition, so a remounted-
// rw filesystem would keep being re-asserted True from stale state
// and never recover.
func (m *Monitor) SeedConditions(conds []corev1.NodeCondition) {
	if m.seeded {
		return
	}
	m.seeded = true
	for _, c := range conds {
		switch c.Type {
		case condKernelDeadlock:
			if c.Status == corev1.ConditionTrue {
				if !m.kernelDeadlock {
					m.kernelDeadlock = true
					m.kernelDeadlockMsg = c.Message
				}
				// The previous instance's transition Event either
				// landed or is unrecoverable — don't re-emit.
				m.kernelDeadlockEventSent = true
			}
		case condReadonlyFS:
			if c.Status == corev1.ConditionTrue {
				if !m.readonlyFS {
					m.readonlyFS = true
					m.readonlyFSMsg = c.Message
				}
				m.readonlyEventSent = true
			}
		}
	}
}

// ResetSeededForReboot marks the startup seed pass complete without
// adopting pre-reboot KernelDeadlock or ReadonlyFilesystem True
// states from the live Node object — used on the first sync pass
// after a host OS reboot so pre-reboot conditions reset to False on
// the new kernel boot. Any post-boot state already observed on this
// Monitor instance is preserved.
func (m *Monitor) ResetSeededForReboot() {
	m.seeded = true
}

// cfg is the current monitor config snapshot.
func (m *Monitor) cfg() Config { return m.deps.Cfg() }

// EvalConditions computes the wanted state of the two NPD
// conditions — same default/True reason+message contract as the
// upstream conditions[] declarations. The parent's syncConditions
// merges this set alongside the watchdog latch conditions into ONE
// apiserver round-trip per cycle (the former split issued a
// GET+PATCH each).
func (m *Monitor) EvalConditions() []Cond {
	kd := Cond{Type: condKernelDeadlock, Status: corev1.ConditionFalse,
		Reason: kernelDeadlockDefaultReason, Message: kernelDeadlockDefaultMsg,
		GaugeReason: kernelDeadlockProblemReason}
	if m.kernelDeadlock {
		kd.Status = corev1.ConditionTrue
		kd.Reason = kernelDeadlockProblemReason
		kd.Message = m.kernelDeadlockMsg
	}
	ro := Cond{Type: condReadonlyFS, Status: corev1.ConditionFalse,
		Reason: readonlyDefaultReason, Message: readonlyDefaultMsg,
		GaugeReason: readonlyProblemReason}
	if m.readonlyFS {
		ro.Status = corev1.ConditionTrue
		ro.Reason = readonlyProblemReason
		ro.Message = m.readonlyFSMsg
	}
	return []Cond{kd, ro}
}
