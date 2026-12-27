// deps.go — the check-facing dependency surface. Deps is everything
// a Check reaches through its injected pointer: the live config
// (seams re-stubbed by tests post-New), the procfs view, the mTLS
// apiserver client + its credential fingerprint, the hoststate
// store, the journal-blindness tracker, the remediate rate mutex,
// the watchdogconf refresh bookkeeping, and the prometheus
// vecs/gauges.
//
// This is the shared half of the controllerhygiene per-domain split:
// every domain package (kine, apiserver, etcd, pki, oom, feeder)
// gets the same *Deps — there is deliberately ONE deps type, not
// per-domain projections, because the shared state below is what
// actually couples the checks (the journal tracker is classified
// into by several checks' journal reads, the rate mutex guards the
// feeder remediate budget, and the metric vecs count every check's
// cycles/actions). All fields are exported: parent-package and
// domain test files promote them through the embedded *Deps as
// h.<Field>.
package cdeps

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// Deps is the shared state every Check consumes — the split's
// answer to the old `h *Hygiene` back-ref. Check structs hold a
// `d *Deps` and read config/proc/state/metrics through it, never
// touching the orchestrator. Hygiene embeds *Deps so the same
// fields also resolve as h.<Field> — the test contract (cfg seam
// re-stubs, h.State, h.JournalReads, the EtcdDB*/Cycles gauges)
// keeps compiling.
type Deps struct {
	Cfg            Config
	Proc           procfs.FS    // /proc view bound to Cfg.ProcRoot
	Client         *http.Client // mTLS client for rv probes; nil when creds absent
	CredFP         string       // credential-file fingerprint the client was built from
	credExtraFiles []string     // resolved external cert/key/CA paths referenced by admin.conf

	// State is the shared hoststate Store — every state-*/last-*/
	// consecutive-*/last-suspect-* file and the watchdog log append
	// goes through it (the single lib.sh-parity implementation).
	State *hoststate.Store
	// DrainLedger arbitrates HAProxy MAINT ownership across ccm_lease_loss
	// and apiprober.
	DrainLedger *hoststate.HAProxyDrainLedger

	// JournalReads is the journal-unreadable accounting — every
	// JournalText result is classified into it; the tracker fires
	// the state-journal-unreadable latch on persistent blindness.
	JournalReads journalwatch.Tracker

	// journalMu guards journalCache for the active Hygiene.Cycle.
	journalMu    sync.Mutex
	journalCache map[journalCacheKey]journalCacheEntry

	// procMu guards procCache for the active Hygiene.Cycle (Wave 2.5).
	procMu    sync.Mutex
	procCache *procCycleCache

	// WdApplied records the watchdogconf parse the conf-derived knobs
	// were last refreshed from — BUG-H9's "only move fields that
	// still carry the previous conf value" rule needs the previous
	// parse.
	WdApplied *watchdogconf.Config

	// hubMu serializes Cfg.Hub access across goroutines:
	// RefreshWatchdogConf rewrites the conf-derived Hub knobs on the
	// cycle goroutine while the feeder goroutine reads them inside
	// RunRemediate/StreakCycles. Cycle-goroutine checks read
	// Cfg.Hub directly (same goroutine as the refresh — no lock
	// needed); cross-goroutine readers go through HubConf and
	// SingleController takes the read side itself.
	hubMu  sync.RWMutex
	kubeMu sync.Mutex

	Cycles    *prometheus.CounterVec // check, result
	Actions   *prometheus.CounterVec // check, action
	RVGap     prometheus.Gauge
	KineConns prometheus.Gauge
	// KineStuckConns counts kine's DB-port sockets wedged in
	// CLOSE_WAIT/FIN_WAIT2 or retransmitting (kine-orphaned-conn-watch) — the
	// orphaned-connection half of the pool guard the conn count
	// alone cannot see.
	KineStuckConns prometheus.Gauge
	OOMWindow      prometheus.Gauge
	Feeding        prometheus.Gauge
	// Etcdguard gauges — only set when <K0sDir>/bin/etcdctl +
	// pki/etcd/ca.crt exist (embedded-etcd controllers).
	EtcdDBSize      prometheus.Gauge
	EtcdDBUse       prometheus.Gauge
	EtcdNospace     prometheus.Gauge
	EtcdCorrupt     prometheus.Gauge
	EtcdWALFsyncP99 prometheus.Gauge
	EtcdIsLearner   prometheus.Gauge
	// TerminatedWatchers is the relist-storm 410-Gone relist-storm
	// series — the local apiserver's
	// apiserver_terminated_watchers_total mirrored each cycle. It is
	// a CounterFunc (the mirrored series is cumulative — the
	// textfile half of the same name declares TYPE counter) serving
	// the last scraped value held in TerminatedWatchersVal, so a
	// scrape that loses the family keeps serving the real last
	// reading instead of fabricating zero.
	TerminatedWatchers    prometheus.Collector
	TerminatedWatchersVal atomic.Uint64 // math.Float64bits of the last scrape
	// EtcdSnapAge is the backup-health etcd snapshot freshness gauge
	// (embedded-etcd controllers).
	EtcdSnapAge prometheus.Gauge
	// KonnReadyBackends is the konnectivity-server ready-backend
	// gauge — konnectivity_network_proxy_server_ready_backend_
	// connections scraped each cycle, -1 on scrape failure.
	KonnReadyBackends prometheus.Gauge
	// CCMLeaseLoss is 1 while the ccm-lease-loss guard is latched
	// (k0scontroller embedded CCM leader-lease loss restart loop).
	CCMLeaseLoss prometheus.Gauge
	// AuditBlockingMode is 1 when kube-apiserver runs with
	// --audit-webhook-mode=blocking|blocking-strict.
	AuditBlockingMode prometheus.Gauge
	// AuditRotationUnbounded is 1 when kube-apiserver sets
	// --audit-log-path without positive maxsize and maxbackup bounds.
	AuditRotationUnbounded prometheus.Gauge
	// W17-P2-4: konnectivity-server live :8132 TLS SAN & expiry observe-only gauges.
	KonnTLSSANMismatch       prometheus.Gauge
	KonnTLSCertDaysRemaining prometheus.Gauge
	// W17-P2-8: embedded-etcd scheduled backup freshness & integrity gauges.
	EtcdBackupAgeSeconds prometheus.Gauge
	EtcdBackupValid      prometheus.Gauge
	// Wave 19 (#3): kube-apiserver pre-OOM Go heap/GC cliff & embedded
	// etcd MVCC compaction pause observe-only gauges.
	ApiserverHeapPressureRatio   prometheus.Gauge
	ApiserverGCCPURatio          prometheus.Gauge
	ApiserverEtcdCompactedEvents prometheus.Gauge
	EtcdMVCCCompactionPauseSec   prometheus.Gauge
	// Wave 3 P1 #1: HA kube-apiserver --goaway-chance posture observe-only gauges.
	ApiserverGoawayChanceMissing prometheus.Gauge
	ApiserverGoawayChance        prometheus.Gauge
	// Wave 3 P1 #2: embedded etcd BoltDB fragmentation ratio & MVCC compaction lag observe-only gauges.
	EtcdDBFragmentationRatio prometheus.Gauge
	EtcdMVCCCompactionStall  prometheus.Gauge
}

// KillPIDVerified re-verifies /proc/<pid>/stat comm and starttime
// immediately before calling KillFn to eliminate PID-reuse TOCTOU.
func (d *Deps) KillPIDVerified(pid int, sig syscall.Signal, wantComm, wantStartTime string) error {
	return d.Proc.KillPIDVerified(d.Cfg.KillFn, pid, sig, wantComm, wantStartTime)
}

// HubConf returns a copy of the Hub knobs safe for the feeder
// goroutine — RefreshWatchdogConf mutates Cfg.Hub on the cycle
// goroutine, so cross-goroutine readers must snapshot under the
// read lock or they can observe a torn SelfAPI/PeerAPI/KineDBProbe
// triple mid-refresh.
func (d *Deps) HubConf() HubConfig {
	d.hubMu.RLock()
	defer d.hubMu.RUnlock()
	return d.Cfg.Hub
}

// SingleController reports whether this node's control plane is a
// single-controller topology (spof-streak): TotalControllers is the
// explicit override (0 = auto — an unset Hub.PeerAPI means no peer
// exists to fence against, i.e. one controller).
func (d *Deps) SingleController() bool {
	if d.Cfg.TotalControllers > 0 {
		return d.Cfg.TotalControllers == 1
	}
	d.hubMu.RLock()
	defer d.hubMu.RUnlock()
	return d.Cfg.Hub.PeerAPI == ""
}

// StreakCycles returns the consecutive-failure streak a restart
// gate must pass — doubled on a single-controller topology so a
// transient flap cannot bounce the only apiserver (spof-streak).
func (d *Deps) StreakCycles(base int) int {
	if d.SingleController() {
		return base * spofStreakMultiplier
	}
	return base
}

// EnsureKubeClient returns the typed Kubernetes clientset, lazily
// invoking Cfg.KubeClientFn when wired without an eager clientset.
func (d *Deps) EnsureKubeClient() (kubernetes.Interface, error) {
	if d == nil {
		return nil, errors.New("controllerhygiene: nil deps")
	}
	d.kubeMu.Lock()
	defer d.kubeMu.Unlock()
	if d.Cfg.KubeClient != nil {
		return d.Cfg.KubeClient, nil
	}
	if d.Cfg.KubeClientFn == nil {
		return nil, errors.New("controllerhygiene: no kubernetes client configured")
	}
	cs, err := d.Cfg.KubeClientFn()
	if err != nil {
		return nil, err
	}
	if cs == nil {
		return nil, errors.New("controllerhygiene: lazy kubernetes client returned nil")
	}
	d.Cfg.KubeClient = cs
	return cs, nil
}

// EscalateLatch emits an asynchronous non-blocking S4 escalation when
// Cfg.Escalate is wired and enabled.
func (d *Deps) EscalateLatch(reason, summary, runbookHint string) {
	if d == nil || d.Cfg.Escalate == nil {
		return
	}
	d.Cfg.Escalate.ReportLatch("controllerhygiene", reason, d.Cfg.NodeName, summary, runbookHint)
}

// EscalateLatchWithForensics emits an asynchronous S4 escalation carrying
// a bounded forensic bundle.
func (d *Deps) EscalateLatchWithForensics(reason, summary, runbookHint string, forensics *httpx.ForensicBundle) {
	if d == nil || d.Cfg.Escalate == nil {
		return
	}
	d.Cfg.Escalate.ReportLatchWithForensics("controllerhygiene", reason, d.Cfg.NodeName, summary, runbookHint, forensics)
}
