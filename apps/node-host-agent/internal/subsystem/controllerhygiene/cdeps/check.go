// check.go — the Check contract the parent orchestrator dispatches
// and every domain check implements, plus the canonical name tables:
// the prometheus `check` label values, the state-* latch names and
// the on-disk bookkeeping file names. The names are byte-identical
// to the pre-split constants — they are the one canonical
// definition; the values double as the cross-process contract with
// any still-deployed shell watchdog pieces (last-sig13-restart is
// the shared restart budget).
//
// This is the cdeps half of the controllerhygiene per-domain split:
// every domain package (kine, apiserver, etcd, pki, oom, feeder)
// gets the same *Deps — see deps.go.
package cdeps

import (
	"context"
	"regexp"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

// Check names — prometheus `check` label + log context.
const (
	CheckHub          = "apiserver-hub"
	CheckKineTTL      = "kine-ttl"
	CheckKinePool     = "kine-pool"
	CheckOOMLoop      = "oomloop"
	CheckFeeder       = "feeder"
	CheckEtcd         = "etcd-quota" // etcdguard
	CheckCPFreeze     = "cp-freeze"  // cp-freeze-heal KCM/scheduler freeze auto-heal
	CheckKineStorage  = "kine-storage"
	CheckPKIDrift     = "cp-cert-drift" // pki-cert-drift PKI reload drift
	CheckKubeCert     = "kubeconfig-cert"
	CheckKMSv2        = "kmsv2-guard"            // K10 KMSv2 encryption plugin socket & healthz guard
	CheckCCMLeaseLoss = "ccm-lease-loss"         // k0s embedded CCM leader-lease loss restart-loop guard
	CheckAuditGuard   = "apiserver-audit-guard"  // P1-3 apiserver audit pipeline blocking/rotation/relief guard
	CheckGoawayAudit  = "apiserver-goaway-audit" // Wave-3 P1 #1 kube-apiserver --goaway-chance HA posture audit
	// CheckJournal is the pseudo-check label the journal-unreadable
	// blindness accounting counts under — journald readability is a
	// cross-cutting witness, not one of the gated checks.
	CheckJournal = "journal"
)

// State latch names — identical to the shell signal names (NPD +
// prom_emit contract, node_watchdog_state{signal=...}); the values
// come from the canonical hoststate latch registry.
const (
	StateCacheStale      = latchdefs.LatchAPIServerCacheStale
	StateCacheWedged     = latchdefs.LatchAPIServerCacheWedged
	StateKineUnreachable = latchdefs.LatchKineBackendUnreachable
	StateKinePoolRunaway = latchdefs.LatchKinePoolRunaway
	StateKineTTLDead     = latchdefs.LatchKineTTLDead
	StateKineTTLLoop     = latchdefs.LatchKineTTLLoop
	// StateKineDown latches while NO kine process exists in either the
	// k0scontroller cgroup or the standalone kine.service cgroup — the
	// never-started signature (bind conflict with a foreign process,
	// crash faster than the poll cycle sees it). The TTL regexes never
	// match this state because the pid is gone before its journal
	// lines accumulate.
	StateKineDown         = latchdefs.LatchKineDown
	StateControllerOOMLop = latchdefs.LatchK0sControllerOOMLoop
	// StateJournalUnreadable latches while journal reads keep
	// producing nothing although journal storage exists — every
	// journal-grep check is blind until it clears (suspectLog's
	// last-suspect- budget drops with the latch via stateExit).
	StateJournalUnreadable = latchdefs.LatchJournalUnreadable
	// StateCPComponentFrozen is the cp-freeze-heal latch: a KCM/scheduler
	// component frozen while the peer apiserver stays healthy.
	StateCPComponentFrozen = latchdefs.LatchCPComponentFrozen
	// StatePKIReloadStale is the pki-cert-drift latch: an on-disk PKI cert
	// newer than what the live socket presents — the daemon never
	// reloaded the rotated cert.
	StatePKIReloadStale = latchdefs.LatchCPCertReloadStale
	// StateKubeCertExpiring latches while an embedded kubeconfig
	// client cert sits inside the warn window — surfaces through
	// node_host_agent_watchdog_state{state=...} like every other
	// state-* latch.
	StateKubeCertExpiring = latchdefs.LatchKubeconfigCertExpiring
	// StateEtcdQuorumDegraded latches on embedded etcd CORRUPT alarm,
	// stuck learner (>EtcdLearnerMaxAge), lost leader, leader-change
	// storm, or sustained WAL fsync p99 > FsyncP99MaxSeconds.
	StateEtcdQuorumDegraded = latchdefs.LatchEtcdQuorumDegraded
	// StateKMSv2Unhealthy latches when the KMSv2 unix socket is hung/
	// unreachable or /healthz/kms-provider-* reports unhealthy.
	StateKMSv2Unhealthy = latchdefs.LatchKMSv2Unhealthy
	// StateCCMLeaseLoss latches when k0scontroller's embedded CCM
	// repeatedly fails to renew kube-system/cloud-controller-manager lease.
	StateCCMLeaseLoss = latchdefs.LatchCCMLeaseLoss
	// StateFrontProxyCADrift latches (event-only) when front-proxy-client.crt
	// does not cryptographically chain to front-proxy-ca.crt.
	StateFrontProxyCADrift = latchdefs.LatchFrontProxyCADrift
)

// On-disk bookkeeping file names under WatchdogStateDir — same names
// as the shell scripts so concurrent shell pieces share the budget.
const (
	// FileRateRestart is THE shared restart budget for every
	// k0scontroller.service restart this subsystem can fire — the
	// sig13 wedge guard, the cp-component-frozen heal and the
	// pki-cert-drift pairs all spend it so three different
	// detectors cannot triple-bounce the controller inside one
	// window. Each check still enforces its own MinRestart floor
	// against the shared epoch.
	FileRateRestart   = "last-sig13-restart"
	FileRateTTLKill   = "last-ttl-restart"
	FileRatePoolKill  = "last-kinepool-kill"
	FileRateEtcdGuard = "last-etcd-guard" // eventpurge+rescue budget
	// FileRateEtcdFragDefrag is the fragmentation-ratio online defrag
	// cooldown under WatchdogStateDir (default 6h).
	FileRateEtcdFragDefrag = "last-etcd-frag-defrag"
	// FileRateEtcdPreMaintSnap is the pre-maintenance snapshot
	// budget — one etcdctl snapshot save per hour ahead of the
	// online compact+defrag.
	FileRateEtcdPreMaintSnap = "last-etcd-premaint-snapshot"
	// FileRateEtcdQuorumForensicSnap rate-limits read-only forensic
	// etcd snapshots taken when etcd-quorum-degraded is entered.
	FileRateEtcdQuorumForensicSnap = "last-etcd-quorum-forensic-snap"
	// FileRateEtcdBackupVerify rate-limits the hourly read-only scheduled
	// embedded-etcd backup freshness & snapshot status check (W17-P2-8).
	FileRateEtcdBackupVerify = "last-etcd-backup-verify"
	// FileRateEtcdBackupEvent rate-limits Warning Events for stale/invalid
	// embedded-etcd backups (W17-P2-8).
	FileRateEtcdBackupEvent = "last-etcd-backup-event"
	// FileRateKonnRestart is the konnectivity-server child-kill
	// budget — one heal per 30 minutes; the k0s supervisor owns the
	// restart itself.
	FileRateKonnRestart = "last-konnectivity-server-restart"
	// FileRateKineRSSHeal is the HA-gated kine RSS leak heal budget
	// (default 1h).
	FileRateKineRSSHeal = "last-kine-rss-heal"
	// FileRateKineSeqHoleRecover is the 30m per-node cooldown for
	// opt-in Lease-serialized k0scontroller recovery on
	// KineSequenceHoleBurnStorm + ApiserverWatchCacheWedged (W17-P0-3).
	FileRateKineSeqHoleRecover = "last-kine-seqhole-recover"
	// FileKineSeqHoleBurnStorm is the local WatchdogStateDir marker for
	// KineSequenceHoleBurnStorm (non-state-* so janitor never reaps it).
	FileKineSeqHoleBurnStorm = "kine-sequence-hole-burn-storm"
	FileCtrGap               = "consecutive-sig13-gap"
	FileCtrFrozen            = "consecutive-sig13-frozen"
	FileCtrPeerFrozen        = "consecutive-sig13-peer-frozen"
	FileCtrDead              = "consecutive-sig13-dead"
	FileCtrPool              = "consecutive-kine-pool"
	FileCtrKineRSS           = "consecutive-kine-rss"
	FileCtrTTLRewedge        = "consecutive-ttl-rewedge"
	FileLastRVC              = "last-rvc"
	FileLastPRVC             = "last-prvc"
	FileTTLWedgedPID         = "ttl-last-wedged-pid"
	FileOOMSeen              = "oomloop-seen"
	FileOOMKills             = "oomloop-kills"
	FileOOMShielded          = "oomloop-shielded"
	// cp-freeze-heal (KCM/scheduler freeze auto-heal) + pki-cert-drift (PKI reload
	// drift) bookkeeping. cp-freeze restarts RestartUnit and therefore
	// spends FileRateRestart — the shared controller budget — not a
	// check-private file.
	FileRatePKIRestart = "last-cp-cert-restart" // non-controller units only
	FileCtrCPFreeze    = "consecutive-cp-freeze"
	FileCtrKCMQuiet    = "consecutive-kcm-quiet"
	FileCtrPKIDriftPre = "consecutive-cp-cert-stale-"
	// FileKCMQueueSnap is the persisted KCM workqueue snapshot under
	// WatchdogStateDir (guard bookkeeping).
	FileKCMQueueSnap = "kcm-queue-snapshot.json"
	// FileRateKineCheckpoint is the WAL-checkpoint cooldown file
	// under WatchdogStateDir.
	FileRateKineCheckpoint = "last-kine-wal-checkpoint"
	// FileFirstSeenEtcdLearner tracks when the embedded etcd member
	// first entered isLearner=true (Wave-3 #8).
	FileFirstSeenEtcdLearner = "first-seen-etcd-learner"
	// FileFirstSeenEtcdNospace tracks when this member first entered
	// NOSPACE so HA members stagger recovery deterministically without
	// writing to the degraded apiserver (Wave-4 P0-3).
	FileFirstSeenEtcdNospace = "first-seen-etcd-nospace"
	// FileCCMLeaseDrained records the HAProxy server name drained by
	// ccm-lease-loss so recovery re-enables only our own drain.
	FileCCMLeaseDrained = "ccm-lease-loss-drained"
	// LogKeyDeadFallbk keys the dead-fallback hold lines —
	// suspectLog dedupe budget keys are dropped by stateExit when
	// they match a latch name; the dead-fallback lines have no
	// dedicated latch so they get their own key. The streak-gate
	// and cooldown lines get their own keys: SuspectLog budgets
	// per KEY, so sharing LogKeyDeadFallbk let the every-cycle
	// "unmeasurable" line starve them inside one cadence window.
	LogKeyDeadFallbk       = "dead-fallback"
	LogKeyDeadFallbkStreak = "dead-fallback-streak"
	LogKeyDeadFallbkCool   = "dead-fallback-cooldown"
	// ClkTck is getconf CLK_TCK on x86_64 Linux — the /proc stat
	// starttime unit the pid-age math needs.
	ClkTck = 100.0
	// K0sControllerCgroupSubstr scopes the comm→pid lookups that
	// feed kills and oom_score_adj writes: every control-plane
	// child (kine, kube-apiserver, konnectivity-server, etcd, ...)
	// lives under the k0scontroller.service cgroup, so a same-named
	// process outside it — a foreign daemon or a recycled pid —
	// must never inherit the check's trust.
	K0sControllerCgroupSubstr = "k0scontroller"
	// KineServiceCgroupSubstr identifies the standalone kine.service
	// unit (Phase-3 kine split, kine_service_hosts). TTLCheck consults
	// it so a host running the external unit does not latch kine-down
	// for an in-unit pid absence that is the expected shape there.
	KineServiceCgroupSubstr = "kine.service"
	// tcpStateListen is the hex st column of /proc/net/tcp(6) rows
	// in LISTEN — excluded from the kine conn-spiral count.
	TCPStateListen = "0A"
)

// Check is one hygiene probe+remedy pair. Name() is the prometheus
// `check` label AND the log-context key — it must equal the Check*
// constant the counters/logs already use so latch names, metric
// label values and log lines stay identical. Run executes one
// round and must never panic: implementations reach the shared
// seams (procfs view, mTLS client, state store, journal tracker,
// metrics, cfg knobs) through their *Deps (deps.go — the
// check-facing dependency surface) and keep their streak
// bookkeeping on disk (consecutive-* files stay the cross-process
// contract with any still-deployed shell watchdog pieces).
type Check interface {
	Name() string
	Run(ctx context.Context)
}

// CountMatches mirrors `grep -cE '<re>'` — matching line count.
// strings.Cut iterates in place — no giant []string allocation on a
// multi-MiB journal snapshot. Shared by the journal-grep checks
// (apiserver hub early-warning, kine TTL dead).
func CountMatches(re *regexp.Regexp, text string) int {
	n := 0
	for rest := text; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		if re.MatchString(line) {
			n++
		}
	}
	return n
}
