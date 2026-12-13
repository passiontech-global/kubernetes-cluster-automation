// envnames_controllerhygiene.go — the controllerhygiene
// subsystem's env contract: the control-plane guards' knobs
// (api self/peer, k0s dir, etcd, sig13/stale/gap/
// frozen/solo budgets, kine ttl/pool, oomloop). The shared
// EnvProcRoot lives in envnames.go.
package envnames

const (
	EnvControllerInterval    = "NODE_HOST_AGENT_CONTROLLER_INTERVAL"
	EnvControllerInsecureTLS = "NODE_HOST_AGENT_CONTROLLER_INSECURE_TLS"
	EnvAPISelf               = "NODE_HOST_AGENT_API_SELF"
	EnvAPIPeer               = "NODE_HOST_AGENT_API_PEER"
	EnvK0sDir                = "NODE_HOST_AGENT_K0S_DIR"
	EnvEtcdEndpoint          = "NODE_HOST_AGENT_ETCD_ENDPOINT"
	EnvEtcdDBSizeLimit       = "NODE_HOST_AGENT_ETCD_DB_SIZE_LIMIT"
	EnvSig13Autofix          = "NODE_HOST_AGENT_SIG13_AUTOFIX"
	EnvSig13MinRestartS      = "NODE_HOST_AGENT_SIG13_MIN_RESTART_S"
	EnvStaleMinErrs          = "NODE_HOST_AGENT_STALE_MIN_ERRS"
	EnvGapCycles             = "NODE_HOST_AGENT_GAP_CYCLES"
	EnvGapMin                = "NODE_HOST_AGENT_GAP_MIN"
	EnvFrozenCycles          = "NODE_HOST_AGENT_FROZEN_CYCLES"
	EnvSoloCycles            = "NODE_HOST_AGENT_SOLO_CYCLES"
	EnvKineDBProbe           = "NODE_HOST_AGENT_KINE_DB_PROBE"
	EnvKineTTLAutofix        = "NODE_HOST_AGENT_KINE_TTL_AUTOFIX"
	EnvKineTTLCtlRestartS    = "NODE_HOST_AGENT_KINE_TTL_CTL_RESTART_S"
	EnvKineTTLMinRestartS    = "NODE_HOST_AGENT_KINE_TTL_MIN_RESTART_S"
	EnvKineTTLRewedgeCycles  = "NODE_HOST_AGENT_KINE_TTL_REWEDGE_CYCLES"
	EnvKinePoolAutofix       = "NODE_HOST_AGENT_KINE_POOL_AUTOFIX"
	EnvKinePoolCycles        = "NODE_HOST_AGENT_KINE_POOL_CYCLES"
	EnvKinePoolMaxConns      = "NODE_HOST_AGENT_KINE_POOL_MAX_CONNS"
	EnvKinePoolMinRestartS   = "NODE_HOST_AGENT_KINE_POOL_MIN_RESTART_S"
	EnvOomloopAutofix        = "NODE_HOST_AGENT_OOMLOOP_AUTOFIX"
	EnvOomloopMinKills       = "NODE_HOST_AGENT_OOMLOOP_MIN_KILLS"
	EnvOomloopWindowS        = "NODE_HOST_AGENT_OOMLOOP_WINDOW_S"
	// spof-streak single-controller SPOF guard (0 = auto: PeerAPI
	// unset means a single-controller topology) and the backup-health
	// etcd snapshot verifier dir.
	EnvTotalControllers = "NODE_HOST_AGENT_TOTAL_CONTROLLERS"
	EnvEtcdSnapshotDir  = "NODE_HOST_AGENT_ETCD_SNAPSHOT_DIR"
	// Wave-3 #8: embedded etcd quorum/learner/wal_fsync guard.
	EnvEtcdLearnerMaxAge      = "NODE_HOST_AGENT_ETCD_LEARNER_MAX_AGE"
	EnvEtcdFsyncP99MaxSeconds = "NODE_HOST_AGENT_ETCD_FSYNC_P99_MAX_SECONDS"
	EnvEtcdMetricsURL         = "NODE_HOST_AGENT_ETCD_METRICS_URL"
	// konnectivity-server goroutine & RSS leak guard.
	EnvKonnectivityMaxGoroutines = "NODE_HOST_AGENT_KONNECTIVITY_MAX_GOROUTINES"
	EnvKonnectivityMaxRSSMiB     = "NODE_HOST_AGENT_KONNECTIVITY_MAX_RSS_MIB"
	// embedded etcd fragmentation-ratio auto-defrag.
	EnvEtcdDefragMinSizeMiB = "NODE_HOST_AGENT_ETCD_DEFRAG_MIN_SIZE_MIB"
	EnvEtcdDefragFragRatio  = "NODE_HOST_AGENT_ETCD_DEFRAG_FRAG_RATIO"
	EnvEtcdDefragCooldown   = "NODE_HOST_AGENT_ETCD_DEFRAG_COOLDOWN"
	// HA-gated kine RSS leak guard.
	EnvKineMaxRSSMiB   = "NODE_HOST_AGENT_KINE_MAX_RSS_MIB"
	EnvKineRSSCooldown = "NODE_HOST_AGENT_KINE_RSS_COOLDOWN"
	// k0s embedded CCM leader-lease loss guard (ccm-lease-loss).
	EnvCCMLeaseLossEnabled     = "NODE_HOST_AGENT_CCM_LEASE_LOSS_ENABLED"
	EnvCCMLeaseLossWindow      = "NODE_HOST_AGENT_CCM_LEASE_LOSS_WINDOW"
	EnvCCMLeaseLossMaxFailures = "NODE_HOST_AGENT_CCM_LEASE_LOSS_MAX_FAILURES"
	EnvCCMLeaseLossAutofix     = "NODE_HOST_AGENT_CCM_LEASE_LOSS_AUTOFIX"
	// P1-3 apiserver audit pipeline guard & emergency disk relief (opt-in, default false).
	EnvAuditLogRelief = "NODE_HOST_AGENT_AUDIT_LOG_RELIEF"
	EnvAuditLogDir    = "NODE_HOST_AGENT_AUDIT_LOG_DIR"
	// O2H-3 opt-in dead etcd learner removal (default false).
	EnvEtcdDeadLearnerRemoveEnabled = "NODE_HOST_AGENT_ETCD_DEAD_LEARNER_REMOVE_ENABLED"
	// W17-P0-3 opt-in Lease-serialized k0scontroller recovery when
	// KineSequenceHoleBurnStorm coincides with ApiserverWatchCacheWedged (default false).
	EnvKineSeqHoleRecoverEnabled = "NODE_HOST_AGENT_KINE_SEQHOLE_RECOVER_ENABLED"
	// W17-P2-8 embedded-etcd scheduled backup freshness & off-node marker verification.
	EnvEtcdBackupMaxAge        = "NODE_HOST_AGENT_ETCD_BACKUP_MAX_AGE"
	EnvEtcdBackupOffNodeMarker = "NODE_HOST_AGENT_ETCD_BACKUP_OFFNODE_MARKER"
)
