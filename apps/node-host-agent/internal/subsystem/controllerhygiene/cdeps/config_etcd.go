// config_etcd.go — the EtcdGuard domain knobs: EtcdGuardConfig
// (the embedded-etcd quota self-defence) and its applyDefaults
// block lifted out of config.go.
package cdeps

import "time"

// etcdguard knobs (embedded-etcd quota self-defence — cicd
// controllers; kine hosts lack <K0sDir>/bin/etcdctl and no-op).
const (
	DefaultEtcdEndpoint = "https://127.0.0.1:2379"
	// DefaultEtcdDBSizeLimit is the dbSize trigger bytes (1.5 GiB).
	DefaultEtcdDBSizeLimit = int64(1610612736)
	defaultEtcdGuardMinRun = time.Hour        // last-etcd-guard budget
	defaultEtcdctlBudget   = 60 * time.Second // ctx cap per etcdctl call
	etcdctlCmdTimeout      = "30s"            // etcdctl --command-timeout
	// DefaultEtcdGuardBudget bounds the whole eventpurge+rescue
	// remediation block: eventpurge is unbounded pagination + delete
	// work at the apiserver's pace and the rescue is ~12 sequential
	// etcdctl calls — driven by the process-lifetime ctx, a degraded
	// backend could stall one (synchronous) cycle for hours. Both
	// steps are idempotent and last-etcd-guard is spent up front, so
	// exhausting this only defers the remainder to the next
	// EtcdGuardMinRun window.
	DefaultEtcdGuardBudget = 10 * time.Minute
	// DefaultEtcdGuardCallTimeout caps each rescue-spawned command
	// far below etcdmaint's defaultCallTimeout (10m — sized for an
	// operator at a shell): ~12 sequential calls then stay near the
	// guard budget instead of ~2h.
	DefaultEtcdGuardCallTimeout = time.Minute
	// EventStaleAge is the apiserver's own 1h event TTL — anything
	// older is GC debt the purge may safely delete (fresh,
	// debuggable events survive the guard's eventpurge pass).
	EventStaleAge = time.Hour
	// defaultEtcdBackupDir is the second default snapshot scan dir —
	// the host's /var/backups/etcd. ConfigFromEnv PathJoin-derives
	// EtcdBackupDir from it so the DaemonSet reads
	// /host/var/backups/etcd; this literal is the standalone /
	// programmatic-Config fallback.
	defaultEtcdBackupDir = "/var/backups/etcd"

	// Wave-3 #8: embedded etcd quorum/learner/wal_fsync guard defaults.
	// k0s embedded etcd serves /metrics on its mTLS client port :2379 —
	// the old :2381 plain-http scrape is not exposed on these controllers.
	DefaultEtcdMetricsURL     = "https://127.0.0.1:2379/metrics"
	defaultEtcdLearnerMaxAge  = 30 * time.Minute
	defaultEtcdFsyncP99MaxSec = 0.10

	// Fragmentation-ratio auto-defrag defaults.
	DefaultEtcdDefragMinSizeMiB         = int64(512)
	DefaultEtcdDefragFragRatio          = 0.50
	DefaultEtcdDefragCooldown           = 6 * time.Hour
	DefaultEtcdDefragLeaseRenewInterval = time.Minute

	// W17-P2-8 scheduled embedded-etcd backup verification defaults.
	DefaultEtcdBackupMaxAge         = 26 * time.Hour
	DefaultEtcdBackupVerifyInterval = time.Hour
)

// EtcdGuardConfig is the embedded-etcd quota self-defence (k0s
// embedded-etcd controllers only — kine hosts no-op on the missing
// <K0sDir>/bin/etcdctl + pki/etcd/ca.crt). Trigger = NOSPACE alarm or
// dbSize >= DBSizeLimit → eventpurge + ONLINE-ONLY etcd rescue under the
// last-etcd-guard budget (the offline defrag stops k0scontroller and
// stays a manual action). When below the emergency trigger, sustained
// BoltDB fragmentation (>=DefragMinSizeMiB and >=DefragFragRatio unused)
// runs ONLINE-ONLY compact+defrag under the last-etcd-frag-defrag budget.
type EtcdGuardConfig struct {
	Endpoint    string // "" → https://127.0.0.1:2379
	DBSizeLimit int64  // dbSize trigger bytes; <=0 → 1.5 GiB
	// MinRun is the eventpurge+rescue rate budget; <=0 → 1h.
	MinRun time.Duration
	// Wave-3 #8: stuck learner, WAL fsync p99, and etcd /metrics URL.
	LearnerMaxAge      time.Duration // <=0 → 30m
	FsyncP99MaxSeconds float64       // <=0 → 0.10s
	MetricsURL         string        // "" → https://127.0.0.1:2379/metrics (mTLS)
	// Fragmentation-ratio auto-defrag knobs (0 MinSizeMiB = disabled).
	DefragMinSizeMiB         int64         // default 512 MiB; 0 = disabled
	defragMinSizeSet         bool          // true once resolved by ConfigFromEnv
	DefragFragRatio          float64       // default 0.50 (>=50% unused)
	DefragCooldown           time.Duration // default 6h (last-etcd-frag-defrag)
	DefragLeaseRenewInterval time.Duration // default 1m (TTL/5); injectable for fast tests
	// DeadLearnerRemoveEnabled opts into automatic removal of etcd learner
	// members unreachable or stalled >1h when voting quorum is 100% healthy (default false).
	DeadLearnerRemoveEnabled bool
	// W17-P2-8 scheduled backup freshness & integrity verification knobs.
	BackupMaxAge         time.Duration // <=0 -> 26h
	BackupVerifyInterval time.Duration // <=0 -> 1h
	BackupOffNodeMarker  string        // optional off-node sync stamp file
}

func (c *Config) applyEtcdGuardDefaults() {
	if c.EtcdGuard.Endpoint == "" {
		c.EtcdGuard.Endpoint = DefaultEtcdEndpoint
	}
	if c.EtcdGuard.DBSizeLimit <= 0 {
		c.EtcdGuard.DBSizeLimit = DefaultEtcdDBSizeLimit
	}
	if c.EtcdGuard.MinRun <= 0 {
		c.EtcdGuard.MinRun = defaultEtcdGuardMinRun
	}
	if c.EtcdGuard.LearnerMaxAge <= 0 {
		c.EtcdGuard.LearnerMaxAge = defaultEtcdLearnerMaxAge
	}
	if c.EtcdGuard.FsyncP99MaxSeconds <= 0 {
		c.EtcdGuard.FsyncP99MaxSeconds = defaultEtcdFsyncP99MaxSec
	}
	if c.EtcdGuard.MetricsURL == "" {
		c.EtcdGuard.MetricsURL = DefaultEtcdMetricsURL
	}
	if !c.EtcdGuard.defragMinSizeSet && c.EtcdGuard.DefragMinSizeMiB == 0 {
		c.EtcdGuard.DefragMinSizeMiB = DefaultEtcdDefragMinSizeMiB
	}
	if c.EtcdGuard.DefragFragRatio <= 0 {
		c.EtcdGuard.DefragFragRatio = DefaultEtcdDefragFragRatio
	}
	if c.EtcdGuard.DefragCooldown <= 0 {
		c.EtcdGuard.DefragCooldown = DefaultEtcdDefragCooldown
	}
	if c.EtcdGuard.DefragLeaseRenewInterval <= 0 {
		c.EtcdGuard.DefragLeaseRenewInterval = DefaultEtcdDefragLeaseRenewInterval
	}
	if c.EtcdBackupDir == "" {
		c.EtcdBackupDir = defaultEtcdBackupDir
	}
	if c.EtcdGuard.BackupMaxAge <= 0 {
		c.EtcdGuard.BackupMaxAge = DefaultEtcdBackupMaxAge
	}
	if c.EtcdGuard.BackupVerifyInterval <= 0 {
		c.EtcdGuard.BackupVerifyInterval = DefaultEtcdBackupVerifyInterval
	}
}
