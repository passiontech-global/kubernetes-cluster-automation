// config.go — the nodereporter knobs: the NPD-parity defaults
// (interval, staleness/lookback/dedup windows, watchdog paths, the
// NPD-monitor port paths) and the Config struct + applyDefaults.
// Split out of nodereporter.go so the Reporter/Cycle file stays
// under the ~500-LOC bar; the env surface lives in config_env.go.
package nodereporter

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Defaults mirror the removed NPD config and the DaemonSet host mounts.
const (
	defaultInterval = 30 * time.Second
	// defaultStaleThreshold is check-watchdog-fresh.sh's 1200s: the
	// watchdog run timer is dead / hangs when last-run is older.
	defaultStaleThreshold = 20 * time.Minute
	// defaultLogLookback is the NPD filelog "lookback": 5m" — on the
	// first scan after (re)start only lines newer than this are
	// replayed, so deploy gaps don't silently lose ACTION events while
	// ancient history isn't re-emitted.
	defaultLogLookback = 5 * time.Minute
	// defaultEventDedupTTL bounds the series-aggregation window —
	// roughly the apiserver event TTL (1h). After it, an identical
	// reason+message creates a fresh Event object.
	defaultEventDedupTTL = time.Hour

	defaultWatchdogStateDir = "/host/var/lib/node-watchdog"
	defaultWatchdogLogFile  = "/host/var/log/node-watchdog.log"
	defaultEventNamespace   = "default" // node events conventionally land in default

	// defaultCycleTimeout is the per-Cycle hard bound Run applies —
	// controllerhygiene's runCycle parity. The ticker loop calls
	// Cycle synchronously, so without the bound one hung child
	// freezes the reporter forever: 2026-11-06 all six agents wedged
	// mid-Cycle during an apiserver flap (subsystem_up stayed 1,
	// logs stopped, NodeCondition lastHeartbeatTime froze ~17h; only
	// a pod delete recovered). Every kube/journal call in Cycle is
	// ctx-aware, so the deadline actually interrupts the stall;
	// host file reads can't be, but they were never the wedge.
	defaultCycleTimeout = 5 * time.Minute
	// defaultHeartbeatInterval is how often syncConditions
	// re-patches lastHeartbeatTime on its NodeConditions even when
	// nothing else changed — the heartbeat is the reporter-liveness
	// signal cluster-side checks trust (node-hang-precordon refuses
	// a condition whose heartbeat froze). ~4 cycles at the default
	// Interval keeps the stamp fresh while staying well under the
	// controller's 10m staleness window.
	defaultHeartbeatInterval = 2 * time.Minute

	// ConditionModeFull materializes all 97 conditions on Node.status (default).
	ConditionModeFull = "full"
	// ConditionModeSparse materializes only ~15 Tier-A Core conditions +
	// active/24h-tombstoned Tier-B Signal conditions + NodeHealthDigest.
	ConditionModeSparse         = "sparse"
	defaultConditionMode        = ConditionModeFull
	sparseTombstoneTTL          = 24 * time.Hour
	defaultHealthLeaseEnabled   = false
	defaultHealthLeaseNamespace = nodecond.HealthReportDefaultNamespace
	defaultHealthLeaseDuration  = 10 * time.Minute

	// NPD-monitor port defaults — see the npd subpackage. The
	// DaemonSet runs hostPID and bind-mounts host /dev/kmsg at
	// /dev/kmsg, so /proc/1/mounts and /proc/uptime are already the
	// HOST tables (a container procfs would only see the pod's
	// mount ns).
	defaultHostRoot           = "/host" // nsenter boundary for journalctl
	defaultProcRoot           = "/proc" // hostPID:true makes pod /proc == host /proc
	defaultKmsgFile           = "/dev/kmsg"
	defaultProcMountsFile     = "/proc/1/mounts"
	defaultProcUptimeFile     = "/proc/uptime"
	defaultKubeletJournalUnit = "k0sworker.service"
)

// defaultReadonlyTargets are the host mountpoints the
// readonly-monitor port watches; defaultReadonlyFSTypes restricts
// the check to real disk filesystems.
var (
	defaultReadonlyTargets = []string{"/", "/var", "/var/lib/k0s", "/var/openebs"}
	defaultReadonlyFSTypes = []string{"ext4", "xfs", "btrfs"}
)

// Config carries the reporter knobs — all test-injectable.
type Config struct {
	// Base is the shared watchdog-subsystem block — sync cadence,
	// the host latch dir (state-*, installed, last-run), the
	// appended node-watchdog log the filelog monitor tails
	// (filelog parity), the host fs root and the clock cell
	// splice (subframe.FromDeps).
	subframe.Base
	NodeName string // this node (spec.nodeName) — conditions + events attach here
	Client   kubernetes.Interface

	// CycleTimeout is the per-Cycle deadline Run applies around each
	// Cycle: Run calls Cycle synchronously inside the ticker loop,
	// so a kube/journal call that ignores the client timeout would
	// otherwise stall the reporter indefinitely (the 2026-11-06
	// ~17h fleet wedge). <=0 → defaultCycleTimeout (5m).
	CycleTimeout time.Duration
	// HeartbeatInterval is how often lastHeartbeatTime on the
	// reporter's NodeConditions is refreshed even when Status and
	// Reason are unchanged — the stamp is the reporter-liveness
	// evidence consumers like node-hang-precordon use to distrust a
	// condition whose writer may be dead. <=0 →
	// defaultHeartbeatInterval (2m).
	HeartbeatInterval    time.Duration
	EventNamespace       string        // ns the Events are created in
	ConditionMode        string        // "full" (default) or "sparse" (Tier-1 opt-in)
	HealthLeaseEnabled   bool          // Wave 18 Tier-2 off-node NodeHealthReport Lease projection (opt-in)
	HealthLeaseNamespace string        // namespace for NodeHealthReport Leases (default "node-ops")
	StaleThreshold       time.Duration // last-run age → WatchdogStale=True
	LogLookback          time.Duration // first-scan replay window (NPD lookback parity)
	EventDedupTTL        time.Duration // series-aggregation window per reason+message

	// --- NPD monitor port (the npd subpackage) ---
	KmsgFile           string   // kernel ring source; <HostRoot>/dev/kmsg is the fallback
	ProcMountsFile     string   // host mount table (hostPID → /proc/1/mounts)
	ProcUptimeFile     string   // host uptime for the kmsg first-scan lookback
	KubeletJournalUnit string   // journald unit the kubelet-stale monitor tails
	ReadonlyTargets    []string // mountpoints watched for unexpected ro
	ReadonlyFSTypes    []string // fstypes the ro check applies to

	// --- Cloud Spot IMDS termination poller (12B.6) ---
	// Strictly presence-gated: default true (opt-out with "false") and
	// never sends outbound HTTP on bare-metal nodes.
	SpotIMDSEnabled  bool
	SpotIMDSProvider string // "", "aws", "gcp", "azure"
	SpotIMDSDMIDir   string // defaults to <HostRoot>/sys/class/dmi/id
	SpotIMDSEndpoint string // test override URL
	spotIMDSFetchFn  func(ctx context.Context, req *http.Request) (status int, body []byte, err error)

	// journalFetch runs `journalctl <args>` on the host (nsenter
	// wrapper when HostRoot != "/") — nil builds the default via
	// hostexec.Runner; tests substitute a fake.
	journalFetch func(ctx context.Context, args ...string) (string, error)
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.CycleTimeout <= 0 {
		c.CycleTimeout = defaultCycleTimeout
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = defaultHeartbeatInterval
	}
	if c.WatchdogStateDir == "" {
		c.WatchdogStateDir = defaultWatchdogStateDir
	}
	if c.WatchdogLogFile == "" {
		c.WatchdogLogFile = defaultWatchdogLogFile
	}
	if c.EventNamespace == "" {
		c.EventNamespace = defaultEventNamespace
	}
	if c.HealthLeaseNamespace == "" {
		c.HealthLeaseNamespace = defaultHealthLeaseNamespace
	}
	c.ConditionMode = strings.ToLower(strings.TrimSpace(c.ConditionMode))
	switch c.ConditionMode {
	case "", ConditionModeFull:
		c.ConditionMode = ConditionModeFull
	case ConditionModeSparse:
		// valid opt-in sparse mode
	default:
		logger().Warn("nodereporter: unknown ConditionMode, falling back to full",
			"mode", c.ConditionMode)
		c.ConditionMode = ConditionModeFull
	}
	if c.StaleThreshold <= 0 {
		c.StaleThreshold = defaultStaleThreshold
	}
	if c.LogLookback <= 0 {
		c.LogLookback = defaultLogLookback
	}
	if c.EventDedupTTL <= 0 {
		c.EventDedupTTL = defaultEventDedupTTL
	}
	if c.HostRoot == "" {
		c.HostRoot = defaultHostRoot
	}
	if c.ProcRoot == "" {
		c.ProcRoot = defaultProcRoot
	}
	if c.KmsgFile == "" {
		c.KmsgFile = defaultKmsgFile
	}
	if c.ProcMountsFile == "" {
		c.ProcMountsFile = defaultProcMountsFile
	}
	if c.ProcUptimeFile == "" {
		c.ProcUptimeFile = defaultProcUptimeFile
	}
	if c.KubeletJournalUnit == "" {
		c.KubeletJournalUnit = defaultKubeletJournalUnit
	}
	if len(c.ReadonlyTargets) == 0 {
		c.ReadonlyTargets = defaultReadonlyTargets
	}
	if len(c.ReadonlyFSTypes) == 0 {
		c.ReadonlyFSTypes = defaultReadonlyFSTypes
	}
	if c.journalFetch == nil {
		// Use the shared HostExec runner when wired; hand-built configs
		// (tests) fall back to a dedicated hostexec.Runner.
		hx := c.HostExec
		if hx == nil {
			hx = hostexec.New(hostexec.Config{HostRoot: c.HostRoot,
				ScrubSystemdEnv: true})
		}
		c.journalFetch = func(ctx context.Context, args ...string) (string, error) {
			return hx.Exec(ctx, hostexec.NSAll, "journalctl", args...)
		}
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	if c.SpotIMDSDMIDir == "" {
		c.SpotIMDSDMIDir = filepath.Join(c.HostRoot, "sys", "class", "dmi", "id")
	}
	if c.spotIMDSFetchFn == nil {
		c.spotIMDSFetchFn = defaultSpotIMDSFetch
	}
}
