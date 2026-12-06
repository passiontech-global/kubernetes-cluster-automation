// kine_storage.go — kine-storage Kine store health:
//
//	Sizes the SQLite state.db(+ -wal) — or the etcd/JetStream
//	filestore on non-SQLite backends — into
//	node_agent_kine_{db,wal}_bytes and forces a sqlite3
//	wal_checkpoint(TRUNCATE) when the WAL grows past the
//	threshold (30m cooldown).
package storelocal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// Kine store health default knobs; tests override fields on StorageCheck.
const (
	defaultWALCheckpointMinBytes = int64(512 << 20) // 512 MiB WAL → checkpoint
	defaultWALCheckpointCooldown = 30 * time.Minute // last-kine-wal-checkpoint budget
	defaultLargeObjectsCooldown  = 15 * time.Minute // last-kine-large-objects budget
	defaultLargeObjectWarnBytes  = int64(512 << 10) // 512 KiB per-key warn threshold
)

// ErrNoSQLite3 marks "host has no sqlite3 binary" — distinct
// from a checkpoint failure so the cooldown stays unspent.
var ErrNoSQLite3 = errors.New("sqlite3 binary not found on host")

const (
	kineCheckpointBudget = 2 * time.Minute // per-checkpoint exec bound
	// kineLargeObjectsBudget bounds the read-only top-N size query —
	// a diagnostic SELECT needs seconds, not the checkpoint's 2m;
	// a wedged DB must not stall the hygiene cycle on it.
	kineLargeObjectsBudget = 15 * time.Second
	kineStoreMaxFiles      = 1 << 16 // bounded filestore walk

	// Metric names — the Prometheus alerts (KineDatabaseSizeCritical,
	// NodeKubeconfigCertExpiringSoon) key on these exact series.
	kineDBBytesMetric  = "node_agent_kine_db_bytes"
	kineWALBytesMetric = "node_agent_kine_wal_bytes"
	// kineMaxObjectBytesMetric is the kine large-object gauge — the largest
	// live (deleted=0) kine value in bytes (top-1 by length(value)).
	kineMaxObjectBytesMetric = "node_agent_kine_max_object_bytes"

	// KineLargeObjectsRateFile keys the 15m large-object scan
	// cooldown under WatchdogStateDir.
	KineLargeObjectsRateFile = "last-kine-large-objects"
)

// KineLargeObject is one row of the kine value-size scan.
type KineLargeObject struct {
	Name  string
	Bytes int64
}

// StorageCheck is the kine-storage Kine store health check as a Check
// — stateless except injected knobs/seams and the cached large-object gauge.
// It is not its own dispatch-table entry: it rides cpFreezeCheck's ungated slot (check.go).
type StorageCheck struct {
	d *cdeps.Deps
	// Injected seams and thresholds (initialized to defaults by NewStorage;
	// overridable per instance in tests without package-level globals).
	WALCheckpointMinBytes int64
	WALCheckpointCooldown time.Duration
	CheckpointFn          func(context.Context, string) error
	LargeObjectsCooldown  time.Duration
	LargeObjectWarnBytes  int64
	LargeObjectsFn        func(context.Context, string) ([]KineLargeObject, error)
	runners               sync.Map // clean HostRoot -> *hostexec.Runner
	// maxObjBytes/maxObjSeen cache the last successful large-object
	// scan so the gauge persists in the textfile across the 15m
	// cooldown windows (the textfile is rewritten every cycle).
	maxObjBytes float64
	maxObjSeen  bool
}

func (c *StorageCheck) walCheckpointMinBytes() int64 {
	if c.WALCheckpointMinBytes > 0 {
		return c.WALCheckpointMinBytes
	}
	return defaultWALCheckpointMinBytes
}

func (c *StorageCheck) walCheckpointCooldown() time.Duration {
	if c.WALCheckpointCooldown > 0 {
		return c.WALCheckpointCooldown
	}
	return defaultWALCheckpointCooldown
}

func (c *StorageCheck) checkpointFn() func(context.Context, string) error {
	if c.CheckpointFn != nil {
		return c.CheckpointFn
	}
	return c.sqlite3WALCheckpoint
}

func (c *StorageCheck) largeObjectsCooldown() time.Duration {
	if c.LargeObjectsCooldown > 0 {
		return c.LargeObjectsCooldown
	}
	return defaultLargeObjectsCooldown
}

func (c *StorageCheck) largeObjectWarnBytes() int64 {
	if c.LargeObjectWarnBytes > 0 {
		return c.LargeObjectWarnBytes
	}
	return defaultLargeObjectWarnBytes
}

func (c *StorageCheck) largeObjectsFn() func(context.Context, string) ([]KineLargeObject, error) {
	if c.LargeObjectsFn != nil {
		return c.LargeObjectsFn
	}
	return c.sqlite3KineLargeObjects
}

// Name returns the check label / log context.
func (c *StorageCheck) Name() string { return cdeps.CheckKineStorage }

// Run measures the Kine backing store on this controller and keeps
// the WAL from growing until it fills the root filesystem.
// SQLite/Kine hosts get state.db + state.db-wal sizes; non-SQLite
// backends (embedded etcd, NATS JetStream filestore) get the first
// existing store dir summed with a bounded walk — both land on
// node_agent_kine_db_bytes / node_agent_kine_wal_bytes via the
// node-exporter textfile channel. A WAL over
// WALCheckpointMinBytes triggers `PRAGMA wal_checkpoint(TRUNCATE)`
// through the host sqlite3 under the last-kine-wal-checkpoint
// cooldown.
func (c *StorageCheck) Run(ctx context.Context) {
	dbBytes, walBytes, ok := c.kineStoreSizes()
	if !ok {
		// No store at all — headers-only file so a vanished store
		// drops the series instead of pinning a stale size.
		c.emitKineStorageTextfile(0, 0, false)
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "absent").Inc()
		return
	}
	// Large-object scan: scan the kine table for oversized live values —
	// SQLite backend only (the query targets the kine table),
	// cooldown-throttled so it stays off the hot cycle path.
	if _, err := os.Stat(c.kineDBPath()); err == nil {
		c.runLargeObjectScan(ctx)
	}
	c.emitKineStorageTextfile(dbBytes, walBytes, true)
	walMin := c.walCheckpointMinBytes()
	if walBytes <= walMin {
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "ok").Inc()
		return
	}
	if !c.d.State.RateOK(cdeps.FileRateKineCheckpoint,
		c.walCheckpointCooldown()) {
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "checkpoint_cooldown").Inc()
		return
	}
	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog(cdeps.CheckKineStorage+"-hold", fmt.Sprintf(
			"suspect: kine wal=%.0fMiB > %dMiB — cluster maintenance in progress — holding wal_checkpoint",
			float64(walBytes)/(1<<20), walMin>>20),
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKineStorage, "maint_hold").Inc()
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "maint_hold").Inc()
		return
	}
	err := c.checkpointFn()(ctx, c.kineDBPath())
	switch {
	case errors.Is(err, ErrNoSQLite3):
		// No sqlite3 on the host — skip WITHOUT spending the
		// cooldown so a later install still gets the checkpoint.
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "no_sqlite3").Inc()
	case err != nil:
		c.d.State.RateSpend(cdeps.FileRateKineCheckpoint)
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"suspect: kine wal=%.0fMiB > %dMiB but wal_checkpoint failed: %v",
			float64(walBytes)/(1<<20),
			walMin>>20, err))
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "checkpoint_fail").Inc()
	default:
		c.d.State.RateSpend(cdeps.FileRateKineCheckpoint)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: kine wal_checkpoint(TRUNCATE) — state.db-wal %.0fMiB > %dMiB",
			float64(walBytes)/(1<<20), walMin>>20))
		c.d.Actions.WithLabelValues(cdeps.CheckKineStorage, "wal_checkpoint").Inc()
		c.d.Cycles.WithLabelValues(cdeps.CheckKineStorage, "ok").Inc()
	}
}

// kineDBPath / kineWALPath — the SQLite/Kine store locations under
// K0sDir (<K0sDir>/db/state.db and its -wal sidecar).
func (c *StorageCheck) kineDBPath() string {
	return filepath.Join(c.d.Cfg.K0sDir, "db", "state.db")
}

func (c *StorageCheck) kineWALPath() string {
	return c.kineDBPath() + "-wal"
}

// kineStoreSizes reports the store sizes: state.db + state.db-wal
// when the SQLite backend is present, else the summed size of the
// first existing non-SQLite store dir (embedded etcd / NATS
// JetStream filestore — WAL stays 0 there). ok=false when no store
// exists at all.
func (c *StorageCheck) kineStoreSizes() (dbBytes, walBytes int64, ok bool) {
	if fi, err := os.Stat(c.kineDBPath()); err == nil && !fi.IsDir() {
		dbBytes = fi.Size()
		if w, werr := os.Stat(c.kineWALPath()); werr == nil && !w.IsDir() {
			walBytes = w.Size()
		}
		return dbBytes, walBytes, true
	}
	for _, dir := range []string{
		filepath.Join(c.d.Cfg.K0sDir, "etcd"),
		filepath.Join(c.d.Cfg.K0sDir, "nats"),
	} {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			total, _ := dirSizeBounded(dir, kineStoreMaxFiles)
			return total, 0, true
		}
	}
	return 0, 0, false
}

// dirSizeBounded sums regular-file sizes under root, stopping after
// maxEntries visited entries — etcd member dirs stay small; the cap keeps a
// pathological tree from stalling the cycle. Unreadable entries are
// skipped (best-effort gauge).
func dirSizeBounded(root string, maxEntries int) (int64, error) {
	total, _, err := fsx.WalkBytesBounded(root, nil, maxEntries)
	return total, err
}

func (c *StorageCheck) cachedSQLiteRunner(hr string) *hostexec.Runner {
	if v, ok := c.runners.Load(hr); ok {
		return v.(*hostexec.Runner)
	}
	r := hostexec.New(hostexec.Config{
		HostRoot:        hr,
		Timeout:         kineCheckpointBudget,
		ScrubSystemdEnv: true,
	})
	actual, _ := c.runners.LoadOrStore(hr, r)
	return actual.(*hostexec.Runner)
}

// sqlite3Host splits a pod-view db path into the cached hostexec runner +
// host-side path the nsenter wrap needs using the configured hostRoot
// (falling back to hostexec.DefaultHostRoot when hostRoot is empty).
// Standalone hostRoot "/" runs unwrapped so container-side IS host-side.
func (c *StorageCheck) sqlite3Host(hostRoot, dbPath string) (*hostexec.Runner, string) {
	hr, host := "/", dbPath
	if hostRoot == "" {
		hostRoot = hostexec.DefaultHostRoot
	}
	cleanHR := filepath.Clean(hostRoot)
	if cleanHR != "/" {
		prefix := strings.TrimRight(cleanHR, "/") + "/"
		if rest, ok := strings.CutPrefix(dbPath, prefix); ok {
			hr, host = cleanHR, "/"+rest
		}
	}
	return c.cachedSQLiteRunner(hr), host
}

// sqlite3Missing reports whether an exec failure means "no sqlite3
// binary on the host" — checked against BOTH the error and the
// combined output: the unwrapped standalone case surfaces
// exec.ErrNotFound ("executable file not found in $PATH") while
// the nsenter-wrapped DaemonSet case folds the child's own
// "sqlite3: not found"/ENOENT text into out on stderr — the Go
// error only carries the exit status there, so an output-only
// match is the common real-world shape. A missing DB file does
// NOT match — sqlite3 runs and prints "unable to open" instead.
func sqlite3Missing(err error, out string) bool {
	return errors.Is(err, exec.ErrNotFound) ||
		strings.Contains(err.Error(), "executable file not found") ||
		strings.Contains(err.Error(), "No such file or directory") ||
		strings.Contains(out, "not found") ||
		strings.Contains(out, "No such file or directory")
}

// reCheckpointRow matches the `busy|log_frames|checkpointed_frames`
// result row `PRAGMA wal_checkpoint` prints.
var reCheckpointRow = regexp.MustCompile(`^\s*(\d+)\|(\d+)\|(\d+)`)

// walCheckpointBusy reports whether the checkpoint result row shows
// busy=1 — the pragma exits 0 even when it could not finish (readers
// pinning the WAL), so the exit code alone reads a no-op checkpoint
// as success and the WAL keeps growing behind a "ok" cycle.
func walCheckpointBusy(out string) bool {
	for ln := range strings.SplitSeq(out, "\n") {
		if m := reCheckpointRow.FindStringSubmatch(strings.TrimSpace(ln)); m != nil {
			return m[1] == "1"
		}
	}
	return false
}

// sqlite3WALCheckpoint is the default CheckpointFn: run
// `PRAGMA wal_checkpoint(TRUNCATE)` through the HOST sqlite3 —
// nsenter-wrapped like every other host binary (journalctl/ss), so
// the pod image does not need to carry sqlite3 and the binary is the
// host's own build against the host's DB. busy_timeout=5000 caps
// lock waits at 5s — effectively non-blocking for the agent cycle (a
// busy WAL just errors out and retries after the cooldown); the
// ExecCombinedBounded budget is the hard deadline on top. A busy
// checkpoint row (busy=1) is an error, not a success. ErrNoSQLite3
// when the host has no sqlite3 so the caller skips without spending
// the cooldown. No NOTIFY_SOCKET/WATCHDOG_* scrub: sqlite3
// implements no sd_notify protocol — the scrub guarded the
// systemctl/journalctl paths only.
func (c *StorageCheck) sqlite3WALCheckpoint(ctx context.Context, dbPath string) error {
	hostRoot := ""
	if c.d != nil {
		hostRoot = c.d.Cfg.HostRoot
	}
	r, hostDB := c.sqlite3Host(hostRoot, dbPath)
	out, err := r.ExecCombinedBounded(ctx, hostexec.NSAll,
		kineCheckpointBudget, "sqlite3", hostDB,
		"PRAGMA busy_timeout=5000; PRAGMA wal_checkpoint(TRUNCATE);")
	if err != nil {
		if sqlite3Missing(err, out) {
			return ErrNoSQLite3
		}
		return fmt.Errorf("sqlite3 wal_checkpoint: %w: %s",
			err, strings.TrimSpace(out))
	}
	if walCheckpointBusy(out) {
		return errors.New("sqlite3 wal_checkpoint: busy (readers pin the WAL)")
	}
	return nil
}

// runLargeObjectScan runs the top-N kine value-size query under the
// LargeObjectsCooldown budget. A successful scan refreshes the cached
// gauge value and spends the cooldown; a failure spends it too (same
// contract as the checkpoint path) EXCEPT ErrNoSQLite3, which leaves
// the cooldown unspent so a later install still gets the scan. Every
// key above LargeObjectWarnBytes is named in a warning log.
func (c *StorageCheck) runLargeObjectScan(ctx context.Context) {
	if !c.d.State.RateOK(KineLargeObjectsRateFile, c.largeObjectsCooldown()) {
		return
	}
	rows, err := c.largeObjectsFn()(ctx, c.kineDBPath())
	switch {
	case errors.Is(err, ErrNoSQLite3):
		return // cooldown unspent — retry once sqlite3 exists
	case err != nil:
		c.d.State.RateSpend(KineLargeObjectsRateFile)
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"suspect: kine large-object scan failed: %v", err))
		return
	}
	c.d.State.RateSpend(KineLargeObjectsRateFile)
	if len(rows) > 0 {
		c.maxObjBytes = float64(rows[0].Bytes) // rows are DESC by length
	} else {
		c.maxObjBytes = 0
	}
	c.maxObjSeen = true
	warnBytes := c.largeObjectWarnBytes()
	for _, row := range rows {
		if row.Bytes > warnBytes {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"kine large object %.0fKiB > %dKiB: %s",
				float64(row.Bytes)/(1<<10),
				warnBytes>>10, row.Name))
		}
	}
}

// sqlite3KineLargeObjects is the default LargeObjectsFn: run the
// top-N value-size query through the HOST sqlite3 — same
// hostexec/nsenter contract as sqlite3WALCheckpoint (the pod image
// need not ship sqlite3). busy_timeout=5000 matches the checkpoint
// pragma (a busy DB waits up to 5s for the lock, then errors out
// and retries after the cooldown); the 15s exec budget is the hard
// deadline — this is a read-only diagnostic, not a maintenance op.
// ErrNoSQLite3 when the host has no sqlite3 so the caller skips
// without spending the cooldown.
func (c *StorageCheck) sqlite3KineLargeObjects(ctx context.Context, dbPath string) ([]KineLargeObject, error) {
	hostRoot := ""
	if c.d != nil {
		hostRoot = c.d.Cfg.HostRoot
	}
	r, hostDB := c.sqlite3Host(hostRoot, dbPath)
	out, err := r.ExecCombinedBounded(ctx, hostexec.NSAll,
		kineLargeObjectsBudget, "sqlite3", "-readonly", hostDB,
		"PRAGMA busy_timeout=5000; "+
			"WITH latest AS (SELECT name, length(value) AS val_len, deleted, ROW_NUMBER() OVER (PARTITION BY name ORDER BY id DESC) AS rn FROM kine) "+
			"SELECT val_len, name FROM latest WHERE rn = 1 AND deleted = 0 ORDER BY val_len DESC LIMIT 10;")
	if err != nil {
		if sqlite3Missing(err, out) {
			return nil, ErrNoSQLite3
		}
		return nil, fmt.Errorf("sqlite3 kine large objects: %w: %s",
			err, strings.TrimSpace(out))
	}
	var rows []KineLargeObject
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		size, name, ok := strings.Cut(line, "|")
		if !ok {
			continue
		}
		b, perr := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
		if perr != nil {
			continue
		}
		rows = append(rows, KineLargeObject{Name: name, Bytes: b})
	}
	return rows, nil
}

// emitKineStorageTextfile writes the kine gauges — present=false
// emits headers only so the series goes absent rather than stale.
// The max-object gauge re-uses the value cached by the last
// successful scan so it persists across the cooldown windows.
func (c *StorageCheck) emitKineStorageTextfile(dbBytes, walBytes int64, present bool) {
	var p promfile.Builder
	if present {
		p.Gauge(kineDBBytesMetric,
			"Size in bytes of the Kine backing store (state.db, or "+
				"the etcd/JetStream filestore total on non-SQLite backends).",
			float64(dbBytes))
		p.Gauge(kineWALBytesMetric,
			"Size in bytes of the Kine SQLite WAL (state.db-wal); "+
				"absent on non-SQLite backends.",
			float64(walBytes))
	} else {
		p.Header(kineDBBytesMetric,
			"Size in bytes of the Kine backing store (state.db, or "+
				"the etcd/JetStream filestore total on non-SQLite backends).")
		p.Header(kineWALBytesMetric,
			"Size in bytes of the Kine SQLite WAL (state.db-wal); "+
				"absent on non-SQLite backends.")
	}
	if present && c.maxObjSeen {
		p.Gauge(kineMaxObjectBytesMetric,
			"Largest live (deleted=0) Kine object value in bytes "+
				"(top-1 by length(value)).",
			c.maxObjBytes)
	} else {
		p.Header(kineMaxObjectBytesMetric,
			"Largest live (deleted=0) Kine object value in bytes "+
				"(top-1 by length(value)).")
	}
	c.d.WriteTextfileProm("node-agent-kine-storage.prom", p.String())
}
