// haproxy_drain_ledger.go — crash-safe atomic multi-owner HAProxy drain
// arbitration ledger shared by apiprober (watch-cache wedge) and
// controllerhygiene/apiserver (ccm-lease-loss) on the same host.
//
// Each (backend, server) tracks the active drain owner set in memory and
// atomically on disk under <WatchdogStateDir>/haproxy-drain-ledger.json
// (intentionally without a state- prefix so the latch janitor ignores it).
// Cross-instance/cross-restart races are prevented via advisory flock on a
// sibling lock file + atomic fsx writes + reload-on-change before reads/writes.
package hoststate

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	haproxyDrainLedgerFile = "haproxy-drain-ledger.json"
	haproxyDrainLockFile   = ".haproxy-drain-ledger.lock"

	// HAProxyOwnerAPIProber identifies drains initiated by apiprober.
	HAProxyOwnerAPIProber = "apiprober"
	// HAProxyOwnerCCMLeaseLoss identifies drains initiated by controllerhygiene/ccm-lease-loss.
	HAProxyOwnerCCMLeaseLoss = "ccm_lease_loss"
)

type haproxyDrainDisk struct {
	BootID string                         `json:"boot_id,omitempty"`
	Owners map[string]map[string][]string `json:"owners"`
}

type drainTargetKey struct {
	backend string
	server  string
}

// ArbitrateEnableResult summarizes one ArbitrateEnable call.
type ArbitrateEnableResult struct {
	HadOwner        bool
	RemainingOwners []string
	Enabled         bool
}

// HAProxyDrainLedger coordinates concurrent HAProxy MAINT drain ownership
// across independent subsystems without tearing or clobbering owners.
type HAProxyDrainLedger struct {
	mu         sync.Mutex
	dir        string
	file       string
	lock       string
	bootID     string
	owners     map[string]map[string]map[string]struct{}
	lastRaw    []byte
	targetMu   sync.Mutex
	targetLock map[drainTargetKey]*sync.Mutex
}

var (
	drainLedgerMu  sync.Mutex
	drainLedgerMap = map[string]*HAProxyDrainLedger{}
)

func readKernelBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func lookupSharedHAProxyDrainLedger(stateDir string) *HAProxyDrainLedger {
	if stateDir == "" {
		return nil
	}
	canon := canonicalDrainDir(stateDir)
	drainLedgerMu.Lock()
	defer drainLedgerMu.Unlock()
	return drainLedgerMap[canon]
}

// canonicalDrainDir resolves symlinks/relativity cleanly for process-wide ledger sharing.
func canonicalDrainDir(dir string) string {
	clean := filepath.Clean(dir)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if realDir, err := filepath.EvalSymlinks(clean); err == nil {
		clean = realDir
	}
	return clean
}

// SharedHAProxyDrainLedger returns the process-wide ledger bound to stateDir's
// canonical path (or an unshared in-memory ledger when stateDir is empty).
func SharedHAProxyDrainLedger(stateDir string) *HAProxyDrainLedger {
	if stateDir == "" {
		return NewHAProxyDrainLedger("")
	}
	canon := canonicalDrainDir(stateDir)
	drainLedgerMu.Lock()
	defer drainLedgerMu.Unlock()
	if l, ok := drainLedgerMap[canon]; ok {
		return l
	}
	l := NewHAProxyDrainLedger(canon)
	drainLedgerMap[canon] = l
	return l
}

// NewHAProxyDrainLedger creates an HAProxyDrainLedger backed by stateDir
// (or purely in-memory if stateDir is empty).
func NewHAProxyDrainLedger(stateDir string) *HAProxyDrainLedger {
	return NewHAProxyDrainLedgerWithBootID(stateDir, readKernelBootID())
}

// NewHAProxyDrainLedgerWithBootID creates an HAProxyDrainLedger pinned to
// bootID so stale pre-reboot claims on disk are ignored automatically.
func NewHAProxyDrainLedgerWithBootID(stateDir, bootID string) *HAProxyDrainLedger {
	l := &HAProxyDrainLedger{
		dir:        stateDir,
		bootID:     strings.TrimSpace(bootID),
		owners:     map[string]map[string]map[string]struct{}{},
		targetLock: map[drainTargetKey]*sync.Mutex{},
	}
	if stateDir != "" {
		l.file = filepath.Join(stateDir, haproxyDrainLedgerFile)
		l.lock = filepath.Join(stateDir, haproxyDrainLockFile)
		_ = l.withFileLock(false, func() error {
			return l.reloadLocked()
		})
	}
	return l
}

// SetBootID updates the active kernel boot_id and re-validates on-disk state
// against it (discarding pre-reboot claims in memory when boot_id changed).
func (l *HAProxyDrainLedger) SetBootID(bootID string) {
	if l == nil {
		return
	}
	bootID = strings.TrimSpace(bootID)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bootID == bootID {
		return
	}
	l.bootID = bootID
	l.lastRaw = nil
	if l.file != "" {
		_ = l.withFileLock(false, func() error {
			return l.reloadLocked()
		})
	}
}

func (l *HAProxyDrainLedger) lockForTarget(backend, server string) *sync.Mutex {
	key := drainTargetKey{
		backend: strings.TrimSpace(backend),
		server:  strings.TrimSpace(server),
	}
	l.targetMu.Lock()
	defer l.targetMu.Unlock()
	if l.targetLock == nil {
		l.targetLock = map[drainTargetKey]*sync.Mutex{}
	}
	m := l.targetLock[key]
	if m == nil {
		m = &sync.Mutex{}
		l.targetLock[key] = m
	}
	return m
}

// ResetForBoot removes the persisted ledger file under both the in-process
// mutex and advisory file lock, resets in-memory owners, and sets bootID.
func (l *HAProxyDrainLedger) ResetForBoot(bootID string) error {
	if l == nil {
		return nil
	}
	bootID = strings.TrimSpace(bootID)
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.withFileLock(true, func() error {
		if l.file != "" {
			if rerr := os.Remove(l.file); rerr != nil && !os.IsNotExist(rerr) {
				return rerr
			}
		}
		l.owners = map[string]map[string]map[string]struct{}{}
		l.lastRaw = nil
		l.bootID = bootID
		return nil
	})
	if err != nil {
		l.owners = map[string]map[string]map[string]struct{}{}
		l.bootID = bootID
		l.lastRaw = nil
	}
	return err
}

func removeDrainLedgerLocked(stateDir string) error {
	if stateDir == "" {
		return nil
	}
	tmp := &HAProxyDrainLedger{
		dir:  stateDir,
		file: filepath.Join(stateDir, haproxyDrainLedgerFile),
		lock: filepath.Join(stateDir, haproxyDrainLockFile),
	}
	return tmp.withFileLock(true, func() error {
		if err := os.Remove(tmp.file); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
}

// WithTargetLock serializes ledger checks/mutations and HAProxy socket
// transitions for one (backend, server) pair across concurrent goroutines
// without holding the ledger file lock across socket I/O.
func (l *HAProxyDrainLedger) WithTargetLock(backend, server string, fn func() error) error {
	if l == nil {
		return fn()
	}
	m := l.lockForTarget(backend, server)
	m.Lock()
	defer m.Unlock()
	return fn()
}

// ArbitrateDrain claims drain ownership for owner BEFORE running disableFn,
// rolling back newly added ownership if disableFn fails or reports !applied
// (e.g. tolerated "No such server"/"No such backend").
func (l *HAProxyDrainLedger) ArbitrateDrain(
	backend, server, owner string,
	disableFn func() (applied bool, err error),
) (applied bool, err error) {
	if l == nil {
		return disableFn()
	}
	err = l.WithTargetLock(backend, server, func() error {
		added, lerr := l.enterFromTracked(backend, server, owner)
		if lerr != nil {
			return lerr
		}
		ok, serr := disableFn()
		applied = ok
		if serr != nil || !ok {
			if added {
				if _, _, rerr := l.ExitFrom(backend, server, owner); rerr != nil {
					slog.Warn("hoststate: haproxy drain ledger rollback failed",
						"action", "exit", "backend", backend, "server", server, "owner", owner, "error", rerr)
					if serr != nil {
						return errors.Join(serr, rerr)
					}
					return rerr
				}
			}
			return serr
		}
		return nil
	})
	return applied, err
}

// ArbitrateEnable releases owner's drain claim and invokes enableFn only when
// zero remaining owners hold (backend, server). If enableFn fails, ownership is
// restored ONLY when owner previously held a claim (hadOwner == true), never
// fabricating phantom ownership for manual MAINT or missing companions.
func (l *HAProxyDrainLedger) ArbitrateEnable(
	backend, server, owner string,
	enableFn func() (applied bool, err error),
) (res ArbitrateEnableResult, err error) {
	if l == nil {
		_, serr := enableFn()
		if serr != nil {
			return ArbitrateEnableResult{}, serr
		}
		return ArbitrateEnableResult{Enabled: true}, nil
	}
	err = l.WithTargetLock(backend, server, func() error {
		hadOwner, remaining, lerr := l.ExitFrom(backend, server, owner)
		if lerr != nil {
			return lerr
		}
		res.HadOwner = hadOwner
		if len(remaining) > 0 {
			res.RemainingOwners = remaining
			return nil
		}
		_, serr := enableFn()
		if serr != nil {
			if hadOwner {
				if rerr := l.EnterFrom(backend, server, owner); rerr != nil {
					slog.Warn("hoststate: haproxy drain ledger rollback failed",
						"action", "enter", "backend", backend, "server", server, "owner", owner, "error", rerr)
					return errors.Join(serr, rerr)
				}
			}
			return serr
		}
		res.Enabled = true
		return nil
	})
	return res, err
}

// ReleaseIfForeignHeld atomically releases owner's drain claim on
// (backend, server) ONLY if at least one foreign owner still holds a claim
// while holding WithTargetLock(backend, server) and the ledger lock.
// This closes the TOCTOU window between Snapshot() and ExitFrom() when two
// owners recover concurrently.
func (l *HAProxyDrainLedger) ReleaseIfForeignHeld(backend, server, owner string) (released bool, err error) {
	if l == nil {
		return false, nil
	}
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	owner = strings.TrimSpace(owner)
	if backend == "" || server == "" || owner == "" {
		return false, errors.New("hoststate: haproxy drain ledger requires non-empty backend, server, and owner")
	}
	err = l.WithTargetLock(backend, server, func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.withFileLock(true, func() error {
			if err := l.reloadLocked(); err != nil {
				return err
			}
			srvs := l.owners[backend]
			if srvs == nil {
				return nil
			}
			set := srvs[server]
			if len(set) == 0 {
				return nil
			}
			if _, had := set[owner]; !had {
				return nil
			}
			hasForeign := false
			for o := range set {
				if o != owner {
					hasForeign = true
					break
				}
			}
			if !hasForeign {
				return nil
			}
			next := cloneOwners(l.owners)
			delete(next[backend][server], owner)
			if len(next[backend][server]) == 0 {
				delete(next[backend], server)
			}
			if len(next[backend]) == 0 {
				delete(next, backend)
			}
			raw, perr := l.persistOwnersLocked(next)
			if perr != nil {
				l.lastRaw = nil
				return perr
			}
			l.owners = next
			l.lastRaw = raw
			released = true
			return nil
		})
	})
	return released, err
}

// EnterFrom records owner as holding a MAINT drain on (backend, server).
func (l *HAProxyDrainLedger) EnterFrom(backend, server, owner string) error {
	_, err := l.enterFromTracked(backend, server, owner)
	return err
}

func (l *HAProxyDrainLedger) enterFromTracked(backend, server, owner string) (added bool, err error) {
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	owner = strings.TrimSpace(owner)
	if backend == "" || server == "" || owner == "" {
		return false, errors.New("hoststate: haproxy drain ledger requires non-empty backend, server, and owner")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err = l.withFileLock(true, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		if srvs := l.owners[backend]; srvs != nil {
			if set := srvs[server]; set != nil {
				if _, exists := set[owner]; exists {
					return nil
				}
			}
		}
		next := cloneOwners(l.owners)
		srvs := next[backend]
		if srvs == nil {
			srvs = map[string]map[string]struct{}{}
			next[backend] = srvs
		}
		set := srvs[server]
		if set == nil {
			set = map[string]struct{}{}
			srvs[server] = set
		}
		set[owner] = struct{}{}
		raw, err := l.persistOwnersLocked(next)
		if err != nil {
			l.lastRaw = nil
			return err
		}
		l.owners = next
		l.lastRaw = raw
		added = true
		return nil
	})
	return added, err
}

// ExitFrom removes owner's drain claim on (backend, server) and reports
// whether owner previously held a claim alongside the sorted remaining owners.
func (l *HAProxyDrainLedger) ExitFrom(backend, server, owner string) (hadOwner bool, remaining []string, err error) {
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	owner = strings.TrimSpace(owner)
	if backend == "" || server == "" || owner == "" {
		return false, nil, errors.New("hoststate: haproxy drain ledger requires non-empty backend, server, and owner")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err = l.withFileLock(true, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		if srvs := l.owners[backend]; srvs != nil {
			if set := srvs[server]; set != nil {
				if _, had := set[owner]; had {
					hadOwner = true
					next := cloneOwners(l.owners)
					delete(next[backend][server], owner)
					if len(next[backend][server]) == 0 {
						delete(next[backend], server)
					}
					if len(next[backend]) == 0 {
						delete(next, backend)
					}
					raw, err := l.persistOwnersLocked(next)
					if err != nil {
						l.lastRaw = nil
						return err
					}
					l.owners = next
					l.lastRaw = raw
				}
			}
		}
		remaining = l.ownersLocked(backend, server)
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return hadOwner, remaining, nil
}

// Owners returns the sorted active owner IDs holding a drain on (backend, server).
func (l *HAProxyDrainLedger) Owners(backend, server string) []string {
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	if backend == "" || server == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	_ = l.withFileLock(false, func() error {
		_ = l.reloadLocked()
		out = l.ownersLocked(backend, server)
		return nil
	})
	return out
}

// Snapshot returns a sorted deep copy of all active owners keyed by
// backend -> server -> []owner.
func (l *HAProxyDrainLedger) Snapshot() map[string]map[string][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var snap map[string]map[string][]string
	_ = l.withFileLock(false, func() error {
		_ = l.reloadLocked()
		snap = l.snapshotLocked()
		return nil
	})
	return snap
}

func (l *HAProxyDrainLedger) ownersLocked(backend, server string) []string {
	srvs := l.owners[backend]
	if srvs == nil {
		return nil
	}
	set := srvs[server]
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for owner := range set {
		out = append(out, owner)
	}
	slices.Sort(out)
	return out
}

func cloneOwners(src map[string]map[string]map[string]struct{}) map[string]map[string]map[string]struct{} {
	out := make(map[string]map[string]map[string]struct{}, len(src))
	for be, srvs := range src {
		if len(srvs) == 0 {
			continue
		}
		srvCopy := make(map[string]map[string]struct{}, len(srvs))
		for srv, set := range srvs {
			if len(set) == 0 {
				continue
			}
			setCopy := make(map[string]struct{}, len(set))
			for owner := range set {
				setCopy[owner] = struct{}{}
			}
			srvCopy[srv] = setCopy
		}
		if len(srvCopy) > 0 {
			out[be] = srvCopy
		}
	}
	return out
}

func (l *HAProxyDrainLedger) snapshotLocked() map[string]map[string][]string {
	return snapshotOwners(l.owners)
}

func snapshotOwners(owners map[string]map[string]map[string]struct{}) map[string]map[string][]string {
	if len(owners) == 0 {
		return nil
	}
	out := make(map[string]map[string][]string, len(owners))
	for be, srvs := range owners {
		if len(srvs) == 0 {
			continue
		}
		srvCopy := make(map[string][]string, len(srvs))
		for srv, set := range srvs {
			if len(set) == 0 {
				continue
			}
			list := make([]string, 0, len(set))
			for owner := range set {
				list = append(list, owner)
			}
			slices.Sort(list)
			srvCopy[srv] = list
		}
		if len(srvCopy) > 0 {
			out[be] = srvCopy
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (l *HAProxyDrainLedger) reloadLocked() error {
	if l.file == "" {
		return nil
	}
	raw, err := os.ReadFile(l.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			l.owners = map[string]map[string]map[string]struct{}{}
			l.lastRaw = nil
			return nil
		}
		return err
	}
	if bytes.Equal(raw, l.lastRaw) {
		return nil
	}
	savedBootID, parsed, ok := decodeHAProxyDrainDisk(raw)
	if !ok {
		slog.Warn("hoststate: ignoring corrupt haproxy drain ledger on disk", "path", l.file)
		l.lastRaw = bytes.Clone(raw)
		return nil
	}
	if savedBootID != "" && l.bootID != "" && savedBootID != l.bootID {
		l.owners = map[string]map[string]map[string]struct{}{}
		l.lastRaw = bytes.Clone(raw)
		return nil
	}
	l.owners = parsed
	l.lastRaw = bytes.Clone(raw)
	return nil
}

// decodeHAProxyDrainDisk parses on-disk ledger JSON, returning false when
// corrupted leftovers are found so callers degrade gracefully on in-memory state.
func decodeHAProxyDrainDisk(raw []byte) (string, map[string]map[string]map[string]struct{}, bool) {
	var disk haproxyDrainDisk
	if json.Unmarshal(raw, &disk) != nil {
		return "", nil, false
	}
	parsed := map[string]map[string]map[string]struct{}{}
	for be, srvs := range disk.Owners {
		be = strings.TrimSpace(be)
		if be == "" {
			continue
		}
		for srv, list := range srvs {
			srv = strings.TrimSpace(srv)
			if srv == "" || len(list) == 0 {
				continue
			}
			for _, owner := range list {
				owner = strings.TrimSpace(owner)
				if owner == "" {
					continue
				}
				if parsed[be] == nil {
					parsed[be] = map[string]map[string]struct{}{}
				}
				if parsed[be][srv] == nil {
					parsed[be][srv] = map[string]struct{}{}
				}
				parsed[be][srv][owner] = struct{}{}
			}
		}
	}
	return strings.TrimSpace(disk.BootID), parsed, true
}

func (l *HAProxyDrainLedger) persistOwnersLocked(next map[string]map[string]map[string]struct{}) ([]byte, error) {
	if l.file == "" {
		return nil, nil
	}
	if err := os.MkdirAll(l.dir, 0o750); err != nil {
		return nil, err
	}
	payload := haproxyDrainDisk{
		BootID: l.bootID,
		Owners: snapshotOwners(next),
	}
	if payload.Owners == nil {
		payload.Owners = map[string]map[string][]string{}
	}
	raw, err := json.Marshal(payload, jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if err := fsx.WriteFileAtomicBytes(l.file, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (l *HAProxyDrainLedger) withFileLock(exclusive bool, fn func() error) error {
	if l.lock == "" {
		return fn()
	}
	if exclusive {
		if err := os.MkdirAll(l.dir, 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(l.lock, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		defer func() {
			_ = flockRetry(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
		}()
		if err := flockRetry(int(f.Fd()), unix.LOCK_EX); err != nil {
			return err
		}
		return fn()
	}
	f, err := os.OpenFile(l.lock, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			// Read-only lookups on an uninitialized state dir must not create
			// missing directories or fail before any writer initializes the lock.
			return fn()
		}
		return err
	}
	defer func() {
		_ = flockRetry(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}()
	if err := flockRetry(int(f.Fd()), unix.LOCK_SH); err != nil {
		return err
	}
	return fn()
}

func flockRetry(fd, how int) error {
	for {
		err := unix.Flock(fd, how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

var descHAProxyBackendDrained = prometheus.NewDesc(
	"node_host_agent_haproxy_backend_drained",
	"1 while a subsystem owner holds a MAINT drain claim on an HAProxy backend server.",
	[]string{"backend", "server", "owner"}, nil,
)

// HAProxyDrainCollector exports node_host_agent_haproxy_backend_drained{backend,server,owner}
// dynamically from a shared HAProxyDrainLedger.
type HAProxyDrainCollector struct {
	ledger *HAProxyDrainLedger
}

// NewHAProxyDrainCollector returns a Prometheus Collector backed by ledger.
func NewHAProxyDrainCollector(ledger *HAProxyDrainLedger) prometheus.Collector {
	return &HAProxyDrainCollector{ledger: ledger}
}

// Describe sends the descriptor for node_host_agent_haproxy_backend_drained.
func (c *HAProxyDrainCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descHAProxyBackendDrained
}

// Collect snapshots the active ledger owners and emits gauge 1 per active owner.
func (c *HAProxyDrainCollector) Collect(ch chan<- prometheus.Metric) {
	if c == nil || c.ledger == nil {
		return
	}
	snap := c.ledger.Snapshot()
	for _, be := range sortedMapKeys(snap) {
		srvs := snap[be]
		for _, srv := range sortedMapKeys(srvs) {
			for _, owner := range srvs[srv] {
				ch <- prometheus.MustNewConstMetric(
					descHAProxyBackendDrained,
					prometheus.GaugeValue,
					1,
					be, srv, owner,
				)
			}
		}
	}
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
