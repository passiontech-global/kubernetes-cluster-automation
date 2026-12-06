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
	"encoding/json"
	"errors"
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
	Owners map[string]map[string][]string `json:"owners"`
}

// HAProxyDrainLedger coordinates concurrent HAProxy MAINT drain ownership
// across independent subsystems without tearing or clobbering owners.
type HAProxyDrainLedger struct {
	mu      sync.Mutex
	dir     string
	file    string
	lock    string
	owners  map[string]map[string]map[string]struct{}
	lastRaw []byte
}

var (
	drainLedgerMu  sync.Mutex
	drainLedgerMap = map[string]*HAProxyDrainLedger{}
)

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
	l := &HAProxyDrainLedger{
		dir:    stateDir,
		owners: map[string]map[string]map[string]struct{}{},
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

// EnterFrom records owner as holding a MAINT drain on (backend, server).
func (l *HAProxyDrainLedger) EnterFrom(backend, server, owner string) error {
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	owner = strings.TrimSpace(owner)
	if backend == "" || server == "" || owner == "" {
		return errors.New("hoststate: haproxy drain ledger requires non-empty backend, server, and owner")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.withFileLock(true, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		srvs := l.owners[backend]
		if srvs == nil {
			srvs = map[string]map[string]struct{}{}
			l.owners[backend] = srvs
		}
		set := srvs[server]
		if set == nil {
			set = map[string]struct{}{}
			srvs[server] = set
		}
		if _, exists := set[owner]; exists {
			return nil
		}
		set[owner] = struct{}{}
		return l.persistLocked()
	})
}

// ExitFrom removes owner's drain claim on (backend, server) and returns the
// sorted slice of remaining owners holding (backend, server).
func (l *HAProxyDrainLedger) ExitFrom(backend, server, owner string) ([]string, error) {
	backend = strings.TrimSpace(backend)
	server = strings.TrimSpace(server)
	owner = strings.TrimSpace(owner)
	if backend == "" || server == "" || owner == "" {
		return nil, errors.New("hoststate: haproxy drain ledger requires non-empty backend, server, and owner")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var remaining []string
	err := l.withFileLock(true, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		if srvs := l.owners[backend]; srvs != nil {
			if set := srvs[server]; set != nil {
				if _, had := set[owner]; had {
					delete(set, owner)
					if len(set) == 0 {
						delete(srvs, server)
					}
					if len(srvs) == 0 {
						delete(l.owners, backend)
					}
					if err := l.persistLocked(); err != nil {
						return err
					}
				}
			}
		}
		remaining = l.ownersLocked(backend, server)
		return nil
	})
	return remaining, err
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

func (l *HAProxyDrainLedger) snapshotLocked() map[string]map[string][]string {
	if len(l.owners) == 0 {
		return nil
	}
	out := make(map[string]map[string][]string, len(l.owners))
	for be, srvs := range l.owners {
		if len(srvs) == 0 {
			continue
		}
		srvCopy := make(map[string][]string, len(srvs))
		for srv, set := range srvs {
			if len(set) == 0 {
				continue
			}
			owners := make([]string, 0, len(set))
			for owner := range set {
				owners = append(owners, owner)
			}
			slices.Sort(owners)
			srvCopy[srv] = owners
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
			if l.lastRaw != nil {
				l.owners = map[string]map[string]map[string]struct{}{}
			}
			l.lastRaw = nil
			return nil
		}
		return err
	}
	if bytes.Equal(raw, l.lastRaw) {
		return nil
	}
	if parsed, ok := decodeHAProxyDrainDisk(raw); ok {
		l.owners = parsed
		l.lastRaw = bytes.Clone(raw)
	}
	return nil
}

// decodeHAProxyDrainDisk parses on-disk ledger JSON, returning false when
// corrupted leftovers are found so callers degrade gracefully on in-memory state.
func decodeHAProxyDrainDisk(raw []byte) (map[string]map[string]map[string]struct{}, bool) {
	var disk haproxyDrainDisk
	if json.Unmarshal(raw, &disk) != nil {
		return nil, false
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
	return parsed, true
}

func (l *HAProxyDrainLedger) persistLocked() error {
	if l.file == "" {
		return nil
	}
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return err
	}
	payload := haproxyDrainDisk{Owners: l.snapshotLocked()}
	if payload.Owners == nil {
		payload.Owners = map[string]map[string][]string{}
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := fsx.WriteFileAtomicBytes(l.file, raw); err != nil {
		return err
	}
	l.lastRaw = raw
	return nil
}

func (l *HAProxyDrainLedger) withFileLock(exclusive bool, fn func() error) error {
	if l.lock == "" {
		return fn()
	}
	if exclusive {
		if err := os.MkdirAll(l.dir, 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(l.lock, os.O_CREATE|os.O_RDWR, 0o644)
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
