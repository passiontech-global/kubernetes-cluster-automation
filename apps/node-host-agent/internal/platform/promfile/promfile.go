// Package promfile is the shared builder + installer for
// node-exporter textfile-collector (.prom) files — the channel the
// subsystems that can't rely on a Prometheus scrape use to export
// metrics (kinedb on the standalone Kine DB VM, controllerhygiene's
// node_agent_* checks, hostmetrics' standalone prom_emit port). The
// DaemonSet bind-mounts /host/var/lib/node-exporter rw for exactly
// this: each writer renders a .prom file under the mounted textfile
// dir and node_exporter ingests it on its next scan.
//
// Two contracts the collector enforces (a violation rejects the
// WHOLE file, not just the offending line):
//
//   - "# HELP" / "# TYPE" header lines appear at most once per
//     metric family — Builder dedupes them by name.
//   - Samples are `name{labels} value` — Builder renders values
//     with strconv.FormatFloat 'f' -1; callers that pre-render
//     (hostmetrics sorts/dedupes series and emits counters too)
//     append raw lines via Line.
//
// Write stages through a CreateTemp ".<name>.*" staging file and
// renames — node_exporter globs "*.prom" and must never see a
// partial file. The staging name deliberately is NOT hostutil's
// ".tmp-<name>" convention: ".tmp-x.prom" still ENDS in .prom and
// Go's glob * swallows the leading dot, so it would match the
// collector's glob. ".x.prom.<rand>" cannot match.
package promfile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// promTouchInterval bounds how often an unchanged .prom render
// refreshes the file's mtime — staleness watchers (and humans
// reading ls -l) must see a live file even when the content has
// been byte-identical for hours.
const promTouchInterval = 10 * time.Minute

// TextfileDir resolves the node-exporter textfile drop dir for
// hostRoot — NODE_HOST_AGENT_TEXTFILE_DIR when set (the envnames
// contract every subsystem already honors through hostctx), else
// <hostRoot>/var/lib/node-exporter/textfile. This is the single
// derivation: callers pass their host root and never re-derive the
// path shape.
func TextfileDir(hostRoot string) string {
	if v := envx.String(envnames.EnvTextfileDir, ""); v != "" {
		return v
	}
	return filepath.Join(hostRoot, "var", "lib", "node-exporter", "textfile")
}

// Builder accumulates HELP/TYPE/sample lines for one textfile.
// Headers (# HELP / # TYPE) are emitted once per metric family —
// node_exporter's textfile collector rejects duplicate HELP/TYPE
// lines for the same metric name.
type Builder struct {
	b    strings.Builder
	seen map[string]bool
}

// Header emits the "# HELP name help" / "# TYPE name gauge" pair
// once per name — also usable standalone to emit a headers-only
// family (a check with no samples emits the header so the series
// goes absent rather than rendering a stale value).
func (b *Builder) Header(name, help string) {
	b.HeaderType(name, help, "gauge")
}

// HeaderType is Header for non-gauge families — the textfile
// writer that renders counters (hostmetrics' vmstat swap-thrash
// series) passes "counter".
func (b *Builder) HeaderType(name, help, typ string) {
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	if b.seen[name] {
		return
	}
	b.seen[name] = true
	fmt.Fprintf(&b.b, "# HELP %s %s\n# TYPE %s %s\n",
		name, help, name, typ)
}

// Gauge emits the gauge header (once) then the bare sample
// `name v`.
func (b *Builder) Gauge(name, help string, v float64) {
	b.GaugeLabels(name, help, "", v)
}

// GaugeLabels is Gauge with a pre-rendered label set
// (`k="v",k2="v2"`) — the sample lands as `name{labels} v`.
func (b *Builder) GaugeLabels(name, help, labels string, v float64) {
	b.Header(name, help)
	val := strconv.FormatFloat(v, 'f', -1, 64)
	if labels != "" {
		fmt.Fprintf(&b.b, "%s{%s} %s\n", name, labels, val)
	} else {
		fmt.Fprintf(&b.b, "%s %s\n", name, val)
	}
}

// Line appends a pre-rendered sample line verbatim — for callers
// that build `name{labels} v` themselves (sorting/dedup/counter
// formatting happens outside the Builder).
func (b *Builder) Line(sample string) {
	b.b.WriteString(sample)
	b.b.WriteByte('\n')
}

func (b *Builder) String() string { return b.b.String() }

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// EscapeLabelValue applies the textfile-format label escaping
// (backslash, double-quote and newline).
func EscapeLabelValue(v string) string {
	return labelEscaper.Replace(v)
}

// stagingPattern is Write's CreateTemp pattern: a leading dot keeps
// the file out of casual listings and the random suffix means it
// can never end in ".prom" — node_exporter's "*.prom" glob would
// match ANY name ending in .prom (the * swallows a leading dot).
func stagingPattern(name string) string { return "." + name + ".*" }

// promFileState is the RAM record of one path's last install —
// the content SHA-256 plus the on-disk FileStatKey (dev:ino:size:
// mtime) captured right after the write. Write's hot path is then
// one Stat + one hash instead of a full-file ReadFile + byte
// compare every cycle: an unchanged render over an untouched file
// skips EVERYTHING — no temp file, no rename, no fsync pair, no
// read. ~27k writes/day/node of mostly-identical .prom output made
// the read-compare alone the expensive part.
type promFileState struct {
	sum [32]byte
	key string
}

// promFileStates is keyed by filepath.Clean(path) — .prom writers
// are few and long-lived, so the map never needs eviction.
var (
	promFileStates sync.Map
	promWriteMu    sync.Map // clean path -> *sync.Mutex
)

func promPathLock(clean string) *sync.Mutex {
	if v, ok := promWriteMu.Load(clean); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := promWriteMu.LoadOrStore(clean, mu)
	return actual.(*sync.Mutex)
}

// Write atomically installs content as <dir>/<name>: MkdirAll, then
// hostutil.WriteAtomic (CreateTemp staging, rename) — the textfile
// collector rejects partially-written files. The fsyncs are skipped
// (AtomicOpts.NoSync): a .prom file is ephemeral — node_exporter
// re-reads it every scrape and the next cycle rewrites it, so a
// crash losing the newest render costs one scrape interval of
// metrics, not correctness. Two unchanged-detection gates skip the
// whole staging+rename: the RAM promFileStates fast path (hash +
// one Stat) and, for files this process didn't write (or whose
// on-disk generation changed), the full read-compare. The staging
// shape stays promfile's own: see stagingPattern — sharing
// hostutil's ".tmp-" convention here would put scrapeable
// ".*.prom" names in the collector's glob.
func Write(dir, name string, content []byte) error {
	path := filepath.Join(dir, name)
	sum := sha256.Sum256(content)
	clean := filepath.Clean(path)
	mu := promPathLock(clean)
	mu.Lock()
	defer mu.Unlock()
	if v, ok := promFileStates.Load(clean); ok {
		st := v.(promFileState)
		if st.sum == sum {
			fi, err := os.Stat(path)
			if err == nil {
				if key, kerr := fileStatKey(path, fi); kerr == nil &&
					key == st.key {
					// Content AND on-disk generation unchanged —
					// keep the mtime fresh (≤1 touch per
					// promTouchInterval) for staleness watchers,
					// then skip the whole write. No MkdirAll:
					// the file exists, so the dir does too.
					now := time.Now()
					age := now.Sub(fi.ModTime())
					if err := fsx.TouchIfDue(path, fi, now, promTouchInterval); err == nil && (age < 0 || age >= promTouchInterval) {
						if newKey, kerr := fsx.FileStatKey(path); kerr == nil && newKey != st.key {
							promFileStates.Store(clean, promFileState{sum: sum, key: newKey})
						}
					}
					return nil
				}
			}
		}
	}
	if cur, err := os.ReadFile(path); err == nil &&
		bytes.Equal(cur, content) {
		// Adopt the on-disk generation into the fast path so the
		// next identical render costs a Stat, not a read — and
		// refresh the mtime on the same ≤1/10m budget.
		if fi, ferr := os.Stat(path); ferr == nil {
			now := time.Now()
			age := now.Sub(fi.ModTime())
			if err := fsx.TouchIfDue(path, fi, now, promTouchInterval); err == nil && (age < 0 || age >= promTouchInterval) {
				if key, kerr := fsx.FileStatKey(path); kerr == nil {
					promFileStates.Store(clean, promFileState{sum: sum, key: key})
				}
			} else if key, kerr := fileStatKey(path, fi); kerr == nil {
				promFileStates.Store(clean, promFileState{sum: sum, key: key})
			}
		}
		return nil
	}
	// MkdirAll lands AFTER the unchanged-detection gates: an
	// identical render over an existing dir must not pay for a
	// directory walk it does not need.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := fsx.WriteFile(path, content, fsx.Opts{
		Stage:  fsx.StageTempPattern(stagingPattern(name)),
		Mode:   0o644,
		NoSync: true,
	}); err != nil {
		return err
	}
	if key, kerr := fsx.FileStatKey(path); kerr == nil {
		promFileStates.Store(clean, promFileState{sum: sum, key: key})
	}
	return nil
}

// FailureLogger receives one install failure from WriteLogged. The
// message text stays at the call site — subsystems report through
// different channels (SuspectLog, a subsystem slog logger), and
// WriteLogged only guarantees the failure is reported exactly once,
// at the caller's chosen level.
type FailureLogger func(dir, name string, err error)

// WriteLogged is Write plus the caller's failure channel — the one
// logged writer every textfile emitter routes through. A successful
// install stays quiet (the one caller that historically logged
// success keeps doing so itself); a failure runs onFail exactly
// once, then the error is still returned for callers that also
// propagate it. A nil onFail degrades to plain Write.
func WriteLogged(dir, name string, content []byte, onFail FailureLogger) error {
	err := Write(dir, name, content)
	if err != nil && onFail != nil {
		onFail(dir, name, err)
	}
	return err
}
