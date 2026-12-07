// Watchdog log tailing → Kubernetes Events + problem_counter.
//
// Ported 1:1 from the removed watchdog-filelog-monitor.json: the same
// pattern→reason rules applied to the same log file. The NPD filelog
// plugin stripped the leading timestamp token (pluginConfig
// message="^\S+\s+(.*)$") and effectively anchored each pattern at
// end-of-buffer, which is why every JSON pattern ended in ".*" — a
// plain unanchored regex per complete line is the exact equivalent.
//
// Every matched line bumps problem_counter{reason} (NPD parity — one
// increment per match, aggregation doesn't undercount). The Event
// object is deduplicated: an identical reason+message inside
// EventDedupTTL aggregates into the existing Event's series
// (count++ / lastObservedTime) via merge-patch instead of creating a
// new object.
package nodereporter

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

// logRule is one temporary filelog rule — reason → K8s Event reason +
// problem_counter label, pattern → unanchored match on the message
// part of a log line.
// garbage log line must not fail the create.
const maxEventNote = 1024

const (
	// maxLogReadBytes bounds one tail read. The watchdog caps its own
	// log at ~1MB, so a file far beyond that means broken rotation or
	// a flood — the first scan jumps to the last maxLogReadBytes
	// instead of slurping the whole file into heap.
	maxLogReadBytes = 4 << 20
	// maxLogPendingBytes bounds the carried partial-line buffer — a
	// line that never terminates cannot grow the carry forever.
	maxLogPendingBytes = 64 << 10
	// maxEmittedEvents bounds the dedup map after TTL pruning — a
	// flood of distinct reason+message pairs evicts oldest-first
	// instead of growing without limit.
	maxEmittedEvents = 1024
)

// emittedEvent tracks one created Event for series aggregation.
type emittedEvent struct {
	name  string
	count int64
	at    time.Time // last emit — TTL eviction key
}

// syncLogEvents consumes new watchdog log lines, matches the ported
// rules, bumps problem_counter and emits/aggregates Events. A missing
// log file is not an error (nodes without the watchdog simply have
// nothing to report).
//
// The log offset commits up to the last contiguous line whose Event
// writes all succeeded: readNewLogLines advances r.logOffset while
// reading, so on a partial-batch failure we stop at the first failed
// line and advance the offset/pending state only past the lines that
// already succeeded (never replaying already-committed lines, so neither
// K8s Event series.count nor problem_counter is double-counted).
func (r *Reporter) syncLogEvents(ctx context.Context) error {
	// Prune emittedEvts unconditionally so NPD/spot events cannot grow
	// the dedup map unboundedly if WatchdogLogFile returns read errors.
	r.pruneEmitted()
	savedOffset, savedPending := r.logOffset, r.logPending
	savedScanned, savedFi := r.logScanned, r.logFi
	batch, err := r.readNewLogLines()
	if err != nil {
		return err
	}
	if batch == nil {
		return nil
	}
	if batch.rotated && batch.noTail {
		r.stalledLineRules = nil
	}
	failIdx := len(batch.lines)
	var lineErr error
	for i, line := range batch.lines {
		if ctx.Err() != nil {
			failIdx = i
			lineErr = ctx.Err()
			break
		}
		if err := r.processLogLineErr(ctx, line, i < batch.replayCount); err != nil {
			failIdx = i
			lineErr = err
			break
		}
	}
	if failIdx < len(batch.lines) {
		consumedBuf := 0
		for j := range failIdx {
			consumedBuf += len(batch.lines[j]) + 1
		}
		nonLivePrefix := batch.pendingLen + batch.oldGenTail
		switch {
		case failIdx == 0:
			r.logOffset, r.logPending = savedOffset, savedPending
			r.logScanned, r.logFi = savedScanned, savedFi
		case consumedBuf >= nonLivePrefix:
			r.logOffset = batch.liveStartOffset + int64(consumedBuf-nonLivePrefix)
			r.logPending = nil
			r.logScanned = savedScanned
		case consumedBuf > batch.pendingLen:
			// Partial progress inside rotated .1 tail: advance within .1
			// and keep savedFi so the remainder of .1 drains next cycle.
			r.logOffset = savedOffset + int64(consumedBuf-batch.pendingLen)
			r.logPending = nil
			r.logScanned, r.logFi = savedScanned, savedFi
		default:
			r.logOffset, r.logPending = savedOffset, savedPending
			r.logScanned, r.logFi = savedScanned, savedFi
		}
		return fmt.Errorf("emit watchdog log events: %w", lineErr)
	}
	return nil
}

// processLogLine applies all rules to one line and reports whether
// every matched Event write succeeded — false tells syncLogEvents to
// pause the log offset right before this line so it replays next cycle.
// On the first scan (replay) only lines inside LogLookback with a
// parseable timestamp are emitted — unparseable/older lines are skipped
// so a restart doesn't re-report ancient history.
func (r *Reporter) processLogLine(ctx context.Context, line []byte, replay bool) bool {
	return r.processLogLineErr(ctx, line, replay) == nil
}

func (r *Reporter) processLogLineErr(ctx context.Context, line []byte, replay bool) error {
	if len(line) == 0 {
		return nil
	}
	msg, ts := splitLogLine(line)
	if replay && (ts.IsZero() || r.cfg.Clock.Now().Sub(ts) > r.cfg.LogLookback) {
		return nil
	}
	var err error
	if strings.HasPrefix(msg, latchdefs.StateExitPrefix) {
		err = r.applyRulesErr(ctx, exitLogRules, msg, corev1.EventTypeNormal, "nodereporter: exit event emit failed")
	} else {
		err = r.applyRulesErr(ctx, logRules, msg, corev1.EventTypeWarning, "nodereporter: event emit failed")
	}
	if err == nil {
		r.stalledLineRules = nil
	}
	return err
}

func (r *Reporter) applyRulesErr(ctx context.Context, rules []logRule, msg, eventType, errMsg string) error {
	var errs []error
	for _, rule := range rules {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if !rule.re.MatchString(msg) {
			continue
		}
		if r.stalledLineRules[rule.reason] {
			continue
		}
		// problem_counter counts DELIVERED problems: bump only
		// after the Event write lands, so a failed emit doesn't
		// inflate the gauge for a line that will replay.
		if err := r.emitEvent(ctx, rule.reason, msg, eventType); err != nil {
			logger().Error(errMsg, "reason", rule.reason, "error", err)
			errs = append(errs, err)
			continue
		}
		if r.stalledLineRules == nil {
			r.stalledLineRules = map[string]bool{}
		}
		r.stalledLineRules[rule.reason] = true
		r.problemCounter.WithLabelValues(rule.reason).Inc()
	}
	return errors.Join(errs...)
}

// emitEvent creates or aggregates one Event of the given type on this
// Node.
// Dedup key is reason+message: a fresh key creates a new object; a
// repeat inside EventDedupTTL series-patches the existing one
// (count++, lastObservedTime). A NotFound patch failure (event TTL'd
// away) drops the entry and recreates; any OTHER patch error keeps
// the entry and returns the error — recreating a fresh object per
// occurrence under a persistent failure (RBAC create-but-not-patch,
// apiserver degradation) would spam unbounded Events.
func (r *Reporter) emitEvent(ctx context.Context, reason, note string, eventType string) error {
	events := r.cfg.Client.EventsV1().Events(r.cfg.EventNamespace)
	now := r.cfg.Clock.Now()
	// Truncate BEFORE keying: two >1KiB notes sharing the first
	// maxEventNote bytes store an identical Note, so they must share
	// one dedup entry — keying on the untruncated note would create
	// distinct Events with identical content. The cut snaps back to
	// a rune boundary. The UTF-8 scrub runs on EVERY branch, not just
	// the truncated ones: the apiserver stores Note as a UTF-8 string
	// and rejects invalid input, so a garbage log line shorter than
	// the cap must not wedge its Event create permanently either
	// (the unchecked branch made syncLogEvents/npd re-emit — and
	// re-fail — the same line forever).
	if len(note) > maxEventNote {
		i := maxEventNote
		for i > 0 && !utf8.RuneStart(note[i]) {
			i--
		}
		note = note[:i]
	}
	note = strings.ToValidUTF8(note, "")
	key := reason + "\x1f" + note

	if e, ok := r.emittedEvts[key]; ok && now.Sub(e.at) <= r.cfg.EventDedupTTL {
		patch, err := json.Marshal(map[string]any{
			"series": map[string]any{
				"count":            e.count + 1,
				"lastObservedTime": metav1.NewMicroTime(now),
			},
		})
		if err == nil {
			_, err = events.Patch(ctx, e.name, types.MergePatchType,
				patch, metav1.PatchOptions{})
		}
		if err == nil {
			e.count++
			e.at = now
			return nil
		}
		if !apierrors.IsNotFound(err) {
			// Not a "the Event is gone" — RBAC, throttling, a wedged
			// apiserver. Keep the dedup entry: deleting it here would
			// fall through to a fresh Create on EVERY occurrence of
			// this reason+message for as long as the failure lasts.
			// The caller logs the error; the next identical line
			// retries the patch against the same entry.
			return fmt.Errorf("patch event %s/%s: %w",
				r.cfg.EventNamespace, e.name, err)
		}
		delete(r.emittedEvts, key) // stale entry — recreate below
	}

	// Kubelet-style <node>.<hex> name with a monotonic sequence — the
	// nanos alone could collide for two reasons fired in the same
	// cycle.
	name := fmt.Sprintf("%s.%x%x", r.cfg.NodeName, now.UnixNano(), r.evSeq.Add(1))
	ev := &eventsv1.Event{
		ObjectMeta:          metav1.ObjectMeta{Name: name, Namespace: r.cfg.EventNamespace},
		EventTime:           metav1.NewMicroTime(now),
		Reason:              reason,
		Note:                note,
		Type:                eventType,
		ReportingController: "node-host-agent",
		ReportingInstance:   r.cfg.NodeName,
		// events.k8s.io/v1 validation: action is REQUIRED and the
		// deprecated* compat fields must be UNSET (apiserver rejects
		// with "needs to be unset" on this k8s version).
		Action: reason,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       r.cfg.NodeName,
		},
	}
	created, err := events.Create(ctx, ev, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create event %s/%s: %w", r.cfg.EventNamespace, name, err)
	}
	r.emittedEvts[key] = &emittedEvent{name: created.Name, count: 1, at: now}
	logger().Info("nodereporter: event emitted",
		"node", r.cfg.NodeName, "event", created.Name,
		"namespace", r.cfg.EventNamespace, "reason", reason)
	return nil
}

// pruneEmitted drops dedup entries past the TTL — the apiserver GCs
// Events at ~1h, so aggregation targets older than that are gone and
// the map would grow unboundedly otherwise. The map is additionally
// hard-capped: a flood of distinct reason+message pairs evicts the
// least-recently-observed entries first.
func (r *Reporter) pruneEmitted() {
	now := r.cfg.Clock.Now()
	for k, e := range r.emittedEvts {
		if now.Sub(e.at) > r.cfg.EventDedupTTL {
			delete(r.emittedEvts, k)
		}
	}
	if len(r.emittedEvts) > maxEmittedEvents {
		// Single pass: collect (key, at), sort freshest-first, drop
		// everything past the cap — no per-eviction map rescan.
		type observed struct {
			key string
			at  time.Time
		}
		es := make([]observed, 0, len(r.emittedEvts))
		for k, e := range r.emittedEvts {
			es = append(es, observed{k, e.at})
		}
		slices.SortFunc(es, func(a, b observed) int { return b.at.Compare(a.at) })
		for _, o := range es[maxEmittedEvents:] {
			delete(r.emittedEvts, o.key)
		}
	}
}
