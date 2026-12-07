// events.go — the corev1.Event helpers shared by the preemption-cascade-signal
// preemption-storm detectors (scheduler-watchdog and
// descheduler-storm-gate both count recent reason=Preempted events
// to spot a PriorityClass cascade — the Monzo/Zalando domino
// eviction shape).
package k8sevents

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/k8sname"
)

// AgeSince returns (now.Sub(t), true) when t is non-zero, or (0, false)
// when t is zero (missing CreationTimestamp / LastTransitionTime). Using
// AgeSince prevents a zero timestamp from reading as ~290 years old and
// bypassing min-age / persistence windows.
func AgeSince(t, now time.Time) (time.Duration, bool) {
	if t.IsZero() {
		return 0, false
	}
	return now.Sub(t), true
}

// AgeAtLeast reports whether t is non-zero and at least minAge old at now.
func AgeAtLeast(t, now time.Time, minAge time.Duration) bool {
	return !t.IsZero() && now.Sub(t) >= minAge
}

// TruncatedEventName formats an RFC-1123-valid Kubernetes Event name
// ("<sanitized-prefix>.<8-hex-hash>.<unix-nano-hex>") guaranteed to stay
// within the 253-character subdomain limit and 63-character label limit.
// uniqueKey is hashed so two long names that share the same truncated
// prefix never collide.
func TruncatedEventName(prefix, uniqueKey string, now time.Time) string {
	return k8sname.EventName(prefix, uniqueKey, now)
}

// PreemptedEventReason is the scheduler's domino-eviction signal: a
// high-PriorityClass pod that cannot land directly evicts lower-
// priority victims, which preempt their own victims in turn.
const PreemptedEventReason = "Preempted"

// EventTime returns the freshest timestamp an Event carries —
// lastTimestamp is the recurring-event clock, eventTime the
// events.k8s.io-style one-shot, creationTimestamp the fallback for
// an event so new nothing else has stamped it yet. The order is the
// LAST-observed convention (a spamming recurring event must read by
// its latest hit, not its birth) — a zero time only when every
// field is unset.
func EventTime(e *corev1.Event) time.Time {
	// events.k8s.io series events report the latest hit on
	// Series.LastObservedTime — prefer it so a recurring event
	// reads by its most recent occurrence, not its first.
	if e.Series != nil && !e.Series.LastObservedTime.IsZero() {
		return e.Series.LastObservedTime.Time
	}
	if !e.LastTimestamp.IsZero() {
		return e.LastTimestamp.Time
	}
	if !e.EventTime.IsZero() {
		return e.EventTime.Time
	}
	return e.CreationTimestamp.Time
}

// CompactedEventCount returns the effective occurrence count carried by e,
// honoring both legacy corev1.Event.Count and events.k8s.io Series.Count
// (minimum 1 for a non-nil event, 0 for nil).
func CompactedEventCount(e *corev1.Event) int {
	if e == nil {
		return 0
	}
	cnt := max(int(e.Count), 1)
	if e.Series != nil && int(e.Series.Count) > cnt {
		cnt = int(e.Series.Count)
	}
	return cnt
}

// EventCountInWindow returns the occurrence count for a compacted Event e
// inside window of now. Multi-occurrence counts (e.Count > 1 or
// e.Series.Count > 1) are only credited in full when their start timestamp
// (FirstTimestamp for legacy events; EventTime with CreationTimestamp fallback
// for Series events) also falls inside [now-window, now]; long-lived recurring
// events whose start predates the window return 1 (the latest occurrence).
func EventCountInWindow(e *corev1.Event, window time.Duration, now time.Time) int {
	if e == nil {
		return 0
	}
	best := 1
	if e.Count > 1 && !e.FirstTimestamp.IsZero() {
		if fd := now.Sub(e.FirstTimestamp.Time); fd >= 0 && fd <= window {
			best = int(e.Count)
		}
	}
	if e.Series != nil && e.Series.Count > 1 {
		start := e.EventTime.Time
		if start.IsZero() {
			start = e.CreationTimestamp.Time
		}
		if !start.IsZero() {
			if sd := now.Sub(start); sd >= 0 && sd <= window && int(e.Series.Count) > best {
				best = int(e.Series.Count)
			}
		}
	}
	return best
}

// ProportionalEventCountInWindow returns the estimated occurrence count for a
// compacted Event e inside [now-window, now], linearly prorating cumulative
// e.Count / e.Series.Count when the event span (first -> last) started before
// now-window (clamped to >= 1).
func ProportionalEventCountInWindow(e *corev1.Event, last, now time.Time, window time.Duration) int {
	count := CompactedEventCount(e)
	if count <= 1 {
		return count
	}
	first := e.FirstTimestamp.Time
	if first.IsZero() && !e.EventTime.IsZero() {
		first = e.EventTime.Time
	}
	if first.IsZero() {
		first = e.CreationTimestamp.Time
	}
	if !first.IsZero() && now.Sub(first) > window && last.After(first) {
		cutoff := now.Add(-window)
		inWin := last.Sub(cutoff)
		if inWin <= 0 {
			return 1
		}
		scaled := int(float64(count) * float64(inWin) / float64(last.Sub(first)))
		return max(scaled, 1)
	}
	return count
}

// CountRecentEvents returns how many corev1.Events with the given
// reason carry a timestamp inside window of now. The reason rides a
// field selector so the apiserver does the first cut (reason is a
// supported Event field selector), and the result is re-checked in
// code — belt-and-braces for apiserver variants that accept the
// selector silently, and it keeps the count honest under the fake
// clientset, which applies label selectors only.
// Paged like every cluster-wide read; a List error is returned —
// the callers' storm verdicts must not compute on an empty read.
func CountRecentEvents(ctx context.Context, cs kubernetes.Interface,
	reason string, window time.Duration, now time.Time) (int, error) {

	var count int
	err := kube.ListEach(ctx,
		metav1.ListOptions{
			FieldSelector: "reason=" + reason,
			Limit:         kube.DefaultListPageSize,
		},
		kube.Events(cs, metav1.NamespaceAll),
		func(items []corev1.Event) error {
			for i := range items {
				e := &items[i]
				if e.Reason != reason {
					continue
				}
				// Future EventTime (clock skew) is outside the window:
				// a negative Sub must never count as "recent".
				if d := now.Sub(EventTime(e)); d >= 0 && d <= window {
					count++
				}
			}
			return nil
		})
	return count, err
}

// WarningEvent describes one events.k8s.io/v1 Warning Event — the
// exact shape every check emitter hand-rolled (Regarding + Action,
// deprecated corev1.Event fields unset, ReportingController pinned
// to this controller's name). Name/Namespace compose per site: one
// sweep can fire several events on different objects sharing one
// `now`, so every caller keeps its uniqueness suffix
// (object.hex-now, svc.zone.hex-now, prefix-timestamp) instead of
// the helper inventing one.
type WarningEvent struct {
	// Name is the full event object name — caller-composed so the
	// per-site uniqueness conventions survive verbatim (when empty,
	// emitEvent generates a DNS-1123-valid fallback from Reason +
	// Regarding + Now so EventsV1().Create never sends an empty name).
	Name string
	// Namespace is the POST collection namespace — events.k8s.io/v1
	// is namespaced, so this must be a real namespace (regarding's,
	// or "default" for cluster-scoped regarding objects).
	Namespace string
	// Regarding references the object the event is about.
	Regarding corev1.ObjectReference
	// Reason doubles as Action (every emitter stamped Action=Reason).
	Reason string
	// Note is the human message.
	Note string
	// ReportingInstance is the emitting check/module name.
	ReportingInstance string
	// Now is the emission clock — EventTime and the caller's Name
	// suffix must read from the same instant.
	Now time.Time
}

// EmitWarningEvent creates one events.k8s.io/v1 Warning Event from
// we — the single shared emit path replacing the hand-rolled
// eventsv1.Event literals. Returns the create error so the caller
// keeps its own failure posture (log-only best-effort, or IncError —
// the zone-starvation relist-vs-relist split); a success returns nil
// and the caller logs its EVENT line.
func EmitWarningEvent(ctx context.Context, cs kubernetes.Interface,
	we WarningEvent) error {
	return emitEvent(ctx, cs, we, corev1.EventTypeWarning)
}

// EmitNormalEvent creates one events.k8s.io/v1 Normal Event from we —
// used by dry-run/audit suppression records so dry-run activity is
// observable on the target object without alarming Warning alerts.
func EmitNormalEvent(ctx context.Context, cs kubernetes.Interface,
	we WarningEvent) error {
	return emitEvent(ctx, cs, we, corev1.EventTypeNormal)
}

func emitEvent(ctx context.Context, cs kubernetes.Interface,
	we WarningEvent, eventType string) error {

	// Enforce events.k8s.io/v1 namespace invariants so real kube-apiservers
	// never reject with 422 Invalid: cluster-scoped Regarding objects
	// (Regarding.Namespace == "") must post in "default", except when
	// Regarding.Kind == "Namespace" explicitly scopes the event to ns.
	regarding := we.Regarding
	ns := we.Namespace
	if regarding.Namespace == "" {
		if regarding.Kind == "Namespace" && ns != "" {
			regarding.Namespace = ns
		} else {
			ns = metav1.NamespaceDefault
		}
	} else if ns == "" || ns != regarding.Namespace {
		ns = regarding.Namespace
	}
	if ns == "" {
		ns = metav1.NamespaceDefault
	}
	now := we.Now
	if now.IsZero() {
		now = time.Now()
	}
	name := strings.TrimSpace(we.Name)
	if name == "" {
		prefix := we.Reason
		if prefix == "" {
			prefix = "event"
		}
		key := we.Reason + "/" + regarding.Kind + "/" + regarding.Namespace + "/" + regarding.Name + "/" + string(regarding.UID)
		name = TruncatedEventName(prefix, key, now)
	}
	eventName := clipEventName(k8sname.SanitizeSubdomain(name, "event"), k8sname.MaxSubdomainLen)
	if !k8sname.IsValidDNS1123Subdomain(eventName) {
		eventName = k8sname.TruncateSubdomain(name, k8sname.MaxSubdomainLen)
	}
	reportingInstance := we.ReportingInstance
	if reportingInstance == "" {
		reportingInstance = "node-automation-controller"
	}
	ev := &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      eventName,
			Namespace: ns,
		},
		EventTime:           metav1.NewMicroTime(now),
		Reason:              we.Reason,
		Note:                clipEventField(we.Note, 1024),
		Type:                eventType,
		ReportingController: "node-automation-controller",
		ReportingInstance:   reportingInstance,
		Action:              we.Reason,
		Regarding:           regarding,
	}
	_, err := cs.EventsV1().Events(ns).Create(ctx, ev, metav1.CreateOptions{})
	return err
}

// clipEventField bounds an events.k8s.io/v1 Note to the API server's
// 1024-byte limit. A findings blob copied into a note otherwise makes
// the whole Create fail 422 — the check's Warning Event silently
// disappears. ToValidUTF8 drops a partial multi-byte rune at the cut
// instead of emitting invalid UTF-8; the reason/action are
// caller-owned contract strings and are never truncated.
func clipEventField(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

// clipEventName bounds an events.k8s.io/v1 Event.Name to 253 bytes
// WITHOUT dropping the caller's uniqueness suffix. Emitters compose
// names as "<object>.<key>.<now.Unix()>" or with a hex UnixNano
// ("<object>.%x"); a plain prefix cut throws that timestamp away, so
// two long names emitted in one sweep collapse into one name and the
// second Create fails 422 AlreadyExists. Shrink the object-name
// segment instead and keep the trailing ".1752890400" / ".19a2..." intact.
// A cut can land right after a '.' or '-' — DNS-1123 subdomain names
// must start and end with an alphanumeric byte, so trim those off the
// shortened segment before re-attaching the suffix (also when the
// suffix alone already exhausts the budget).
func clipEventName(name string, max int) string {
	// First enforce RFC-1123's 63-character limit on every DNS label:
	// an event name under 253 bytes total still fails 422 Invalid if any
	// single dot-separated segment exceeds 63 bytes.
	if hasOverlongLabel(name, 63) {
		labels := strings.Split(name, ".")
		for i, lbl := range labels {
			if len(lbl) > 63 {
				sum := sha256.Sum256([]byte(lbl))
				cut := strings.TrimRight(strings.ToValidUTF8(lbl[:54], ""), "-")
				if cut == "" {
					cut = "lbl"
				}
				labels[i] = fmt.Sprintf("%s-%x", cut, sum[:4])
			}
		}
		name = strings.Join(labels, ".")
	}
	if len(name) <= max {
		return name
	}
	suffix := ""
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		candidate := name[dot+1:]
		// Hex suffixes are at least 8 chars: shorter runs of a-f are
		// far more likely to be part of a DNS name than a timestamp.
		if allDigits(candidate) || (len(candidate) >= 8 && allHex(candidate)) {
			suffix = name[dot:]
		}
	}
	budget := max - len(suffix)
	if budget <= 0 {
		clipped := strings.TrimRight(strings.ToValidUTF8(name[:max], ""), ".-")
		if clipped == "" {
			return "event"
		}
		return clipped
	}
	base := strings.TrimRight(strings.ToValidUTF8(name[:budget], ""), ".-")
	if base == "" {
		base = "event"
	}
	return base + suffix
}

func hasOverlongLabel(s string, maxLabel int) bool {
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if i-start > maxLabel {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// allHex recognizes the lowercase "%x" form used for UnixNano suffixes.
// Callers enforce the minimum length so ordinary DNS labels made of
// a-f do not get mistaken for a timestamp.
func allHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
