// forensics.go — best-effort, 2s-hard-timeout pre-heal forensic capture
// helpers (P03) producing bounded (<=16 KiB) redacted httpx.ForensicBundle
// attachments for self-healing escalations. Never reads Secret bodies.
package heal

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// DefaultForensicCaptureTimeout bounds all API reads for a single
	// pre-heal forensic capture pass so diagnostic enrichment can never stall
	// a sweep or breaker hook.
	DefaultForensicCaptureTimeout = 2 * time.Second

	// ForensicPodLogMaxBytes caps the Previous:true container log tail snippet
	// at 4 KiB per pod capture.
	ForensicPodLogMaxBytes = 4 * 1024

	forensicPodLogTailLines  = 50
	forensicMaxWarningEvents = 10
	forensicMaxNodesSummary  = 8
	forensicEventListLimit   = 50
)

func sanitizeForensicBundle(fb *httpx.ForensicBundle) *httpx.ForensicBundle {
	if fb == nil {
		return nil
	}
	cl := fb.Clone()
	cl.Kind = RedactSensitiveText(cl.Kind)
	cl.Target = RedactSensitiveText(cl.Target)
	cl.Node = RedactSensitiveText(cl.Node)
	cl.Clamp()
	cl.Redact(RedactSensitiveText)
	cl.Clamp()
	return cl
}

// CapturePodForensics performs a best-effort, 2s-bounded capture of the
// previous terminated container log tail (<=4 KiB) and recent Warning Events
// for pod. Never reads Secret bodies. Returns nil when pod is nil or no
// snippets could be captured.
func CapturePodForensics(ctx context.Context, cs kubernetes.Interface, pod *corev1.Pod, now time.Time) *httpx.ForensicBundle {
	if pod == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	fctx, cancel := context.WithTimeout(ctx, DefaultForensicCaptureTimeout)
	defer cancel()

	b := httpx.NewForensicBundle("pod", pod.Namespace+"/"+pod.Name, pod.Spec.NodeName, now)
	if cs != nil {
		if logs, err := kube.ReadPodLogText(fctx, cs, pod, kube.PodLogOpts{
			Previous:  true,
			TailLines: forensicPodLogTailLines,
			MaxBytes:  ForensicPodLogMaxBytes,
			Timeout:   DefaultForensicCaptureTimeout,
		}); err == nil {
			if trimmed := strings.TrimSpace(logs); trimmed != "" {
				b.AddSnippet("previous_logs", trimmed)
			}
		}
		if fctx.Err() == nil {
			if evSummary := fetchWarningEventsSummary(fctx, cs, pod.Namespace, pod.Name, "Pod"); evSummary != "" {
				b.AddSnippet("warning_events", evSummary)
			}
		}
	}

	if len(b.Snippets) == 0 {
		return nil
	}
	return sanitizeForensicBundle(b)
}

// CaptureNodeForensics performs a best-effort, 2s-bounded capture of node
// condition digests, optional caller-provided snippets, and recent Warning
// Events regarding nodeName. Never reads Secret bodies.
func CaptureNodeForensics(
	ctx context.Context,
	cs kubernetes.Interface,
	kind string,
	node *corev1.Node,
	nodeName string,
	now time.Time,
	extraSnippets map[string]string,
) *httpx.ForensicBundle {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	if nodeName == "" && node != nil {
		nodeName = node.Name
	}
	if kind == "" {
		kind = "node"
	}

	fctx, cancel := context.WithTimeout(ctx, DefaultForensicCaptureTimeout)
	defer cancel()

	b := httpx.NewForensicBundle(kind, nodeName, nodeName, now)
	for _, k := range slices.Sorted(maps.Keys(extraSnippets)) {
		if v := strings.TrimSpace(extraSnippets[k]); v != "" {
			b.AddSnippet(k, v)
		}
	}

	if node == nil && cs != nil && nodeName != "" && fctx.Err() == nil {
		if live, err := cs.CoreV1().Nodes().Get(fctx, nodeName, metav1.GetOptions{}); err == nil {
			node = live
		}
	}
	if digest := FormatNodeConditionDigest(node, maxEscalationEvidenceBytes); digest != "" {
		b.AddSnippet("node_conditions", digest)
	}
	if cs != nil && nodeName != "" && fctx.Err() == nil {
		if evSummary := fetchWarningEventsSummary(fctx, cs, metav1.NamespaceAll, nodeName, "Node"); evSummary != "" {
			b.AddSnippet("warning_events", evSummary)
		}
	}

	if len(b.Snippets) == 0 {
		return nil
	}
	return sanitizeForensicBundle(b)
}

// CaptureTargetBreakerForensics captures best-effort, 2s-bounded forensics
// for a TargetBreaker open transition. When target has "<ns>/<name>" form and
// resolves to a Pod, pod forensics are captured; otherwise node forensics are
// captured. Never reads Secret bodies.
func CaptureTargetBreakerForensics(
	ctx context.Context,
	cs kubernetes.Interface,
	module, target, reason string,
	now time.Time,
) *httpx.ForensicBundle {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	extra := map[string]string{
		"breaker_trip": fmt.Sprintf("module=%s target=%s reason=%s", module, target, reason),
	}
	if ns, name, ok := strings.Cut(target, "/"); ok && ns != "" && name != "" {
		b := httpx.NewForensicBundle("target-breaker", target, "", now)
		b.AddSnippet("breaker_trip", extra["breaker_trip"])
		if cs != nil {
			fctx, cancel := context.WithTimeout(ctx, DefaultForensicCaptureTimeout)
			defer cancel()
			if pod, err := cs.CoreV1().Pods(ns).Get(fctx, name, metav1.GetOptions{}); err == nil && pod != nil {
				if fb := CapturePodForensics(fctx, cs, pod, now); fb != nil {
					fb.Kind = "target-breaker"
					fb.AddSnippet("breaker_trip", extra["breaker_trip"])
					return sanitizeForensicBundle(fb)
				}
			}
			if fctx.Err() == nil {
				if evSummary := fetchWarningEventsSummary(fctx, cs, ns, name, ""); evSummary != "" {
					b.AddSnippet("warning_events", evSummary)
				}
			}
		}
		return sanitizeForensicBundle(b)
	}
	if cs != nil {
		fctx, cancel := context.WithTimeout(ctx, DefaultForensicCaptureTimeout)
		defer cancel()
		return CaptureNodeForensics(fctx, cs, "target-breaker", nil, target, now, extra)
	}
	return CaptureNodeForensics(ctx, nil, "target-breaker", nil, target, now, extra)
}

// CapturePartitionForensics captures best-effort, 2s-bounded forensics for a
// centralized PartitionGuard trip (signal summary, unhealthy node condition
// digests, and recent cluster Warning Events). Never reads Secret bodies.
func CapturePartitionForensics(
	ctx context.Context,
	cs kubernetes.Interface,
	sig PartitionGuardSignal,
	now time.Time,
) *httpx.ForensicBundle {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	fctx, cancel := context.WithTimeout(ctx, DefaultForensicCaptureTimeout)
	defer cancel()

	b := httpx.NewForensicBundle("partition-guard", sig.Reason, "", now)
	b.AddSnippet("partition_summary", fmt.Sprintf(
		"reason=%s affected=%d total=%d ratio=%.2f",
		sig.Reason, sig.Affected, sig.Total, sig.Ratio,
	))

	if cs != nil && fctx.Err() == nil {
		if nodeList, err := cs.CoreV1().Nodes().List(fctx, metav1.ListOptions{Limit: 100}); err == nil && nodeList != nil {
			var lines []string
			for i := range nodeList.Items {
				if len(lines) >= forensicMaxNodesSummary {
					break
				}
				n := &nodeList.Items[i]
				if d := FormatNodeConditionDigest(n, 256); d != "" {
					lines = append(lines, fmt.Sprintf("%s: %s", n.Name, d))
				}
			}
			if len(lines) > 0 {
				b.AddSnippet("unhealthy_nodes", strings.Join(lines, "\n"))
			}
		}
		if fctx.Err() == nil {
			if evSummary := fetchWarningEventsSummary(fctx, cs, metav1.NamespaceAll, "", ""); evSummary != "" {
				b.AddSnippet("warning_events", evSummary)
			}
		}
	}

	return sanitizeForensicBundle(b)
}

// CaptureManagedFieldsSummary captures a bounded, redacted summary of
// metadata.managedFields ownership and overlapping conflict diffs for obj.
// Never reads Secret bodies.
func CaptureManagedFieldsSummary(obj metav1.Object, now time.Time) *httpx.ForensicBundle {
	if obj == nil {
		return nil
	}
	mfs := obj.GetManagedFields()
	if len(mfs) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}

	target := obj.GetName()
	if ns := obj.GetNamespace(); ns != "" {
		target = ns + "/" + target
	}
	b := httpx.NewForensicBundle("managed-fields", target, "", now)

	fieldOwners := make(map[string]map[string]struct{})
	var lines []string
	for _, mf := range mfs {
		ts := "-"
		if mf.Time != nil && !mf.Time.IsZero() {
			ts = mf.Time.Time.UTC().Format(time.RFC3339)
		}
		sub := mf.Subresource
		if sub == "" {
			sub = "root"
		}
		var keys []string
		if mf.FieldsV1 != nil {
			if raw := mf.FieldsV1.GetRawBytes(); len(raw) > 0 {
				keys = extractManagedFieldTopKeys(raw)
			}
		}
		for _, k := range keys {
			ownerKey := sub + ":" + k
			if fieldOwners[ownerKey] == nil {
				fieldOwners[ownerKey] = make(map[string]struct{})
			}
			fieldOwners[ownerKey][mf.Manager] = struct{}{}
		}
		lines = append(lines, fmt.Sprintf("%s op=%s sub=%s at=%s keys=[%s]",
			mf.Manager, mf.Operation, sub, ts, strings.Join(keys, ",")))
	}
	if len(lines) > 0 {
		b.AddSnippet("managed_fields", strings.Join(lines, "\n"))
	}

	var conflicts []string
	for _, fieldKey := range slices.Sorted(maps.Keys(fieldOwners)) {
		owners := fieldOwners[fieldKey]
		if len(owners) < 2 {
			continue
		}
		mgrs := slices.Sorted(maps.Keys(owners))
		conflicts = append(conflicts, fmt.Sprintf("%s -> %s", fieldKey, strings.Join(mgrs, ", ")))
	}
	if len(conflicts) > 0 {
		b.AddSnippet("managed_fields_conflicts", strings.Join(conflicts, "\n"))
	}

	if len(b.Snippets) == 0 {
		return nil
	}
	return sanitizeForensicBundle(b)
}

func extractManagedFieldTopKeys(raw []byte) []string {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed) == 0 {
		return nil
	}
	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func fetchWarningEventsSummary(
	ctx context.Context,
	cs kubernetes.Interface,
	namespace, involvedName, involvedKind string,
) string {
	selectors := []string{"type=Warning"}
	if involvedName != "" {
		selectors = append(selectors, "involvedObject.name="+involvedName)
	}
	opts := metav1.ListOptions{
		FieldSelector: strings.Join(selectors, ","),
		Limit:         forensicEventListLimit,
	}
	list, err := cs.CoreV1().Events(namespace).List(ctx, opts)
	if err != nil || list == nil || len(list.Items) == 0 {
		return ""
	}
	type evItem struct {
		ts   time.Time
		text string
	}
	var filtered []evItem
	for i := range list.Items {
		ev := &list.Items[i]
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		if involvedName != "" && ev.InvolvedObject.Name != involvedName {
			continue
		}
		if involvedKind != "" && ev.InvolvedObject.Kind != "" && ev.InvolvedObject.Kind != involvedKind {
			continue
		}
		ts := eventSortTime(ev)
		objRef := ev.InvolvedObject.Name
		if ev.InvolvedObject.Namespace != "" {
			objRef = ev.InvolvedObject.Namespace + "/" + objRef
		}
		msg := strings.Join(strings.Fields(ev.Message), " ")
		tsStr := "-"
		if !ts.IsZero() {
			tsStr = ts.UTC().Format(time.RFC3339)
		}
		filtered = append(filtered, evItem{
			ts:   ts,
			text: fmt.Sprintf("%s %s %s: %s", tsStr, objRef, ev.Reason, msg),
		})
	}
	if len(filtered) == 0 {
		return ""
	}
	slices.SortStableFunc(filtered, func(a, b evItem) int {
		if a.ts.After(b.ts) {
			return -1
		}
		if a.ts.Before(b.ts) {
			return 1
		}
		return strings.Compare(a.text, b.text)
	})
	if len(filtered) > forensicMaxWarningEvents {
		filtered = filtered[:forensicMaxWarningEvents]
	}
	lines := make([]string, len(filtered))
	for i, it := range filtered {
		lines[i] = it.text
	}
	return strings.Join(lines, "\n")
}

func eventSortTime(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	return ev.CreationTimestamp.Time
}
