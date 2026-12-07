// pod_log_probe.go — layer 1 of coredns-stale-watchdog, the log
// fast-path: stream each coredns pod's last-10m log and grep the
// informer/reflector death signature. Instant catch, no false
// positives.
package corednswatchdog

import (
	"context"
	"regexp"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// corednsLogRE is the dead-informer signature — the bash alternation
// minus its bare `reflector` alternative: a standalone `reflector`
// word matched healthy startup lines too (every informer logs
// "Starting reflector" once at boot), so a fresh pod could ride a
// streak it never earned. The watch/list-failure + Unauthorized
// signatures stay — they only appear when the watch actually died.
var corednsLogRE = regexp.MustCompile(
	`Failed to watch|failed to watch|Failed to list|failed to list|Unauthorized|plugin/loop:\s*Loop\b`)

var corednsLoopRE = regexp.MustCompile(`plugin/loop:\s*Loop\b`)

// logHit returns the first last-10m log line matching the informer
// death signature ("" = clean/unreadable).
func (w *coreDNSWatchdog) logHit(ctx context.Context, pod string) string {
	hit, _ := w.logHitConclusive(ctx, pod)
	return hit
}

// logHitConclusive returns the first last-10m log line matching the informer
// death signature plus conclusive=true when the pod-log tail succeeded
// (conclusive=false on stream/read errors so callers do not reset logStreak).
// Bounded to 8s / 256KiB and pins Container: "coredns".
func (w *coreDNSWatchdog) logHitConclusive(ctx context.Context, pod string) (string, bool) {
	log := logf.FromContext(ctx)
	var hit string
	matched, newest, streamNewest, err := kube.ReadPodLogTailTimed(ctx, w.cs,
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: corednsNS, Name: pod}},
		kube.PodLogOpts{
			Container:    "coredns",
			Timestamps:   true,
			SinceSeconds: corednsLogSinceS,
			MaxBytes:     corednsMaxLogBytes,
			Timeout:      8 * time.Second,
		}, func(line string) bool {
			if corednsLogRE.MatchString(line) {
				hit = line
				return true
			}
			return false
		})
	if err != nil {
		log.Info("log: cannot stream pod logs — layer 1 inconclusive", "pod", pod, "error", err)
		return "", false
	}
	w.logScanMu.Lock()
	prev := w.lastLogScanTS[pod]
	if !streamNewest.IsZero() && streamNewest.After(prev) {
		if w.lastLogScanTS == nil {
			w.lastLogScanTS = map[string]time.Time{}
		}
		w.lastLogScanTS[pod] = streamNewest
	}
	w.logScanMu.Unlock()
	if !matched {
		return "", true
	}
	// When timestamps are present, ignore old lines already scanned in a
	// previous sweep so a 600s overlapping tail cannot double-count one blip.
	if !newest.IsZero() && !prev.IsZero() && !newest.After(prev) {
		return "", true
	}
	if !newest.IsZero() && newest.After(prev) {
		w.logScanMu.Lock()
		if w.lastLogScanTS == nil {
			w.lastLogScanTS = map[string]time.Time{}
		}
		if newest.After(w.lastLogScanTS[pod]) {
			w.lastLogScanTS[pod] = newest
		}
		w.logScanMu.Unlock()
	}
	return hit, true
}

// previousLogLoopHit inspects the previous terminated container's logs
// (Previous: true) for a CrashLoopBackOff CoreDNS pod to detect
// forwarding loops (`plugin/loop: Loop ...`).
func (w *coreDNSWatchdog) previousLogLoopHit(ctx context.Context, pod *corev1.Pod) string {
	log := logf.FromContext(ctx)
	var hit string
	_, err := kube.ReadPodLogTail(ctx, w.cs, pod, kube.PodLogOpts{
		// Only the coredns container's previous termination can hold
		// the plugin/loop signature. An injected sidecar (or the
		// default-container annotation) pointing at another container
		// would make the probe miss the loop or, worse, match an
		// unrelated restart and delete a healthy DNS pod.
		Container: "coredns",
		Previous:  true,
		TailLines: 100,
		MaxBytes:  corednsMaxLogBytes,
		Timeout:   8 * time.Second,
	}, func(line string) bool {
		if corednsLoopRE.MatchString(line) {
			hit = line
			return true
		}
		return false
	})
	if err != nil {
		log.Info("log: cannot stream previous container logs — loop probe inconclusive",
			"pod", pod.Name, "error", err)
		return ""
	}
	return hit
}
