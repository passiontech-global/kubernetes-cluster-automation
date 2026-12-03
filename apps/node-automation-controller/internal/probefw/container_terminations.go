// container_terminations.go — shared sliding-window container
// restart/OOM termination tracker for health checks
// (oom-inplace-resize-guard, native-sidecar-health-guard, etc.).
package probefw

import (
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

const defaultTerminationSkewTolerance = time.Minute

// TerminationHit records count container terminations observed at At.
type TerminationHit struct {
	At    time.Time
	Count int32
}

// ContainerTerminationBaseline tracks per-container restart deltas and
// recent matching terminations within a sliding time window.
type ContainerTerminationBaseline struct {
	PrevRestartCount int32
	Hits             []TerminationHit
}

// TerminationWindowOpts configures RecentContainerTerminations.
type TerminationWindowOpts struct {
	// Window is the sliding lookback window (required >0).
	Window time.Duration
	// SkewTolerance caps allowed future FinishedAt clock skew
	// (<=0 defaults to 1m).
	SkewTolerance time.Duration
	// Reason optionally filters LastTerminationState.Terminated.Reason
	// (e.g. "OOMKilled"). Empty matches any non-nil Terminated state.
	Reason string
}

// RecentContainerTerminations updates baselines[key] from cs and returns
// the number of matching terminations observed inside opts.Window as of
// now. Returns 0 when cs.LastTerminationState.Terminated does not match
// opts.Reason (or is nil) so a non-matching subsequent restart does not
// falsely count as a continuation of an earlier reason.
func RecentContainerTerminations(
	baselines map[string]*ContainerTerminationBaseline,
	pod *corev1.Pod,
	cs corev1.ContainerStatus,
	key string,
	now time.Time,
	opts TerminationWindowOpts,
) int32 {
	if baselines == nil || pod == nil || opts.Window <= 0 {
		return 0
	}
	skew := opts.SkewTolerance
	if skew <= 0 {
		skew = defaultTerminationSkewTolerance
	}
	term := cs.LastTerminationState.Terminated
	matches := term != nil && (opts.Reason == "" || term.Reason == opts.Reason)

	var finishedAt time.Time
	recentTerm := false
	if matches {
		finished := term.FinishedAt.Time
		if !finished.IsZero() &&
			finished.Sub(now) <= skew &&
			!k8sevents.AgeAtLeast(finished, now, opts.Window) {
			finishedAt = finished
			recentTerm = true
		}
	}

	b, exists := baselines[key]
	if !exists {
		b = &ContainerTerminationBaseline{PrevRestartCount: cs.RestartCount}
		if matches && cs.RestartCount > 0 {
			podYoung := !pod.CreationTimestamp.IsZero() &&
				!k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, now, opts.Window)
			switch {
			case recentTerm && podYoung:
				b.Hits = append(b.Hits, TerminationHit{At: finishedAt, Count: cs.RestartCount})
			case recentTerm:
				b.Hits = append(b.Hits, TerminationHit{At: finishedAt, Count: 1})
			case podYoung && term.FinishedAt.IsZero():
				b.Hits = append(b.Hits, TerminationHit{At: now, Count: cs.RestartCount})
			}
		}
		baselines[key] = b
	} else {
		delta := cs.RestartCount - b.PrevRestartCount
		if delta < 0 {
			b.Hits = nil
			b.PrevRestartCount = cs.RestartCount
		} else if delta > 0 {
			b.PrevRestartCount = cs.RestartCount
			if matches {
				if term.FinishedAt.IsZero() {
					b.Hits = append(b.Hits, TerminationHit{At: now, Count: delta})
				} else if recentTerm {
					b.Hits = append(b.Hits, TerminationHit{At: finishedAt, Count: delta})
				}
			}
		}
	}

	kept := b.Hits[:0]
	var total int32
	for _, h := range b.Hits {
		if k8sevents.AgeAtLeast(h.At, now, opts.Window) {
			continue
		}
		kept = append(kept, h)
		total += h.Count
	}
	b.Hits = kept
	if !matches {
		return 0
	}
	return total
}

// PruneTerminationBaselines deletes entries from baselines not present in liveKeys.
func PruneTerminationBaselines(baselines map[string]*ContainerTerminationBaseline, liveKeys map[string]bool) {
	for k := range baselines {
		if !liveKeys[k] {
			delete(baselines, k)
		}
	}
}
