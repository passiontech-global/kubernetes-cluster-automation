// sweep_overlay_disruption.go — per-sweep pod/PVC tombstones and
// workload disruption reservations (split from sweep_overlay.go).
package kube

import (
	"context"
	"regexp"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// MarkPodDeleted records pod uid as deleted this sweep — the O(1)
// tombstone that replaces a pod-census invalidation. Later census
// reads hide the pod via FilterPodTombstones/IsPodDeleted without
// paying a cluster-wide re-LIST. No-op outside a sweep.
func MarkPodDeleted(ctx context.Context, uid types.UID) {
	ov := sweepOverlay(ctx)
	if ov == nil || uid == "" {
		return
	}
	ov.mu.Lock()
	ov.tombstones[uid] = struct{}{}
	ov.podTombstoneGen++
	ov.mu.Unlock()
}

// PodTombstoneGen reports the overlay's tombstone generation — how
// many MarkPodDeleted calls this sweep has seen. The sweep snapshot
// keys its filtered pod views on it: an unchanged gen means the
// filtered census/map computed earlier is still exact, a bump means
// rebuild once. 0 outside a sweep (and for a fresh overlay — gen 0
// is a valid generation, the src-identity half of the cache key
// keeps it honest).
func PodTombstoneGen(ctx context.Context) uint64 {
	ov := sweepOverlay(ctx)
	if ov == nil {
		return 0
	}
	ov.mu.RLock()
	gen := ov.podTombstoneGen
	ov.mu.RUnlock()
	return gen
}

// IsPodDeleted reports whether uid was deleted this sweep. False
// outside a sweep and for never-marked UIDs.
func IsPodDeleted(ctx context.Context, uid types.UID) bool {
	ov := sweepOverlay(ctx)
	if ov == nil || uid == "" {
		return false
	}
	ov.mu.RLock()
	_, ok := ov.tombstones[uid]
	ov.mu.RUnlock()
	return ok
}

// MarkPodResized records pod uid as having an in-place /resize applied this
// sweep so later resize checks treat it as actively resizing. No-op outside a sweep.
func MarkPodResized(ctx context.Context, uid types.UID) {
	ov := sweepOverlay(ctx)
	if ov == nil || uid == "" {
		return
	}
	ov.mu.Lock()
	if ov.resizedPods == nil {
		ov.resizedPods = map[types.UID]struct{}{}
	}
	ov.resizedPods[uid] = struct{}{}
	ov.mu.Unlock()
}

// IsPodResized reports whether uid received an in-place /resize this sweep.
func IsPodResized(ctx context.Context, uid types.UID) bool {
	ov := sweepOverlay(ctx)
	if ov == nil || uid == "" {
		return false
	}
	ov.mu.RLock()
	_, ok := ov.resizedPods[uid]
	ov.mu.RUnlock()
	return ok
}

// FilterPodTombstones returns pods minus this sweep's deleted-UID
// tombstones. Fast path: with no overlay or an empty tombstone set
// the input slice is returned UNCHANGED (same backing array —
// callers already treat census payloads as read-only). With
// tombstones present a fresh slice is built; the memoized census
// backing array is never written through.
func FilterPodTombstones(ctx context.Context, pods []corev1.Pod) []corev1.Pod {
	ov := sweepOverlay(ctx)
	if ov == nil {
		return pods
	}
	// One RLock for the whole slice — IsPodDeleted reacquires the
	// lock per item, which turned an N-pod census filter into N
	// lock round-trips on the hot read path.
	ov.mu.RLock()
	defer ov.mu.RUnlock()
	if len(ov.tombstones) == 0 {
		return pods
	}
	out := make([]corev1.Pod, 0, len(pods))
	for i := range pods {
		if _, dead := ov.tombstones[pods[i].UID]; !dead {
			out = append(out, pods[i])
		}
	}
	return out
}

// MarkPVCDeleted records PVC uid as deleted this sweep so concurrent
// or subsequent AllPVCs readers hide the deleted claim without a
// cluster-wide re-LIST. No-op outside a sweep.
func MarkPVCDeleted(ctx context.Context, uid types.UID) {
	ov := sweepOverlay(ctx)
	if ov == nil || uid == "" {
		return
	}
	ov.mu.Lock()
	ov.pvcTombstones[uid] = struct{}{}
	ov.pvcTombstoneGen++
	ov.mu.Unlock()
}

// PVCTombstoneGen reports the overlay's PVC tombstone generation — how
// many MarkPVCDeleted calls this sweep has seen.
func PVCTombstoneGen(ctx context.Context) uint64 {
	ov := sweepOverlay(ctx)
	if ov == nil {
		return 0
	}
	ov.mu.RLock()
	gen := ov.pvcTombstoneGen
	ov.mu.RUnlock()
	return gen
}

// FilterPVCTombstones returns pvcs minus this sweep's deleted-UID
// tombstones. Returns pvcs unchanged when no PVC tombstones exist.
func FilterPVCTombstones(ctx context.Context, pvcs []corev1.PersistentVolumeClaim) []corev1.PersistentVolumeClaim {
	ov := sweepOverlay(ctx)
	if ov == nil {
		return pvcs
	}
	ov.mu.RLock()
	defer ov.mu.RUnlock()
	if len(ov.pvcTombstones) == 0 {
		return pvcs
	}
	out := make([]corev1.PersistentVolumeClaim, 0, len(pvcs))
	for i := range pvcs {
		if _, dead := ov.pvcTombstones[pvcs[i].UID]; !dead {
			out = append(out, pvcs[i])
		}
	}
	return out
}

// TryReserveWorkloadDisruption claims the per-workload disruption
// slot for pod's controller identity ("<ns>/<kind>/<name>" of the
// controller ownerRef; the pod itself when it has none). Returns
// true when the caller may proceed to delete/evict — the first
// reservation for a workload in this sweep — and false when a
// sibling check already reserved it, meaning that workload already
// lost (or is about to lose) a pod this sweep and a second delete
// could breach its replica floor or quorum.
//
// This is the cross-check half of the quorum guard: heal cooldowns
// are per-CHECK keys, so two different checks acting on pods of the
// same 2-replica Deployment would each pass their own cooldown and
// each delete — the shared ownerDisrupt slot makes the second one
// defer regardless of which check asked first.
//
// Always true outside a sweep (no overlay = no sharing = the
// pre-overlay permissive behavior).
func TryReserveWorkloadDisruption(ctx context.Context, pod *corev1.Pod) bool {
	ov := sweepOverlay(ctx)
	if ov == nil || pod == nil {
		// No overlay = no sharing = permissive; a nil pod has no
		// workload identity to reserve against — same answer.
		return true
	}
	// Terminal pods hold no traffic — deleting a Succeeded/Failed
	// pod is garbage collection, not a disruption of a live
	// workload. Consuming the one-per-workload slot here would let
	// a dead pod suppress a sibling check's heal of a genuinely
	// wedged Running replica of the same controller all sweep,
	// and cap a terminal-pod reaper at ONE per controller (the
	// evicted-pod janitor / IPAM-reap shape). Permissive, no slot
	// spent — matches the AGENTS.md terminal-cleanup exemption.
	if pod.Status.Phase == corev1.PodSucceeded ||
		pod.Status.Phase == corev1.PodFailed {
		return true
	}
	key := disruptionKey(pod)
	ov.mu.Lock()
	defer ov.mu.Unlock()
	if _, taken := ov.ownerDisrupt[key]; taken {
		return false
	}
	ov.ownerDisrupt[key] = struct{}{}
	return true
}

// ReleaseWorkloadDisruption releases a workload disruption slot
// previously reserved for pod (e.g. when the subsequent Delete or
// Eviction returned 404 NotFound, 409 Conflict, or 429
// TooManyRequests without delivering a disruption). Terminal pods
// (PodSucceeded/PodFailed) are a no-op because TryReserveWorkloadDisruption
// exempts them and must never erase a live sibling's reservation.
func ReleaseWorkloadDisruption(ctx context.Context, pod *corev1.Pod) {
	ov := sweepOverlay(ctx)
	if ov == nil || pod == nil {
		return
	}
	if pod.Status.Phase == corev1.PodSucceeded ||
		pod.Status.Phase == corev1.PodFailed {
		return
	}
	key := disruptionKey(pod)
	ov.mu.Lock()
	delete(ov.ownerDisrupt, key)
	ov.mu.Unlock()
}

// disruptionKey derives the workload identity a pod belongs to:
// its controller ownerRef's "<ns>/<Kind>/<Name>" — the same
// identity a ReplicaSet/StatefulSet/Job owns its pods under — or
// the pod's own "<ns>/Pod/<name>" when it is bare (a bare pod's
// disruption only ever threatens itself, and its UID tombstone
// already covers the same-pod case; keying it here still stops two
// checks racing the same bare pod). ReplicaSet owners normalize to
// their Deployment ("<deploy>-<pod-template-hash>" →
// "<ns>/Deployment/<deploy>"): a Deployment rolling update runs
// TWO ReplicaSets at once, and keying on the RS would hand each
// RS its own slot — two checks deleting one pod of each could
// still take a 2-replica Deployment to zero mid-rollout.
func disruptionKey(pod *corev1.Pod) string {
	for _, ref := range pod.OwnerReferences {
		if ref.Controller == nil || !*ref.Controller {
			continue
		}
		kind, name := NormalizeOwnerWorkload(ref.Kind, ref.Name)
		return pod.Namespace + "/" + kind + "/" + name
	}
	return pod.Namespace + "/Pod/" + pod.Name
}

// disruptionRSHashRe matches the trailing pod-template-hash segment
// a Deployment controller appends to its ReplicaSet names —
// lowercase alphanumeric; rand.String(10) in practice but the
// floor is 1 so a short-hash ReplicaSet still normalizes onto its
// Deployment's slot (a conservative merge — shared disruption
// budget — never a split).
var disruptionRSHashRe = regexp.MustCompile(`^(.+)-[a-z0-9]{1,12}$`)

// DeploymentFromReplicaSetName strips the pod-template-hash suffix
// from a ReplicaSet name, returning "" when the name has no
// hash-shaped tail (a hand-named RS keeps its own identity).
func DeploymentFromReplicaSetName(rsName string) string {
	m := disruptionRSHashRe.FindStringSubmatch(rsName)
	if m == nil {
		return ""
	}
	return m[1]
}

// TryReserveWorkloadKey is TryReserveWorkloadDisruption's
// key-addressed form for callers that hold a workload identity
// rather than a pod — the RestartTemplatePatch rollout-restart
// sites (DaemonSet/Deployment annotation nudges) reserve
// "<ns>/<Kind>/<name>" so a template restart and a pod delete in
// the same sweep share ONE disruption slot instead of double-
// booking the workload mid-rollout.
func TryReserveWorkloadKey(ctx context.Context, key string) bool {
	ov := sweepOverlay(ctx)
	if ov == nil || key == "" {
		return true
	}
	ov.mu.Lock()
	defer ov.mu.Unlock()
	if _, taken := ov.ownerDisrupt[key]; taken {
		return false
	}
	ov.ownerDisrupt[key] = struct{}{}
	return true
}

// ReleaseWorkloadKey is the key-addressed twin of
// ReleaseWorkloadDisruption: it releases a workload disruption slot
// previously claimed by TryReserveWorkloadKey when the caller aborts
// before executing a mutation (e.g., FluxPatchGate denial or a failed
// Patch call). No-op when ctx is nil, outside a sweep, for key == "",
// or when key is absent. Callers must only invoke this on failure paths
// where their own TryReserveWorkloadKey call returned true.
func ReleaseWorkloadKey(ctx context.Context, key string) {
	if ctx == nil || key == "" {
		return
	}
	ov := sweepOverlay(ctx)
	if ov == nil {
		return
	}
	ov.mu.Lock()
	delete(ov.ownerDisrupt, key)
	ov.mu.Unlock()
}
