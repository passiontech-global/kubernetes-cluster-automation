// heal.go — the shared preamble + actuation helpers implementing the
// sequence doc.go describes, split at the points call sites differ:
// AllowedV runs the preamble (cooldown + mutex), OldestRunningPod is
// the shared "bounce the operator" target pick, DeletePod is the raw
// delete + stamp actuation and EvictPod is its PDB-respecting
// policy/v1-Eviction sibling. Modules that pick a different target (a
// leader pod, a wedged consumer) simply skip OldestRunningPod.
package heal

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// MaintenanceScope selects which maintenance-mutex holds defer a heal.
type MaintenanceScope uint8

const (
	// ScopeAny defers on any active maintenance hold (cluster-wide or any node).
	ScopeAny MaintenanceScope = iota
	// ScopeNode defers on a cluster-wide hold or a hold naming NodeName.
	ScopeNode
	// ScopeClusterWideOnly defers only on a cluster-wide hold.
	ScopeClusterWideOnly
)

// GateOpts configures the unified heal preflight check Allowed:
// optional wider-of RAM+annotation cooldown (when Obj != nil && AnnoKey != ""),
// optional object self-heal dry-run check (when Obj != nil), maintenance-mutex
// Scope evaluation, and optional fleet Budget gate (unless SkipBudget is true).
type GateOpts struct {
	Scope                  MaintenanceScope
	NodeName               string
	Obj                    metav1.Object
	Pod                    *corev1.Pod
	Action                 string
	AnnoKey                string
	Heals                  *state.CooldownSet
	Key                    string
	Cooldown               time.Duration
	SkipBudget             bool
	SkipPartitionGuard     bool
	SkipRegistryAuthFreeze bool

	Verdict *maintenance.Verdict
	CS      kubernetes.Interface
	Dyn     dynamic.Interface
	Now     time.Time
	Policy  *Policy
}

// Allowed runs the unified heal preamble: per-key (or wider-of persisted)
// cooldown check, maintenance-mutex scope evaluation (fail closed on error),
// and optional fleet heal budget gate.
func Allowed(ctx context.Context, log logr.Logger, opts GateOpts) (proceed bool, unverifiable bool) {
	proceed, unverifiable, _ = AllowedTracked(ctx, log, opts)
	return proceed, unverifiable
}

// AllowedTracked runs the same unified heal preamble as Allowed and additionally
// reports whether CheckGlobalDisruptionBudget actually recorded a hit into the
// unified disruption budget window (so callers refunding unused grants never
// pop a sibling's hit when SkipPartitionGuard, observe-only exhaustion, or
// dry-run left no hit recorded).
func AllowedTracked(ctx context.Context, log logr.Logger, opts GateOpts) (proceed bool, unverifiable bool, disruptionRecorded bool) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	pol := ResolvePolicy(ctx, opts.Policy)

	if !isNilObject(opts.Obj) && opts.AnnoKey != "" {
		if PersistedCooledDown(ctx, opts.Heals, opts.Obj, opts.AnnoKey, opts.Key, opts.Cooldown, now) {
			log.Info("skip heal: persisted stamp inside cooldown", "target", opts.Key)
			return false, false, false
		}
	} else if opts.Heals != nil && opts.Heals.CooledDown(opts.Key, opts.Cooldown, now) {
		log.Info("skip heal: inside cooldown", "target", opts.Key)
		return false, false, false
	}
	action := cmp.Or(opts.Action, "heal")
	if !isNilObject(opts.Obj) && ObjectSelfHealMode(ctx, opts.Obj) != "" {
		pol.CheckDryRunAt(ctx, opts.CS, opts.Obj, action, now)
		return false, false, false
	}
	if !isNilObject(opts.Pod) && ObjectSelfHealMode(ctx, opts.Pod) != "" {
		pol.CheckDryRunAt(ctx, opts.CS, opts.Pod, action, now)
		return false, false, false
	}

	if !opts.SkipPartitionGuard && !opts.SkipRegistryAuthFreeze && !SkipRegistryAuthFreezeFromContext(ctx) {
		pod := opts.Pod
		if pod == nil && !isNilObject(opts.Obj) {
			pod, _ = opts.Obj.(*corev1.Pod)
		}
		if pod != nil && pol.RegistryFreezeBlocksPod(pod, now) {
			log.Info("registry auth freeze active — heal deferred",
				"target", opts.Key, "pod", pod.Namespace+"/"+pod.Name)
			return false, false, false
		}
	}

	v := opts.Verdict
	if v == nil {
		v = &maintenance.Verdict{}
	}
	switch opts.Scope {
	case ScopeNode:
		scope, err := v.Scope(ctx, opts.CS, opts.Dyn, now)
		if err != nil {
			log.Info("WARN: maintenance check unverifiable — "+
				"heal deferred (fail closed)", "target", opts.Key, "error", err)
			return false, true, false
		}
		if scope.ClusterWide || (opts.NodeName != "" && scope.Nodes[opts.NodeName]) {
			log.Info("maintenance in progress — heal deferred",
				"target", opts.Key, "node", opts.NodeName, "why", scope.Why)
			return false, false, false
		}
	case ScopeClusterWideOnly:
		scope, err := v.Scope(ctx, opts.CS, opts.Dyn, now)
		if err != nil {
			log.Info("WARN: maintenance check unverifiable — "+
				"heal deferred (fail closed)", "target", opts.Key, "error", err)
			return false, true, false
		}
		if scope.ClusterWide {
			log.Info("cluster-wide maintenance in progress — heal deferred",
				"target", opts.Key, "why", scope.Why)
			return false, false, false
		}
	default:
		held, why, err := v.Active(ctx, opts.CS, opts.Dyn, now)
		if err != nil {
			log.Info("WARN: maintenance check unverifiable — "+
				"heal deferred (fail closed)", "target", opts.Key, "error", err)
			return false, true, false
		}
		if held {
			log.Info("maintenance in progress — heal deferred",
				"target", opts.Key, "why", why)
			return false, false, false
		}
	}

	if !opts.SkipPartitionGuard {
		if frozen, why := pol.PartitionFrozen(); frozen {
			log.Info("cluster partition guard frozen — heal deferred",
				"target", opts.Key, "reason", why)
			return false, false, false
		}
	}

	if !opts.SkipBudget && !pol.IsDryRunContext(ctx) && !pol.budgetGate(now) {
		log.Info("heal budget exhausted — heal deferred", "target", opts.Key)
		return false, false, false
	}

	// Wave 3 unified fleet-wide disruption budget (observe-only by default;
	// Tier-0 emergency breakers via SkipPartitionGuard or WithTier0Emergency
	// and recovery uncordons/untaints are exempt).
	if !opts.SkipBudget && !opts.SkipPartitionGuard && !isNodeRecoveryAction(opts.Action) {
		kind := DisruptionKindWorkload
		if isNodeCordonOrTaintAction(opts.Action) {
			kind = DisruptionKindNodeCordon
		}
		allow, recorded := pol.CheckGlobalDisruptionBudget(ctx, kind, ModuleFromContext(ctx), opts.Key, now)
		if !allow {
			pol.refundFleetBudgetOnly(now)
			log.Info("global remediation disruption budget tripped (enforced) — heal deferred",
				"target", opts.Key, "kind", kind)
			return false, false, false
		}
		disruptionRecorded = recorded
	}
	return true, false, disruptionRecorded
}

// preparePodDisruption runs the shared preflight for DeletePod and EvictPod:
// L1↔L3 local-remediation yield followed by the sweep overlay's workload
// disruption slot reservation. deferHeal=true means another actor holds the
// window (no mutation, no cooldown stamp).
func preparePodDisruption(ctx context.Context, cs kubernetes.Interface,
	pod *corev1.Pod, now time.Time) (deferHeal bool, err error) {

	// L1↔L3 yield runs BEFORE the disruption reservation: a pod
	// inside a node-host-agent self-heal window is deferred without
	// burning the sweep's one-disruption slot. The caller's fleet
	// grant (if AllowedV consumed one) goes back at the GATE — this
	// helper cannot see it.
	hold, err := localRemediationHold(ctx, cs, pod, now)
	if err != nil {
		return false, err
	}
	if hold {
		return true, nil
	}
	// Quorum guard: inside a sweep the overlay grants each workload
	// controller ONE disruption slot per sweep — a sibling check
	// that already reserved this owner must not spend a second
	// delete and take a 2-replica workload to zero. Denial is a
	// deferral: no API call, no ledger stamp, retry next sweep.
	if !kube.TryReserveWorkloadDisruption(ctx, pod) {
		return true, nil
	}
	return false, nil
}

// recordPodKilled tombstones pod.UID in the sweep overlay and stamps the
// per-key cooldown ledger after a delivered delete or eviction.
func recordPodKilled(ctx context.Context, heals *state.CooldownSet,
	key string, pod *corev1.Pod, now time.Time) {

	kube.MarkPodDeleted(ctx, pod.UID)
	if heals != nil {
		heals.Stamp(key, now)
	}
}

// DeletePod issues the UID-preconditioned delete the heals share —
// kube.UIDDeleteOptions with no propagation policy (the apiserver
// default, matching every reference implementation: Preconditions{UID}
// only) — and stamps the heals ledger ONLY when the delete is
// delivered: a failed delete leaves the target alive, and stamping
// anyway would let one transient error suppress the heal for the
// whole cooldown window.
//
// Returns (deleted, err): any API failure is (false, err) — the
// caller IncErrors its own queue and logs err in its own wording
// (each module phrases the failure with its own target context).
// A nil heals pointer skips the stamp, mirroring AllowedV's
// nil-ledger contract. Callers whose target pod may sit under a
// PodDisruptionBudget use EvictPod instead — a raw Delete bypasses
// every PDB.
//
// This helper NEVER refunds a budget grant: it cannot know whether
// the caller's AllowedV/Gate consumed one. A gate owner that gets
// (false, nil) — L1 hold or quorum-reservation deferral, no
// mutation executed — must RefundGrant(now) itself, exactly once;
// a (false, err) means the delete was attempted and the grant is
// spent.
func DeletePod(ctx context.Context, cs kubernetes.Interface,
	heals *state.CooldownSet, key string, pod *corev1.Pod,
	now time.Time) (bool, error) {

	if !SkipRegistryAuthFreezeFromContext(ctx) && ResolvePolicy(ctx, nil).RegistryFreezeBlocksPod(pod, now) {
		return false, nil
	}
	if checkDryRunAt(ctx, cs, pod, "delete-pod", now) {
		return false, nil
	}
	deferred, err := preparePodDisruption(ctx, cs, pod, now)
	if err != nil || deferred {
		return false, err
	}
	err = cs.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name,
		kube.UIDDeleteOptions(pod.UID, ""))
	switch {
	case apierrors.IsNotFound(err):
		// The pod is already gone — release the disruption slot,
		// tombstone the UID so later sweep readers hide it, and
		// return (false, nil): no heal was delivered so the gate
		// owner refunds its grant instead of IncErroring a phantom.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		kube.MarkPodDeleted(ctx, pod.UID)
		return false, nil
	case apierrors.IsConflict(err):
		// UID precondition lost — the pod was recreated under a
		// new UID mid-sweep; deleting it now would hit the wrong
		// incarnation. Release the disruption slot and defer cleanly.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, nil
	case apierrors.IsTooManyRequests(err):
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, err
	case err != nil:
		// Any non-executed API error (403, 5xx, transport failure) left
		// the pod untouched — release the disruption slot for siblings.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, err
	}
	recordPodKilled(ctx, heals, key, pod, now)
	return true, nil
}

// ForceDeletePod is DeletePod's grace-0 sibling for pods already
// Terminating whose node is unreachable — the DaemonSet wedge case
// where the kubelet is gone so the graceful delete never completes
// and the rollout controller keeps counting the pod against
// maxUnavailable forever. A plain delete on a pod with
// deletionTimestamp set is an apiserver no-op (the grace period was
// already consumed), so unblocking the controller requires
// GracePeriodSeconds=0 — the force delete that drops the API object
// immediately.
//
// Safety rail beyond DeletePod: refuses (false, nil — a clean
// deferral, the gate owner refunds its grant) when the pod claims
// any PVC. A grace-0 delete on a partitioned-but-alive node can
// double-mount an RWO volume when the replacement schedules before
// the old kubelet releases it; a PVC-holding pod on a truly dead
// node needs a human, not a force delete.
//
// Same contract as DeletePod otherwise: preparePodDisruption
// preflight, (deleted, err) returns, tombstone + ledger stamp on
// delivery only, and this helper NEVER refunds a budget grant.
func ForceDeletePod(ctx context.Context, cs kubernetes.Interface,
	heals *state.CooldownSet, key string, pod *corev1.Pod,
	now time.Time) (bool, error) {

	if len(kube.PodClaimedPVCs(pod)) > 0 {
		return false, nil
	}
	if checkDryRunAt(ctx, cs, pod, "force-delete-pod", now) {
		return false, nil
	}
	deferred, err := preparePodDisruption(ctx, cs, pod, now)
	if err != nil || deferred {
		return false, err
	}
	grace := int64(0)
	opts := metav1.DeleteOptions{
		GracePeriodSeconds: &grace,
		Preconditions:      &metav1.Preconditions{UID: &pod.UID},
	}
	err = cs.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, opts)
	switch {
	case apierrors.IsNotFound(err):
		kube.ReleaseWorkloadDisruption(ctx, pod)
		kube.MarkPodDeleted(ctx, pod.UID)
		return false, nil
	case apierrors.IsConflict(err):
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, nil
	case apierrors.IsTooManyRequests(err):
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, err
	case err != nil:
		// Any non-executed API error (403, 5xx, transport failure) left
		// the pod untouched — release the disruption slot for siblings.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, err
	}
	recordPodKilled(ctx, heals, key, pod, now)
	return true, nil
}

// EvictPod is DeletePod's PDB-respecting sibling: the same
// UID-preconditioned kill (kube.UIDDeleteOptions, apiserver-default
// propagation) issued through the policy/v1 Eviction API instead of a
// raw Delete — a raw Delete bypasses every PodDisruptionBudget and
// could take a workload's last Ready replica, which is exactly the
// contract the unmeshed-pod-auditor path already runs on. The
// apiserver enforces the PDB and consumes a disruption slot
// atomically; the stamp contract is identical to DeletePod (ledger
// stamped on a DELIVERED eviction only; nil heals skips it).
//
// Returns (evicted, refused, err). refused=true means NO heal was
// delivered and NO mutation executed — it covers every clean
// deferral: the L1 local-remediation hold, the sweep overlay's
// quorum-reservation denial, and HTTP 429 (a PDB with
// disruptionsAllowed==0). That is a DEFERRAL, not a failure (err is
// nil): the workload is already at its replica floor or another
// actor owns the window, so the caller keeps the pod, counts no
// error and stamps no ledger — the next sweep retries once the
// window frees up. Any other API failure is (false, false, err) —
// the caller IncErrors its own queue and logs err in its own
// wording. Budget-gated callers (AllowedV preamble consumed the
// grant) should call EvictPodV instead — the pairing refunds the
// grant on ANY refused=true outcome.
//
// This helper NEVER refunds a budget grant — same contract as
// DeletePod: it cannot know whether the caller's gate consumed one,
// and a refund here would double-credit callers that refund at
// their own gate (the pre-fix double-refund: EvictPod refunded the
// hold/quorum deferral AND EvictPodV refunded the same grant again
// on refused=true, eating a sibling gate's stamp at the same `now`).
// A gate owner that gets refused=true must RefundGrant(now) itself,
// exactly once; an evicted=true or err!=nil outcome keeps the grant.
func EvictPod(ctx context.Context, cs kubernetes.Interface,
	heals *state.CooldownSet, key string, pod *corev1.Pod,
	now time.Time) (evicted bool, refused bool, err error) {

	evicted, refused, _, err = evictPod(ctx, cs, heals, key, pod, now)
	return evicted, refused, err
}

// EvictPodNotFound is EvictPod with the apiserver-404 outcome exposed:
// notFound=true means the Eviction API answered 404 — the pod vanished
// between the audit census and the evict, an ordinary race rather than
// a PDB/L1/quorum deferral. Callers that log refusals can handle that
// case quietly; every other contract is byte-identical to EvictPod,
// including the caller's duty to RefundGrant on ANY refused=true.
func EvictPodNotFound(ctx context.Context, cs kubernetes.Interface,
	heals *state.CooldownSet, key string, pod *corev1.Pod,
	now time.Time) (evicted, refused, notFound bool, err error) {
	return evictPod(ctx, cs, heals, key, pod, now)
}

// evictPod is the shared body behind EvictPod and EvictPodNotFound.
func evictPod(ctx context.Context, cs kubernetes.Interface,
	heals *state.CooldownSet, key string, pod *corev1.Pod,
	now time.Time) (evicted, refused, notFound bool, err error) {

	if !SkipRegistryAuthFreezeFromContext(ctx) && ResolvePolicy(ctx, nil).RegistryFreezeBlocksPod(pod, now) {
		return false, true, false, nil
	}
	if checkDryRunAt(ctx, cs, pod, "evict-pod", now) {
		return false, true, false, nil
	}
	deferred, err := preparePodDisruption(ctx, cs, pod, now)
	if err != nil {
		return false, false, false, err
	}
	if deferred {
		return false, true, false, nil
	}
	deleteOpts := kube.UIDDeleteOptions(pod.UID, "")
	err = cs.CoreV1().Pods(pod.Namespace).EvictV1(ctx, &policyv1.Eviction{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pod.Name,
			Namespace: pod.Namespace,
		},
		DeleteOptions: &deleteOpts,
	})
	if apierrors.IsNotFound(err) {
		// Already-gone pod: release the disruption slot, tombstone
		// the UID like DeletePod's, and report the reason so callers
		// need not log a normal census race as an eviction refusal.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		kube.MarkPodDeleted(ctx, pod.UID)
		return false, true, true, nil
	}
	if apierrors.IsTooManyRequests(err) || apierrors.IsConflict(err) {
		// PDB refusal or UID-precondition loss: clean deferrals,
		// no heal delivered, no mutation executed — release the
		// disruption slot for sibling pods of this workload.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, true, false, nil
	}
	if err != nil {
		// Any non-executed API error (403, 5xx, transport failure) left
		// the pod untouched — release the disruption slot for siblings.
		kube.ReleaseWorkloadDisruption(ctx, pod)
		return false, false, false, err
	}
	recordPodKilled(ctx, heals, key, pod, now)
	return true, false, false, nil
}

// EvictPodV is the budget-safe EvictPod: the full preamble→actuation
// pair every budget-gated eviction repeats — AllowedV (per-key
// cooldown + maintenance mutex + the fleet-wide heal budget grant)
// and then the PDB-respecting eviction — folded into ONE call so a
// caller cannot consume the grant in one function and spend it in
// another. The pairing closes a burn path the split shape leaves
// open: the budget is deliberately a grant-time counter (see
// budget.go), but a refused eviction delivers no heal for the
// grant it consumed — refused=true covers the PDB 429, the L1
// local-remediation hold and the sweep quorum denial alike — so a
// backend wedged behind a PodDisruptionBudget at its replica floor
// would burn one fleet grant per sweep forever (budget: 10/5min)
// and starve every other heal-gated module. On refused=true this
// wrapper hands the grant back EXACTLY ONCE (budgetRefund —
// Budget.Refund un-consumes the window's stamp symmetrically),
// while every other contract is unchanged: refused stays a
// DEFERRAL, never an error (err nil, no IncError owed, no ledger
// stamp, the pod stays); a DELIVERED eviction keeps its grant AND
// stamps the cooldown exactly as EvictPod always did — one grant
// per delivered heal remains the accounting (the linkerd
// endpoint-sync pin holds). An API failure (err != nil) does NOT
// refund: the eviction was attempted and failed, which is the
// documented "a grant whose delete then fails simply spent a cheap
// token" case.
//
// Returns AllowedV's pair followed by EvictPod's triple: proceed=false
// is a defer the preamble already logged (cooldown, held mutex, spent
// budget — nothing consumed, triple all-zero); unverifiable=true is
// fail-closed and the CALLER IncErrors its queue (platform must not
// import internal/metrics). v/heals/key/cooldown pass through to
// AllowedV unchanged (nil v = fresh mutex evaluation, nil heals = no
// cooldown gate — a manual-stamp caller pairs this with its own
// Stamp-on-delivered).
func EvictPodV(ctx context.Context, log logr.Logger, v *maintenance.Verdict,
	cs kubernetes.Interface, dyn dynamic.Interface,
	heals *state.CooldownSet, key string, cooldown time.Duration,
	pod *corev1.Pod, now time.Time) (proceed, unverifiable bool,
	evicted, refused bool, err error) {

	if now.IsZero() {
		now = time.Now()
	}
	var disruptionRecorded bool
	proceed, unverifiable, disruptionRecorded = AllowedTracked(ctx, log, GateOpts{
		Verdict:  v,
		CS:       cs,
		Dyn:      dyn,
		Heals:    heals,
		Key:      key,
		Cooldown: cooldown,
		Pod:      pod,
		Action:   "evict-pod",
		Now:      now,
	})
	if !proceed {
		return proceed, unverifiable, false, false, nil
	}
	evicted, refused, err = EvictPod(ctx, cs, heals, key, pod, now)
	if refused {
		// No heal delivered and no mutation executed — the grant
		// goes back so a PDB-hung (or L1-held, or quorum-denied)
		// target cannot starve the rest of the fleet. Exactly once:
		// EvictPod itself never refunds, so this is the single
		// hand-back for the grant Allowed consumed above.
		pol := ResolvePolicy(ctx, nil)
		if !pol.IsDryRunContext(ctx) {
			pol.refundFleetBudgetOnly(now)
			if disruptionRecorded {
				pol.RefundGlobalDisruptionBudget(DisruptionKindWorkload, now)
			}
		}
	}
	return proceed, unverifiable, evicted, refused, err
}

// OldestRunningPodFunc returns the oldest Running, non-terminating pod in
// pods that satisfies match (nil match accepts every Running non-terminating
// pod). Returns nil when nothing qualifies. The returned pointer aliases the
// input slice; do not mutate it.
func OldestRunningPodFunc(pods []corev1.Pod, match func(*corev1.Pod) bool) *corev1.Pod {
	var oldest *corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
			continue
		}
		if match != nil && !match(p) {
			continue
		}
		if oldest == nil || p.CreationTimestamp.Before(&oldest.CreationTimestamp) {
			oldest = p
		}
	}
	return oldest
}

// OldestRunningPod returns the oldest Running, non-terminating pod
// whose name matches any of prefixes as prefix+"-" — the
// cluster-wide operator-pod pick several heals repeat (datastore's
// db-operator bounce, the connect heal). The trailing dash is
// deliberate: operator pods are <deployment>-<rs-hash>-<suffix>, so
// requiring it keeps prefix "pxc-operator" from also swallowing a
// "pxc-operator2-..." pod. Returns nil when nothing qualifies —
// the caller logs "no target" in its own wording. The returned
// pointer aliases the input slice; do not mutate it.
func OldestRunningPod(pods []corev1.Pod, prefixes ...string) *corev1.Pod {
	return OldestRunningPodFunc(pods, func(p *corev1.Pod) bool {
		for _, prefix := range prefixes {
			if strings.HasPrefix(p.Name, prefix+"-") {
				return true
			}
		}
		return false
	})
}

// Gate runs AllowedV's mutex+budget shape — the nil-heals-ledger,
// zero-cooldown call every maintenance-gated module repeats — so the
// WHY-comment for that preamble lives once, here, instead of being
// re-pasted per module. It returns AllowedV's pair unchanged:
// proceed=false means defer (held mutex or spent budget) and the
// caller just returns; unverifiable=true is fail-closed and the
// CALLER IncErrors its queue — platform must not import
// internal/metrics (depguard leaf rule), and every gate user is a
// domain module that already owns that counter. Callers that can run
// with a nil dyn client keep their `dyn != nil` guard at the call
// site (nil dyn there means "gate skipped, proceed", not
// "deferred").
func Gate(ctx context.Context, log logr.Logger, v *maintenance.Verdict,
	cs kubernetes.Interface, dyn dynamic.Interface,
	key string, now time.Time) (proceed, unverifiable bool) {
	return Allowed(ctx, log, GateOpts{
		Verdict: v,
		CS:      cs,
		Dyn:     dyn,
		Key:     key,
		Now:     now,
	})
}
