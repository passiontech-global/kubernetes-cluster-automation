// fluent-bit-config-roller — port of hooks/30-fluent-bit-config-roller.sh.
//
// fluent-operator rewrites secret fluent-system/passiontech-pipeline
// when the generated config changes but NEVER restarts the pods —
// without this, GitOps applies land while fluent-bit runs stale config
// indefinitely (observed 2026-09-25).
//
// Drift signal lives entirely on that secret: fluent.io/config-hash
// (written by fluent-operator) vs passiontech.dev/rolled-config-hash
// (written by us). The secret stays the authoritative state — the DS
// metadata/spec annotations are rewritten/stripped by fluent-operator
// within seconds, and Flux reverts anything it manages. The one
// exception is the pod-template stamp the restart patch itself
// carries (see kube.RestartTemplatePatchAnnos): a best-effort idempotence
// marker — if fluent-operator strips it we merely fall back to the
// unconditional re-roll the marker exists to prevent, never worse.
//
// Storm gates (bash): skip when any node is NotReady, skip while a
// previous rollout has not settled; API failure = do nothing.
package fluentbitroller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

type fluentBitRoller struct {
	cs kubernetes.Interface
	// dyn feeds the maintenance mutex's autopilot-Plan signal — the
	// DS rollout restart defers while a drain/k0s upgrade is in
	// flight.
	dyn dynamic.Interface
	// secretReader is the informer-cache client for the drift-signal
	// Get: the manager's Secret informer is field-scoped to exactly
	// passiontech-pipeline (buildCacheOptions) and this module's
	// Secret watch keeps it warm, so the reconcile reads its trigger
	// object from the cache instead of an apiserver GET per event.
	// nil (tests, StubManager) falls back to the direct CS read; the
	// destructive restart still confirms the drift on CS either way.
	secretReader kube.CachedObjectReader
	// nodeReader is the informer-cache client for the storm-gate
	// node census (CountNotReadyNodesCached) — same cache discipline
	// as secretReader: read-only verdicts ride the cache, the
	// destructive restart still confirms on CS. nil (tests,
	// StubManager) falls back to the direct read.
	nodeReader kube.CachedNodeReader
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the controller name and every IncError label
	// come from one place.
	queue string
	// now is the clock seam — tests pin it so the rollout-restart
	// timestamp is deterministic. nil → time.Now.
	now shared.Clock
	// verdict memoizes the maintenance-mutex evaluation for this
	// reconcile (AllowedV stamps the result into the field so a
	// retry within the run pays no extra API reads).
	verdict *maintenance.Verdict
}

// onlyPipelineSecret is the exact predicate the For() watch below
// installs — a package var so the test exercises the predicate
// directly instead of introspecting controller-runtime internals.
var onlyPipelineSecret = predicate.NewPredicateFuncs(func(o client.Object) bool {
	return o.GetNamespace() == "fluent-system" &&
		o.GetName() == "passiontech-pipeline"
})

// Setup wires the fluent-bit-config-roller reconciler.
// The informer is already field-selected to metadata.name=
// passiontech-pipeline; the predicate also pins the namespace.
// Disabled clusters (no fluentbit component — FLUENTBIT_ROLLER_ENABLED
// is opt-in, resolved by setupModules into Deps.Disabled) skip
// registration entirely.
func Setup(d shared.Deps) error {
	return shared.SetupNoConfig(d, func() error {
		r := &fluentBitRoller{cs: d.CS, dyn: d.Dyn, queue: d.Name, now: shared.SystemClock,
			verdict: d.Maintenance, secretReader: d.CachedClient(), nodeReader: d.CachedClient()}
		return ctrl.NewControllerManagedBy(d.Mgr).
			Named(d.Name).
			For(&corev1.Secret{}, builder.WithPredicates(onlyPipelineSecret)).
			Complete(shared.CountReconcile(d.Name, r.Reconcile))
	})
}

func (r *fluentBitRoller) Reconcile(ctx context.Context, _ reconcile.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	// 30m safety net replacing the old crontab: catches a wiped
	// rolled-config-hash annotation even without a secret event.
	res := ctrl.Result{RequeueAfter: shared.RequeueAfter(30 * time.Minute)}

	sec, err := kube.GetSecretCached(ctx, r.secretReader, r.cs, "fluent-system", "passiontech-pipeline")
	if apierrors.IsNotFound(err) {
		// Enabled cluster but no pipeline secret — bash's set -e made
		// this an error+metric; surface it the same way.
		metrics.IncError(r.queue)
		log.Info("WARN: pipeline secret fluent-system/passiontech-pipeline " +
			"missing — config drift untracked")
		return res, nil
	}
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("get secret fluent-system/passiontech-pipeline: %w", err)
	}
	hash, cur := pipelineDrift(sec)
	if hash == cur {
		log.Info("config already rolled — nothing to do",
			"secret", "fluent-system/passiontech-pipeline", "hash", hash)
		return res, nil
	}
	log.Info("config drift",
		"secret", "fluent-system/passiontech-pipeline", "hash", hash, "rolled", cur)

	// The drift verdict came off the informer cache when
	// secretReader is wired — milliseconds stale is fine for
	// detection, not for a live-workload restart: confirm on the
	// direct clientset before the destructive path. The stamp is the
	// second half of that write pair (the DS restart patch and the
	// secret state patch), so a stale phantom drift must not roll the
	// DaemonSet.
	if r.secretReader != nil {
		live, err := r.cs.CoreV1().Secrets("fluent-system").
			Get(ctx, "passiontech-pipeline", metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			log.Info("WARN: pipeline secret gone between cache read and confirm — skipping roll")
			return res, nil
		}
		if err != nil {
			return ctrl.Result{}, fmt.Errorf(
				"confirm secret fluent-system/passiontech-pipeline on direct client: %w", err)
		}
		liveHash, liveCur := pipelineDrift(live)
		if liveHash == liveCur {
			log.Info("config already rolled (confirmed on direct client) — nothing to do",
				"secret", "fluent-system/passiontech-pipeline", "hash", liveHash)
			return res, nil
		}
		hash = liveHash
	}

	// The DaemonSet read stays on the direct clientset: the manager's
	// DaemonSet informer is field-scoped to konnectivity-agent
	// (buildCacheOptions), so a cache Get of fluent-system/fluent-bit
	// would come back NotFound-from-cache. It runs before the storm
	// gate because the idempotence short-circuit below needs the live
	// pod template.
	ds, err := r.cs.AppsV1().DaemonSets("fluent-system").Get(ctx, "fluent-bit", metav1.GetOptions{})
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("get daemonset fluent-system/fluent-bit: %w", err)
	}

	// Idempotence short-circuit: the restart patch stamps the hash it
	// rolls FOR onto the pod template (kube.RestartTemplatePatchAnnos),
	// so a
	// live DS already carrying today's hash means this config was
	// already rolled out and only the secret stamp failed afterwards
	// (RBAC regression, patch rejections). Re-running the full roll
	// here would restart every fluent-bit pod on every ~30m sweep,
	// forever. Retry the stamp alone: a secret-annotation write
	// mutates no workload, so the storm/settled/maintenance gates
	// below — which exist to guard the destructive restart — do not
	// apply to this path.
	if ds.Spec.Template.Annotations[kube.AnnoRolledConfigHash] == hash {
		statePatch, err := kube.MergePatchAnnos(map[string]any{kube.AnnoRolledConfigHash: hash})
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("render rolled-config-hash patch: %w", err)
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     r.cs,
			Obj:    sec,
			Action: "stamp-fluentbit-config-hash",
			Now:    r.now.Now(),
		}, func(ctx context.Context) error {
			_, perr := r.cs.CoreV1().Secrets("fluent-system").Patch(ctx, "passiontech-pipeline",
				types.MergePatchType, statePatch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("stamp rolled-config-hash on secret fluent-system/passiontech-pipeline: %w", err)
		}
		if executed {
			log.Info("fleet already rolled for this config — stamping secret only",
				"secret", "fluent-system/passiontech-pipeline", "hash", hash)
		}
		return res, nil
	}

	// Storm gate: never restart the DS while nodes are down — adds
	// churn; positionDB guarantees resume once stable.
	notReady, err := kube.CountNotReadyNodesCached(ctx, r.nodeReader, r.cs)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("count not-ready nodes (storm gate): %w", err)
	}
	if notReady > 0 {
		log.Info("node(s) not Ready — skip roll, wait for cluster to stabilize",
			"daemonset", "fluent-system/fluent-bit", "notReady", notReady)
		return res, nil
	}

	// Bash settled check exactly: generation observed AND updated ==
	// desired. NumberReady is deliberately NOT required (bash didn't —
	// do not use kube.DaemonSetSettled, which is stricter).
	if ds.Generation != ds.Status.ObservedGeneration ||
		ds.Status.UpdatedNumberScheduled != ds.Status.DesiredNumberScheduled {
		log.Info("rollout in progress — skip",
			"daemonset", "fluent-system/fluent-bit",
			"generation", ds.Generation, "observed", ds.Status.ObservedGeneration,
			"updated", ds.Status.UpdatedNumberScheduled, "desired", ds.Status.DesiredNumberScheduled)
		return res, nil
	}

	// kubectl rollout restart equivalent. The stamp must land on the
	// POD TEMPLATE — kube.MergePatchAnnos only covers top-level
	// metadata.annotations, so kube.RestartTemplatePatchAnnos renders
	// the nested doc with AnnoRolledConfigHash=<hash> embedded in the
	// same pod-template annotation map: one patch, one generation
	// bump, and the marker the idempotence short-circuit at the top
	// of Reconcile reads.
	//
	// Maintenance mutex — a LIVE-workload mutation (rolling every
	// fluent-bit pod), so per AGENTS.md it gates on the
	// cordon/kured/autopilot signal the NotReady storm check above
	// does not cover. heal.AllowedV with a nil heals ledger — this
	// module's pacing is the config-hash drift, not a CooldownSet —
	// sharing r.verdict. Unverifiable fails closed: IncError the
	// queue and skip; the drift clears on the next reconcile once
	// maintenance is verifiable again.
	// One timestamp for the whole gate chain: RefundGrant matches the
	// grant by its recorded `now`, so a second Now() call would never
	// Equal it on a real clock and every refund would leak the grant.
	gateNow := r.now.Now()
	proceed, unverifiable := heal.Gate(ctx, log, r.verdict,
		r.cs, r.dyn, "fluent-system/fluent-bit", gateNow)
	if unverifiable {
		metrics.IncError(r.queue)
		log.Info("SKIP roll: maintenance mutex unverifiable",
			"daemonset", "fluent-system/fluent-bit")
		return res, nil
	}
	if !proceed {
		log.Info("SKIP roll: maintenance active (cordon/kured/autopilot)",
			"daemonset", "fluent-system/fluent-bit")
		return res, nil
	}
	// Quorum guard: a pod-delete check acting on fluent-bit pods
	// later in the same sweep shares this workload's one
	// disruption slot — a full-fleet roll plus a pod delete would
	// double-book it. Denial defers to the next reconcile; the
	// grant goes back since no mutation executed.
	if !kube.TryReserveWorkloadKey(ctx, "fluent-system/DaemonSet/fluent-bit") {
		heal.RefundGrant(gateNow)
		log.Info("SKIP roll: workload disruption slot already spent this sweep",
			"daemonset", "fluent-system/fluent-bit")
		return res, nil
	}
	// SSA ping-pong defense: a GitOps-managed DaemonSet belongs to
	// Flux — patching it fights the reconciler. Gate denial refunds
	// the heal grant (no mutation executed).
	if !heal.FluxPatchGate("daemonset", ds,
		"fluent-system/fluent-bit", gateNow) {
		heal.RefundGrant(gateNow)
		log.Info("SKIP roll: Flux patch gate — GitOps owns this object",
			"daemonset", "fluent-system/fluent-bit")
		return res, nil
	}
	restartPatch := kube.RestartTemplatePatchAnnos(gateNow,
		map[string]string{kube.AnnoRolledConfigHash: hash})
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            r.cs,
		Obj:           ds,
		Action:        "restart-fluentbit-daemonset",
		Now:           gateNow,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		_, perr := r.cs.AppsV1().DaemonSets("fluent-system").Patch(ctx, "fluent-bit",
			types.StrategicMergePatchType, restartPatch, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		kube.ReleaseWorkloadKey(ctx, "fluent-system/DaemonSet/fluent-bit")
		return ctrl.Result{}, fmt.Errorf("rollout-restart patch daemonset fluent-system/fluent-bit: %w", err)
	}
	if !executed {
		kube.ReleaseWorkloadKey(ctx, "fluent-system/DaemonSet/fluent-bit")
		return res, nil
	}
	// State written only AFTER the restart succeeded (bash ordering):
	// writing first would silently swallow the drift if restart failed.
	// If THIS stamp fails instead, the pod template already carries the
	// hash — the short-circuit at the top of the next sweep retries the
	// stamp alone instead of re-rolling the fleet.
	statePatch, err := kube.MergePatchAnnos(map[string]any{kube.AnnoRolledConfigHash: hash})
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("render rolled-config-hash patch: %w", err)
	}
	if _, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     r.cs,
		Obj:    sec,
		Action: "stamp-fluentbit-config-hash",
		Now:    gateNow,
	}, func(ctx context.Context) error {
		_, perr := r.cs.CoreV1().Secrets("fluent-system").Patch(ctx, "passiontech-pipeline",
			types.MergePatchType, statePatch, metav1.PatchOptions{})
		return perr
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("stamp rolled-config-hash on secret fluent-system/passiontech-pipeline: %w", err)
	}
	log.Info("ROLL: restarted fluent-bit for config",
		"daemonset", "fluent-system/fluent-bit", "hash", hash)
	return res, nil
}

// pipelineDrift extracts the drift pair from one read of the
// pipeline secret: the live config hash and the rolled-config stamp
// it is compared against. Older operators lack fluent.io/config-hash;
// resourceVersion is NOT a usable fallback: the rolled-config-hash
// stamp is itself a secret write, so it bumps the RV — the stamped RV
// never equals the RV we read, drift never clears, and the DS would
// restart on every ~30m requeue forever. The secret DATA is hashed
// instead: stable across stamp/annotation writes, still moves when
// the generated config actually changes.
func pipelineDrift(sec *corev1.Secret) (hash, rolled string) {
	hash = sec.Annotations[kube.AnnoFluentConfigHash]
	if hash == "" {
		hash = secretDataHash(sec)
	}
	return hash, sec.Annotations[kube.AnnoRolledConfigHash]
}

// secretDataHash is the drift signal for secrets whose operator never
// stamps fluent.io/config-hash: a sha256 over the sorted data entries
// (16 hex chars — drift detection needs collision resistance against
// config churn, not cryptographic strength). Unlike resourceVersion it
// ignores our own rolled-config-hash stamp and unrelated metadata
// writes, yet still changes on any real config regeneration.
func secretDataHash(sec *corev1.Secret) string {
	keys := make([]string, 0, len(sec.Data))
	for k := range sec.Data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		// NUL separators keep "ab"+"c" distinct from "a"+"bc".
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(sec.Data[k])
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
