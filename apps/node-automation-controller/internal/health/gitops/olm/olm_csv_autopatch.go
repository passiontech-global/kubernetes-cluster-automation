// olm_csv_autopatch.go — the olm-csv-autopatch durable-patch duties of the
// olm-subscription-health check: two CSV spec mutations that used to
// live only as manual in-cluster `kubectl patch csv` notes in
// infrastructure/base/operators/*.yaml, plus the everest
// InstallPlan auto-approver.
//
//   - argocd-operator.* CSVs: the upstream bundle's probes kill the
//     manager before it finishes cache sync when the apiserver is
//     slow (incident documented in argocd-operator.yaml — the manual
//     patch added a ~30m startupProbe and initialDelaySeconds>=60).
//     OLM re-asserts the bundle spec on every CSV upgrade, so the
//     patch must be re-applied each sweep — same re-heal posture as
//     the medik8s boot fail-open sweep.
//   - node-maintenance-operator.* CSVs: the bundle passes
//     --leader-elect to a manager that exits silently on lease loss
//     (no os.Exit(1) path) — the flag is stripped from args.
//   - InstallPlans in the everest namespace: OpenEverest creates its
//     DB-operator Subscriptions with installPlanApproval: Manual and
//     nobody reviews them, so plans sit RequiresApproval forever.
//     Past the threshold the check approves them. The medik8s
//     subscriptions' Manual approval on production is an intentional
//     human gate — it is deliberately NOT in scope.
package olm

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"strings"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// olmInstallPlanApproveMinAge is how long an everest InstallPlan
	// may sit unapproved before the check approves it — long enough
	// that a plan mid-resolution is never touched.
	olmInstallPlanApproveMinAge = 15 * time.Minute

	// olmInstallPlanApproveCooldown / olmCSVPatchCooldown bound the
	// two write-heals below to one write per object per 30m — both
	// run through the maintenance mutex + heal budget like every
	// other write-heal, and the cooldown keeps an OLM flip-flop from
	// spending a budget grant per sweep. 30m matches the flux/
	// argocd annotation-nudge cooldowns.
	olmInstallPlanApproveCooldown = 30 * time.Minute
	olmCSVPatchCooldown           = 30 * time.Minute

	// olmInstallPlanApproveAnno / olmCSVPatchHealAnno persist the
	// last approve / durable-spec patch moment on the InstallPlan /
	// CSV the heal acted on — the restart-proof half of the 30m
	// cooldowns (HealAllowedPersisted reads them via kube.AnnoTime).
	// Kept local like olmInstallPlanGVR: single-writer stamps, and
	// the shared passiontech.dev/last-* home (kube/annos.go) is
	// outside this check's ownership.
	olmInstallPlanApproveAnno = "passiontech.dev/last-installplan-approve"
	olmCSVPatchHealAnno       = "passiontech.dev/last-olm-csv-spec-patch"

	// olmArgocdStartupFailureThreshold/Period reproduce the manual
	// patch's startupProbe shape: 10s period x 180 failures ~ 30m of
	// startup runway for the slow-cache-sync manager.
	olmArgocdStartupPeriodSeconds    = int64(10)
	olmArgocdStartupFailureThreshold = int64(180)

	// olmLivenessMinInitialDelay is the floor the plan puts on
	// livenessProbe.initialDelaySeconds once a startupProbe exists.
	olmLivenessMinInitialDelay = int64(60)

	// olmMaxCSVPatchesPerSweep bounds CSV autopatch fan-out per sweep.
	olmMaxCSVPatchesPerSweep = 10
	// olmMaxInstallPlanApprovesPerSweep bounds everest InstallPlan approvals per sweep.
	olmMaxInstallPlanApprovesPerSweep = 10
)

// olmInstallPlanGVR is the operators.coreos.com/v1alpha1 InstallPlan
// the everest auto-approver patches. Defined beside the CSV/Subscription
// GVRs in olm_subscription_health.go's neighborhood — kept local like
// them (the check is the only consumer).
var olmInstallPlanGVR = schema.GroupVersionResource{
	Group: "operators.coreos.com", Version: "v1alpha1", Resource: "installplans"}

// autoPatchOperatorCSVs re-applies the durable CSV spec patches the
// operators/*.yaml manifests document as manual in-cluster edits.
// Each mutation is idempotent — a CSV already carrying the patch is
// left untouched, so the sweep only writes on real drift (OLM CSV
// upgrade re-asserting the upstream bundle). The write is gated like
// every other write-heal (Deps.HealAllowedPersisted →
// heal.AllowedVPersisted): the cooldown is the wider of the in-RAM
// ledger and the passiontech.dev/last-olm-csv-spec-patch stamp the
// patch itself leaves on the CSV, and only after it clears do the
// maintenance mutex + global heal budget evaluate (fail closed).
func (p *olmHealthCheck) autoPatchOperatorCSVs(ctx context.Context,
	log logr.Logger, now time.Time) {

	csvs, err := p.AllUnstructured(ctx, olmCSVGVR)
	switch {
	case kube.IsCRDAbsent(err):
		return // OLM not installed (or its CRDs absent — same quiet skip)
	case apierrors.IsForbidden(err):
		log.V(1).Info("olm csv auto-patch — list skipped (403)", "error", err)
		return
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		return
	case err != nil:
		p.IncError(ctx)
		log.Info("WARN: olm csv auto-patch — list failed", "error", err)
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameOLMHealth)
	patchedCount := 0
	for i := range csvs {
		if patchedCount >= olmMaxCSVPatchesPerSweep {
			log.Info("olm csv auto-patch capped for this sweep", "cap", olmMaxCSVPatchesPerSweep)
			break
		}
		csv := &csvs[i]
		// The ensure/strip mutators write through unstructured
		// SetNested* — run them on a CLONE: csvs is the sweep's
		// memoized census, and mutating csv.Object in place would
		// corrupt every sibling reader (and leave phantom spec
		// behind when the heal gate below refuses the patch).
		work := csv.DeepCopy()
		var changed bool
		switch {
		case strings.HasPrefix(csv.GetName(), "argocd-operator."):
			changed = ensureArgocdOperatorProbes(work.Object)
		case strings.HasPrefix(csv.GetName(), "node-maintenance-operator."):
			changed = stripManagerLeaderElect(work.Object)
		}
		if !changed {
			continue
		}
		// Gate: per-CSV cooldown + persisted CSV stamp + maintenance
		// mutex (memoized on the Deps-wide verdict), fail closed on
		// unverifiable. Drift that re-appears mid-cooldown (OLM
		// re-asserting the bundle) waits out the window — an OLM
		// upgrade is exactly when the mutex/budget protection is for.
		// SSA ping-pong defense: a Git-applied CSV (a kustomize-
		// controller manager on the object) re-asserts the Git spec
		// every reconcile — the deployments restore past the loop
		// threshold is the Heal-Revert Loop. Routed through MutationOpts.FluxKind
		// so dry-run/self-heal suppression runs before FluxPatchGate.
		key := csv.GetNamespace() + "/" + csv.GetName()
		proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Obj: csv, AnnoKey: olmCSVPatchHealAnno, Heals: &p.csvPatched, Key: key, Cooldown: olmCSVPatchCooldown, Now: now})
		if unverifiable {
			p.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}
		// Patch (not Update): the controller's RBAC on
		// clusterserviceversions is get/list/patch — an Update call
		// would 403 every sweep. The merge patch carries ONLY the
		// subtree the autopatch mutates (spec.install.spec.deployments
		// — the array every mutator above writes back): shipping the
		// whole listed spec would fold every stale-snapshot key
		// (scalars, other arrays) back over the live object,
		// reverting OLM writes that landed in the List→Patch window.
		// RFC 7386 merges maps recursively and replaces arrays
		// wholesale, so sibling spec keys survive untouched and the
		// mutated deployments array lands in full. The cooldown stamp
		// rides the SAME merge patch (metadata.annotations folds into
		// the existing map) so one write lands the heal and its
		// persisted cooldown together.
		deployments, _ := k8smeta.NestedSlice(
			work.Object, "spec", "install", "spec", "deployments")
		// metadata.resourceVersion pins the write — the listed
		// snapshot's deployments array goes back wholesale, so an
		// OLM write landing in the List→Patch window (mid-upgrade
		// bundle re-assertion) becomes a 409 conflict, retried
		// next sweep against a fresh read, instead of a silent
		// revert of the newer spec.
		patch, err := json.Marshal(map[string]any{
			"spec": map[string]any{
				"install": map[string]any{
					"spec": map[string]any{
						"deployments": deployments,
					},
				},
			},
			"metadata": map[string]any{
				"resourceVersion": csv.GetResourceVersion(),
				"annotations": map[string]any{
					olmCSVPatchHealAnno: now.UTC().Format(time.RFC3339)}},
		})
		if err != nil {
			p.IncError(ctx)
			// Marshal failed BEFORE the patch was attempted — no
			// mutation executed, hand the grant back.
			p.RefundGrant(ctx, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            p.CS,
			Obj:           csv,
			Action:        "autopatch-olm-csv",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "csv",
			FluxKey:       key,
			Policy:        p.Policy,
		}, func(pctx context.Context) error {
			_, err := p.Dyn.Resource(olmCSVGVR).
				Namespace(csv.GetNamespace()).Patch(pctx, csv.GetName(),
				types.MergePatchType, patch, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("olm csv auto-patch skipped (403) — stopping sweep loop",
					"csv", csv.GetNamespace()+"/"+csv.GetName(), "error", perr)
				break
			}
			if apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
				// The CSV was deleted under us or changed since the
				// snapshot — a raced outcome retries next sweep,
				// not an error (PatchObject already refunded budget).
				log.Info("SKIP: olm csv auto-patch raced — csv gone or changed",
					"csv", csv.GetNamespace()+"/"+csv.GetName(),
					"notFound", apierrors.IsNotFound(perr),
					"conflict", apierrors.IsConflict(perr))
				continue
			}
			p.IncError(ctx)
			log.Error(perr, "olm csv auto-patch failed",
				"csv", csv.GetNamespace()+"/"+csv.GetName())
			continue
		}
		if !executed {
			continue
		}
		patchedCount++
		// Record the annotation half of the delivered patch on the
		// sweep overlay — a later check reading this CSV's
		// olmCSVPatchHealAnno through EffectiveAnno/AnnoTimeCtx sees
		// the stamp this sweep instead of the pre-patch snapshot.
		kube.RecordAnnoPatch(ctx, csv, patch)
		p.csvPatched.Stamp(key, now) // delivered-only contract
		// The CSV spec changed — later checks must not evaluate the
		// pre-patch unstructured snapshot.
		p.InvalidateUnstructuredGVR(ctx, olmCSVGVR)
		log.Info("PATCH: olm csv durable spec patch re-applied",
			"csv", csv.GetNamespace()+"/"+csv.GetName())
	}
}

// ensureArgocdOperatorProbes walks spec.install.spec.deployments[].
// spec.template.spec.containers[] for the manager container and applies
// the documented patch: a startupProbe cloned from the livenessProbe
// (10s x 180 ~ 30m runway) when absent, and
// livenessProbe.initialDelaySeconds raised to >=60. Returns true when
// the object was mutated. A manager with NO livenessProbe gets no
// invented probe — there is no safe handler to clone.
func ensureArgocdOperatorProbes(obj map[string]any) bool {
	deployments, found := k8smeta.NestedSlice(
		obj, "spec", "install", "spec", "deployments")
	if !found {
		return false
	}
	changed := false
	for _, d := range deployments {
		dep, ok := d.(map[string]any)
		if !ok {
			continue
		}
		containers, found := k8smeta.NestedSlice(
			dep, "spec", "template", "spec", "containers")
		if !found {
			continue
		}
		for _, c := range containers {
			ctr, ok := c.(map[string]any)
			if !ok || ctr["name"] != "manager" {
				continue
			}
			if ensureManagerStartupProbe(ctr) {
				changed = true
			}
			if ensureLivenessInitialDelay(ctr) {
				changed = true
			}
		}
		// NestedSlice returns a DEEP COPY — mutations on dep/ctr
		// above live only inside `deployments`. Write the slice
		// back or the patch payload below ships the unmutated spec.
		_ = unstructured.SetNestedSlice(dep, containers,
			"spec", "template", "spec", "containers")
	}
	if changed {
		_ = unstructured.SetNestedSlice(obj, deployments,
			"spec", "install", "spec", "deployments")
	}
	return changed
}

// ensureManagerStartupProbe clones the container's livenessProbe into
// startupProbe (periodSeconds=10, failureThreshold=180 — the ~30m
// startup runway) when startupProbe is absent. Returns true on write.
func ensureManagerStartupProbe(ctr map[string]any) bool {
	if _, ok := ctr["startupProbe"]; ok {
		return false
	}
	lp, ok := ctr["livenessProbe"].(map[string]any)
	if !ok {
		return false // no handler to clone — never invent one
	}
	probe := make(map[string]any, len(lp)+2)
	for k, v := range lp {
		probe[k] = v
	}
	probe["periodSeconds"] = olmArgocdStartupPeriodSeconds
	probe["failureThreshold"] = olmArgocdStartupFailureThreshold
	ctr["startupProbe"] = probe
	return true
}

// ensureLivenessInitialDelay raises livenessProbe.initialDelaySeconds
// to the 60s floor when the probe exists but starts sooner. Returns
// true on write.
func ensureLivenessInitialDelay(ctr map[string]any) bool {
	lp, ok := ctr["livenessProbe"].(map[string]any)
	if !ok {
		return false
	}
	delay, ok := unstructuredNumber(lp["initialDelaySeconds"])
	if ok && delay >= float64(olmLivenessMinInitialDelay) {
		return false
	}
	lp["initialDelaySeconds"] = olmLivenessMinInitialDelay
	return true
}

// unstructuredNumber reads a JSON number out of an unstructured
// field. The dynamic client's decoder preserves integers as int64 —
// a bare .(float64) assertion silently fails on them, which made
// every already-patched CSV look unpatched and PATCH-looped the API
// server every sweep.
func unstructuredNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case int:
		return float64(n), true
	case interface{ Float64() (float64, error) }:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// stripManagerLeaderElect removes --leader-elect /
// --leader-elect=true from every deployment's manager container args —
// the node-maintenance-operator manager treats lease loss as a clean
// exit instead of crashing into re-election, so the flag must not
// survive a CSV upgrade. Returns true when args were mutated.
func stripManagerLeaderElect(obj map[string]any) bool {
	deployments, found := k8smeta.NestedSlice(
		obj, "spec", "install", "spec", "deployments")
	if !found {
		return false
	}
	changed := false
	for _, d := range deployments {
		dep, ok := d.(map[string]any)
		if !ok {
			continue
		}
		containers, found := k8smeta.NestedSlice(
			dep, "spec", "template", "spec", "containers")
		if !found {
			continue
		}
		for _, c := range containers {
			ctr, ok := c.(map[string]any)
			if !ok || ctr["name"] != "manager" {
				continue
			}
			args, ok := ctr["args"].([]any)
			if !ok {
				continue
			}
			kept := make([]any, 0, len(args))
			stripped := false
			for i := 0; i < len(args); i++ {
				s, ok := args[i].(string)
				if !ok {
					kept = append(kept, args[i])
					continue
				}
				switch {
				case s == "--leader-elect=false":
					// Explicit leader-election OFF — dropping the
					// pair would let the manager fall back to its
					// leader-elect default (usually true). Keep it.
					kept = append(kept, args[i])
				case s == "--leader-elect=true":
					stripped = true
				case s == "--leader-elect":
					// Two-arg form: a following literal bool is the
					// flag's value. "false" is an explicit disable —
					// the pair stays; only "true" (or a bare flag,
					// which cobra reads as true) strips.
					if i+1 < len(args) {
						if v, ok := args[i+1].(string); ok {
							switch v {
							case "true":
								stripped = true
								i++
								continue
							case "false":
								kept = append(kept, args[i], args[i+1])
								i++
								continue
							}
						}
					}
					stripped = true
				default:
					kept = append(kept, args[i])
				}
			}
			if stripped {
				changed = true
				ctr["args"] = kept
			}
		}
		// Same NestedSlice deep-copy contract as
		// ensureArgocdOperatorProbes — write containers back into
		// dep, then dep back into obj below.
		_ = unstructured.SetNestedSlice(dep, containers,
			"spec", "template", "spec", "containers")
	}
	if changed {
		_ = unstructured.SetNestedSlice(obj, deployments,
			"spec", "install", "spec", "deployments")
	}
	return changed
}
