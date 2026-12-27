package olm

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// autoApproveStuckInstallPlans approves everest-namespace InstallPlans
// that have sat unapproved past olmInstallPlanApproveMinAge — the
// OpenEverest DB-operator subscriptions carry
// installPlanApproval: Manual and no human reviews them, so their
// plans would otherwise wait forever. Approval is granted via
// spec.approved=true (spec.approval is the Automatic|Manual policy
// enum, not the granted state — patching it is a silent no-op), so
// an already-approved plan is skipped and the guard reads the same
// field the patch writes. A plan carrying a ResolutionFailed
// condition is left alone: approving a broken plan just moves the
// failure later. Production's intentional Manual gate on the medik8s
// subscriptions lives in the operators namespace and is out of scope
// by construction. The write is gated like every other write-heal
// (Deps.HealAllowedPersisted → heal.AllowedVPersisted): per-plan 30m
// cooldown, the wider of the in-RAM ledger and the
// passiontech.dev/last-installplan-approve stamp the patch leaves,
// then maintenance mutex + heal budget, fail closed on unverifiable.
func (p *olmHealthCheck) autoApproveStuckInstallPlans(ctx context.Context,
	log logr.Logger, now time.Time) {

	plans, err := p.AllUnstructured(ctx, olmInstallPlanGVR)
	switch {
	case kube.IsCRDAbsent(err):
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("olm installplan scan — list skipped (403)", "error", err)
		return
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		return
	case err != nil:
		p.IncError(ctx)
		log.Info("WARN: olm installplan scan — list failed", "error", err)
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameOLMHealth)
	approvedCount := 0
	for i := range plans {
		if approvedCount >= olmMaxInstallPlanApprovesPerSweep {
			log.Info("olm installplan auto-approve capped for this sweep", "cap", olmMaxInstallPlanApprovesPerSweep)
			break
		}
		plan := &plans[i]
		if plan.GetNamespace() != "everest" {
			continue
		}
		if approved, _ := k8smeta.NestedBool(
			plan.Object, "spec", "approved"); approved {
			continue // already approved — nothing to heal
		}
		if age, ok := k8sevents.AgeSince(plan.GetCreationTimestamp().Time, now); !ok ||
			age < olmInstallPlanApproveMinAge {
			continue
		}
		if resolutionFailed(plan.Object) {
			continue
		}
		// A Failed phase is terminal for this plan revision —
		// approving it again just re-asserts spec.approved every
		// sweep while the operator waits for a human (or a new
		// Subscription revision) to resolve the failure.
		if phase, _ := k8smeta.NestedString(
			plan.Object, "status", "phase"); phase == "Failed" {
			continue
		}
		key := plan.GetNamespace() + "/" + plan.GetName()
		proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Obj: plan, AnnoKey: olmInstallPlanApproveAnno, Heals: &p.plansApproved, Key: key, Cooldown: olmInstallPlanApproveCooldown, Now: now})
		if unverifiable {
			p.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}
		patch, err := json.Marshal(map[string]any{
			"spec": map[string]any{"approved": true},
			"metadata": map[string]any{"annotations": map[string]any{
				olmInstallPlanApproveAnno: now.UTC().Format(time.RFC3339)}},
		})
		if err != nil {
			p.IncError(ctx)
			p.RefundGrant(ctx, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            p.CS,
			Obj:           plan,
			Action:        "approve-olm-installplan",
			Now:           now,
			BudgetGranted: true,
			Policy:        p.Policy,
		}, func(pctx context.Context) error {
			_, err := p.Dyn.Resource(olmInstallPlanGVR).
				Namespace(plan.GetNamespace()).Patch(pctx, plan.GetName(),
				types.MergePatchType, patch, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("olm installplan auto-approve skipped (403) — stopping sweep loop",
					"installplan", plan.GetNamespace()+"/"+plan.GetName(), "error", perr)
				break
			}
			p.IncError(ctx)
			log.Error(perr, "olm installplan auto-approve failed",
				"installplan", plan.GetNamespace()+"/"+plan.GetName())
			continue
		}
		if !executed {
			continue
		}
		approvedCount++
		kube.RecordAnnoPatch(ctx, plan, patch)
		p.plansApproved.Stamp(key, now) // delivered-only contract
		// spec.approved flipped — later checks must not evaluate
		// the pre-patch InstallPlan snapshot.
		p.InvalidateUnstructuredGVR(ctx, olmInstallPlanGVR)
		log.Info("PATCH: everest installplan auto-approved",
			"installplan", plan.GetNamespace()+"/"+plan.GetName())
	}
}

// resolutionFailed reports whether the InstallPlan's status
// conditions carry ResolutionFailed=True — approving a plan whose
// resolution already failed changes nothing but the label.
func resolutionFailed(obj map[string]any) bool {
	conds, found := k8smeta.NestedSlice(obj,
		"status", "conditions")
	if !found {
		return false
	}
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := k8smeta.NestedString(m, "type")
		status, _ := k8smeta.NestedString(m, "status")
		if typ == "ResolutionFailed" && status == "True" {
			return true
		}
	}
	return false
}
