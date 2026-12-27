// flux_operator_guard.go — W20-7 observe-only guards for:
//   - Flux Operator (fluxcd.controlplane.io/v1) FluxInstance, ResourceSet,
//     and ResourceSetInputProvider readiness (Ready=False sustained >=15m,
//     skipping spec.suspend=true, presence-gated & 403-graceful).
//   - PA3+ Impersonation RBAC-403 guard on Flux Kustomization & HelmRelease:
//     detects Ready=False messages matching `is forbidden: User
//     "system:serviceaccount:..."`, exports
//     node_automation_flux_impersonation_rbac_denied{kind,namespace,name,sa},
//     emits Warning Event + heal.Escalate, and suppresses futile
//     reconcile.fluxcd.io/requestedAt nudges while RBAC-403 persists.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	fluxOperatorStuckMinAge   = 15 * time.Minute
	fluxEventCooldown         = 30 * time.Minute
	fluxMaxEventsPerSweep     = 20
	fluxOperatorReconcileAnno = "fluxcd.controlplane.io/reconcile"
)

var (
	fluxImpersonationRBACRE = regexp.MustCompile(`is forbidden:\s*User\s+"(system:serviceaccount:[^"]+)"`)

	fluxOperatorTargets = []struct {
		kind string
		gvr  schema.GroupVersionResource
	}{
		{kind: "FluxInstance", gvr: k8smeta.GVRFluxInstance},
		{kind: "ResourceSet", gvr: k8smeta.GVRFluxResourceSet},
		{kind: "ResourceSetInputProvider", gvr: k8smeta.GVRFluxResourceSetInputProvider},
	}
)

// extractFluxImpersonatedSA extracts the Kubernetes impersonated
// ServiceAccount identity from a Flux Ready=False RBAC 403 condition message.
func extractFluxImpersonatedSA(msg string) (string, bool) {
	m := fluxImpersonationRBACRE.FindStringSubmatch(msg)
	if len(m) < 2 {
		return "", false
	}
	sa := strings.TrimSpace(m[1])
	if sa == "" {
		return "", false
	}
	return sa, true
}

// fluxObjectRBACImpersonationDenied reports whether obj carries a Ready=False
// condition caused by Kubernetes RBAC 403 against an impersonated
// ServiceAccount.
func fluxObjectRBACImpersonationDenied(obj *unstructured.Unstructured) (string, bool) {
	if obj == nil {
		return "", false
	}
	cond, ok := k8smeta.ConditionOf(obj.Object, "Ready")
	if !ok || cond.Status != "False" {
		return "", false
	}
	return extractFluxImpersonatedSA(cond.Message)
}

// recordFluxImpersonationRBACDenied flags the impersonation RBAC-403 gauge,
// emits a Warning Event, and submits a non-blocking escalation alert.
func recordFluxImpersonationRBACDenied(
	ctx context.Context,
	sc *probefw.SweepContext,
	rbacRep *probefw.SweepReport,
	checkName, kind, apiVersion string,
	obj *unstructured.Unstructured,
	sa, condMsg string,
) string {
	ns, name := obj.GetNamespace(), obj.GetName()
	if ns == "" {
		ns = "-"
	}
	key := kind + "/" + ns + "/" + name + "/" + sa
	rbacRep.Flag(metrics.FluxImpersonationRBACDenied, key, []string{kind, ns, name, sa})

	detail := fmt.Sprintf("%s %s/%s RBAC 403 denied for impersonated SA %q (%s); reconcile nudges suppressed",
		kind, ns, name, sa, kroTruncate(condMsg, 160))
	if sc.Events != nil && !sc.Events.Capped() && obj.GetNamespace() != "" {
		sc.Events.Emit(ctx,
			probefw.SelfHealKey(checkName, "rbac403/"+key),
			k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("flux-rbac403-"+name, key, sc.Now),
				Namespace: obj.GetNamespace(),
				Reason:    "FluxImpersonationRBACDenied",
				Note:      detail,
				Regarding: corev1.ObjectReference{
					APIVersion: apiVersion,
					Kind:       kind,
					Namespace:  obj.GetNamespace(),
					Name:       name,
					UID:        obj.GetUID(),
				},
			})
	}
	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      checkName,
		Severity:          "warning",
		GuardrailReason:   "flux_impersonation_rbac_denied",
		TargetKind:        kind,
		TargetNamespace:   obj.GetNamespace(),
		TargetName:        name,
		EvidenceSummary:   detail,
		ManualRunbookHint: "Grant the missing RBAC verb/resource to the impersonated ServiceAccount in GitOps RBAC manifests rather than re-reconciling.",
	})
	return fmt.Sprintf("%s/%s(%s)", ns, name, sa)
}

// auditFluxOperatorResources scans Flux Operator FluxInstance, ResourceSet,
// and ResourceSetInputProvider objects for Ready=False sustained >=15m
// (skipping spec.suspend=true, presence-gated and 403-graceful).
func (p *fluxKustomizationHealthCheck) auditFluxOperatorResources(
	ctx context.Context,
	sc *probefw.SweepContext,
) string {
	var opRep probefw.SweepReport
	defer opRep.Close(&p.fluxOpEmitted, metrics.FluxOperatorResourceUnhealthy.DeleteLabelValues)

	log, now := sc.Log, sc.Now
	liveFirstSeen := map[string]bool{}
	failedKinds := map[string]bool{}
	var findings []string

	for _, target := range fluxOperatorTargets {
		items, err := p.SafeAllUnstructured(ctx, target.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue
		case apierrors.IsForbidden(err):
			failedKinds[target.kind] = true
			log.V(1).Info("flux operator resource list skipped (403)", "kind", target.kind, "error", err)
			opRep.CarryLedgerWhere(&p.fluxOpEmitted, target.kind+" list forbidden (403)",
				func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == target.kind })
			continue
		case err != nil:
			failedKinds[target.kind] = true
			log.V(1).Info("flux operator resource list failed — carrying prior series", "kind", target.kind, "error", err)
			opRep.CarryLedgerWhere(&p.fluxOpEmitted, target.kind+" list error",
				func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == target.kind })
			continue
		}

		sorted := make([]*unstructured.Unstructured, 0, len(items))
		for i := range items {
			sorted = append(sorted, &items[i])
		}
		slices.SortFunc(sorted, func(a, b *unstructured.Unstructured) int {
			if a.GetNamespace() != b.GetNamespace() {
				return cmp.Compare(a.GetNamespace(), b.GetNamespace())
			}
			return cmp.Compare(a.GetName(), b.GetName())
		})

		for _, obj := range sorted {
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			if isFluxOperatorSuspended(obj) {
				continue
			}
			cond, ok := k8smeta.ConditionOf(obj.Object, "Ready")
			if !ok || cond.Status != "False" {
				continue
			}
			reason := strings.TrimSpace(cond.Reason)
			if reason == "" {
				reason = "NotReady"
			}
			ns, name := obj.GetNamespace(), obj.GetName()
			nsLabel := ns
			if nsLabel == "" {
				nsLabel = "-"
			}
			fsKey := target.kind + "/" + nsLabel + "/" + name + "/" + reason
			if !probefw.ConditionAgeOrPersisted(&p.fluxOpFirstSeen, fsKey, cond.LastTransitionTime, now, fluxOperatorStuckMinAge, liveFirstSeen, log) {
				continue
			}
			opRep.Flag(metrics.FluxOperatorResourceUnhealthy, fsKey, []string{target.kind, nsLabel, name, reason})
			detail := fmt.Sprintf("%s %s/%s Ready=False (%s: %s) held >=%s",
				target.kind, nsLabel, name, reason, kroTruncate(cond.Message, 140), fluxOperatorStuckMinAge)
			findings = append(findings, fmt.Sprintf("%s/%s/%s(%s)", target.kind, nsLabel, name, reason))

			if sc.Events != nil && !sc.Events.Capped() && ns != "" {
				sc.Events.Emit(ctx,
					probefw.SelfHealKey(CheckNameFluxKustomizationHealth, "fluxop/"+fsKey),
					k8sevents.WarningEvent{
						Name:      k8sevents.TruncatedEventName("flux-op-"+name, fsKey, now),
						Namespace: ns,
						Reason:    "FluxOperatorResourceUnhealthy",
						Note:      detail,
						Regarding: corev1.ObjectReference{
							APIVersion: target.gvr.GroupVersion().String(),
							Kind:       target.kind,
							Namespace:  ns,
							Name:       name,
							UID:        obj.GetUID(),
						},
					})
			}
			heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameFluxKustomizationHealth,
				Severity:          "warning",
				GuardrailReason:   "flux_operator_resource_unhealthy",
				TargetKind:        target.kind,
				TargetNamespace:   ns,
				TargetName:        name,
				EvidenceSummary:   detail,
				ManualRunbookHint: "Inspect Flux Operator controller logs and the resource status conditions for reconciliation, input provider, or RBAC errors.",
			})
		}
	}

	p.fluxOpFirstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		kind, _, _ := strings.Cut(k, "/")
		return failedKinds[kind]
	})
	findings = append(findings, opRep.Findings()...)
	if len(findings) == 0 {
		return ""
	}
	return "flux operator resources unhealthy >=15m: " + strings.Join(findings, ", ")
}

func isFluxOperatorSuspended(obj *unstructured.Unstructured) bool {
	if suspended, _ := k8smeta.NestedBool(obj.Object, "spec", "suspend"); suspended {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(obj.GetAnnotations()[fluxOperatorReconcileAnno]), "disabled")
}
