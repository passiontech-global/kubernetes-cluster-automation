// flux_kustomization_health.go — the flux-kustomization-health check
// (flux-stuck): Flux Kustomizations parked Ready=False for >=15m emit
// the stuck gauge; when every spec.dependsOn is Ready=True and the
// failure is ArtifactFailed/SourceNotReady — or HealthCheckFailed
// while the applied workloads are actually Ready — the check stamps
// reconcile.fluxcd.io/requestedAt (30m cooldown, maintenance-mutex +
// heal-budget gated) so kustomize-controller retries the reconcile
// and unfreezes the dependsOn domino chain.
//
// Parity note: the HelmRelease twin of this signature is
// flux-helmrelease-retries (flux-helmrelease-retries); the domino incident this covers
// is a stuck `wait: true` Kustomization leaving every downstream
// Kustomization parked at DependencyNotReady.
//
// File layout: this file holds the module contract, the check struct
// and the Run sweep pipeline; flux_kustomization_nudge.go the
// requestedAt/source-artifact nudges and their gates,
// flux_kustomization_ready.go the inventory workload-readiness
// corroboration.
package gitops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// fluxKustomizationHealthCheck is the flux-stuck Flux Kustomization
// stuck detector + reconcile nudger.
type fluxKustomizationHealthCheck struct {
	*probefw.Deps

	// reconcileHealed is the in-RAM half of the 30m per-Kustomization
	// nudge cooldown — the durable half is the requestedAt stamp the
	// patch leaves behind (heal.PersistedCooledDown reads the wider
	// of the two, so `flux reconcile` stamps count too).
	reconcileHealed state.CooldownSet
	// sourceNudgeHealed is the same cooldown shape for the flux-source-artifact-heal
	// source-side nudge — keyed per source object, since one source
	// artifact failure fans out to every consumer Kustomization.
	sourceNudgeHealed state.CooldownSet
	// sourceLockHealEnabled gates default-ON rolling bounce of emptyDir-backed
	// Flux source-controller pods on sustained GitRepository .git/index.lock.
	sourceLockHealEnabled bool
	sourceLockFirstSeen   state.FirstSeenLedger
	sourceLockCooldown    state.CooldownSet
	sourceLockEmitted     state.GaugeLedger[string]
	sourceLockEventCool   state.CooldownSet
	// W20-7 ledgers: Flux Operator readiness (FluxInstance / ResourceSet /
	// ResourceSetInputProvider) and Kustomization impersonation RBAC-403.
	fluxOpFirstSeen state.FirstSeenLedger
	fluxOpEmitted   state.GaugeLedger[string]
	kustRBACEmitted state.GaugeLedger[string]
}

// NewFluxKustomizationHealthCheck builds the flux-stuck check — its
// state is the cooldown/gauge ledgers (zero value usable); the
// maintenance verdict rides the shared Deps memo.
func NewFluxKustomizationHealthCheck(d *probefw.Deps) probefw.Check {
	c := &fluxKustomizationHealthCheck{
		Deps:                  d,
		sourceLockHealEnabled: envx.Gate(fluxSourceLockHealEnv, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameFluxKustomizationHealth,
		Gauge:         fluxKustomizationStuckGauge,
		WhyPrefix:     "flux kustomizations stuck: ",
		EventCooldown: fluxEventCooldown,
		EventMaxSweep: fluxMaxEventsPerSweep,
		Run:           c.run,
	})
}

const (
	// CheckNameFluxKustomizationHealth is the check's
	// kuberhealthy_check label value — flux-stuck; not a ported
	// HealthCheck but reports under its own check name so the
	// generic FAIL alerting path covers it.
	CheckNameFluxKustomizationHealth = "flux-kustomization-health"
	// fluxKustStuckMinAge: a Ready=False Kustomization must hold the
	// failure this long before it counts as stuck — the
	// kustomize-controller's own retry backoff resolves transients
	// inside the window.
	fluxKustStuckMinAge = 15 * time.Minute
	// fluxKustHealCooldown bounds requestedAt patches to one per
	// Kustomization per 30m.
	fluxKustHealCooldown = 30 * time.Minute
	// sourceNudgeFreshWindow mirrors helmrelease-unlocker's per-source
	// last-source-nudge cooldown: while the stamp is younger, the
	// source-side artifact fix is in flight and the consumer-side
	// nudge defers.
	sourceNudgeFreshWindow = 30 * time.Minute
)

// fluxKustomizationGVR is the kustomize.toolkit.fluxcd.io/v1
// Kustomization CRD the check scans.
var fluxKustomizationGVR = k8smeta.GVRFluxKustomization

// fluxKustNudgeReasons are the Ready=False reasons whose usual fix is
// a fresh reconcile attempt — a stale source artifact or a source
// that recovered after the failure latched. HealthCheckFailed is NOT
// listed: it qualifies only when the applied workloads are provably
// Ready (stale status poller), verified per object.
var fluxKustNudgeReasons = map[string]bool{
	"ArtifactFailed": true,
	"SourceNotReady": true,
}

var (
	// flux-stuck — Flux Kustomization stuck.
	fluxKustomizationStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_flux_kustomization_stuck",
		Help: "1 while the Flux Kustomization reports Ready=False for >=15m — flux-stuck.",
	}, []string{"namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		fluxKustomizationStuckGauge)
}

// Run audits Flux Kustomizations for the stuck-Ready=False signature:
// Ready=False persisting >=15m (the condition's own
// lastTransitionTime is the persistence clock — suspended objects
// are skipped, an absent CRD is a clean pass on Flux-less clusters).
// Every stuck object gets the requestedAt reconcile nudge when its
// whole dependsOn chain is Ready AND the failure reads as
// nudgeable: ArtifactFailed/SourceNotReady unconditionally,
// HealthCheckFailed only when every Deployment/StatefulSet in its
// status.inventory is already Ready (a stale status write, not a
// real health failure). The check FAILs while qualifying
// Kustomizations exist — remediation is best-effort, detection is
// the contract.
func (p *fluxKustomizationHealthCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	if r := p.RequireDyn("flux kustomization check"); r != nil {
		return *r
	}
	now := sc.Now
	// reconcileHealed keys on Kustomization names that die with the
	// object — bound the map so decommissioned names' stamps cannot
	// accumulate (pruned every sweep, not only on a stuck hit).
	p.reconcileHealed.PruneExpired(now, fluxKustHealCooldown)
	// sourceNudgeHealed is the flux-source-artifact-heal ArtifactFailed source-side
	// twin — same append-only ledger, same prune cadence.
	p.sourceNudgeHealed.PruneExpired(now, fluxKustHealCooldown)
	var rbacRep probefw.SweepReport
	defer rbacRep.Close(&p.kustRBACEmitted, metrics.FluxImpersonationRBACDenied.DeleteLabelValues)

	appendWhy := func(res *probefw.Result, extra string) {
		if extra == "" {
			return
		}
		res.Pass = false
		if res.Why == "" {
			res.Why = extra
		} else {
			res.Why = res.Why + "; " + extra
		}
	}

	// The snapshot's per-GVR census memoizes the RAW error — the
	// IsNotFound/NoMatch "Flux not installed" interpretation stays
	// here.
	kusts, err := p.AllUnstructured(ctx, fluxKustomizationGVR)
	switch {
	case kube.IsCRDAbsent(err):
		// CRD absent — Flux Kustomizations not installed, though GitRepository
		// or Flux Operator CRDs might still exist independently.
		kustRes := sc.Finish()
		appendWhy(&kustRes, p.reconcileFluxGitRepoIndexLock(ctx, log, now))
		appendWhy(&kustRes, p.auditFluxOperatorResources(ctx, sc))
		return kustRes
	case apierrors.IsForbidden(err):
		log.V(1).Info("kustomization list skipped (403)", "error", err)
		rbacRep.CarryLedger(&p.kustRBACEmitted, "kustomization list forbidden (403)")
		kustRes := sc.CarryFinish("kustomization list forbidden (403)")
		if carried := rbacRep.Sorted(); len(carried) > 0 {
			appendWhy(&kustRes, "flux kustomizations impersonation rbac-403: "+strings.Join(carried, ", "))
		}
		appendWhy(&kustRes, p.reconcileFluxGitRepoIndexLock(ctx, log, now))
		appendWhy(&kustRes, p.auditFluxOperatorResources(ctx, sc))
		return kustRes
	case err != nil:
		rbacRep.CarryLedger(&p.kustRBACEmitted, "kustomization list error")
		return probefw.Result{Infra: fmt.Errorf("list kustomizations: %w", err)}
	}

	var rbacFindings []string
	for i := range kusts {
		kust := &kusts[i]
		if suspended, _ := k8smeta.NestedBool(
			kust.Object, "spec", "suspend"); suspended {
			continue
		}
		cond, ok := k8smeta.ConditionOf(kust.Object, "Ready")
		if !ok || cond.Status != "False" {
			continue
		}
		// W20-7: PA3+ impersonation RBAC-403 detection. When a Kustomization
		// fails with `is forbidden: User "system:serviceaccount:..."`, flag it
		// and suppress futile reconcile.fluxcd.io/requestedAt nudges.
		sa, rbacDenied := extractFluxImpersonatedSA(cond.Message)
		if rbacDenied {
			rbacFindings = append(rbacFindings, recordFluxImpersonationRBACDenied(
				ctx, sc, &rbacRep, CheckNameFluxKustomizationHealth,
				"Kustomization", fluxKustomizationGVR.GroupVersion().String(),
				kust, sa, cond.Message))
		}
		// The failure must persist — lastTransitionTime is the
		// condition's own clock; absent/malformed means the window
		// cannot be proven, so stay quiet rather than flag and
		// remediate blind (same posture as flux-helmrelease-retries).
		if cond.LastTransitionTime.IsZero() ||
			now.Sub(cond.LastTransitionTime) < fluxKustStuckMinAge {
			continue
		}
		ns, name, reason := kust.GetNamespace(), kust.GetName(), cond.Reason
		sc.Emit(ns+"/"+name+"/"+reason, []string{ns, name, reason},
			fmt.Sprintf("%s/%s(%s)", ns, name, reason))
		if !rbacDenied {
			p.maybeNudgeKustomization(ctx, log, kust, reason, now)
		}
	}
	res := sc.Finish()
	if len(rbacFindings) > 0 {
		appendWhy(&res, "flux kustomizations impersonation rbac-403: "+strings.Join(rbacFindings, ", "))
	}
	appendWhy(&res, p.reconcileFluxGitRepoIndexLock(ctx, log, now))
	appendWhy(&res, p.auditFluxOperatorResources(ctx, sc))
	return res
}
