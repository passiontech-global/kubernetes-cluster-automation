// flux_suspend_watchdog.go — P05 forgotten GitOps spec.suspend: true watchdog
// and explicit-TTL auto-resume for Flux (Kustomization, HelmRelease,
// GitRepository, OCIRepository, HelmRepository) and ArgoCD (Application).
//
// Default-ON observe:
//   - Suspends >=2h emit warn gauge + FAIL check result.
//   - Suspends >=24h emit critical gauge + FAIL check result + heal.Escalate.
//   - Bounded opt-out via passiontech.dev/suspend-exempt-until=<RFC3339>;
//     invalid or expired opt-out annotations are ignored.
//   - Objects suspended by gitops-mass-prune-guard or
//     apiserver-write-storm-breaker are skipped so circuit breakers are not
//     flagged as forgotten suspends.
//
// Explicit-TTL auto-resume:
//   - ONLY when passiontech.dev/auto-resume-at=<RFC3339> is explicitly stamped
//     and now >= resumeAt, and heal.Gate / PartitionGuard / maintenance mutex
//     allow, merge-patch spec.suspend=false + clear the annotation via
//     heal.PatchObject (enforcing dry-run and passiontech.dev/self-heal).
package gitops

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameFluxSuspendWatchdog is the check's kuberhealthy_check label.
	CheckNameFluxSuspendWatchdog = "flux-suspend-watchdog"

	fluxSuspendWarnAge        = 2 * time.Hour
	fluxSuspendCritAge        = 24 * time.Hour
	fluxSuspendResumeCooldown = 15 * time.Minute
)

var (
	fluxSuspendWatchdogGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_flux_suspend_watchdog",
		Help: "1 while a Flux/ArgoCD GitOps resource has spec.suspend=true past the warn (>=2h) or critical (>=24h) age threshold — flux-suspend-watchdog.",
	}, []string{"kind", "namespace", "name", "severity"})

	fluxSuspendAutoResumesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_flux_suspend_auto_resumes_total",
		Help: "Total GitOps resources auto-resumed after passiontech.dev/auto-resume-at expired — flux-suspend-watchdog.",
	}, []string{"kind", "namespace"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		fluxSuspendWatchdogGauge,
		fluxSuspendAutoResumesTotal,
	)
}

type gitopsSuspendTarget struct {
	kind string
	gvrs []schema.GroupVersionResource
}

var gitopsSuspendTargets = []gitopsSuspendTarget{
	{kind: "Kustomization", gvrs: []schema.GroupVersionResource{k8smeta.GVRFluxKustomization}},
	{kind: "HelmRelease", gvrs: k8smeta.HelmReleaseGVRs},
	{kind: "GitRepository", gvrs: []schema.GroupVersionResource{k8smeta.GVRFluxGitRepository}},
	{kind: "OCIRepository", gvrs: []schema.GroupVersionResource{k8smeta.GVRFluxOCIRepository}},
	{kind: "HelmRepository", gvrs: []schema.GroupVersionResource{k8smeta.GVRFluxHelmRepository}},
}

type fluxSuspendWatchdogCheck struct {
	firstSeen state.FirstSeenLedger
}

// NewFluxSuspendWatchdog builds the flux-suspend-watchdog check backed by
// probefw.NewManagedCheck.
func NewFluxSuspendWatchdog(d *probefw.Deps) probefw.Check {
	c := &fluxSuspendWatchdogCheck{}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameFluxSuspendWatchdog,
		Gauge:     fluxSuspendWatchdogGauge,
		WhyPrefix: "forgotten suspended GitOps resources: ",
		JoinSep:   ", ",
		Run:       c.run,
	})
}

func (c *fluxSuspendWatchdogCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if r := sc.Deps.RequireDyn("flux suspend watchdog"); r != nil {
		return *r
	}
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, sc.Check.SpecName())
	liveFirstSeen := map[string]bool{}
	failedKinds := map[string]bool{}

	for _, target := range gitopsSuspendTargets {
		items, gvr, err := sc.Deps.AllUnstructuredFirst(ctx, target.gvrs)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			failedKinds[target.kind] = true
			if apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("WARN: list GitOps resource forbidden (403)",
					"kind", target.kind, "error", err)
				sc.Report.CarryLedgerWhere(sc.Check.Emitted(), target.kind+" list forbidden (403)",
					suspendKindPred(target.kind))
				continue
			}
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), target.kind+" list error",
				suspendKindPred(target.kind))
			sc.Report.InfraErr(fmt.Errorf("list %s: %w", target.kind, err))
			continue
		}

		for i := range items {
			u := &items[i]
			if u.GetDeletionTimestamp() != nil {
				continue
			}
			suspended, _ := k8smeta.NestedBool(u.Object, "spec", "suspend")
			if !suspended {
				continue
			}
			if isGuardedByOwnCircuitBreaker(ctx, u) {
				continue
			}

			ns := cmp.Or(u.GetNamespace(), "default")
			name := u.GetName()

			if tryAutoResumeGitOps(ctx, sc, target.kind, gvr, u, ns, name, now) {
				continue
			}

			if isSuspendExempt(ctx, u, now) {
				continue
			}

			key := target.kind + "/" + ns + "/" + name
			age, _ := c.suspendAge(key, u, now, liveFirstSeen)

			switch {
			case age >= fluxSuspendCritAge:
				emitSuspendedFinding(sc, target.kind, ns, name, "critical", age)
				escalateForgottenSuspend(ctx, sc, target.kind, ns, name, age)
			case age >= fluxSuspendWarnAge:
				emitSuspendedFinding(sc, target.kind, ns, name, "warn", age)
			}
		}
	}

	c.auditArgoCDSuspend(ctx, sc, now, liveFirstSeen, failedKinds)

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		kind, _, _ := strings.Cut(k, "/")
		return failedKinds[kind]
	})

	return sc.Finish()
}

// auditArgoCDSuspend observes ArgoCD Applications whose spec.syncPolicy.automated
// is nil/disabled. ArgoCD Applications have no spec.suspend field, so this path
// is strictly observe-only and never patches spec.suspend.
func (c *fluxSuspendWatchdogCheck) auditArgoCDSuspend(
	ctx context.Context,
	sc *probefw.SweepContext,
	now time.Time,
	liveFirstSeen, failedKinds map[string]bool,
) {
	items, _, err := sc.Deps.AllUnstructuredFirst(ctx, []schema.GroupVersionResource{k8smeta.GVRArgoCDApplication})
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return
		}
		failedKinds["Application"] = true
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("WARN: list GitOps resource forbidden (403)",
				"kind", "Application", "error", err)
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "Application list forbidden (403)",
				suspendKindPred("Application"))
			return
		}
		sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "Application list error",
			suspendKindPred("Application"))
		sc.Report.InfraErr(fmt.Errorf("list Application: %w", err))
		return
	}

	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		automated, hasAuto, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", "syncPolicy", "automated")
		if hasAuto && automated != nil {
			continue
		}
		if isGuardedByOwnCircuitBreaker(ctx, u) || isSuspendExempt(ctx, u, now) {
			continue
		}
		ns := cmp.Or(u.GetNamespace(), "default")
		name := u.GetName()
		key := "Application/" + ns + "/" + name
		age, _ := c.suspendAge(key, u, now, liveFirstSeen)
		switch {
		case age >= fluxSuspendCritAge:
			emitSuspendedFinding(sc, "Application", ns, name, "critical", age)
			escalateForgottenSuspend(ctx, sc, "Application", ns, name, age)
		case age >= fluxSuspendWarnAge:
			emitSuspendedFinding(sc, "Application", ns, name, "warn", age)
		}
	}
}

func suspendKindPred(kind string) func(key string, lv []string) bool {
	return func(_ string, lv []string) bool {
		return len(lv) > 0 && lv[0] == kind
	}
}

func isGuardedByOwnCircuitBreaker(ctx context.Context, u *unstructured.Unstructured) bool {
	return kube.EffectiveAnno(ctx, u, kube.AnnoMassPruneSuspendedBy) != "" ||
		kube.EffectiveAnno(ctx, u, kube.AnnoWriteStormSuspendedBy) != "" ||
		kube.EffectiveAnno(ctx, u, crossplaneCRDBudgetPauseAnno) != ""
}

func isSuspendExempt(ctx context.Context, u *unstructured.Unstructured, now time.Time) bool {
	raw := strings.TrimSpace(kube.EffectiveAnno(ctx, u, kube.AnnoFluxSuspendExemptUntil))
	if raw == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return now.Before(until)
}

func tryAutoResumeGitOps(
	ctx context.Context,
	sc *probefw.SweepContext,
	kind string,
	gvr schema.GroupVersionResource,
	u *unstructured.Unstructured,
	ns, name string,
	now time.Time,
) bool {
	raw := strings.TrimSpace(kube.EffectiveAnno(ctx, u, kube.AnnoFluxAutoResumeAt))
	if raw == "" {
		return false
	}
	resumeAt, err := time.Parse(time.RFC3339, raw)
	if err != nil || now.Before(resumeAt) {
		return false
	}

	healKey := probefw.SelfHealKey(sc.Check.SpecName(), "auto-resume/"+kind+"/"+ns+"/"+name)
	proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Scope:    heal.ScopeClusterWideOnly,
		Heals:    &sc.Deps.Heals,
		Key:      healKey,
		Cooldown: fluxSuspendResumeCooldown,
		Now:      now,
	})
	if unverifiable {
		sc.Deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	patchBytes, err := kube.MergePatchAnnosWithFields(
		map[string]any{kube.AnnoFluxAutoResumeAt: nil},
		map[string]any{"spec": map[string]any{"suspend": false}},
	)
	if err != nil {
		sc.Deps.RefundGrant(ctx, now)
		sc.Deps.IncError(ctx)
		return false
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            sc.Deps.CS,
		Obj:           u,
		Action:        "auto-resume-gitops-suspend",
		Now:           now,
		BudgetGranted: true,
		Policy:        sc.Deps.Policy,
	}, func(pctx context.Context) error {
		_, err := sc.Deps.Dyn.Resource(gvr).Namespace(ns).Patch(
			pctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) {
			sc.Deps.IncError(ctx)
			sc.Log.Error(perr, "auto-resume suspended GitOps resource failed",
				"kind", kind, "object", ns+"/"+name)
		} else {
			sc.Log.V(1).Info("WARN: auto-resume suspended GitOps resource skipped",
				"kind", kind, "object", ns+"/"+name, "error", perr)
		}
		return false
	}
	if !executed {
		return false
	}

	sc.Deps.Heals.Stamp(healKey, now)
	kube.RecordAnnoPatch(ctx, u, patchBytes)
	sc.Deps.InvalidateUnstructuredGVR(ctx, gvr)
	fluxSuspendAutoResumesTotal.WithLabelValues(kind, ns).Inc()
	sc.Log.Info("ACTION: auto-resumed suspended GitOps resource via TTL annotation",
		"kind", kind, "object", ns+"/"+name, "resumeAt", resumeAt.UTC().Format(time.RFC3339))
	return true
}

func (c *fluxSuspendWatchdogCheck) suspendAge(key string, u *unstructured.Unstructured, now time.Time, liveFirstSeen map[string]bool) (time.Duration, bool) {
	if ts, ok := suspendTimestampFromObject(u); ok && !ts.After(now) {
		return now.Sub(ts), false
	}
	liveFirstSeen[key] = true
	firstSeen, _ := c.firstSeen.Observe(key, now)
	if firstSeen.IsZero() || firstSeen.After(now) {
		return 0, true
	}
	return now.Sub(firstSeen), true
}

func suspendTimestampFromObject(u *unstructured.Unstructured) (time.Time, bool) {
	// 1. Check status.conditions for an explicit Suspended transition timestamp.
	var bestCond time.Time
	k8smeta.ForEachCondition(u.Object, func(cond k8smeta.Condition) bool {
		if cond.LastTransitionTime.IsZero() {
			return true
		}
		if strings.EqualFold(cond.Reason, "Suspended") ||
			(strings.EqualFold(cond.Type, "Suspended") && cond.Status == "True") {
			if bestCond.IsZero() || cond.LastTransitionTime.After(bestCond) {
				bestCond = cond.LastTransitionTime
			}
		}
		return true
	}, "status", "conditions")
	if !bestCond.IsZero() {
		return bestCond, true
	}

	// 2. Fall back to metadata.managedFields entry touching spec.suspend.
	var bestMF time.Time
	for _, mf := range u.GetManagedFields() {
		if mf.Time == nil || mf.Time.IsZero() || mf.FieldsV1 == nil {
			continue
		}
		raw := mf.FieldsV1.GetRawBytes()
		if len(raw) == 0 || !fieldsV1TouchesSpecSuspend(raw) {
			continue
		}
		if bestMF.IsZero() || mf.Time.Time.After(bestMF) {
			bestMF = mf.Time.Time
		}
	}
	if !bestMF.IsZero() {
		return bestMF, true
	}
	return time.Time{}, false
}

func fieldsV1TouchesSpecSuspend(raw []byte) bool {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return false
	}
	specAny, ok := root["f:spec"]
	if !ok {
		return false
	}
	specMap, ok := specAny.(map[string]any)
	if !ok {
		return false
	}
	_, hasSuspend := specMap["f:suspend"]
	return hasSuspend
}

func emitSuspendedFinding(sc *probefw.SweepContext, kind, ns, name, severity string, age time.Duration) {
	key := kind + "/" + ns + "/" + name + "/" + severity
	detail := fmt.Sprintf("%s/%s/%s(suspended,%s,%s)", kind, ns, name, severity, age.Round(time.Minute))
	sc.Emit(key, []string{kind, ns, name, severity}, detail)
}

func escalateForgottenSuspend(ctx context.Context, sc *probefw.SweepContext, kind, ns, name string, age time.Duration) {
	reason := "spec.suspend=true"
	if kind == "Application" {
		reason = "spec.syncPolicy.automated disabled"
	}
	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      sc.Check.SpecName(),
		Severity:          "critical",
		GuardrailReason:   "gitops_suspend_forgotten",
		TargetKind:        kind,
		TargetNamespace:   ns,
		TargetName:        name,
		EvidenceSummary:   fmt.Sprintf("%s %s/%s has remained %s for %s (>= %s)", kind, ns, name, reason, age.Round(time.Minute), fluxSuspendCritAge),
		ManualRunbookHint: fmt.Sprintf("Verify whether %s %s/%s should stay suspended; resume it or annotate %s / %s", kind, ns, name, kube.AnnoFluxAutoResumeAt, kube.AnnoFluxSuspendExemptUntil),
	})
}
