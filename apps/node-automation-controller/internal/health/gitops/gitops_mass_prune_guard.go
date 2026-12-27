// gitops_mass_prune_guard.go — Wave 4C #13 GitOps mass-prune safety guard
// (gitops-mass-prune-guard): tracks per-object inventory counts across sweeps
// for prune-enabled Flux Kustomizations and ArgoCD Applications (skipping
// initial warm-up and newly observed objects). Flags mass_prune_anomaly when
// prev >= 10 and inventory drops strictly > 40% without
// passiontech.dev/mass-prune-expected=true (or with an active
// ArtifactFailed/ComparisonError/SourceError condition).
//
// Default posture is detect-only (node_automation_gitops_mass_prune_alert +
// Warning Event GitOpsMassPruneDetected). Opt-in circuit breaker ONLY for Flux
// Kustomizations annotated passiontech.dev/mass-prune-guard=suspend: gated by
// HealAllowed + cooldown (bypassing FluxPatchGate like emergency storm
// relief), patches spec.suspend=true + passiontech.dev/mass-prune-suspended-by,
// and NEVER auto-unsuspends or suspends ArgoCD Applications.
package gitops

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	CheckNameGitOpsMassPruneGuard = "gitops-mass-prune-guard"

	gitopsMassPruneMinBaseline     = 10
	appSetMassPruneMinBaseline     = 5
	appSetMassCreateMinBaseline    = 5
	appSetMassCreateSurgeFactor    = 3
	appSetMassCreateMinDelta       = 25
	resourceSetMinDropObjects      = 15
	resourceSetDropPercent         = 20
	gitopsMassPruneDropPercent     = 40
	gitopsMassPruneEventCooldown   = 30 * time.Minute
	gitopsMassPruneSuspendCooldown = 30 * time.Minute
	gitopsMassPruneMaxSuspendsRun  = 10
	gitopsMassPruneEventReason     = "GitOpsMassPruneDetected"
	annoMassCreateExpected         = "passiontech.dev/mass-create-expected"
	appSetReasonRunawayMassCreate  = "runaway_mass_creation"
)

var argoApplicationSetGVR = schema.GroupVersionResource{
	Group: "argoproj.io", Version: "v1alpha1", Resource: "applicationsets",
}

var (
	gitopsMassPruneAlertGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gitops_mass_prune_alert",
		Help: "1 while a prune-enabled Flux Kustomization, ArgoCD Application, or ApplicationSet exhibits a >40% inventory drop without opt-out.",
	}, []string{"kind", "namespace", "name"})

	argoAppSetUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gitops_applicationset_unhealthy",
		Help: "1 while an ArgoCD ApplicationSet reports ErrorOccurred=True or lacks preserveResourcesOnDeletion on a prune-enabled template.",
	}, []string{"namespace", "name", "reason"})

	gitopsMassPruneSuspendsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_gitops_mass_prune_suspends_total",
		Help: "Flux Kustomizations suspended by the opt-in GitOps mass-prune circuit breaker, by kind.",
	}, []string{"kind"})

	resourceSetDropGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gitops_resourceset_inventory_drop",
		Help: "1 while a Flux Operator ResourceSet inventory drops >20% and >=15 objects in a reconcile (alert-only).",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		gitopsMassPruneAlertGauge,
		argoAppSetUnhealthyGauge,
		gitopsMassPruneSuspendsTotal,
		resourceSetDropGauge,
	)
}

type gitopsMassPruneGuardCheck struct {
	*probefw.Deps

	prevInventory map[string]int
	warmedUp      map[string]bool
	appSetEmitted state.GaugeLedger[string]
	rsetEmitted   state.GaugeLedger[string]
	suspendHealed state.CooldownSet
}

// NewGitOpsMassPruneGuardCheck builds the gitops-mass-prune-guard check.
func NewGitOpsMassPruneGuardCheck(d *probefw.Deps) probefw.Check {
	c := &gitopsMassPruneGuardCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameGitOpsMassPruneGuard,
		Gauge:         gitopsMassPruneAlertGauge,
		WhyPrefix:     "gitops mass-prune detected: ",
		EventCooldown: gitopsMassPruneEventCooldown,
		Run:           c.run,
	})
}

func newGitOpsMassPruneGuardCheckForTest(d *probefw.Deps) (*gitopsMassPruneGuardCheck, probefw.Check) {
	c := &gitopsMassPruneGuardCheck{Deps: d}
	return c, probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameGitOpsMassPruneGuard,
		Gauge:         gitopsMassPruneAlertGauge,
		WhyPrefix:     "gitops mass-prune detected: ",
		EventCooldown: gitopsMassPruneEventCooldown,
		Run:           c.run,
	})
}

type gitopsPruneSource struct {
	gvr          schema.GroupVersionResource
	kind         string
	pruneEnabled func(*unstructured.Unstructured) bool
	inventoryLen func(*unstructured.Unstructured) int
	canSuspend   bool
}

var gitopsPruneSources = []gitopsPruneSource{
	{
		gvr:  k8smeta.GVRFluxKustomization,
		kind: "Kustomization",
		pruneEnabled: func(u *unstructured.Unstructured) bool {
			prune, ok := k8smeta.NestedBool(u.Object, "spec", "prune")
			return ok && prune
		},
		inventoryLen: func(u *unstructured.Unstructured) int {
			entries, _ := k8smeta.NestedSlice(u.Object, "status", "inventory", "entries")
			return len(entries)
		},
		canSuspend: true,
	},
	{
		gvr:  k8smeta.GVRArgoCDApplication,
		kind: "Application",
		pruneEnabled: func(u *unstructured.Unstructured) bool {
			prune, ok := k8smeta.NestedBool(u.Object, "spec", "syncPolicy", "automated", "prune")
			return ok && prune
		},
		inventoryLen: func(u *unstructured.Unstructured) int {
			resources, _ := k8smeta.NestedSlice(u.Object, "status", "resources")
			return len(resources)
		},
		canSuspend: false,
	},
}

func (c *gitopsMassPruneGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if r := c.RequireDyn("gitops mass prune guard"); r != nil {
		return *r
	}
	now := sc.Now

	c.suspendHealed.PruneExpired(now, gitopsMassPruneSuspendCooldown)
	if c.prevInventory == nil {
		c.prevInventory = map[string]int{}
	}
	if c.warmedUp == nil {
		c.warmedUp = map[string]bool{}
	}

	var appSetRep, rsetRep probefw.SweepReport
	for _, src := range gitopsPruneSources {
		c.scanSource(ctx, sc, src)
	}
	c.scanApplicationSets(ctx, sc, &appSetRep)
	c.scanResourceSets(ctx, sc, &rsetRep)

	appSetRep.Close(&c.appSetEmitted, argoAppSetUnhealthyGauge.DeleteLabelValues)
	rsetRep.Close(&c.rsetEmitted, resourceSetDropGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *gitopsMassPruneGuardCheck) scanSource(
	ctx context.Context,
	sc *probefw.SweepContext,
	src gitopsPruneSource,
) {
	log := sc.Log
	now := sc.Now
	items, err := c.AllUnstructured(ctx, src.gvr)
	switch {
	case kube.IsCRDAbsent(err):
		c.resetKindBaseline(src.kind)
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: gitops mass-prune list skipped (403)", "kind", src.kind, "error", err)
		sc.CarryLedgerWhere(src.kind+" list forbidden (403)", massPruneKindPred(src.kind))
		return
	case err != nil:
		sc.CarryLedgerWhere(src.kind+" list error", massPruneKindPred(src.kind))
		sc.Report.InfraErr(fmt.Errorf("list %s: %w", src.gvr.Resource, err))
		return
	}

	seenKeys := make(map[string]bool, len(items))
	kindWarmed := c.warmedUp[src.kind]
	suspendsThisSweep := 0

	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil || !src.pruneEnabled(u) {
			continue
		}
		ns, name := u.GetNamespace(), u.GetName()
		key := src.kind + "/" + ns + "/" + name
		seenKeys[key] = true
		curr := src.inventoryLen(u)

		prev, hasPrev := c.prevInventory[key]
		if !kindWarmed || !hasPrev {
			c.prevInventory[key] = curr
			continue
		}

		dropped := prev >= gitopsMassPruneMinBaseline &&
			curr < prev &&
			(prev-curr)*100 > gitopsMassPruneDropPercent*prev
		expected := strings.EqualFold(
			strings.TrimSpace(kube.EffectiveAnno(ctx, u, kube.AnnoMassPruneExpected)),
			"true")
		hasErr := hasActiveRenderOrSourceError(u)
		anomaly := dropped && (!expected || hasErr)

		if !anomaly {
			c.prevInventory[key] = curr
			continue
		}

		if src.canSuspend && strings.EqualFold(
			strings.TrimSpace(kube.EffectiveAnno(ctx, u, kube.AnnoMassPruneGuard)),
			"suspend") {
			if suspendsThisSweep >= gitopsMassPruneMaxSuspendsRun {
				log.V(1).Info("gitops mass-prune suspend cap reached for sweep",
					"cap", gitopsMassPruneMaxSuspendsRun, "object", ns+"/"+name)
			} else if suspended, vanished := c.maybeSuspendKustomization(ctx, log, now, u); vanished {
				// Target vanished between list and patch — drop its baseline
				// and skip alert emission so GaugeLedger prunes any stale series.
				delete(seenKeys, key)
				delete(c.prevInventory, key)
				continue
			} else if suspended {
				suspendsThisSweep++
			}
		}

		// Retain pre-drop prevInventory[key] while anomalous so
		// GaugeLedger does not flicker clear on the next sweep.
		detail := fmt.Sprintf("%s/%s/%s(prev=%d,curr=%d)", src.kind, ns, name, prev, curr)
		sc.Emit(key, []string{src.kind, ns, name}, detail)
		c.emitAnomalyEvent(ctx, sc, src.kind, u, prev, curr)
	}

	c.warmedUp[src.kind] = true
	prefix := src.kind + "/"
	for k := range c.prevInventory {
		if strings.HasPrefix(k, prefix) && !seenKeys[k] {
			delete(c.prevInventory, k)
		}
	}
}

func (c *gitopsMassPruneGuardCheck) resetKindBaseline(kind string) {
	c.warmedUp[kind] = false
	prefix := kind + "/"
	for k := range c.prevInventory {
		if strings.HasPrefix(k, prefix) {
			delete(c.prevInventory, k)
		}
	}
}

func massPruneKindPred(kind string) func(string, []string) bool {
	prefix := kind + "/"
	return func(k string, _ []string) bool {
		return strings.HasPrefix(k, prefix)
	}
}

func (c *gitopsMassPruneGuardCheck) emitAnomalyEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	kind string,
	u *unstructured.Unstructured,
	prev, curr int,
) {
	now := sc.Now
	ns, name := u.GetNamespace(), u.GetName()
	ck := probefw.SelfHealKey(CheckNameGitOpsMassPruneGuard, "event/"+kind+"/"+ns+"/"+name)
	evNS := ns
	if evNS == "" {
		evNS = "default"
	}
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("mass-prune."+kind+"."+ns+"."+name, kind+"/"+ns+"/"+name, now),
		Namespace: evNS,
		Regarding: corev1.ObjectReference{
			APIVersion: u.GetAPIVersion(),
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        u.GetUID(),
		},
		Reason: gitopsMassPruneEventReason,
		Note: fmt.Sprintf(
			"GitOps mass-prune detected on %s %s/%s: tracked inventory dropped from %d to %d (>%d%%)",
			kind, ns, name, prev, curr, gitopsMassPruneDropPercent),
		ReportingInstance: cmp.Or(c.Name, CheckNameGitOpsMassPruneGuard),
		Now:               now,
	})
}

func (c *gitopsMassPruneGuardCheck) maybeSuspendKustomization(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	u *unstructured.Unstructured,
) (suspended, vanished bool) {
	if isSusp, _ := k8smeta.NestedBool(u.Object, "spec", "suspend"); isSusp {
		return false, false
	}
	ns, name := u.GetNamespace(), u.GetName()
	ck := probefw.SelfHealKey(CheckNameGitOpsMassPruneGuard, "suspend/"+ns+"/"+name)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.suspendHealed, Key: ck, Cooldown: gitopsMassPruneSuspendCooldown, Now: now})
	switch {
	case unverifiable:
		c.IncError(ctx)
		return false, false
	case !proceed:
		return false, false
	}

	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{"suspend": true},
		"metadata": map[string]any{
			"annotations": map[string]string{
				kube.AnnoMassPruneSuspendedBy: CheckNameGitOpsMassPruneGuard,
			},
		},
	})
	if err != nil {
		c.RefundGrant(ctx, now)
		c.IncError(ctx)
		return false, false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameGitOpsMassPruneGuard)
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           u,
		Action:        "mass-prune-suspend-kustomization",
		Now:           now,
		BudgetGranted: true,
		Policy:        c.Policy,
	}, func(pctx context.Context) error {
		_, err := c.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace(ns).Patch(
			pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		switch {
		case apierrors.IsForbidden(perr):
			log.V(1).Info("WARN: Flux Kustomization mass-prune suspend forbidden (RBAC pending)",
				"object", ns+"/"+name)
		case kube.IsCRDAbsent(perr):
			if !apierrors.IsNotFound(perr) {
				c.RefundGrant(ctx, now)
			}
			log.V(1).Info("WARN: Flux Kustomization mass-prune suspend target not found (404)",
				"object", ns+"/"+name, "error", perr)
			return false, true
		default:
			c.IncError(ctx)
			log.Error(perr, "Flux Kustomization mass-prune suspend failed", "object", ns+"/"+name)
		}
		return false, false
	}
	if !executed {
		return false, false
	}
	c.suspendHealed.Stamp(ck, now)
	kube.RecordAnnoPatch(ctx, u, patch)
	c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRFluxKustomization)
	gitopsMassPruneSuspendsTotal.WithLabelValues("Kustomization").Inc()
	log.Info("ACTION: suspended Flux Kustomization via mass-prune circuit breaker",
		"object", ns+"/"+name)
	return true, false
}

func (c *gitopsMassPruneGuardCheck) scanResourceSets(
	ctx context.Context,
	sc *probefw.SweepContext,
	rsetRep *probefw.SweepReport,
) {
	log := sc.Log
	items, err := c.AllUnstructured(ctx, k8smeta.GVRFluxResourceSet)
	switch {
	case kube.IsCRDAbsent(err):
		c.resetKindBaseline("ResourceSet")
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: resourceset list skipped (403)", "error", err)
		rsetRep.CarryLedgerTo(&c.rsetEmitted, "resourceset list forbidden (403)", &sc.Report, nil)
		return
	case err != nil:
		rsetRep.CarryLedgerTo(&c.rsetEmitted, "resourceset list error", &sc.Report, nil)
		sc.Report.InfraErr(fmt.Errorf("list resourcesets: %w", err))
		return
	}

	seenKeys := make(map[string]bool, len(items))
	kindWarmed := c.warmedUp["ResourceSet"]

	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := u.GetNamespace(), u.GetName()
		key := "ResourceSet/" + ns + "/" + name
		seenKeys[key] = true

		curr := 0
		if entries, ok := k8smeta.NestedSlice(u.Object, "status", "inventory", "entries"); ok {
			curr = len(entries)
		}

		prev, hasPrev := c.prevInventory[key]
		if !kindWarmed || !hasPrev {
			c.prevInventory[key] = curr
			continue
		}

		drop := prev - curr
		dropped := curr < prev &&
			drop >= resourceSetMinDropObjects &&
			drop*100 > resourceSetDropPercent*prev
		expected := strings.EqualFold(
			strings.TrimSpace(kube.EffectiveAnno(ctx, u, kube.AnnoMassPruneExpected)),
			"true")
		hasErr := hasActiveRenderOrSourceError(u)
		anomaly := dropped && (!expected || hasErr)

		if !anomaly {
			c.prevInventory[key] = curr
			continue
		}

		// Strictly alert-only for ResourceSet: NEVER auto-suspend or mutate.
		// Retain pre-drop baseline while anomalous so GaugeLedger stays asserted.
		detail := fmt.Sprintf("ResourceSet/%s/%s(prev=%d,curr=%d)", ns, name, prev, curr)
		rsetRep.Emit(resourceSetDropGauge, key, []string{ns, name}, detail)
		sc.Report.Find(detail)
		c.emitResourceSetAnomalyEvent(ctx, sc, u, prev, curr)
	}

	c.warmedUp["ResourceSet"] = true
	const prefix = "ResourceSet/"
	for k := range c.prevInventory {
		if strings.HasPrefix(k, prefix) && !seenKeys[k] {
			delete(c.prevInventory, k)
		}
	}
}

func (c *gitopsMassPruneGuardCheck) emitResourceSetAnomalyEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	u *unstructured.Unstructured,
	prev, curr int,
) {
	now := sc.Now
	ns, name := u.GetNamespace(), u.GetName()
	ck := probefw.SelfHealKey(CheckNameGitOpsMassPruneGuard, "event/ResourceSet/"+ns+"/"+name)
	evNS := cmp.Or(ns, "default")
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("mass-prune.resourceset."+ns+"."+name, "ResourceSet/"+ns+"/"+name, now),
		Namespace: evNS,
		Regarding: corev1.ObjectReference{
			APIVersion: u.GetAPIVersion(),
			Kind:       "ResourceSet",
			Namespace:  ns,
			Name:       name,
			UID:        u.GetUID(),
		},
		Reason: gitopsMassPruneEventReason,
		Note: fmt.Sprintf(
			"ResourceSet inventory drop detected on %s/%s: tracked inventory dropped from %d to %d (>%d%% and >=%d objects; alert-only)",
			ns, name, prev, curr, resourceSetDropPercent, resourceSetMinDropObjects),
		ReportingInstance: cmp.Or(c.Name, CheckNameGitOpsMassPruneGuard),
		Now:               now,
	})
}

func hasActiveRenderOrSourceError(u *unstructured.Unstructured) bool {
	active := false
	k8smeta.ForEachCondition(u.Object, func(cond k8smeta.Condition) bool {
		lt := strings.ToLower(cond.Type)
		lr := strings.ToLower(cond.Reason)
		if isRenderOrSourceErrToken(lt) && cond.Status != "False" {
			active = true
			return false
		}
		if isRenderOrSourceErrToken(lr) &&
			(cond.Status == "False" || cond.Status == "" || (cond.Type == "Stalled" && cond.Status == "True")) {
			active = true
			return false
		}
		return true
	}, "status", "conditions")
	return active
}

func isRenderOrSourceErrToken(s string) bool {
	return strings.Contains(s, "artifactfailed") ||
		strings.Contains(s, "comparisonerror") ||
		strings.Contains(s, "sourceerror")
}

func (c *gitopsMassPruneGuardCheck) scanApplicationSets(
	ctx context.Context,
	sc *probefw.SweepContext,
	appSetRep *probefw.SweepReport,
) {
	log := sc.Log
	appSets, err := c.AllUnstructured(ctx, argoApplicationSetGVR)
	switch {
	case kube.IsCRDAbsent(err):
		c.resetKindBaseline("ApplicationSet")
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: applicationset list skipped (403)", "error", err)
		sc.CarryLedgerWhere("ApplicationSet list forbidden (403)", massPruneKindPred("ApplicationSet"))
		appSetRep.CarryLedgerTo(&c.appSetEmitted, "applicationset list forbidden (403)", &sc.Report, nil)
		return
	case err != nil:
		sc.CarryLedgerWhere("ApplicationSet list error", massPruneKindPred("ApplicationSet"))
		appSetRep.CarryLedgerTo(&c.appSetEmitted, "applicationset list error", &sc.Report, nil)
		sc.Report.InfraErr(fmt.Errorf("list applicationsets: %w", err))
		return
	}

	childCounts := map[string]int{}
	appsKnown := false
	apps, appsErr := c.AllUnstructured(ctx, k8smeta.GVRArgoCDApplication)
	switch {
	case appsErr == nil:
		appsKnown = true
		for i := range apps {
			app := &apps[i]
			appNS := app.GetNamespace()
			ownerName := ""
			for _, ref := range app.GetOwnerReferences() {
				if ref.Kind == "ApplicationSet" && ref.Name != "" {
					ownerName = ref.Name
					break
				}
			}
			if ownerName == "" {
				ownerName = app.GetLabels()["argocd.argoproj.io/application-set-name"]
			}
			if ownerName != "" {
				childCounts[appNS+"/"+ownerName]++
			}
		}
	case kube.IsCRDAbsent(appsErr):
		appsKnown = true
	case apierrors.IsForbidden(appsErr):
		log.V(1).Info("WARN: applicationset child application count skipped (403)", "error", appsErr)
		sc.CarryLedgerWhere("Application list forbidden (403)", massPruneKindPred("ApplicationSet"))
		appSetRep.CarryLedgerTo(&c.appSetEmitted, "Application list forbidden (403)", &sc.Report, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == appSetReasonRunawayMassCreate
		})
	default:
		log.V(1).Info("WARN: applicationset child application count skipped", "error", appsErr)
		sc.Report.InfraErr(fmt.Errorf("list applications for applicationsets: %w", appsErr))
		sc.CarryLedgerWhere("Application list error", massPruneKindPred("ApplicationSet"))
		appSetRep.CarryLedgerTo(&c.appSetEmitted, "Application list error", &sc.Report, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == appSetReasonRunawayMassCreate
		})
	}

	seenKeys := make(map[string]bool, len(appSets))
	kindWarmed := c.warmedUp["ApplicationSet"]

	for i := range appSets {
		as := &appSets[i]
		if as.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := as.GetNamespace(), as.GetName()
		nsName := ns + "/" + name

		if cond, ok := k8smeta.ConditionOf(as.Object, "ErrorOccurred"); ok && strings.EqualFold(cond.Status, "True") {
			uk := nsName + "/error_occurred"
			appSetRep.Flag(argoAppSetUnhealthyGauge, uk, []string{ns, name, "error_occurred"})
			sc.Report.Find("ApplicationSet/" + nsName + "(error_occurred)")
			c.emitAppSetEvent(ctx, sc, as, "error_occurred",
				fmt.Sprintf("ArgoCD ApplicationSet %s reports ErrorOccurred=True: %s", nsName, cond.Message))
		}

		if appSetPruneEnabled(as) {
			preserve, hasPreserve := k8smeta.NestedBool(as.Object, "spec", "syncPolicy", "preserveResourcesOnDeletion")
			if !hasPreserve || !preserve {
				uk := nsName + "/missing_preserve_resources_on_deletion"
				appSetRep.Flag(argoAppSetUnhealthyGauge, uk, []string{ns, name, "missing_preserve_resources_on_deletion"})
				sc.Report.Find("ApplicationSet/" + nsName + "(missing_preserve_resources_on_deletion)")
				c.emitAppSetEvent(ctx, sc, as, "missing_preserve_resources_on_deletion",
					fmt.Sprintf("ArgoCD ApplicationSet %s has automated prune enabled without spec.syncPolicy.preserveResourcesOnDeletion=true", nsName))
			}
		}

		key := "ApplicationSet/" + nsName
		if !appsKnown {
			continue
		}
		seenKeys[key] = true
		curr := childCounts[nsName]
		prev, hasPrev := c.prevInventory[key]
		if !kindWarmed || !hasPrev {
			c.prevInventory[key] = curr
			continue
		}
		dropped := prev >= appSetMassPruneMinBaseline &&
			curr < prev &&
			(prev-curr)*100 > gitopsMassPruneDropPercent*prev
		expected := strings.EqualFold(
			strings.TrimSpace(kube.EffectiveAnno(ctx, as, kube.AnnoMassPruneExpected)),
			"true")
		errOccurred := hasAppSetErrorOccurred(as)
		surged := prev >= appSetMassCreateMinBaseline &&
			curr >= prev*appSetMassCreateSurgeFactor &&
			curr-prev >= appSetMassCreateMinDelta
		massCreateExpected := strings.EqualFold(
			strings.TrimSpace(kube.EffectiveAnno(ctx, as, annoMassCreateExpected)),
			"true")
		switch {
		case dropped && (!expected || errOccurred):
			detail := fmt.Sprintf("ApplicationSet/%s(prev=%d,curr=%d)", nsName, prev, curr)
			sc.Emit(key, []string{"ApplicationSet", ns, name}, detail)
			c.emitAnomalyEvent(ctx, sc, "ApplicationSet", as, prev, curr)
		case surged && !massCreateExpected:
			uk := nsName + "/" + appSetReasonRunawayMassCreate
			appSetRep.Flag(argoAppSetUnhealthyGauge, uk, []string{ns, name, appSetReasonRunawayMassCreate})
			sc.Report.Find(fmt.Sprintf("ApplicationSet/%s(%s: prev=%d,curr=%d)",
				nsName, appSetReasonRunawayMassCreate, prev, curr))
			c.emitAppSetEvent(ctx, sc, as, appSetReasonRunawayMassCreate,
				fmt.Sprintf("ArgoCD ApplicationSet %s runaway mass creation detected: child Applications surged from %d to %d (>=%dx and >=+%d without %s=true)",
					nsName, prev, curr, appSetMassCreateSurgeFactor, appSetMassCreateMinDelta, annoMassCreateExpected))
		default:
			c.prevInventory[key] = curr
		}
	}

	if appsKnown {
		c.warmedUp["ApplicationSet"] = true
		for k := range c.prevInventory {
			if strings.HasPrefix(k, "ApplicationSet/") && !seenKeys[k] {
				delete(c.prevInventory, k)
			}
		}
	}
}

func appSetPruneEnabled(as *unstructured.Unstructured) bool {
	if prune, ok := k8smeta.NestedBool(as.Object, "spec", "template", "spec", "syncPolicy", "automated", "prune"); ok && prune {
		return true
	}
	appSync, _ := k8smeta.NestedString(as.Object, "spec", "syncPolicy", "applicationsSync")
	return appSync == "create-delete" || appSync == "sync"
}

func hasAppSetErrorOccurred(as *unstructured.Unstructured) bool {
	cond, ok := k8smeta.ConditionOf(as.Object, "ErrorOccurred")
	return ok && strings.EqualFold(cond.Status, "True")
}

func (c *gitopsMassPruneGuardCheck) emitAppSetEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	as *unstructured.Unstructured,
	reason, note string,
) {
	now := sc.Now
	ns, name := as.GetNamespace(), as.GetName()
	ck := probefw.SelfHealKey(CheckNameGitOpsMassPruneGuard, "appset/"+reason+"/"+ns+"/"+name)
	evNS := ns
	if evNS == "" {
		evNS = "default"
	}
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("appset."+reason+"."+ns+"."+name, ns+"/"+name, now),
		Namespace: evNS,
		Regarding: corev1.ObjectReference{
			APIVersion: as.GetAPIVersion(),
			Kind:       "ApplicationSet",
			Namespace:  ns,
			Name:       name,
			UID:        as.GetUID(),
		},
		Reason:            gitopsMassPruneEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameGitOpsMassPruneGuard),
		Now:               now,
	})
}
