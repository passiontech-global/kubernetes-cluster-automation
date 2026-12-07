// flux_image_automation_guard.go — health check "flux-image-automation-guard":
// audits image.toolkit.fluxcd.io ImageRepository, ImagePolicy, and
// ImageUpdateAutomation CRs (clean no-op when CRDs are absent):
//   - Flags Ready=False >=15m across all three resource kinds;
//   - Flags registry 429 / rate-limit errors on ImageRepository;
//   - Flags ImageUpdateAutomation commit-revert loops (>=5 automation runs in 1h).
//
// Emits node_automation_flux_image_automation_unhealthy{namespace,kind,name,reason}
// and cooldown-deduped Warning Events (FluxImageAutomationUnhealthy /
// FluxImageUpdateLoopBroken).
//
// Opt-in breaker (NODE_AUTOMATION_FLUX_IMAGE_AUTO_BREAK_ENABLED=true or
// annotation passiontech.dev/flux-image-auto-break="true", unless "false"):
// suspends looping ImageUpdateAutomation (spec.suspend=true) via
// heal.PatchObject + FluxPatchGate + HealAllowed, and nudges transiently wedged
// ImageRepository objects (reconcile.fluxcd.io/requestedAt) once recovered.
//
// SYMBOL HYGIENE: every package-private symbol uses the fluxImg* prefix.
package gitops

import (
	"context"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameFluxImageAutomationGuard is the registry check name for flux-image-automation-guard.
	CheckNameFluxImageAutomationGuard = "flux-image-automation-guard"

	fluxImgNotReadyMinAge    = 15 * time.Minute
	fluxImgLoopWindow        = time.Hour
	fluxImgLoopThreshold     = 5
	fluxImgEventCooldown     = 30 * time.Minute
	fluxImgSuspendCooldown   = time.Hour
	fluxImgNudgeCooldown     = 30 * time.Minute
	fluxImgEventUnhealthy    = "FluxImageAutomationUnhealthy"
	fluxImgEventLoopBroken   = "FluxImageUpdateLoopBroken"
	fluxImgReasonNotReady    = "not_ready"
	fluxImgReasonRegistry429 = "registry_429"
	fluxImgReasonCommitLoop  = "commit_revert_loop"
)

var fluxImgUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_flux_image_automation_unhealthy",
	Help: "1 while a Flux ImageRepository, ImagePolicy, or ImageUpdateAutomation is Ready=False >=15m, registry-429 limited, or commit-looping.",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(fluxImgUnhealthyGauge)
}

type fluxImgGuardCheck struct {
	*probefw.Deps

	breakEnabled bool

	firstSeen   state.FirstSeenLedger
	runHistory  map[string][]time.Time
	lastSeenRun map[string]time.Time
	wedgedRepos map[string]bool
}

// NewFluxImageAutomationGuard constructs the flux-image-automation-guard check,
// resolving NODE_AUTOMATION_FLUX_IMAGE_AUTO_BREAK_ENABLED once at construction.
func NewFluxImageAutomationGuard(d *probefw.Deps) probefw.Check {
	c := &fluxImgGuardCheck{
		Deps:         d,
		breakEnabled: envx.Gate("NODE_AUTOMATION_FLUX_IMAGE_AUTO_BREAK_ENABLED", false),
		runHistory:   map[string][]time.Time{},
		lastSeenRun:  map[string]time.Time{},
		wedgedRepos:  map[string]bool{},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameFluxImageAutomationGuard,
		Gauge:         fluxImgUnhealthyGauge,
		WhyPrefix:     "flux image automation issues: ",
		EventCooldown: fluxImgEventCooldown,
		Run:           c.run,
	})
}

func newFluxImageAutomationGuardForTest(d *probefw.Deps) (*fluxImgGuardCheck, probefw.Check) {
	c := &fluxImgGuardCheck{
		Deps:         d,
		breakEnabled: envx.Gate("NODE_AUTOMATION_FLUX_IMAGE_AUTO_BREAK_ENABLED", false),
		runHistory:   map[string][]time.Time{},
		lastSeenRun:  map[string]time.Time{},
		wedgedRepos:  map[string]bool{},
	}
	return c, probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameFluxImageAutomationGuard,
		Gauge:         fluxImgUnhealthyGauge,
		WhyPrefix:     "flux image automation issues: ",
		EventCooldown: fluxImgEventCooldown,
		Run:           c.run,
	})
}

func (c *fluxImgGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now

	if c.Dyn == nil {
		return probefw.Result{Infra: fmt.Errorf("no dynamic client — %s unverifiable", CheckNameFluxImageAutomationGuard)}
	}

	liveFirstSeen := map[string]bool{}
	liveAutos := map[string]bool{}
	liveRepos := map[string]bool{}

	repoFailed := c.scanImageRepositories(ctx, log, now, sc, liveFirstSeen, liveRepos)
	policyFailed := c.scanImagePolicies(ctx, log, now, sc, liveFirstSeen)
	autoFailed := c.scanImageUpdateAutomations(ctx, log, now, sc, liveFirstSeen, liveAutos)

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if repoFailed && strings.HasPrefix(k, "imgrepo/") {
			return true
		}
		if policyFailed && strings.HasPrefix(k, "imgpolicy/") {
			return true
		}
		if autoFailed && strings.HasPrefix(k, "imgauto/") {
			return true
		}
		return false
	})
	if !autoFailed {
		for k := range c.runHistory {
			if !liveAutos[k] {
				delete(c.runHistory, k)
				delete(c.lastSeenRun, k)
			}
		}
	}
	if !repoFailed {
		for k := range c.wedgedRepos {
			if !liveRepos[k] {
				delete(c.wedgedRepos, k)
			}
		}
	}

	return sc.Finish()
}

func (c *fluxImgGuardCheck) scanImageRepositories(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
	liveRepos map[string]bool,
) bool {
	items, gvr, err := kube.ListFirstGVR(ctx, k8smeta.FluxImageRepositoryGVRs, c.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("ImageRepository list skipped (403)", "error", err)
			sc.CarryLedgerWhere("imagerepository list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "ImageRepository"
			})
			return true
		}
		sc.CarryLedgerWhere("imagerepository list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "ImageRepository"
		})
		sc.Report.InfraErr(fmt.Errorf("list imagerepositories: %w", err))
		return true
	}

	for i := range items {
		obj := &items[i]
		if obj.GetDeletionTimestamp() != nil || fluxImgIsSuspended(obj) {
			continue
		}
		ns, name := obj.GetNamespace(), obj.GetName()
		repoKey := ns + "/" + name
		liveRepos[repoKey] = true

		ready, hasReady := fluxImgReadyCond(obj)
		if !hasReady {
			continue
		}
		if ready.Status == "False" {
			if fluxImgIsRateLimit429(ready.Message) {
				sc.Emit("ImageRepository/"+repoKey+"/"+fluxImgReasonRegistry429,
					[]string{ns, "ImageRepository", name, fluxImgReasonRegistry429},
					fmt.Sprintf("ImageRepository %s registry 429: %s", repoKey, ready.Message))
				c.emitWarning(ctx, sc, fluxImgEventUnhealthy, gvr.GroupVersion().String(), "ImageRepository", ns, name, obj.GetUID(),
					fmt.Sprintf("Flux ImageRepository %s hit registry 429 rate limit: %s", repoKey, ready.Message))
				continue
			}
			c.wedgedRepos[repoKey] = true
			fsKey := "imgrepo/" + repoKey
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, ready.LastTransitionTime, now, fluxImgNotReadyMinAge, liveFirstSeen, log) {
				sc.Emit("ImageRepository/"+repoKey+"/"+fluxImgReasonNotReady,
					[]string{ns, "ImageRepository", name, fluxImgReasonNotReady},
					fmt.Sprintf("ImageRepository %s Ready=False >=%s (%s)", repoKey, fluxImgNotReadyMinAge, ready.Reason))
				c.emitWarning(ctx, sc, fluxImgEventUnhealthy, gvr.GroupVersion().String(), "ImageRepository", ns, name, obj.GetUID(),
					fmt.Sprintf("Flux ImageRepository %s Ready=False >=%s: %s", repoKey, fluxImgNotReadyMinAge, ready.Message))
			}
			continue
		}

		// Recovered from transient wedge -> nudge reconcile once if previously wedged.
		if ready.Status == "True" && c.wedgedRepos[repoKey] {
			if c.nudgeImageRepository(ctx, log, now, gvr, obj) {
				delete(c.wedgedRepos, repoKey)
			}
		}
	}
	return false
}

func (c *fluxImgGuardCheck) scanImagePolicies(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
) bool {
	items, gvr, err := kube.ListFirstGVR(ctx, k8smeta.FluxImagePolicyGVRs, c.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("ImagePolicy list skipped (403)", "error", err)
			sc.CarryLedgerWhere("imagepolicy list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "ImagePolicy"
			})
			return true
		}
		sc.CarryLedgerWhere("imagepolicy list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "ImagePolicy"
		})
		sc.Report.InfraErr(fmt.Errorf("list imagepolicies: %w", err))
		return true
	}

	for i := range items {
		obj := &items[i]
		if obj.GetDeletionTimestamp() != nil || fluxImgIsSuspended(obj) {
			continue
		}
		ns, name := obj.GetNamespace(), obj.GetName()
		ready, hasReady := fluxImgReadyCond(obj)
		if !hasReady || ready.Status != "False" {
			continue
		}
		fsKey := "imgpolicy/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, ready.LastTransitionTime, now, fluxImgNotReadyMinAge, liveFirstSeen, log) {
			continue
		}
		sc.Emit("ImagePolicy/"+ns+"/"+name+"/"+fluxImgReasonNotReady,
			[]string{ns, "ImagePolicy", name, fluxImgReasonNotReady},
			fmt.Sprintf("ImagePolicy %s/%s Ready=False >=%s (%s)", ns, name, fluxImgNotReadyMinAge, ready.Reason))
		c.emitWarning(ctx, sc, fluxImgEventUnhealthy, gvr.GroupVersion().String(), "ImagePolicy", ns, name, obj.GetUID(),
			fmt.Sprintf("Flux ImagePolicy %s/%s Ready=False >=%s: %s", ns, name, fluxImgNotReadyMinAge, ready.Message))
	}
	return false
}

func (c *fluxImgGuardCheck) scanImageUpdateAutomations(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
	liveAutos map[string]bool,
) bool {
	items, gvr, err := kube.ListFirstGVR(ctx, k8smeta.FluxImageUpdateAutomationGVRs, c.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("ImageUpdateAutomation list skipped (403)", "error", err)
			sc.CarryLedgerWhere("imageupdateautomation list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "ImageUpdateAutomation"
			})
			return true
		}
		sc.CarryLedgerWhere("imageupdateautomation list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "ImageUpdateAutomation"
		})
		sc.Report.InfraErr(fmt.Errorf("list imageupdateautomations: %w", err))
		return true
	}

	for i := range items {
		obj := &items[i]
		if obj.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := obj.GetNamespace(), obj.GetName()
		key := ns + "/" + name
		liveAutos[key] = true

		if fluxImgIsSuspended(obj) {
			continue
		}

		// 1) Ready=False >=15m check.
		if ready, hasReady := fluxImgReadyCond(obj); hasReady && ready.Status == "False" {
			fsKey := "imgauto/" + key
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, ready.LastTransitionTime, now, fluxImgNotReadyMinAge, liveFirstSeen, log) {
				sc.Emit("ImageUpdateAutomation/"+key+"/"+fluxImgReasonNotReady,
					[]string{ns, "ImageUpdateAutomation", name, fluxImgReasonNotReady},
					fmt.Sprintf("ImageUpdateAutomation %s Ready=False >=%s (%s)", key, fluxImgNotReadyMinAge, ready.Reason))
				c.emitWarning(ctx, sc, fluxImgEventUnhealthy, gvr.GroupVersion().String(), "ImageUpdateAutomation", ns, name, obj.GetUID(),
					fmt.Sprintf("Flux ImageUpdateAutomation %s Ready=False >=%s: %s", key, fluxImgNotReadyMinAge, ready.Message))
			}
		}

		// 2) Commit-revert loop check (>=5 automation runs inside 1h window).
		runs := c.recordAutomationRun(key, obj, now)
		if runs >= fluxImgLoopThreshold {
			sc.Emit("ImageUpdateAutomation/"+key+"/"+fluxImgReasonCommitLoop,
				[]string{ns, "ImageUpdateAutomation", name, fluxImgReasonCommitLoop},
				fmt.Sprintf("ImageUpdateAutomation %s commit-loop (%d runs/1h)", key, runs))
			c.emitWarning(ctx, sc, fluxImgEventUnhealthy, gvr.GroupVersion().String(), "ImageUpdateAutomation", ns, name, obj.GetUID(),
				fmt.Sprintf("Flux ImageUpdateAutomation %s hit %d runs within 1h (possible commit-revert storm)", key, runs))

			if c.shouldBreakAutomation(ctx, obj) {
				c.suspendLoopingAutomation(ctx, sc, gvr, obj, runs)
			}
		}
	}
	return false
}

func (c *fluxImgGuardCheck) recordAutomationRun(key string, obj *unstructured.Unstructured, now time.Time) int {
	raw, _ := k8smeta.NestedString(obj.Object, "status", "lastAutomationRunTime")
	if raw != "" {
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			if prev, ok := c.lastSeenRun[key]; !ok || ts.After(prev) {
				c.lastSeenRun[key] = ts
				c.runHistory[key] = append(c.runHistory[key], ts)
			}
		}
	}
	hist := c.runHistory[key]
	kept := hist[:0]
	for _, t := range hist {
		if k8sevents.AgeAtLeast(t, now, fluxImgLoopWindow) {
			continue
		}
		kept = append(kept, t)
	}
	c.runHistory[key] = kept
	return len(kept)
}

func (c *fluxImgGuardCheck) shouldBreakAutomation(ctx context.Context, obj *unstructured.Unstructured) bool {
	val := strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoFluxImageAutoBreakOptIn))
	if strings.EqualFold(val, "false") {
		return false
	}
	if strings.EqualFold(val, "true") {
		return true
	}
	return c.breakEnabled
}

func (c *fluxImgGuardCheck) suspendLoopingAutomation(
	ctx context.Context,
	sc *probefw.SweepContext,
	gvr schema.GroupVersionResource,
	obj *unstructured.Unstructured,
	runs int,
) {
	log := sc.Log
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, CheckNameFluxImageAutomationGuard)
	ns, name := obj.GetNamespace(), obj.GetName()
	healKey := probefw.SelfHealKey(CheckNameFluxImageAutomationGuard, "suspend/"+ns+"/"+name)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: fluxImgSuspendCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	payload := []byte(fmt.Sprintf(
		`{"spec":{"suspend":true},"metadata":{"annotations":{%q:%q}}}`,
		kube.AnnoFluxImageAutoSuspendedBy, CheckNameFluxImageAutomationGuard,
	))
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           obj,
		Action:        "suspend-image-update-automation",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "imageupdateautomation",
		FluxKey:       ns + "/" + name,
		Policy:        c.Policy,
	}, func(pctx context.Context) error {
		_, err := c.Dyn.Resource(gvr).Namespace(ns).Patch(
			pctx, name, types.MergePatchType, payload, metav1.PatchOptions{},
		)
		return err
	})
	if err != nil {
		if !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) && !apierrors.IsForbidden(err) {
			c.IncError(ctx)
		}
		log.Error(err, "suspend looping ImageUpdateAutomation failed", "automation", ns+"/"+name)
		return
	}
	if executed {
		c.Heals.Stamp(healKey, now)
		c.InvalidateUnstructuredGVR(ctx, gvr)
		kube.RecordAnnoPatch(ctx, obj, payload)
		c.emitWarning(ctx, sc, fluxImgEventLoopBroken, gvr.GroupVersion().String(), "ImageUpdateAutomation", ns, name, obj.GetUID(),
			fmt.Sprintf("Suspended ImageUpdateAutomation %s/%s after %d runs/1h", ns, name, runs))
		log.Info("ACTION: suspended looping Flux ImageUpdateAutomation",
			"automation", ns+"/"+name, "runs1h", runs)
	}
}

func (c *fluxImgGuardCheck) nudgeImageRepository(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gvr schema.GroupVersionResource,
	obj *unstructured.Unstructured,
) bool {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameFluxImageAutomationGuard)
	ns, name := obj.GetNamespace(), obj.GetName()
	healKey := probefw.SelfHealKey(CheckNameFluxImageAutomationGuard, "nudge/"+ns+"/"+name)
	// HealAllowedUpgradeOnlyPersisted checks maintenance scope without consuming
	// a fleet budget grant, so BudgetGranted stays false on heal.PatchObject.
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Obj: obj, AnnoKey: kube.AnnoLastFluxImageRepoNudge, Heals: &c.Heals, Key: healKey, Cooldown: fluxImgNudgeCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	ts := now.UTC().Format(time.RFC3339Nano)
	payload, err := kube.MergePatchAnnos(map[string]any{
		kube.AnnoFluxRequestedAt:        ts,
		kube.AnnoLastFluxImageRepoNudge: now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		c.IncError(ctx)
		return false
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       c.CS,
		Obj:      obj,
		Action:   "nudge-imagerepository",
		Now:      now,
		FluxKind: "imagerepository",
		FluxKey:  ns + "/" + name,
		Policy:   c.Policy,
	}, func(pctx context.Context) error {
		_, err := c.Dyn.Resource(gvr).Namespace(ns).Patch(
			pctx, name, types.MergePatchType, payload, metav1.PatchOptions{},
		)
		return err
	})
	if perr != nil {
		if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) && !apierrors.IsForbidden(perr) {
			c.IncError(ctx)
		}
		log.Error(perr, "nudge ImageRepository failed", "imagerepository", ns+"/"+name)
		return false
	}
	if executed {
		c.Heals.Stamp(healKey, now)
		c.InvalidateUnstructuredGVR(ctx, gvr)
		kube.RecordAnnoPatch(ctx, obj, payload)
		log.Info("ACTION: nudged recovered Flux ImageRepository", "imagerepository", ns+"/"+name)
	}
	return executed
}

func fluxImgIsSuspended(obj *unstructured.Unstructured) bool {
	s, _ := k8smeta.NestedBool(obj.Object, "spec", "suspend")
	return s
}

func fluxImgReadyCond(obj *unstructured.Unstructured) (k8smeta.Condition, bool) {
	for _, cond := range k8smeta.Conditions(obj.Object, "status", "conditions") {
		if cond.Type == "Ready" {
			return cond, true
		}
	}
	return k8smeta.Condition{}, false
}

func fluxImgIsRateLimit429(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "429") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "rate limit")
}

func (c *fluxImgGuardCheck) emitWarning(
	ctx context.Context,
	sc *probefw.SweepContext,
	reason, apiVersion, kind, ns, name string,
	uid types.UID,
	note string,
) {
	cdKey := "fluximg." + kind + "." + ns + "." + name + "." + reason
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:            reason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}
