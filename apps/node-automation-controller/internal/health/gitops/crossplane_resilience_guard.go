// crossplane_resilience_guard.go — health check "crossplane-resilience-guard"
// (W10-14): audits Crossplane Providers, ProviderRevisions (pkg.crossplane.io/v1),
// and Managed CRs (clean no-op when pkg.crossplane.io/v1 providers CRD is absent).
//
// Detects:
//   - Provider / ProviderRevision unhealthy or auth-storm states (Healthy=False
//     or Installed=False >= 10m, or auth errors) -> emits
//     node_automation_crossplane_provider_degraded{provider,reason} + Warning Event.
//   - Mass-delete cascade: >= 5 Managed CRs of a (provider,kind) with
//     DeletionTimestamp != nil and spec.deletionPolicy != "Orphan" in one sweep ->
//     emits node_automation_crossplane_mass_delete_detected{provider,kind} +
//     Warning Event.
//
// Default-ON safe remediations:
//   - Mass-delete fail-safe auto-pause (NODE_AUTOMATION_CROSSPLANE_PAUSE_ENABLED,
//     default true): annotates crossplane.io/paused: "true" on non-paused Managed
//     CRs of that kind/provider via heal.PatchObject (BudgetGranted: true,
//     dry-run, 30m cooldown, maintenance mutex).
//   - Provider wedge/auth-storm safe bounce: bounces at most 1 wedged
//     controller-owned provider pod per sweep via DeletePodHeal (30m cooldown,
//     maintenance mutex, target circuit breaker, dry-run).
//
// SYMBOL HYGIENE: package-private symbols use the crossplane* prefix.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCrossplaneResilienceGuard is the registry check name for
	// crossplane-resilience-guard.
	CheckNameCrossplaneResilienceGuard = "crossplane-resilience-guard"

	crossplanePauseEnv = "NODE_AUTOMATION_CROSSPLANE_PAUSE_ENABLED"

	crossplanePausedAnno          = "crossplane.io/paused"
	crossplaneProviderLabel       = "pkg.crossplane.io/provider"
	crossplaneRevisionLabel       = "pkg.crossplane.io/revision"
	crossplanePackageLabel        = "pkg.crossplane.io/package"
	crossplaneUnhealthyMinAge     = 10 * time.Minute
	crossplaneHealCooldown        = 30 * time.Minute
	crossplanePauseCooldown       = 30 * time.Minute
	crossplaneEventCooldown       = 30 * time.Minute
	crossplaneMassDeleteThreshold = 5
	crossplaneMaxManagedGVRs      = 500
	crossplaneMaxPausePerSweep    = 50
	crossplaneMaxEvents           = 20

	crossplaneEventMassDelete       = "CrossplaneMassDeleteDetected"
	crossplaneEventProviderDegraded = "CrossplaneProviderDegraded"

	crossplaneReasonProviderUnhealthy    = "provider_unhealthy"
	crossplaneReasonProviderNotInstalled = "provider_not_installed"
	crossplaneReasonAuthStorm            = "auth_storm"
)

var (
	crossplaneGVRProvider = schema.GroupVersionResource{
		Group:    "pkg.crossplane.io",
		Version:  "v1",
		Resource: "providers",
	}
	crossplaneGVRProviderRevision = schema.GroupVersionResource{
		Group:    "pkg.crossplane.io",
		Version:  "v1",
		Resource: "providerrevisions",
	}

	crossplaneMassDeleteGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_crossplane_mass_delete_detected",
		Help: "1 while >=5 Crossplane Managed CRs of a (provider,kind) are concurrently deleting without deletionPolicy=Orphan.",
	}, []string{"provider", "kind"})

	crossplaneProviderDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_crossplane_provider_degraded",
		Help: "1 while a Crossplane Provider or ProviderRevision is unhealthy, not installed, or hitting an auth storm >=10m.",
	}, []string{"provider", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		crossplaneMassDeleteGauge,
		crossplaneProviderDegradedGauge,
	)
}

type crossplaneManagedGVR struct {
	GVR        schema.GroupVersionResource
	Kind       string
	Provider   string
	Namespaced bool
}

type crossplaneCascadeFinding struct {
	provider      string
	kind          string
	deletingCount int
}

type crossplaneResilienceGuardCheck struct {
	*probefw.Deps

	pauseEnabled          bool
	crdBudgetPauseEnabled bool

	// managedGVRsFn is an optional test seam overriding CRD-based discovery of
	// Managed CR GVRs.
	managedGVRsFn func(ctx context.Context) ([]crossplaneManagedGVR, error)

	managedCadence   probefw.HeavyCadence
	lastCascades     []crossplaneCascadeFinding
	lastMRAuthStorms map[string]string

	firstSeen     state.FirstSeenLedger
	providerEmit  state.GaugeLedger[string]
	crdBudgetEmit state.GaugeLedger[string]
	pauseCooldown state.CooldownSet
}

// NewCrossplaneResilienceGuardCheck constructs the crossplane-resilience-guard
// check, resolving NODE_AUTOMATION_CROSSPLANE_PAUSE_ENABLED (default true) and
// NODE_AUTOMATION_CROSSPLANE_CRD_BUDGET_PAUSE_ENABLED (default false) once at construction.
func NewCrossplaneResilienceGuardCheck(d *probefw.Deps) probefw.Check {
	c := &crossplaneResilienceGuardCheck{
		Deps:                  d,
		pauseEnabled:          envx.Gate(crossplanePauseEnv, true),
		crdBudgetPauseEnabled: envx.Gate(crossplaneCRDBudgetPauseEnv, false),
		managedCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameCrossplaneResilienceGuard,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCrossplaneResilienceGuard,
		Gauge:         crossplaneMassDeleteGauge,
		EventCooldown: crossplaneEventCooldown,
		EventMaxSweep: crossplaneMaxEvents,
		Run:           c.run,
	})
}

func newCrossplaneResilienceGuardCheckForTest(d *probefw.Deps) (*crossplaneResilienceGuardCheck, probefw.Check) {
	c := &crossplaneResilienceGuardCheck{
		Deps:                  d,
		pauseEnabled:          envx.Gate(crossplanePauseEnv, true),
		crdBudgetPauseEnabled: envx.Gate(crossplaneCRDBudgetPauseEnv, false),
		managedCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameCrossplaneResilienceGuard,
		},
	}
	return c, probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCrossplaneResilienceGuard,
		Gauge:         crossplaneMassDeleteGauge,
		EventCooldown: crossplaneEventCooldown,
		EventMaxSweep: crossplaneMaxEvents,
		Run:           c.run,
	})
}

func (c *crossplaneResilienceGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCrossplaneResilienceGuard)
	if r := c.RequireDyn("crossplane resilience guard"); r != nil {
		return *r
	}
	log := sc.Log
	now := sc.Now
	em := sc.Events
	c.pauseCooldown.PruneExpired(now, crossplanePauseCooldown)

	var massRep, provRep, crdRep, summaryRep probefw.SweepReport
	providers, err := c.SafeAllUnstructured(ctx, crossplaneGVRProvider)
	switch {
	case kube.IsCRDAbsent(err):
		c.firstSeen.Prune(func(string) bool { return false })
		c.managedCadence.Reset()
		c.lastCascades = nil
		c.lastMRAuthStorms = nil
		massRep.Close(sc.Check.Emitted(), crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
		crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)
		return probefw.Result{Pass: true}
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: crossplane providers list skipped (403)", "error", err)
		massRep.CarryLedgerTo(sc.Check.Emitted(), "provider list forbidden (403)", &summaryRep, nil)
		provRep.CarryLedgerTo(&c.providerEmit, "provider list forbidden (403)", &summaryRep, nil)
		crdRep.CarryLedgerTo(&c.crdBudgetEmit, "provider list forbidden (403)", &summaryRep, nil)
		massRep.Close(sc.Check.Emitted(), crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
		crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)
		return summaryRep.Verdict("crossplane resilience degraded: ", ", ")
	case err != nil:
		massRep.CarryLedgerTo(sc.Check.Emitted(), "provider list error", &summaryRep, nil)
		provRep.CarryLedgerTo(&c.providerEmit, "provider list error", &summaryRep, nil)
		crdRep.CarryLedgerTo(&c.crdBudgetEmit, "provider list error", &summaryRep, nil)
		massRep.Close(sc.Check.Emitted(), crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
		crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)
		summaryRep.InfraErr(fmt.Errorf("list crossplane providers: %w", err))
		return summaryRep.Verdict("crossplane resilience degraded: ", ", ")
	}

	providerByName := make(map[string]*unstructured.Unstructured, len(providers))
	providerNames := make([]string, 0, len(providers))
	for i := range providers {
		p := &providers[i]
		providerByName[p.GetName()] = p
		providerNames = append(providerNames, p.GetName())
	}
	slices.Sort(providerNames)

	liveFirstSeen := map[string]bool{}
	degradedProviders := map[string]string{} // provider -> reason

	for _, name := range providerNames {
		p := providerByName[name]
		if p.GetDeletionTimestamp() != nil {
			continue
		}
		if reason, detail, since, bad := crossplaneInspectPackageConditions(p); bad {
			fsKey := "provider/" + name + "/" + reason
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, crossplaneUnhealthyMinAge, liveFirstSeen, log) {
				crossplaneRecordProviderDegraded(degradedProviders, name, reason)
				provRep.Flag(crossplaneProviderDegradedGauge, name+"/"+reason, []string{name, reason})
				summaryRep.Find(fmt.Sprintf("Provider/%s %s (%s)", name, reason, detail))
				if !em.Capped() {
					c.emitProviderWarning(ctx, em, p, name, reason, detail)
				}
			}
		}
	}

	// Scan ProviderRevisions for active unhealthy revisions.
	revToProvider := map[string]string{}
	revs, revErr := c.SafeAllUnstructured(ctx, crossplaneGVRProviderRevision)
	revScanFailed := revErr != nil && !kube.IsCRDAbsent(revErr)
	if revScanFailed && !apierrors.IsForbidden(revErr) {
		summaryRep.InfraErr(fmt.Errorf("list crossplane providerrevisions: %w", revErr))
	} else if revErr == nil {
		revs = slices.Clone(revs)
		slices.SortFunc(revs, func(a, b unstructured.Unstructured) int {
			return cmp.Compare(a.GetName(), b.GetName())
		})
		for i := range revs {
			rev := &revs[i]
			if rev.GetDeletionTimestamp() != nil {
				continue
			}
			provName := crossplaneRevisionOwnerProvider(rev, providerNames)
			if provName != "" {
				revToProvider[rev.GetName()] = provName
			}
			desired, _ := k8smeta.NestedString(rev.Object, "spec", "desiredState")
			if desired != "" && !strings.EqualFold(desired, "Active") {
				continue
			}
			if reason, detail, since, bad := crossplaneInspectPackageConditions(rev); bad {
				targetProv := cmp.Or(provName, rev.GetName())
				fsKey := "providerrev/" + rev.GetName() + "/" + reason
				if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, crossplaneUnhealthyMinAge, liveFirstSeen, log) {
					if _, already := degradedProviders[targetProv]; !already {
						crossplaneRecordProviderDegraded(degradedProviders, targetProv, reason)
						provRep.Flag(crossplaneProviderDegradedGauge, targetProv+"/"+reason, []string{targetProv, reason})
						summaryRep.Find(fmt.Sprintf("ProviderRevision/%s (%s: %s)", rev.GetName(), reason, detail))
						if !em.Capped() {
							refObj := rev
							if pObj := providerByName[targetProv]; pObj != nil {
								refObj = pObj
							}
							c.emitProviderWarning(ctx, em, refObj, targetProv, reason, detail)
						}
					}
				}
			}
		}
	}

	// Discover and scan Managed CRs for mass-delete cascades and auth-storm conditions.
	mrAllFailed, failedMRAuthProviders, holdBreakerProviders := c.scanManagedCRs(ctx, log, now, providerNames, providerByName, degradedProviders,
		liveFirstSeen, sc.Check.Emitted(), &massRep, &provRep, &summaryRep, em)

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if revScanFailed && strings.HasPrefix(k, "providerrev/") {
			return true
		}
		if strings.HasPrefix(k, "mr-auth/") {
			if mrAllFailed {
				return true
			}
			if failedMRAuthProviders[strings.TrimPrefix(k, "mr-auth/")] {
				return true
			}
		}
		return false
	})

	// Default-ON safe heal: bounce at most 1 wedged controller-owned provider pod.
	c.reconcileProviderPods(ctx, log, now, providerNames, degradedProviders, holdBreakerProviders, mrAllFailed, revToProvider)

	// Opt-in G5 CRD/OpenAPI pre-OOM budget check & Crossplane rollout pause.
	c.reconcileCrossplaneCRDBudget(ctx, log, now, providers, &summaryRep, em)

	massRep.Close(sc.Check.Emitted(), crossplaneMassDeleteGauge.DeleteLabelValues)
	provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
	return summaryRep.Verdict("crossplane resilience degraded: ", ", ")
}

func (c *crossplaneResilienceGuardCheck) safeListEach(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	opts metav1.ListOptions,
	fn func([]unstructured.Unstructured) error,
) (err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				err = apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
				return
			}
			panic(r)
		}
	}()
	return kube.ListEach(ctx, opts, kube.DynamicPage(c.Dyn.Resource(gvr)), fn)
}

func crossplaneInspectPackageConditions(obj *unstructured.Unstructured) (reason, detail string, since time.Time, bad bool) {
	installedCond, hasInstalled := k8smeta.FindConditionAt(obj.Object, "Installed", "status", "conditions")
	healthyCond, hasHealthy := k8smeta.FindConditionAt(obj.Object, "Healthy", "status", "conditions")

	var unhealthyCond k8smeta.Condition
	switch {
	case hasHealthy && healthyCond.Status == "False":
		unhealthyCond = healthyCond
		reason = crossplaneReasonProviderUnhealthy
	case hasInstalled && installedCond.Status == "False":
		unhealthyCond = installedCond
		reason = crossplaneReasonProviderNotInstalled
	default:
		return "", "", time.Time{}, false
	}

	if crossplaneIsAuthErrorText(unhealthyCond.Reason) || crossplaneIsAuthErrorText(unhealthyCond.Message) {
		reason = crossplaneReasonAuthStorm
	}
	detail = cmp.Or(unhealthyCond.Reason, unhealthyCond.Message, "False")
	return reason, detail, unhealthyCond.LastTransitionTime, true
}

var crossplaneAuthStatusCodeRe = regexp.MustCompile(`(?i)(?:(?:http(?:/[0-9.]+)?|status(?:\s+code)?|code|returned|response)[\s:=]+|(?:^|[\s(\[:=]))(?:401|403)(?:$|[\s)\],;:.])`)

func crossplaneIsAuthErrorText(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	for _, tok := range []string{
		"unauthorized",
		"forbidden",
		"authentication",
		"unauthenticated",
		"credentials",
		"invalidclienttokenid",
		"accessdenied",
		"expiredtoken",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return crossplaneAuthStatusCodeRe.MatchString(s)
}

func crossplaneRecordProviderDegraded(m map[string]string, provider, reason string) {
	if prev, ok := m[provider]; !ok || (prev != crossplaneReasonAuthStorm && reason == crossplaneReasonAuthStorm) {
		m[provider] = reason
	}
}

func crossplaneRevisionOwnerProvider(rev *unstructured.Unstructured, providerNames []string) string {
	for _, ref := range rev.GetOwnerReferences() {
		if ref.Kind == "Provider" && ref.Name != "" {
			return ref.Name
		}
	}
	if pkg := rev.GetLabels()[crossplanePackageLabel]; pkg != "" {
		for _, p := range providerNames {
			if pkg == p {
				return p
			}
		}
	}
	revName := rev.GetName()
	for _, p := range providerNames {
		if revName == p || strings.HasPrefix(revName, p+"-") {
			return p
		}
	}
	return ""
}
