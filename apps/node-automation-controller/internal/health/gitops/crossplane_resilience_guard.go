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
	json "encoding/json/v2"
	"fmt"
	"slices"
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
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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

	pauseEnabled bool

	// managedGVRsFn is an optional test seam overriding CRD-based discovery of
	// Managed CR GVRs.
	managedGVRsFn func(ctx context.Context) ([]crossplaneManagedGVR, error)

	managedCadence   probefw.HeavyCadence
	lastCascades     []crossplaneCascadeFinding
	lastMRAuthStorms map[string]string

	firstSeen      state.FirstSeenLedger
	massDeleteEmit state.GaugeLedger[string]
	providerEmit   state.GaugeLedger[string]
	pauseCooldown  state.CooldownSet
	eventCooldown  state.CooldownSet
}

// NewCrossplaneResilienceGuardCheck constructs the crossplane-resilience-guard
// check, resolving NODE_AUTOMATION_CROSSPLANE_PAUSE_ENABLED (default true) once
// at construction.
func NewCrossplaneResilienceGuardCheck(d *probefw.Deps) probefw.Check {
	return &crossplaneResilienceGuardCheck{
		Deps:           d,
		pauseEnabled:   envx.Gate(crossplanePauseEnv, true),
		managedCadence: probefw.HeavyCadence{Interval: probefw.HeavyScanInterval},
	}
}

func (c *crossplaneResilienceGuardCheck) Run(ctx context.Context) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCrossplaneResilienceGuard)
	if r := c.RequireDyn("crossplane resilience guard"); r != nil {
		return *r
	}
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, crossplaneEventCooldown)
	c.pauseCooldown.PruneExpired(now, crossplanePauseCooldown)

	var massRep, provRep, summaryRep probefw.SweepReport
	providers, err := c.safeAllUnstructured(ctx, crossplaneGVRProvider)
	switch {
	case kube.IsCRDAbsent(err):
		c.firstSeen.Prune(func(string) bool { return false })
		c.managedCadence.Reset()
		c.lastCascades = nil
		c.lastMRAuthStorms = nil
		massRep.Close(&c.massDeleteEmit, crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
		return probefw.Result{Pass: true}
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: crossplane providers list skipped (403)", "error", err)
		massRep.CarryLedgerTo(&c.massDeleteEmit, "provider list forbidden (403)", &summaryRep, nil)
		provRep.CarryLedgerTo(&c.providerEmit, "provider list forbidden (403)", &summaryRep, nil)
		massRep.Close(&c.massDeleteEmit, crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
		return summaryRep.Verdict("crossplane resilience degraded: ", ", ")
	case err != nil:
		massRep.CarryLedgerTo(&c.massDeleteEmit, "provider list error", &summaryRep, nil)
		provRep.CarryLedgerTo(&c.providerEmit, "provider list error", &summaryRep, nil)
		massRep.Close(&c.massDeleteEmit, crossplaneMassDeleteGauge.DeleteLabelValues)
		provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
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
	eventsEmitted := 0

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
				if eventsEmitted < crossplaneMaxEvents {
					if c.emitProviderWarning(ctx, log, now, p, name, reason, detail) {
						eventsEmitted++
					}
				}
			}
		}
	}

	// Scan ProviderRevisions for active unhealthy revisions.
	revToProvider := map[string]string{}
	revs, revErr := c.safeAllUnstructured(ctx, crossplaneGVRProviderRevision)
	revScanFailed := revErr != nil && !kube.IsCRDAbsent(revErr)
	if revScanFailed && !apierrors.IsForbidden(revErr) {
		summaryRep.InfraErr(fmt.Errorf("list crossplane providerrevisions: %w", revErr))
	} else if revErr == nil {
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
			desired, _ := kube.NestedString(rev.Object, "spec", "desiredState")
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
						if eventsEmitted < crossplaneMaxEvents {
							refObj := rev
							if pObj := providerByName[targetProv]; pObj != nil {
								refObj = pObj
							}
							if c.emitProviderWarning(ctx, log, now, refObj, targetProv, reason, detail) {
								eventsEmitted++
							}
						}
					}
				}
			}
		}
	}

	// Discover and scan Managed CRs for mass-delete cascades and auth-storm conditions.
	mrAllFailed, failedMRAuthProviders := c.scanManagedCRs(ctx, log, now, providerNames, providerByName, degradedProviders,
		liveFirstSeen, &massRep, &provRep, &summaryRep, &eventsEmitted)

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
	c.reconcileProviderPods(ctx, log, now, providerNames, degradedProviders, revToProvider)

	massRep.Close(&c.massDeleteEmit, crossplaneMassDeleteGauge.DeleteLabelValues)
	provRep.Close(&c.providerEmit, crossplaneProviderDegradedGauge.DeleteLabelValues)
	return summaryRep.Verdict("crossplane resilience degraded: ", ", ")
}

func (c *crossplaneResilienceGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				items = nil
				err = apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
				return
			}
			panic(r)
		}
	}()
	return c.AllUnstructured(ctx, gvr)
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
	installedCond, hasInstalled := kube.FindConditionAt(obj.Object, "Installed", "status", "conditions")
	healthyCond, hasHealthy := kube.FindConditionAt(obj.Object, "Healthy", "status", "conditions")

	var unhealthyCond kube.Condition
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

func crossplaneIsAuthErrorText(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	for _, tok := range []string{
		"unauthorized",
		"forbidden",
		"authentication",
		"credentials",
		"invalidclienttokenid",
		"accessdenied",
		"expiredtoken",
		"auth",
		"401",
		"403",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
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

func (c *crossplaneResilienceGuardCheck) discoverManagedGVRs(ctx context.Context, log logr.Logger, providerNames []string) ([]crossplaneManagedGVR, error) {
	if c.managedGVRsFn != nil {
		return c.managedGVRsFn(ctx)
	}
	var out []crossplaneManagedGVR
	err := c.safeListEach(ctx, kube.GVRCustomResourceDefinition, metav1.ListOptions{
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
	}, func(page []unstructured.Unstructured) error {
		for i := range page {
			crd := &page[i]
			if crd.GetDeletionTimestamp() != nil {
				continue
			}
			mg, ok := crossplaneCRDToManagedGVR(crd, providerNames)
			if ok {
				out = append(out, mg)
			}
		}
		return nil
	})
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
			return nil, nil
		}
		return nil, err
	}
	slices.SortFunc(out, func(a, b crossplaneManagedGVR) int {
		if x := cmp.Compare(a.GVR.Group, b.GVR.Group); x != 0 {
			return x
		}
		if x := cmp.Compare(a.GVR.Version, b.GVR.Version); x != 0 {
			return x
		}
		return cmp.Compare(a.GVR.Resource, b.GVR.Resource)
	})
	if len(out) > crossplaneMaxManagedGVRs {
		log.Info("WARN: crossplane managed CRD list truncated at cap",
			"total", len(out), "cap", crossplaneMaxManagedGVRs)
		out = out[:crossplaneMaxManagedGVRs]
	}
	return out, nil
}

func crossplaneCRDToManagedGVR(crd *unstructured.Unstructured, providerNames []string) (crossplaneManagedGVR, bool) {
	group, _ := kube.NestedString(crd.Object, "spec", "group")
	plural, _ := kube.NestedString(crd.Object, "spec", "names", "plural")
	kind, _ := kube.NestedString(crd.Object, "spec", "names", "kind")
	if group == "" || plural == "" || kind == "" {
		return crossplaneManagedGVR{}, false
	}

	labels := crd.GetLabels()
	provider := labels[crossplaneProviderLabel]
	hasProviderLabel := provider != ""
	hasManagedCategory := false
	if cats, ok := kube.NestedStringSlice(crd.Object, "spec", "names", "categories"); ok {
		for _, cat := range cats {
			if strings.EqualFold(cat, "managed") {
				hasManagedCategory = true
				break
			}
		}
	}
	if !hasProviderLabel && !hasManagedCategory {
		return crossplaneManagedGVR{}, false
	}

	version := crossplaneServedManagedVersion(crd)
	if version == "" {
		return crossplaneManagedGVR{}, false
	}
	if provider == "" {
		provider = crossplaneGuessProviderFromGroup(group, providerNames)
	}
	scope, _ := kube.NestedString(crd.Object, "spec", "scope")
	return crossplaneManagedGVR{
		GVR: schema.GroupVersionResource{
			Group:    group,
			Version:  version,
			Resource: plural,
		},
		Kind:       kind,
		Provider:   provider,
		Namespaced: strings.EqualFold(scope, "Namespaced"),
	}, true
}

func crossplaneServedManagedVersion(crd *unstructured.Unstructured) string {
	rawVersions, ok := kube.NestedSlice(crd.Object, "spec", "versions")
	if !ok {
		return ""
	}
	fallbackVer := ""
	for _, rv := range rawVersions {
		vm, ok := rv.(map[string]any)
		if !ok {
			continue
		}
		name, _ := kube.NestedString(vm, "name")
		if name == "" {
			continue
		}
		served, hasServed := kube.NestedBool(vm, "served")
		if hasServed && !served {
			continue
		}
		storage, _ := kube.NestedBool(vm, "storage")
		if storage {
			return name
		}
		if fallbackVer == "" {
			fallbackVer = name
		}
	}
	return fallbackVer
}

func crossplaneGuessProviderFromGroup(group string, providerNames []string) string {
	for _, p := range providerNames {
		// e.g. provider-aws-s3 / provider-aws matching s3.aws.upbound.io or ec2.aws.crossplane.io
		suffix := strings.TrimPrefix(p, "provider-")
		if suffix != "" && strings.Contains(group, suffix) {
			return p
		}
	}
	return group
}

func crossplaneManagedCRListOpts() metav1.ListOptions {
	return metav1.ListOptions{
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
	}
}

type crossplaneCascadeGroup struct {
	provider      string
	kind          string
	gvr           schema.GroupVersionResource
	deletingCount int
	firstDeleting *unstructured.Unstructured
	unpausedCRs   []*unstructured.Unstructured
}

func (c *crossplaneResilienceGuardCheck) scanManagedCRs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	providerNames []string,
	providerByName map[string]*unstructured.Unstructured,
	degradedProviders map[string]string,
	liveFirstSeen map[string]bool,
	massRep *probefw.SweepReport,
	provRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) (allFailed bool, failedProviders map[string]bool) {
	if due, _ := c.managedCadence.Due(now); !due {
		c.emitCachedManagedFindings(degradedProviders, massRep, provRep, summaryRep)
		return true, nil
	}

	gvrs, err := c.discoverManagedGVRs(ctx, log, providerNames)
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("discover crossplane managed CRDs: %w", err))
		massRep.CarryLedgerTo(&c.massDeleteEmit, "managed CRD discovery error", summaryRep, nil)
		return true, nil
	}

	var cascades []*crossplaneCascadeGroup
	authStormProviders := map[string]string{}
	failedProviders = map[string]bool{}
	anyListInfraErr := false

	for _, mg := range gvrs {
		grp := &crossplaneCascadeGroup{
			provider: cmp.Or(mg.Provider, "crossplane"),
			kind:     mg.Kind,
			gvr:      mg.GVR,
		}
		listErr := c.safeListEach(ctx, mg.GVR, crossplaneManagedCRListOpts(), func(page []unstructured.Unstructured) error {
			for i := range page {
				// Copy element so pointer remains valid across pages.
				item := page[i]
				delPolicy, _ := kube.NestedString(item.Object, "spec", "deletionPolicy")
				if item.GetDeletionTimestamp() != nil && !strings.EqualFold(delPolicy, "Orphan") {
					grp.deletingCount++
					if grp.firstDeleting == nil {
						grp.firstDeleting = &item
					}
				}
				if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, &item, crossplanePausedAnno)), "true") {
					grp.unpausedCRs = append(grp.unpausedCRs, &item)
				}
				if cond, ok := kube.FindConditionAt(item.Object, "Synced", "status", "conditions"); ok &&
					cond.Status == "False" &&
					(crossplaneIsAuthErrorText(cond.Reason) || crossplaneIsAuthErrorText(cond.Message)) {
					fsKey := "mr-auth/" + grp.provider
					if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, cond.LastTransitionTime, now, crossplaneUnhealthyMinAge, liveFirstSeen, log) {
						authStormProviders[grp.provider] = cmp.Or(cond.Reason, cond.Message)
					}
				}
			}
			return nil
		})
		if listErr != nil {
			if kube.IsCRDAbsent(listErr) {
				continue
			}
			failedProviders[grp.provider] = true
			if apierrors.IsForbidden(listErr) {
				continue
			}
			anyListInfraErr = true
			summaryRep.InfraErr(fmt.Errorf("list %s: %w", mg.GVR.Resource, listErr))
			massRep.CarryLedgerTo(&c.massDeleteEmit, mg.Kind+" list error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == grp.provider && lv[1] == grp.kind
			})
			continue
		}
		if grp.deletingCount >= crossplaneMassDeleteThreshold {
			cascades = append(cascades, grp)
		}
	}

	// Emit auth-storm signals discovered via Managed CRs if provider wasn't already flagged with auth_storm.
	authProvNames := make([]string, 0, len(authStormProviders))
	for p := range authStormProviders {
		authProvNames = append(authProvNames, p)
	}
	slices.Sort(authProvNames)
	for _, prov := range authProvNames {
		if degradedProviders[prov] == crossplaneReasonAuthStorm {
			continue
		}
		crossplaneRecordProviderDegraded(degradedProviders, prov, crossplaneReasonAuthStorm)
		detail := authStormProviders[prov]
		provRep.Flag(crossplaneProviderDegradedGauge, prov+"/"+crossplaneReasonAuthStorm, []string{prov, crossplaneReasonAuthStorm})
		summaryRep.Find(fmt.Sprintf("Provider/%s %s (%s)", prov, crossplaneReasonAuthStorm, detail))
		if *eventsEmitted < crossplaneMaxEvents {
			if pObj := providerByName[prov]; pObj != nil {
				if c.emitProviderWarning(ctx, log, now, pObj, prov, crossplaneReasonAuthStorm, detail) {
					*eventsEmitted++
				}
			}
		}
	}

	// Handle mass-delete cascades and fail-safe auto-pause.
	slices.SortFunc(cascades, func(a, b *crossplaneCascadeGroup) int {
		if x := cmp.Compare(a.provider, b.provider); x != 0 {
			return x
		}
		return cmp.Compare(a.kind, b.kind)
	})
	cachedCascades := make([]crossplaneCascadeFinding, 0, len(cascades))
	for _, grp := range cascades {
		cachedCascades = append(cachedCascades, crossplaneCascadeFinding{
			provider:      grp.provider,
			kind:          grp.kind,
			deletingCount: grp.deletingCount,
		})
		tupleKey := grp.provider + "/" + grp.kind
		massRep.Flag(crossplaneMassDeleteGauge, tupleKey, []string{grp.provider, grp.kind})
		summaryRep.Find(fmt.Sprintf("%s/%s mass-delete (%d deleting)", grp.provider, grp.kind, grp.deletingCount))

		if *eventsEmitted < crossplaneMaxEvents {
			refObj := grp.firstDeleting
			if pObj := providerByName[grp.provider]; pObj != nil {
				refObj = pObj
			}
			if refObj != nil {
				if c.emitMassDeleteWarning(ctx, log, now, refObj, grp.provider, grp.kind, grp.deletingCount) {
					*eventsEmitted++
				}
			}
		}

		if c.pauseEnabled && len(grp.unpausedCRs) > 0 {
			c.pauseManagedCRs(ctx, log, now, grp)
		}
	}

	if !anyListInfraErr {
		c.lastCascades = cachedCascades
		c.lastMRAuthStorms = authStormProviders
		c.managedCadence.Record(now, probefw.Result{Pass: len(cachedCascades) == 0 && len(authStormProviders) == 0})
	}
	return false, failedProviders
}

func (c *crossplaneResilienceGuardCheck) emitCachedManagedFindings(
	degradedProviders map[string]string,
	massRep *probefw.SweepReport,
	provRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if len(c.lastMRAuthStorms) > 0 {
		authProvNames := make([]string, 0, len(c.lastMRAuthStorms))
		for p := range c.lastMRAuthStorms {
			authProvNames = append(authProvNames, p)
		}
		slices.Sort(authProvNames)
		for _, prov := range authProvNames {
			if degradedProviders[prov] == crossplaneReasonAuthStorm {
				continue
			}
			crossplaneRecordProviderDegraded(degradedProviders, prov, crossplaneReasonAuthStorm)
			detail := c.lastMRAuthStorms[prov]
			provRep.Flag(crossplaneProviderDegradedGauge, prov+"/"+crossplaneReasonAuthStorm, []string{prov, crossplaneReasonAuthStorm})
			summaryRep.Find(fmt.Sprintf("Provider/%s %s (%s)", prov, crossplaneReasonAuthStorm, detail))
		}
	}
	for _, cf := range c.lastCascades {
		tupleKey := cf.provider + "/" + cf.kind
		massRep.Flag(crossplaneMassDeleteGauge, tupleKey, []string{cf.provider, cf.kind})
		summaryRep.Find(fmt.Sprintf("%s/%s mass-delete (%d deleting)", cf.provider, cf.kind, cf.deletingCount))
	}
}

func (c *crossplaneResilienceGuardCheck) pauseManagedCRs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	grp *crossplaneCascadeGroup,
) {
	slices.SortFunc(grp.unpausedCRs, func(a, b *unstructured.Unstructured) int {
		if x := cmp.Compare(a.GetNamespace(), b.GetNamespace()); x != 0 {
			return x
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})

	groupKey := "pause/" + grp.provider + "/" + grp.kind
	proceed, unverifiable := c.HealAllowed(ctx, log, &c.pauseCooldown, groupKey, crossplanePauseCooldown, now)
	if unverifiable {
		metrics.IncError(c.Name)
		return
	}
	if !proceed {
		return
	}

	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				crossplanePausedAnno: "true",
			},
		},
	})
	if err != nil {
		heal.RefundGrant(now)
		metrics.IncError(c.Name)
		return
	}

	limit := min(len(grp.unpausedCRs), crossplaneMaxPausePerSweep)
	paused := 0
	grantConsumed := false

	for _, cr := range grp.unpausedCRs[:limit] {
		ns, name := cr.GetNamespace(), cr.GetName()
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           cr,
			Action:        "crossplane-pause-managed-cr",
			Now:           now,
			BudgetGranted: false,
		}, func(pctx context.Context) error {
			if ns != "" {
				_, err := c.Dyn.Resource(grp.gvr).Namespace(ns).Patch(
					pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
				return err
			}
			_, err := c.Dyn.Resource(grp.gvr).Patch(
				pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) || apierrors.IsAlreadyExists(perr) {
				if apierrors.IsForbidden(perr) {
					log.V(1).Info("WARN: crossplane auto-pause forbidden (403)", "kind", grp.kind, "name", name)
					break
				}
				continue
			}
			grantConsumed = true
			metrics.IncError(c.Name)
			log.Error(perr, "crossplane Managed CR auto-pause failed", "kind", grp.kind, "namespace", ns, "name", name)
			continue
		}
		if !executed {
			if heal.IsDryRunContext(ctx) {
				break
			}
			continue
		}
		grantConsumed = true
		paused++
		kube.RecordAnnoPatch(ctx, cr, patch)
	}

	if !grantConsumed {
		heal.RefundGrant(now)
	}
	if paused > 0 {
		c.pauseCooldown.Stamp(groupKey, now)
		c.InvalidateUnstructuredGVR(ctx, grp.gvr)
		log.Info("ACTION: auto-paused Crossplane Managed CRs to halt mass-delete cascade",
			"provider", grp.provider, "kind", grp.kind, "paused", paused, "deleting", grp.deletingCount)
	}
}

func (c *crossplaneResilienceGuardCheck) reconcileProviderPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	providerNames []string,
	degradedProviders map[string]string,
	revToProvider map[string]string,
) {
	pods, err := c.AllPods(ctx)
	if err != nil {
		return
	}

	// Clear target breaker history for healthy providers.
	for _, prov := range providerNames {
		if _, deg := degradedProviders[prov]; !deg {
			for i := range pods {
				p := &pods[i]
				if crossplanePodMatchesProvider(p, prov, revToProvider) {
					heal.RecordTargetHealthy(CheckNameCrossplaneResilienceGuard, kube.PodControllerKey(p))
				}
			}
		}
	}

	if len(degradedProviders) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — crossplane provider bounce skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	var candidates []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || metav1.GetControllerOf(p) == nil {
			continue
		}
		if p.Spec.NodeName == "" {
			continue
		}
		node := nodeByName[p.Spec.NodeName]
		if node == nil || !kube.NodeReady(node) {
			continue
		}
		for prov := range degradedProviders {
			if crossplanePodMatchesProvider(p, prov, revToProvider) {
				candidates = append(candidates, p)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if x := a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time); x != 0 {
			return x
		}
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameCrossplaneResilienceGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, crossplaneHealCooldown, now) {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameCrossplaneResilienceGuard, targetKey, now); !allowed {
			log.Info("DEFER: crossplane provider bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}
		deleted := c.DeletePodHeal(ctx, log, CheckNameCrossplaneResilienceGuard, targetKey, pod, crossplaneHealCooldown, now)
		if !deleted {
			heal.RefundTarget(CheckNameCrossplaneResilienceGuard, targetKey, now)
			if heal.IsDryRunContext(ctx) {
				return
			}
			continue
		}
		return
	}
}

func crossplanePodMatchesProvider(p *corev1.Pod, provider string, revToProvider map[string]string) bool {
	if p.Labels[crossplaneProviderLabel] == provider {
		return true
	}
	if rev := p.Labels[crossplaneRevisionLabel]; rev != "" {
		if revToProvider[rev] == provider || rev == provider || strings.HasPrefix(rev, provider+"-") {
			return true
		}
	}
	return strings.HasPrefix(p.Name, provider+"-")
}

func (c *crossplaneResilienceGuardCheck) emitProviderWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	obj *unstructured.Unstructured,
	provider, reason, detail string,
) bool {
	eventNS := cmp.Or(obj.GetNamespace(), "crossplane-system")
	cdKey := "crossplane.provider." + provider + "." + reason
	note := fmt.Sprintf("Crossplane provider %s degraded (%s: %s)", provider, reason, detail)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, crossplaneEventCooldown, now, kube.WarningEvent{
		Namespace: eventNS,
		Regarding: corev1.ObjectReference{
			APIVersion: obj.GetAPIVersion(),
			Kind:       obj.GetKind(),
			Namespace:  obj.GetNamespace(),
			Name:       obj.GetName(),
			UID:        obj.GetUID(),
		},
		Reason:            crossplaneEventProviderDegraded,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameCrossplaneResilienceGuard),
	})
}

func (c *crossplaneResilienceGuardCheck) emitMassDeleteWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	obj *unstructured.Unstructured,
	provider, kind string,
	deletingCount int,
) bool {
	eventNS := cmp.Or(obj.GetNamespace(), "crossplane-system")
	cdKey := "crossplane.massdelete." + provider + "." + kind
	note := fmt.Sprintf("Crossplane mass-delete cascade detected: %d %s CRs for provider %s deleting with deletionPolicy != Orphan",
		deletingCount, kind, provider)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, crossplaneEventCooldown, now, kube.WarningEvent{
		Namespace: eventNS,
		Regarding: corev1.ObjectReference{
			APIVersion: obj.GetAPIVersion(),
			Kind:       obj.GetKind(),
			Namespace:  obj.GetNamespace(),
			Name:       obj.GetName(),
			UID:        obj.GetUID(),
		},
		Reason:            crossplaneEventMassDelete,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameCrossplaneResilienceGuard),
	})
}
