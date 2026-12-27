// crossplane_resilience_guard_managed.go — CRD discovery and managed-CR cascade scans for crossplane-resilience-guard.
// Split from crossplane_resilience_guard.go.
package gitops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sync/errgroup"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *crossplaneResilienceGuardCheck) discoverManagedGVRs(ctx context.Context, log logr.Logger, providerNames []string) ([]crossplaneManagedGVR, error) {
	if c.managedGVRsFn != nil {
		return c.managedGVRsFn(ctx)
	}
	crds, err := c.AllCRDs(ctx)
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []crossplaneManagedGVR
	for i := range crds {
		crd := &crds[i]
		if crd.DeletionTimestamp != nil {
			continue
		}
		if mg, ok := crossplaneTypedCRDToManagedGVR(crd, providerNames); ok {
			out = append(out, mg)
		}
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
	var typed apiextensionsv1.CustomResourceDefinition
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(crd.Object, &typed); err != nil {
		return crossplaneManagedGVR{}, false
	}
	return crossplaneTypedCRDToManagedGVR(&typed, providerNames)
}

func crossplaneTypedCRDToManagedGVR(crd *apiextensionsv1.CustomResourceDefinition, providerNames []string) (crossplaneManagedGVR, bool) {
	group := crd.Spec.Group
	plural := crd.Spec.Names.Plural
	kind := crd.Spec.Names.Kind
	if group == "" || plural == "" || kind == "" {
		return crossplaneManagedGVR{}, false
	}

	provider := crd.Labels[crossplaneProviderLabel]
	hasProviderLabel := provider != ""
	hasManagedCategory := false
	for _, cat := range crd.Spec.Names.Categories {
		if strings.EqualFold(cat, "managed") {
			hasManagedCategory = true
			break
		}
	}
	if !hasProviderLabel && !hasManagedCategory {
		return crossplaneManagedGVR{}, false
	}

	version := crossplaneServedTypedManagedVersion(crd)
	if version == "" {
		return crossplaneManagedGVR{}, false
	}
	if provider == "" {
		provider = crossplaneGuessProviderFromGroup(group, providerNames)
	}
	return crossplaneManagedGVR{
		GVR: schema.GroupVersionResource{
			Group:    group,
			Version:  version,
			Resource: plural,
		},
		Kind:       kind,
		Provider:   provider,
		Namespaced: crd.Spec.Scope == apiextensionsv1.NamespaceScoped,
	}, true
}

func crossplaneServedTypedManagedVersion(crd *apiextensionsv1.CustomResourceDefinition) string {
	fallbackVer := ""
	for _, v := range crd.Spec.Versions {
		if v.Name == "" || !v.Served {
			continue
		}
		if v.Storage {
			return v.Name
		}
		if fallbackVer == "" {
			fallbackVer = v.Name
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
	massDeleteEmit *state.GaugeLedger[string],
	massRep *probefw.SweepReport,
	provRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) (allFailed bool, failedProviders map[string]bool, holdBreakerProviders map[string]bool) {
	if c.managedCadence.StaggerKey == "" {
		c.managedCadence.StaggerKey = CheckNameCrossplaneResilienceGuard
	}
	if due, _ := c.managedCadence.DueIn(ctx, now); !due {
		c.emitCachedManagedFindings(degradedProviders, massRep, provRep, summaryRep)
		hold := make(map[string]bool, len(c.lastMRAuthStorms))
		for prov := range c.lastMRAuthStorms {
			hold[prov] = true
		}
		return true, nil, hold
	}

	gvrs, err := c.discoverManagedGVRs(ctx, log, providerNames)
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("discover crossplane managed CRDs: %w", err))
		massRep.CarryLedgerTo(massDeleteEmit, "managed CRD discovery error", summaryRep, nil)
		return true, nil, nil
	}

	var cascades []*crossplaneCascadeGroup
	authStormProviders := map[string]string{}
	failedProviders = map[string]bool{}
	holdBreakerProviders = map[string]bool{}
	anyListInfraErr := false

	type gvrAuthObs struct {
		provider string
		detail   string
		since    time.Time
	}
	type gvrScanResult struct {
		grp     *crossplaneCascadeGroup
		listErr error
		authObs []gvrAuthObs
	}

	results := make([]gvrScanResult, len(gvrs))
	var eg errgroup.Group
	eg.SetLimit(4)
	for i, mg := range gvrs {
		eg.Go(func() error {
			grp := &crossplaneCascadeGroup{
				provider: cmp.Or(mg.Provider, "crossplane"),
				kind:     mg.Kind,
				gvr:      mg.GVR,
			}
			defer func() {
				if r := recover(); r != nil {
					results[i] = gvrScanResult{
						grp:     grp,
						listErr: fmt.Errorf("managed CR scan %s panicked: %v", mg.GVR.Resource, r),
					}
				}
			}()
			var authObs []gvrAuthObs
			listErr := c.safeListEach(ctx, mg.GVR, crossplaneManagedCRListOpts(), func(page []unstructured.Unstructured) error {
				for j := range page {
					item := &page[j]
					delPolicy, _ := k8smeta.NestedString(item.Object, "spec", "deletionPolicy")
					if item.GetDeletionTimestamp() != nil && !strings.EqualFold(delPolicy, "Orphan") {
						grp.deletingCount++
						if grp.firstDeleting == nil {
							copyItem := item.DeepCopy()
							grp.firstDeleting = copyItem
						}
					}
					if cond, ok := k8smeta.FindConditionAt(item.Object, "Synced", "status", "conditions"); ok &&
						cond.Status == "False" &&
						(crossplaneIsAuthErrorText(cond.Reason) || crossplaneIsAuthErrorText(cond.Message)) {
						authObs = append(authObs, gvrAuthObs{
							provider: grp.provider,
							detail:   cmp.Or(cond.Reason, cond.Message),
							since:    cond.LastTransitionTime,
						})
					}
				}
				return nil
			})
			results[i] = gvrScanResult{
				grp:     grp,
				listErr: listErr,
				authObs: authObs,
			}
			return nil
		})
	}
	_ = eg.Wait()

	for i, mg := range gvrs {
		res := results[i]
		grp := res.grp
		if res.listErr != nil {
			if kube.IsCRDAbsent(res.listErr) {
				continue
			}
			failedProviders[grp.provider] = true
			holdBreakerProviders[grp.provider] = true
			massRep.CarryLedgerTo(massDeleteEmit, mg.Kind+" list error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == grp.provider && lv[1] == grp.kind
			})
			provRep.CarryLedgerTo(&c.providerEmit, mg.Kind+" list error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == grp.provider && lv[1] == crossplaneReasonAuthStorm
			})
			if apierrors.IsForbidden(res.listErr) {
				continue
			}
			anyListInfraErr = true
			summaryRep.InfraErr(fmt.Errorf("list %s: %w", mg.GVR.Resource, res.listErr))
			continue
		}
		for _, obs := range res.authObs {
			fsKey := "mr-auth/" + obs.provider
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, obs.since, now, crossplaneUnhealthyMinAge, liveFirstSeen, log) {
				authStormProviders[obs.provider] = obs.detail
			}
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
		if !em.Capped() {
			if pObj := providerByName[prov]; pObj != nil {
				c.emitProviderWarning(ctx, em, pObj, prov, crossplaneReasonAuthStorm, detail)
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

		if !em.Capped() {
			refObj := grp.firstDeleting
			if pObj := providerByName[grp.provider]; pObj != nil {
				refObj = pObj
			}
			if refObj != nil {
				c.emitMassDeleteWarning(ctx, em, refObj, grp.provider, grp.kind, grp.deletingCount)
			}
		}

		if c.pauseEnabled {
			c.collectUnpausedCRsForCascade(ctx, log, grp)
			if len(grp.unpausedCRs) > 0 {
				c.pauseManagedCRs(ctx, log, now, grp)
			}
		}
	}

	for prov, detail := range c.lastMRAuthStorms {
		if failedProviders[prov] {
			if _, ok := authStormProviders[prov]; !ok {
				authStormProviders[prov] = detail
				if degradedProviders[prov] == "" {
					crossplaneRecordProviderDegraded(degradedProviders, prov, crossplaneReasonAuthStorm)
					provRep.Flag(crossplaneProviderDegradedGauge, prov+"/"+crossplaneReasonAuthStorm, []string{prov, crossplaneReasonAuthStorm})
					summaryRep.Find(fmt.Sprintf("Provider/%s %s (%s)", prov, crossplaneReasonAuthStorm, detail))
				}
			}
		}
	}
	if !anyListInfraErr {
		c.lastCascades = cachedCascades
		c.lastMRAuthStorms = authStormProviders
		c.managedCadence.Record(now, probefw.Result{Pass: len(cachedCascades) == 0 && len(authStormProviders) == 0})
	}
	return false, failedProviders, holdBreakerProviders
}

var errCrossplaneUnpausedCapReached = errors.New("crossplane unpaused collection cap reached")

// collectUnpausedCRsForCascade re-streams only a GVR that hit the cascade
// threshold so normal healthy sweeps do not retain unpaused CRs in heap (R7a),
// stopping as soon as crossplaneMaxPausePerSweep (50) candidates are buffered.
func (c *crossplaneResilienceGuardCheck) collectUnpausedCRsForCascade(
	ctx context.Context,
	log logr.Logger,
	grp *crossplaneCascadeGroup,
) {
	unpaused := make([]*unstructured.Unstructured, 0, crossplaneMaxPausePerSweep)
	err := c.safeListEach(ctx, grp.gvr, crossplaneManagedCRListOpts(), func(page []unstructured.Unstructured) error {
		for j := range page {
			item := page[j]
			if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, &item, crossplanePausedAnno)), "true") {
				unpaused = append(unpaused, &item)
				if len(unpaused) >= crossplaneMaxPausePerSweep {
					return errCrossplaneUnpausedCapReached
				}
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errCrossplaneUnpausedCapReached) {
		log.Info("WARN: collect unpaused crossplane CRs for cascade failed",
			"gvr", grp.gvr.Resource, "error", err)
		return
	}
	grp.unpausedCRs = unpaused
}

func (c *crossplaneResilienceGuardCheck) emitCachedManagedFindings(
	liveDegradedProviders map[string]string,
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
			if liveDegradedProviders[prov] == crossplaneReasonAuthStorm {
				continue
			}
			// Emit gauge/finding only; NEVER mutate liveDegradedProviders from
			// cached managed findings so recovered providers are not bounced again
			// between 30m managedCadence windows.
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
