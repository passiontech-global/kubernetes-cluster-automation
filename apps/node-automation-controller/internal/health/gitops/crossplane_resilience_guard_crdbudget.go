// crossplane_resilience_guard_crdbudget.go — G5 opt-in cluster aggregate CRD
// count/OpenAPI size budget guard and Crossplane rollout pause.
//
// Computes cluster aggregate CRD count and total CRD serialized size using
// cached AllCRDs + CRDSize side-table (zero cross-package import from
// watchdogs/sprawl). When NODE_AUTOMATION_CROSSPLANE_CRD_BUDGET_PAUSE_ENABLED
// is true (opt-in, default false) and aggregate CRD count or bytes exceed the
// pre-OOM budget threshold, suspends matching Crossplane HelmReleases
// (spec.suspend=true) and pauses Providers (crossplane.io/paused="true") with
// restore annotations under FluxPatchGate, TargetBreaker, dry-run, and
// fail-graceful 403/404 handling, escalating to holmesgpt-bridge.
// NEVER deletes any installed CRD.
package gitops

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	crossplaneCRDBudgetPauseEnv = "NODE_AUTOMATION_CROSSPLANE_CRD_BUDGET_PAUSE_ENABLED"

	crossplaneCRDBudgetMaxCount   = 400
	crossplaneCRDBudgetMaxBytes   = int64(128 * 1024 * 1024) // 128 MiB raw CRD/OpenAPI pre-OOM budget
	crossplaneCRDGetMissThreshold = 10
	crossplaneCRDFallbackPageSize = int64(25)

	crossplaneCRDBudgetPauseAnno         = "passiontech.dev/crossplane-crd-budget-paused"
	crossplaneCRDBudgetPrevSuspendAnno   = "passiontech.dev/crossplane-crd-budget-prev-suspend"
	crossplaneCRDBudgetPrevPausedAnno    = "passiontech.dev/crossplane-crd-budget-prev-paused"
	crossplaneCRDBudgetPauseCooldown     = 30 * time.Minute
	crossplaneCRDBudgetMaxPausesPerSweep = 10
)

var (
	crossplaneClusterCRDCountGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_crossplane_cluster_crd_count",
		Help: "Total installed CustomResourceDefinitions observed when checking Crossplane pre-OOM OpenAPI budget.",
	})

	crossplaneClusterCRDBytesGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_crossplane_cluster_crd_bytes",
		Help: "Aggregate serialized CRD/OpenAPI bytes observed when checking Crossplane pre-OOM budget.",
	})

	crossplaneCRDBudgetExceededGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_crossplane_crd_budget_exceeded",
		Help: "1 while cluster aggregate CRD count or OpenAPI bytes exceed the Crossplane pre-OOM budget threshold.",
	}, []string{"reason"})

	crossplaneCRDBudgetPausesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_crossplane_crd_budget_pauses_total",
		Help: "Cumulative Crossplane HelmRelease/Provider rollouts paused due to CRD pre-OOM budget.",
	}, []string{"kind"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		crossplaneClusterCRDCountGauge,
		crossplaneClusterCRDBytesGauge,
		crossplaneCRDBudgetExceededGauge,
		crossplaneCRDBudgetPausesTotal,
	)
}

func (c *crossplaneResilienceGuardCheck) reconcileCrossplaneCRDBudget(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	providers []unstructured.Unstructured,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	var crdRep probefw.SweepReport
	crds, err := c.AllCRDs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("WARN: AllCRDs skipped for Crossplane CRD budget", "error", err)
			crdRep.CarryLedgerTo(&c.crdBudgetEmit, "crd list skipped", summaryRep, nil)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list CRDs for crossplane pre-OOM budget: %w", err))
			crdRep.CarryLedgerTo(&c.crdBudgetEmit, "crd list error", summaryRep, nil)
		}
		crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)
		return
	}

	sizeIdx := c.CRDSize
	if sizeIdx == nil {
		sizeIdx = kube.CRDSizeIndex
	}
	crdCount := len(crds)
	totalBytes := c.computeClusterCRDBytes(ctx, log, crds, sizeIdx)

	crossplaneClusterCRDCountGauge.Set(float64(crdCount))
	crossplaneClusterCRDBytesGauge.Set(float64(totalBytes))

	exceedCount := crdCount > crossplaneCRDBudgetMaxCount
	exceedBytes := totalBytes > crossplaneCRDBudgetMaxBytes
	if !exceedCount && !exceedBytes {
		crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)
		return
	}

	if exceedCount {
		detail := fmt.Sprintf("cluster CRD count %d>%d pre-OOM budget (totalBytes=%d)",
			crdCount, crossplaneCRDBudgetMaxCount, totalBytes)
		crdRep.Flag(crossplaneCRDBudgetExceededGauge, "count", []string{"count"})
		summaryRep.Find(detail)
	}
	if exceedBytes {
		detail := fmt.Sprintf("cluster CRD OpenAPI size %dMiB>%dMiB pre-OOM budget (crds=%d)",
			totalBytes/(1024*1024), crossplaneCRDBudgetMaxBytes/(1024*1024), crdCount)
		crdRep.Flag(crossplaneCRDBudgetExceededGauge, "bytes", []string{"bytes"})
		summaryRep.Find(detail)
	}
	crdRep.Close(&c.crdBudgetEmit, crossplaneCRDBudgetExceededGauge.DeleteLabelValues)

	regRef := corev1.ObjectReference{Kind: "CustomResourceDefinition", Name: "cluster-crd-budget"}
	if len(providers) > 0 {
		regRef = corev1.ObjectReference{
			APIVersion: providers[0].GetAPIVersion(),
			Kind:       providers[0].GetKind(),
			Name:       providers[0].GetName(),
			UID:        providers[0].GetUID(),
		}
	}
	_ = em.Emit(ctx, "crd-budget/cluster", k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("crossplane-crd-budget", "cluster", now),
		Namespace: "default",
		Regarding: regRef,
		Reason:    "CrossplaneCRDBudgetExceeded",
		Note: fmt.Sprintf("Cluster CRD budget exceeded (crds=%d/%d, bytes=%d/%dMiB); Crossplane rollouts paused=%v",
			crdCount, crossplaneCRDBudgetMaxCount, totalBytes/(1024*1024),
			crossplaneCRDBudgetMaxBytes/(1024*1024), c.crdBudgetPauseEnabled),
	})

	if !c.crdBudgetPauseEnabled {
		return
	}

	c.pauseCrossplaneRolloutsForCRDBudget(ctx, log, now, providers, crdCount, totalBytes, em)
}

func (c *crossplaneResilienceGuardCheck) pauseCrossplaneRolloutsForCRDBudget(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	providers []unstructured.Unstructured,
	crdCount int,
	totalBytes int64,
	em *k8sevents.EventEmitter,
) {
	pausedAny := false
	evidence := fmt.Sprintf("Cluster CRD pre-OOM budget exceeded (count=%d/%d, bytes=%d/%dMiB)",
		crdCount, crossplaneCRDBudgetMaxCount, totalBytes/(1024*1024),
		crossplaneCRDBudgetMaxBytes/(1024*1024))

	// Build installed Crossplane Provider names so HelmRelease matching catches named
	// Crossplane providers without false-matching unrelated *-provider-* charts.
	installedProviders := make(map[string]bool, len(providers))
	sortedProviders := slices.Clone(providers)
	sort.Slice(sortedProviders, func(i, j int) bool {
		return sortedProviders[i].GetName() < sortedProviders[j].GetName()
	})
	for i := range sortedProviders {
		if pname := strings.ToLower(sortedProviders[i].GetName()); pname != "" {
			installedProviders[pname] = true
		}
	}

	pausedCount := 0
	// 1. Pause matching Crossplane HelmReleases (spec.suspend = true with restore annotation).
	for _, hrGVR := range k8smeta.HelmReleaseGVRs {
		if pausedCount >= crossplaneCRDBudgetMaxPausesPerSweep {
			break
		}
		hrs, err := c.SafeAllUnstructured(ctx, hrGVR)
		if err != nil {
			if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
				log.V(1).Info("WARN: list HelmReleases skipped for Crossplane CRD budget", "gvr", hrGVR.String(), "error", err)
			} else {
				c.IncError(ctx)
				log.Error(err, "list HelmReleases failed for Crossplane CRD budget", "gvr", hrGVR.String())
			}
			continue
		}
		if len(hrs) == 0 {
			continue
		}
		hrs = slices.Clone(hrs)
		sort.Slice(hrs, func(i, j int) bool {
			if hrs[i].GetNamespace() != hrs[j].GetNamespace() {
				return hrs[i].GetNamespace() < hrs[j].GetNamespace()
			}
			return hrs[i].GetName() < hrs[j].GetName()
		})
		for i := range hrs {
			if pausedCount >= crossplaneCRDBudgetMaxPausesPerSweep {
				log.Info("Crossplane CRD budget pause capped for this sweep", "cap", crossplaneCRDBudgetMaxPausesPerSweep)
				break
			}
			hr := &hrs[i]
			if !isCrossplaneHelmRelease(hr, installedProviders) {
				continue
			}
			suspended, _, _ := unstructured.NestedBool(hr.Object, "spec", "suspend")
			if suspended {
				continue
			}
			if c.pauseCrossplaneHelmRelease(ctx, log, now, hrGVR, hr, em) {
				pausedAny = true
				pausedCount++
			}
		}
		break
	}

	// 2. Pause Crossplane Providers (crossplane.io/paused = "true" with restore annotation).
	for i := range sortedProviders {
		if pausedCount >= crossplaneCRDBudgetMaxPausesPerSweep {
			log.Info("Crossplane CRD budget pause capped for this sweep", "cap", crossplaneCRDBudgetMaxPausesPerSweep)
			break
		}
		prov := &sortedProviders[i]
		if kube.EffectiveAnno(ctx, prov, crossplanePausedAnno) == "true" ||
			kube.EffectiveAnno(ctx, prov, crossplaneCRDBudgetPauseAnno) != "" {
			continue
		}
		if c.pauseCrossplaneProvider(ctx, log, now, prov, em) {
			pausedAny = true
			pausedCount++
		}
	}

	if pausedAny {
		heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCrossplaneResilienceGuard,
			Severity:          "warning",
			GuardrailReason:   "crossplane_crd_openapi_budget_exceeded",
			TargetKind:        "Cluster",
			TargetName:        "crossplane-crd-budget",
			EvidenceSummary:   evidence,
			ManualRunbookHint: "Audit installed Crossplane Provider families/RevisionHistory and prune unused CRDs safely before removing suspension annotations.",
		})
	}
}

func (c *crossplaneResilienceGuardCheck) pauseCrossplaneHelmRelease(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gvr schema.GroupVersionResource,
	hr *unstructured.Unstructured,
	em *k8sevents.EventEmitter,
) bool {
	ns, name := hr.GetNamespace(), hr.GetName()
	fluxKey := ns + "/" + name
	breakerKey := "crd-budget-hr/" + fluxKey
	cooldownKey := probefw.SelfHealKey(CheckNameCrossplaneResilienceGuard, breakerKey)

	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		Obj:      hr,
		AnnoKey:  crossplaneCRDBudgetPauseAnno,
		Heals:    &c.pauseCooldown,
		Key:      cooldownKey,
		Cooldown: crossplaneCRDBudgetPauseCooldown,
		Now:      now,
	})
	if unverifiable {
		c.IncError(ctx)
	}
	if unverifiable || !proceed {
		return false
	}
	if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCrossplaneResilienceGuard, breakerKey, now); !allowed {
		c.RefundGrant(ctx, now)
		log.Info("DEFER: Crossplane HelmRelease pause breaker open", "hr", fluxKey, "reason", reason)
		return false
	}

	ts := now.UTC().Format(time.RFC3339)
	patch, mErr := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				crossplaneCRDBudgetPauseAnno:       ts,
				crossplaneCRDBudgetPrevSuspendAnno: "false",
			},
		},
		"spec": map[string]any{
			"suspend": true,
		},
	})
	if mErr != nil {
		c.RefundGrant(ctx, now)
		c.IncError(ctx)
		return false
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           hr,
		Action:        "crossplane-crd-budget-suspend-hr",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "helmrelease",
		FluxKey:       fluxKey,
		TargetModule:  CheckNameCrossplaneResilienceGuard,
		TargetKey:     breakerKey,
		Policy:        c.Policy,
	}, func(pctx context.Context) error {
		_, pErr := c.Dyn.Resource(gvr).Namespace(ns).Patch(pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return pErr
	})
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
			log.V(1).Info("WARN: Crossplane HelmRelease pause skipped (403/404)", "hr", fluxKey, "error", err)
		} else {
			c.IncError(ctx)
			log.Error(err, "Crossplane HelmRelease suspend patch failed", "hr", fluxKey)
		}
		return false
	}
	if !executed {
		return false
	}

	kube.RecordAnnoPatch(ctx, hr, patch)
	c.InvalidateUnstructuredGVR(ctx, gvr)
	c.pauseCooldown.Stamp(cooldownKey, now)
	crossplaneCRDBudgetPausesTotal.WithLabelValues("helmrelease").Inc()
	hrAPIVersion := hr.GetAPIVersion()
	if hrAPIVersion == "" {
		hrAPIVersion = gvr.GroupVersion().String()
	}
	hrKind := hr.GetKind()
	if hrKind == "" {
		hrKind = "HelmRelease"
	}
	_ = em.Emit(ctx, "crd-pause-hr/"+fluxKey, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("crossplane-hr-pause", fluxKey, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: hrAPIVersion,
			Kind:       hrKind,
			Namespace:  ns,
			Name:       name,
			UID:        hr.GetUID(),
		},
		Reason: "CrossplaneHelmReleasePausedForCRDBudget",
		Note:   fmt.Sprintf("Suspended Crossplane HelmRelease %s due to cluster CRD/OpenAPI pre-OOM budget exceeded", fluxKey),
		Now:    now,
	})
	return true
}

func (c *crossplaneResilienceGuardCheck) pauseCrossplaneProvider(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	prov *unstructured.Unstructured,
	em *k8sevents.EventEmitter,
) bool {
	name := prov.GetName()
	breakerKey := "crd-budget-provider/" + name
	cooldownKey := probefw.SelfHealKey(CheckNameCrossplaneResilienceGuard, breakerKey)

	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		Obj:      prov,
		AnnoKey:  crossplaneCRDBudgetPauseAnno,
		Heals:    &c.pauseCooldown,
		Key:      cooldownKey,
		Cooldown: crossplaneCRDBudgetPauseCooldown,
		Now:      now,
	})
	if unverifiable {
		c.IncError(ctx)
	}
	if unverifiable || !proceed {
		return false
	}
	if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCrossplaneResilienceGuard, breakerKey, now); !allowed {
		c.RefundGrant(ctx, now)
		log.Info("DEFER: Crossplane Provider pause breaker open", "provider", name, "reason", reason)
		return false
	}

	prevPaused := kube.EffectiveAnno(ctx, prov, crossplanePausedAnno)
	if prevPaused == "" {
		prevPaused = "absent"
	}
	ts := now.UTC().Format(time.RFC3339)
	patch, mErr := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				crossplanePausedAnno:              "true",
				crossplaneCRDBudgetPauseAnno:      ts,
				crossplaneCRDBudgetPrevPausedAnno: prevPaused,
			},
		},
	})
	if mErr != nil {
		c.RefundGrant(ctx, now)
		c.IncError(ctx)
		return false
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           prov,
		Action:        "crossplane-crd-budget-pause-provider",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "provider",
		FluxKey:       name,
		TargetModule:  CheckNameCrossplaneResilienceGuard,
		TargetKey:     breakerKey,
		Policy:        c.Policy,
	}, func(pctx context.Context) error {
		_, pErr := c.Dyn.Resource(crossplaneGVRProvider).Patch(pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return pErr
	})
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
			log.V(1).Info("WARN: Crossplane Provider pause skipped (403/404)", "provider", name, "error", err)
		} else {
			c.IncError(ctx)
			log.Error(err, "Crossplane Provider pause patch failed", "provider", name)
		}
		return false
	}
	if !executed {
		return false
	}

	kube.RecordAnnoPatch(ctx, prov, patch)
	c.InvalidateUnstructuredGVR(ctx, crossplaneGVRProvider)
	c.pauseCooldown.Stamp(cooldownKey, now)
	crossplaneCRDBudgetPausesTotal.WithLabelValues("provider").Inc()
	provAPIVersion := prov.GetAPIVersion()
	if provAPIVersion == "" {
		provAPIVersion = crossplaneGVRProvider.GroupVersion().String()
	}
	provKind := prov.GetKind()
	if provKind == "" {
		provKind = "Provider"
	}
	_ = em.Emit(ctx, "crd-pause-prov/"+name, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("crossplane-prov-pause", name, now),
		Namespace: "default",
		Regarding: corev1.ObjectReference{
			APIVersion: provAPIVersion,
			Kind:       provKind,
			Namespace:  prov.GetNamespace(),
			Name:       name,
			UID:        prov.GetUID(),
		},
		Reason: "CrossplaneProviderPausedForCRDBudget",
		Note:   fmt.Sprintf("Paused Crossplane Provider %s due to cluster CRD/OpenAPI pre-OOM budget exceeded", name),
		Now:    now,
	})
	return true
}

func (c *crossplaneResilienceGuardCheck) computeClusterCRDBytes(
	ctx context.Context,
	log logr.Logger,
	crds []apiextensionsv1.CustomResourceDefinition,
	sizeIdx *kube.CRDSizeTable,
) int64 {
	var totalBytes int64
	var misses []apiextensionsv1.CustomResourceDefinition
	for i := range crds {
		crd := &crds[i]
		if sizeIdx != nil {
			if sz, ok := sizeIdx.Lookup(crd.Name, crd.ResourceVersion); ok {
				totalBytes += sz
				continue
			}
		}
		misses = append(misses, *crd)
	}
	if len(misses) == 0 {
		return totalBytes
	}

	missByName := make(map[string]apiextensionsv1.CustomResourceDefinition, len(misses))
	for i := range misses {
		missByName[misses[i].Name] = misses[i]
	}

	if c.Dyn != nil {
		if len(misses) <= crossplaneCRDGetMissThreshold {
			for _, m := range misses {
				obj, err := c.Dyn.Resource(k8smeta.GVRCustomResourceDefinition).Get(ctx, m.Name, metav1.GetOptions{})
				if err != nil {
					continue
				}
				if sz, sErr := kube.JSONSize(obj); sErr == nil && sz > 0 {
					totalBytes += sz
					if sizeIdx != nil {
						sizeIdx.Record(m.Name, cmp.Or(obj.GetResourceVersion(), m.ResourceVersion), sz)
					}
					delete(missByName, m.Name)
				}
			}
		} else {
			// Bulk cold miss: stream paginated raw CRDs (schemas die with each page, zero heap pin).
			lErr := c.safeListEach(ctx, k8smeta.GVRCustomResourceDefinition,
				metav1.ListOptions{Limit: crossplaneCRDFallbackPageSize},
				func(page []unstructured.Unstructured) error {
					for i := range page {
						name := page[i].GetName()
						m, wanted := missByName[name]
						if !wanted {
							continue
						}
						if sz, sErr := kube.JSONSize(&page[i]); sErr == nil && sz > 0 {
							totalBytes += sz
							if sizeIdx != nil {
								sizeIdx.Record(name, cmp.Or(page[i].GetResourceVersion(), m.ResourceVersion), sz)
							}
							delete(missByName, name)
						}
					}
					return nil
				})
			if lErr != nil {
				log.V(1).Info("WARN: paginated unstripped CRD size fallback partial", "error", lErr)
			}
		}
	}

	for _, m := range missByName {
		if sz, sErr := kube.JSONSize(&m); sErr == nil {
			totalBytes += sz
		}
	}
	return totalBytes
}

func isCrossplaneHelmRelease(hr *unstructured.Unstructured, installedProviders map[string]bool) bool {
	if hr == nil {
		return false
	}
	ns := strings.ToLower(hr.GetNamespace())
	name := strings.ToLower(hr.GetName())
	if strings.Contains(ns, "crossplane") || strings.Contains(ns, "upbound") ||
		strings.Contains(name, "crossplane") || strings.Contains(name, "upbound") {
		return true
	}
	chart, _, _ := unstructured.NestedString(hr.Object, "spec", "chart", "spec", "chart")
	chartRef, _, _ := unstructured.NestedString(hr.Object, "spec", "chartRef", "name")
	chartSource, _, _ := unstructured.NestedString(hr.Object, "spec", "chart", "spec", "sourceRef", "name")
	chartLower := strings.ToLower(strings.TrimSpace(chart))
	chartRefLower := strings.ToLower(strings.TrimSpace(chartRef))
	chartSourceLower := strings.ToLower(strings.TrimSpace(chartSource))
	for _, s := range []string{chartLower, chartRefLower, chartSourceLower} {
		if strings.Contains(s, "crossplane") || strings.Contains(s, "upbound") {
			return true
		}
	}
	for _, v := range hr.GetLabels() {
		lv := strings.ToLower(v)
		if strings.Contains(lv, "crossplane") || strings.Contains(lv, "upbound") {
			return true
		}
	}
	// Match installed Provider names only on exact release/chart match so
	// short provider names (aws, helm, sql) never false-match unrelated
	// charts like aws-load-balancer-controller.
	for provName := range installedProviders {
		if provName == "" {
			continue
		}
		if name == provName || chartLower == provName || chartRefLower == provName {
			return true
		}
	}
	return false
}
