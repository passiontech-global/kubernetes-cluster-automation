// kargo_promotion_health.go — the kargo-promotion-health check
// (kargo-promotion-health): Kargo Promotion stalls, Warehouse refresh starvation
// and Argo Rollouts AnalysisRun zombies. operator-workqueue-watchdog
// only proves the kargo controller keeps reconciling; this check
// catches the work objects it strands: a Promotion parked
// Running/Pending past the hour (git push conflict, PR-merge wait,
// a hung ArgoCD sync hook), a Warehouse Ready=False past the half
// hour (registry auth or rate-limit starving the artifact feed —
// gets a kargo.akuity.io/refresh nudge under a 1h persisted
// cooldown), and a Rollouts verification AnalysisRun still Running
// after an hour. Every CRD family tolerates absence independently —
// Kargo/Rollouts simply may not be installed.
package gitops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// kargoPromotionHealthCheck is the kargo-promotion-health stall watchdog.
type kargoPromotionHealthCheck struct {
	*probefw.Deps

	// warehouseRefreshHealed: "ns/name" → last refresh nudge — the
	// in-RAM half of the 1h persisted cooldown (the durable half is
	// kube.AnnoLastKargoRefresh on the Warehouse itself).
	warehouseRefreshHealed state.CooldownSet
	// emittedXxx: secondary gauge tuples held at 1 — primary promotions
	// gauge rides Check.Emitted() while these two ride separate ledgers.
	emittedWarehouses   state.GaugeLedger[string]
	emittedAnalysisRuns state.GaugeLedger[string]
}

// NewKargoPromotionHealthCheck builds the kargo-promotion-health check — its state
// is the refresh cooldown plus the three emitted-gauge ledgers
// (zero values usable).
func NewKargoPromotionHealthCheck(d *probefw.Deps) probefw.Check {
	c := &kargoPromotionHealthCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:  CheckNameKargoPromotionHealth,
		Gauge: kargoPromotionStuckGauge,
		Run:   c.run,
	})
}

const (
	CheckNameKargoPromotionHealth = "kargo-promotion-health"

	// kargo-promotion-health — kargo-promotion-health knobs.
	kargoPromotionStuckMinAge  = 60 * time.Minute
	kargoWarehouseUnhealthyAge = 30 * time.Minute
	kargoWarehouseRefreshCool  = time.Hour
	argoAnalysisRunStuckMinAge = 60 * time.Minute
)

var (
	// kargo-promotion-health — a Promotion holding a non-terminal phase past the
	// hour.
	kargoPromotionStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kargo_promotion_stuck",
		Help: "1 while a Kargo Promotion stays in Running/Pending phase for >=60m — kargo-promotion-health.",
	}, []string{"namespace", "name", "stage"})

	// kargo-promotion-health — a Warehouse Ready=False past the half hour (registry
	// auth / rate-limit starving the artifact feed).
	kargoWarehouseUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kargo_warehouse_unhealthy",
		Help: "1 while a Kargo Warehouse reports Ready=False for >=30m — kargo-promotion-health.",
	}, []string{"namespace", "name"})

	// kargo-promotion-health — an Argo Rollouts verification AnalysisRun still
	// Running past the hour.
	argoAnalysisRunStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_analysisrun_stuck",
		Help: "1 while an Argo Rollouts AnalysisRun stays in Running phase for >=60m — kargo-promotion-health.",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		kargoPromotionStuckGauge,
		kargoWarehouseUnhealthyGauge,
		argoAnalysisRunStuckGauge)
}

// checkKargoPromotionHealth sweeps the three stall families. Each
// dyn List tolerates NotFound/NoMatch independently — the CRD set
// varies per cluster, and a missing family is "not installed", never
// a verdict. The object's whole lifetime IS the promotion/analysis
// attempt (Kargo and Rollouts stamp no per-phase transition time),
// so CreationTimestamp is the stuck clock.
func (p *kargoPromotionHealthCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	if r := p.RequireDyn("kargo promotion check"); r != nil {
		return *r
	}
	now := sc.Now
	p.warehouseRefreshHealed.PruneExpired(now, kargoWarehouseRefreshCool)

	// List all 3 CRD families BEFORE emitting any gauges so a later list
	// error cannot leave orphaned series in Prometheus without reconciling
	// its GaugeLedger. Each family tolerates NotFound/NoMatch (CRD absent)
	// and skips 403 Forbidden cleanly while carrying prior gauges.
	promotions, promErr := p.AllUnstructured(ctx, k8smeta.GVRKargoPromotion)
	if promErr != nil && !kube.IsCRDAbsent(promErr) && !apierrors.IsForbidden(promErr) {
		return probefw.Result{Infra: fmt.Errorf("list kargo promotions: %w", promErr)}
	}
	warehouses, whErr := p.AllUnstructured(ctx, k8smeta.GVRKargoWarehouse)
	if whErr != nil && !kube.IsCRDAbsent(whErr) && !apierrors.IsForbidden(whErr) {
		return probefw.Result{Infra: fmt.Errorf("list kargo warehouses: %w", whErr)}
	}
	analysisRuns, arErr := p.AllUnstructured(ctx, k8smeta.GVRArgoAnalysisRun)
	if arErr != nil && !kube.IsCRDAbsent(arErr) && !apierrors.IsForbidden(arErr) {
		return probefw.Result{Infra: fmt.Errorf("list argo analysisruns: %w", arErr)}
	}

	var promRep, whRep, arRep probefw.SweepReport

	// Promotions — Running/Pending past the hour.
	if apierrors.IsForbidden(promErr) {
		log.V(1).Info("kargo promotions list skipped (403)", "error", promErr)
		promRep.CarryLedger(sc.Check.Emitted(), "kargo promotions list forbidden (403)")
	} else if promErr == nil {
		for i := range promotions {
			pr := &promotions[i]
			phase, _ := k8smeta.NestedString(pr.Object, "status", "phase")
			if !kargoPhaseStuck(phase) {
				continue
			}
			if !k8sevents.AgeAtLeast(pr.GetCreationTimestamp().Time, now, kargoPromotionStuckMinAge) {
				continue
			}
			stage, _ := k8smeta.NestedString(pr.Object, "spec", "stage")
			ns, name := pr.GetNamespace(), pr.GetName()
			key := ns + "/" + name
			promRep.Emit(kargoPromotionStuckGauge, key,
				[]string{ns, name, stage},
				fmt.Sprintf("%s(phase=%s stage=%s)", key, phase, stage))
		}
	}

	// Warehouses — Ready=False past the half hour; each qualifying
	// object also gets the refresh nudge under the persisted
	// cooldown.
	if apierrors.IsForbidden(whErr) {
		log.V(1).Info("kargo warehouses list skipped (403)", "error", whErr)
		whRep.CarryLedger(&p.emittedWarehouses, "kargo warehouses list forbidden (403)")
	} else if whErr == nil {
		for i := range warehouses {
			wh := &warehouses[i]
			c, ok := k8smeta.ConditionOf(wh.Object, "Ready")
			if !ok || c.Status != "False" {
				continue
			}
			// The window reads the condition's own clock — no
			// timestamp means the age cannot be proven, so stay
			// quiet rather than remediate blind (the
			// flux-helmrelease-retries posture).
			if c.LastTransitionTime.IsZero() ||
				now.Sub(c.LastTransitionTime) < kargoWarehouseUnhealthyAge {
				continue
			}
			ns, name := wh.GetNamespace(), wh.GetName()
			key := ns + "/" + name
			whRep.Emit(kargoWarehouseUnhealthyGauge, key,
				[]string{ns, name}, key+"(ready=false)")
			p.maybeRefreshKargoWarehouse(ctx, log, wh, key, now)
		}
	}

	// AnalysisRuns — Running past the hour. Same lifetime-clock
	// reasoning as Promotions.
	if apierrors.IsForbidden(arErr) {
		log.V(1).Info("argo analysisruns list skipped (403)", "error", arErr)
		arRep.CarryLedger(&p.emittedAnalysisRuns, "argo analysisruns list forbidden (403)")
	} else if arErr == nil {
		for i := range analysisRuns {
			ar := &analysisRuns[i]
			phase, _ := k8smeta.NestedString(ar.Object, "status", "phase")
			if !strings.EqualFold(phase, "Running") {
				continue
			}
			if !k8sevents.AgeAtLeast(ar.GetCreationTimestamp().Time, now, argoAnalysisRunStuckMinAge) {
				continue
			}
			ns, name := ar.GetNamespace(), ar.GetName()
			key := ns + "/" + name
			arRep.Emit(argoAnalysisRunStuckGauge, key,
				[]string{ns, name}, key+"(phase=Running)")
		}
	}

	promRep.Close(sc.Check.Emitted(), kargoPromotionStuckGauge.DeleteLabelValues)
	whRep.Close(&p.emittedWarehouses, kargoWarehouseUnhealthyGauge.DeleteLabelValues)
	arRep.Close(&p.emittedAnalysisRuns, argoAnalysisRunStuckGauge.DeleteLabelValues)
	return probefw.WhyFold(
		probefw.Section("promotions running/pending >=%s: %s",
			promRep.Sorted(), kargoPromotionStuckMinAge),
		probefw.Section("warehouses not ready >=%s: %s",
			whRep.Sorted(), kargoWarehouseUnhealthyAge),
		probefw.Section("analysisruns running >=%s: %s",
			arRep.Sorted(), argoAnalysisRunStuckMinAge))
}

// kargoPhaseStuck reports whether a Promotion phase is one of the
// non-terminal, wedge-able states — Succeeded/Failed/Errored/
// Aborted all end the attempt on their own.
func kargoPhaseStuck(phase string) bool {
	return strings.EqualFold(phase, "Running") ||
		strings.EqualFold(phase, "Pending")
}

// maybeRefreshKargoWarehouse stamps kargo.akuity.io/refresh on a
// starved Warehouse so the controller retries artifact discovery —
// 1h per-Warehouse cooldown, the wider of the in-RAM ledger and the
// last-kargo-refresh stamp the previous patch (ours or an
// operator's) left behind. The gate is the shared persisted shape
// (Deps.HealAllowedPersisted → heal.AllowedVPersisted): cooldown →
// maintenance mutex → heal budget, fail closed on unverifiable —
// the nudge makes the warehouse controller do real fetch work, so
// it rides the same protection as every other write-heal instead of
// the bare PersistedCooledDown that skipped mutex + budget.
// StampPersisted emits a single-annotation patch and this nudge
// needs AnnoKargoRefresh AND AnnoLastKargoRefresh landed together —
// the same shape maybePatchHRRetry uses for its annotation triple.
func (p *kargoPromotionHealthCheck) maybeRefreshKargoWarehouse(ctx context.Context,
	log logr.Logger, wh *unstructured.Unstructured, key string, now time.Time) {

	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Obj: wh, AnnoKey: kube.AnnoLastKargoRefresh, Heals: &p.warehouseRefreshHealed, Key: key, Cooldown: kargoWarehouseRefreshCool, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	token := now.UTC().Format(time.RFC3339)
	patch, err := kube.MergePatchAnnos(map[string]any{
		kube.AnnoKargoRefresh:     token,
		kube.AnnoLastKargoRefresh: token,
	})
	if err != nil {
		p.IncError(ctx)
		log.Error(err, "marshal kargo warehouse refresh patch failed",
			"warehouse", key)
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameKargoPromotionHealth)
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     p.CS,
		Obj:    wh,
		Action: "kargo-warehouse-refresh",
		Now:    now,
		Policy: p.Policy,
	}, func(pctx context.Context) error {
		_, err := p.Dyn.Resource(k8smeta.GVRKargoWarehouse).
			Namespace(wh.GetNamespace()).Patch(pctx, wh.GetName(),
			types.MergePatchType, patch, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if apierrors.IsForbidden(perr) {
			log.V(1).Info("kargo warehouse refresh patch skipped (403)",
				"warehouse", key, "error", perr)
			return
		}
		p.IncError(ctx)
		log.Error(perr, "kargo warehouse refresh patch failed",
			"warehouse", key)
		return
	}
	if !executed {
		return
	}
	// Record the landed patch on the sweep overlay — a later check
	// reading these keys through EffectiveAnno/AnnoTimeCtx sees the
	// stamp this sweep instead of the pre-patch snapshot.
	kube.RecordAnnoPatch(ctx, wh, patch)
	p.warehouseRefreshHealed.Stamp(key, now)
	log.Info("PATCH: kargo warehouse refresh annotation",
		"warehouse", key)
}
