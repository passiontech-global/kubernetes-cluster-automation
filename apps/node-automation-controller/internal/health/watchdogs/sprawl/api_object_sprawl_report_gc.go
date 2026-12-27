// api_object_sprawl_report_gc.go — the
// api-object-sprawl-report-gc check: a per-namespace object census of
// the sprawl-prone report CRDs plus helm release secrets, a GC of
// orphaned trivy/policy reports (owner gone + aged out), and a cap on
// superseded helm revision secrets — the Kine/apiserver bloat guard.
package sprawl

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// apiObjectSprawlReportGCCheck is the report-garbage and helm-secret
// bloat watchdog.
type apiObjectSprawlReportGCCheck struct {
	*probefw.Deps

	// emitted* are the emitted-gauge ledgers — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale value (zero value usable; the serial sweep needs no
	// lock).
	emittedOrphans state.GaugeLedger[string]
	emittedHelm    state.GaugeLedger[string]
	// emittedLargeObjects tracks the kine large-object series
	// ("kind/namespace/name") — objects that shrink or vanish get
	// their series pruned next sweep.
	emittedLargeObjects       state.GaugeLedger[string]
	emittedCRDGroupBytes      state.GaugeLedger[string]
	emittedCRDBudget          state.GaugeLedger[string]
	emittedNodeSizes          state.GaugeLedger[string]
	emittedHealthReportLeases state.GaugeLedger[string]

	// ownerSeen memoizes one sweep's owner-existence probes: a pod
	// with N containers produces N identical reports per kind, all
	// pointing at the same Pod/ReplicaSet owner — the N+1 Get storm
	// the map collapses to one lookup per distinct owner. Reset at
	// the top of every Run.
	ownerSeen map[string]bool

	// kineCadence gates the kine large-object census on
	// HeavyScanCycles (~30m) and carries its last tuples + findings
	// forward between audits.
	kineCadence                probefw.HeavyCadence
	kineLastFindings           []string
	kineBudgetEscalateCooldown state.CooldownSet
	kineBudgetEventCooldown    state.CooldownSet
	nodeSizeEventCooldown      state.CooldownSet
	crdCountThreshold          int
	crdTotalBytesThreshold     int64
	openAPIV3BytesThreshold    int64
	openAPIV3ProbeTimeout      time.Duration
	openAPIV3ProbeFn           func(context.Context) (int64, time.Duration, error)

	// historyGCEnabled is NODE_AUTOMATION_SPRAWL_HISTORY_GC_ENABLED
	// resolved once at construction (default true).
	historyGCEnabled bool
	// saTokenGCDisabled is the inverse of WORKLOAD_HISTORY_SA_TOKEN_GC_ENABLED
	// resolved once at construction (default enabled => false, zero-value safe).
	saTokenGCDisabled bool
	// orphanScrapeGCEnabled is ORPHAN_SCRAPE_CRD_GC_ENABLED resolved
	// once at construction (default false — detect-only).
	orphanScrapeGCEnabled bool
	// emittedOrphanScrapes tracks node_automation_orphan_scrape_crd_count
	// tuples ("kind/namespace/name") so resolved orphans prune cleanly.
	emittedOrphanScrapes state.GaugeLedger[string]
	// emittedHistorySprawl tracks node_automation_api_object_sprawl_count
	// tuples by kind so resolved sprawl kinds prune cleanly.
	emittedHistorySprawl state.GaugeLedger[string]
	// historyCadence / historyLastCarry / historyLastFindings / historyCarry403
	// gate gcWorkloadHistorySprawl on probefw.HeavyScanCycles (~30m) and
	// carry only remaining (un-deleted) counts/findings + 403 holds across
	// skipped cycles 2..HeavyScanCycles.
	historyCadence      probefw.HeavyCadence
	historyLastCarry    []historyCarry
	historyLastFindings []string
	historyCarry403     map[string]bool
}

// NewAPIObjectSprawlReportGCCheck builds the sprawl-gc check — its
// state is the emitted-gauge ledgers; deletes carry no cooldown
// because the GC is idempotent (the object is simply gone next sweep).
func NewAPIObjectSprawlReportGCCheck(d *probefw.Deps) probefw.Check {
	c := &apiObjectSprawlReportGCCheck{
		Deps: d,
		kineCadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameAPIObjectSprawlReportGC + "-kine",
		},
		historyCadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameAPIObjectSprawlReportGC + "-history",
		},
		historyGCEnabled:        envx.Gate("NODE_AUTOMATION_SPRAWL_HISTORY_GC_ENABLED", true),
		saTokenGCDisabled:       !envx.Gate("WORKLOAD_HISTORY_SA_TOKEN_GC_ENABLED", true),
		orphanScrapeGCEnabled:   envx.Gate("ORPHAN_SCRAPE_CRD_GC_ENABLED", false),
		crdCountThreshold:       envx.GetenvIntMin(EnvKineCRDCountThreshold, kineCRDCountDefault, 1),
		crdTotalBytesThreshold:  int64(envx.GetenvIntMin(EnvKineCRDTotalBytesThreshold, kineCRDTotalBytesDefault, 1)),
		openAPIV3BytesThreshold: int64(envx.GetenvIntMin(EnvKineOpenAPIV3BytesThreshold, kineOpenAPIV3BytesDefault, 1)),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameAPIObjectSprawlReportGC,
		Gauge:     apiObjectCountGauge,
		WhyPrefix: "api object sprawl: ",
		JoinSep:   ", ",
		Run:       c.run,
	})
}

const (
	CheckNameAPIObjectSprawlReportGC = "api-object-sprawl-report-gc"

	// api-object-sprawl-report-gc knobs.
	sprawlOrphanMinAge     = 2 * time.Hour
	sprawlMaxOrphanDeletes = 50
)

// sprawlReportKinds is the census + orphan-GC table: the report CRDs
// that pile up per ReplicaSet/Pod churn (trivy operator emits one
// report per workload revision and never GCs the dead-owner ones).
// kind is the gauge label value — the resource string keeps the
// series readable without a singular/plural mapping.
var sprawlReportKinds = []struct {
	gvr      schema.GroupVersionResource
	kind     string
	resource string
}{
	{k8smeta.GVRVulnerabilityReport, "vulnerabilityreport", "vulnerabilityreports"},
	{k8smeta.GVRConfigAuditReport, "configauditreport", "configauditreports"},
	{k8smeta.GVRExposedSecretReport, "exposedsecretreport", "exposedsecretreports"},
	{k8smeta.GVREphemeralReport, "ephemeralreport", "ephemeralreports"},
	{k8smeta.GVRPolicyReport, "policyreport", "policyreports"},
}

// sprawlCIKinds is the census half plus, since rollout-scale-flap, the
// completed-CR GC half: rollout/CI CRs that pile up when their operators
// run without retention. Counted into the same
// api-object census. gcCompleted kinds additionally GC their
// TERMINAL-phase objects past sprawlOrphanMinAge (argo rollouts'
// AnalysisRun/Experiment never delete their Successful/Failed/
// Error/Inconclusive records — they accumulate forever, one per
// canary step) — still NEVER owner-orphan-GC'd (reportOwnerGone does
// not apply to operator-owned records). An absent CRD (a cluster
// without Argo Rollouts) skips silently.
var sprawlCIKinds = []struct {
	gvr      schema.GroupVersionResource
	kind     string
	resource string
	// gcCompleted marks kinds whose terminal-phase objects are GC'd
	// past sprawlOrphanMinAge (rollout-scale-flap: argo AnalysisRun/Experiment).
	gcCompleted bool
}{
	{k8smeta.GVRArgoAnalysisRun, "analysisrun", "analysisruns", true},
	{k8smeta.GVRArgoExperiment, "experiment", "experiments", true},
}

// argoCompletedPhases are the terminal AnalysisRun/Experiment
// status.phase values — anything still Pending/Running is a live
// analysis and must never be GC'd.
var argoCompletedPhases = map[string]bool{
	"Successful": true, "Failed": true, "Error": true, "Inconclusive": true,
}

// sprawlKindRef is the (gvr, kind, resource) triple deleteOrphanReport
// needs — a named stand-in for both tables' anonymous element shapes.
type sprawlKindRef struct {
	gvr      schema.GroupVersionResource
	kind     string
	resource string
}

// sprawlCIMax is the CI/CD sprawl ceiling: past it the cluster's
// build-system CR population alone is apiserver/Kine bloat — the
// retention knobs (TektonConfig keep, Build succeededLimit/
// failedLimit) are missing or too loose.
const sprawlCIMax = 1000

var (
	// Per-namespace object count of the sprawl-prone resources.
	apiObjectCountGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_api_object_count",
		Help: "Objects per sprawl-prone resource kind and namespace — the apiserver/Kine bloat census.",
	}, []string{"resource", "namespace"})

	// Reports whose controller owner no longer exists (pending GC).
	ephemeralReportsOrphanedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_ephemeral_reports_orphaned",
		Help: "Report CRs older than the orphan window whose controller owner is gone, by report kind.",
	}, []string{"kind"})

	// Orphaned reports deleted by this check.
	ephemeralReportsDeletedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_ephemeral_reports_deleted_total",
		Help: "Dead-owner report CRs deleted by the sprawl GC, by report kind.",
	}, []string{"kind"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		apiObjectCountGauge,
		ephemeralReportsOrphanedGauge,
		ephemeralReportsDeletedTotal)
}

// checkAPIObjectSprawlReportGC runs the sprawl sweep: census the
// report CRDs + helm release secrets per namespace, delete up to
// sprawlMaxOrphanDeletes reports per cycle that are older than
// sprawlOrphanMinAge AND whose controller owner (Pod or ReplicaSet —
// the only owner kinds trivy/policy-reporter stamps here) provably no
// longer exists, and cap superseded helm revision secrets at
// sprawlMaxSuperseded per release. The check FAILs while any sprawl
// evidence is live — orphans awaiting GC or releases above the keep
// cap.
func (p *apiObjectSprawlReportGCCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	// The report census needs dyn — a missing client is a wiring
	// bug, not "no signal" (same posture as the scylla check).
	if r := p.RequireDyn("api object sprawl gc"); r != nil {
		return *r
	}
	log := sc.Log
	now := sc.Now

	objects := &sc.Report
	var orphans, helmRep, kineRep, crdGroupRep, crdBudgetRep, nodeSizeRep, historyRep, orphanScrapeRep, healthLeaseRep probefw.SweepReport
	orphanBudget := sprawlMaxOrphanDeletes
	p.ownerSeen = map[string]bool{}
	for _, rk := range sprawlReportKinds {
		// The census only ever reads ObjectMeta (name/ns/labels/
		// ownerRefs/creationTimestamp/UID) — ListPartialOrFallback
		// serves exactly that through the metadata endpoint and only
		// pays a full-object LIST when the endpoint is unavailable.
		// The raw apiserver error is memoized verbatim — the
		// IsNotFound/NoMatch interpretation stays here.
		items, err := k8smeta.ListPartialOrFallback(ctx, p.Meta, p.CS, p.Dyn,
			rk.gvr, metav1.NamespaceAll,
			metav1.ListOptions{
				Limit:           probefw.HealthListPageSize,
				ResourceVersion: "0",
			})
		switch {
		case kube.IsCRDAbsent(err):
			continue // report CRD absent on this cluster — no census, no GC
		case apierrors.IsForbidden(err):
			log.V(1).Info("skip: sprawl report list forbidden (403)", "resource", rk.resource, "error", err)
			for k, lv := range sc.Last() {
				if len(lv) > 0 && lv[0] == rk.resource {
					objects.Carry(k, lv)
				}
			}
			for k, lv := range p.emittedOrphans.Last() {
				if len(lv) > 0 && lv[0] == rk.kind {
					orphans.Carry(k, lv)
				}
			}
			continue
		case err != nil:
			// A failed read makes the sweep partial — bail before any
			// ledger Prune so live series are not dropped on a flap.
			return probefw.Result{Infra: fmt.Errorf("list %s: %w", rk.resource, err)}
		}
		perNS := map[string]int{}
		orphaned := 0
		for i := range items {
			obj := &items[i]
			perNS[obj.GetNamespace()]++
			if !k8sevents.AgeAtLeast(obj.GetCreationTimestamp().Time, now, sprawlOrphanMinAge) {
				continue
			}
			if !p.reportOwnerGone(ctx, obj) {
				continue
			}
			orphaned++
			if orphanBudget <= 0 {
				continue // GC capped this cycle — still counted
			}
			if p.deleteOrphanReport(ctx, log,
				sprawlKindRef{rk.gvr, rk.kind, rk.resource}, obj) {
				orphanBudget--
			}
		}
		for ns, count := range perNS {
			objects.Set(apiObjectCountGauge, float64(count),
				rk.resource+"/"+ns, []string{rk.resource, ns})
		}
		orphans.Set(ephemeralReportsOrphanedGauge, float64(orphaned),
			rk.kind, []string{rk.kind})
		if orphaned > 0 {
			objects.Find(fmt.Sprintf("%d orphaned %s", orphaned, rk.resource))
		}
	}

	// CI/CD CR census — same per-namespace emission, no GC: the
	// finding fires when the combined build-system CR population
	// crosses the sprawl ceiling (retention knobs missing upstream).
	ciTotal := 0
	var argoRolloutsLoaded, argoRolloutsForbidden bool
	var referencedARs, referencedExps map[string]bool
	for _, rk := range sprawlCIKinds {
		if !rk.gcCompleted {
			// Census-only kinds need nothing but ObjectMeta — same
			// metadata-endpoint read as the report census above.
			items, err := k8smeta.ListPartialOrFallback(ctx, p.Meta, p.CS,
				p.Dyn, rk.gvr, metav1.NamespaceAll,
				metav1.ListOptions{
					Limit:           probefw.HealthListPageSize,
					ResourceVersion: "0",
				})
			switch {
			case kube.IsCRDAbsent(err):
				continue // CRD absent on this cluster — skip silently
			case apierrors.IsForbidden(err):
				log.V(1).Info("skip: sprawl CI list forbidden (403)", "resource", rk.resource, "error", err)
				for k, lv := range sc.Last() {
					if len(lv) > 0 && lv[0] == rk.resource {
						objects.Carry(k, lv)
					}
				}
				continue
			case err != nil:
				return probefw.Result{Infra: fmt.Errorf("list %s: %w", rk.resource, err)}
			}
			perNS := map[string]int{}
			for i := range items {
				perNS[items[i].GetNamespace()]++
				ciTotal++
			}
			for ns, count := range perNS {
				objects.Set(apiObjectCountGauge, float64(count),
					rk.resource+"/"+ns, []string{rk.resource, ns})
			}
			continue
		}
		// gcCompleted kinds read via the sweep-shared unstructured slice
		// (AllUnstructured, already shared with argo-rollouts-guard) so
		// status.phase is evaluated in memory without N+1 live Dyn.Get storms.
		items, err := p.AllUnstructured(ctx, rk.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue // CRD absent on this cluster — skip silently
		case apierrors.IsForbidden(err):
			log.V(1).Info("skip: sprawl CI list forbidden (403)", "resource", rk.resource, "error", err)
			for k, lv := range sc.Last() {
				if len(lv) > 0 && lv[0] == rk.resource {
					objects.Carry(k, lv)
				}
			}
			for k, lv := range p.emittedOrphans.Last() {
				if len(lv) > 0 && lv[0] == rk.kind {
					orphans.Carry(k, lv)
				}
			}
			continue
		case err != nil:
			return probefw.Result{Infra: fmt.Errorf("list %s: %w", rk.resource, err)}
		}
		perNS := map[string]int{}
		completed := 0
		deletedCount := 0
		deletedAny := false
		for i := range items {
			fullObj := &items[i]
			perNS[fullObj.GetNamespace()]++
			ciTotal++
			// rollout-scale-flap — terminal-phase argo records past the retention
			// threshold GC like the orphan reports: same budget, same
			// UID-preconditioned delete, same evidence surface. The
			// phase test gates it — a Running/Pending analysis is a
			// live canary gate.
			if p.Dyn == nil || !k8sevents.AgeAtLeast(fullObj.GetCreationTimestamp().Time, now, sprawlOrphanMinAge) {
				continue
			}
			phase, _ := k8smeta.NestedString(fullObj.Object, "status", "phase")
			if !argoCompletedPhases[phase] {
				continue
			}
			if argoRolloutsForbidden {
				continue
			}
			if !argoRolloutsLoaded {
				var roErr error
				referencedARs, referencedExps, roErr = p.argoRolloutReferencedChildren(ctx)
				if roErr != nil {
					if apierrors.IsForbidden(roErr) {
						// Fail closed: without Rollout list RBAC we cannot verify
						// referenced AnalysisRuns/Experiments, so skip GC cleanly
						// for the remaining items in this sweep.
						argoRolloutsForbidden = true
						log.V(1).Info("skip: argo rollout reference check forbidden (403)", "error", roErr)
						continue
					}
					return probefw.Result{Infra: roErr}
				}
				argoRolloutsLoaded = true
			}
			refKey := fullObj.GetNamespace() + "/" + fullObj.GetName()
			if (rk.gvr == k8smeta.GVRArgoAnalysisRun && referencedARs[refKey]) ||
				(rk.gvr == k8smeta.GVRArgoExperiment && referencedExps[refKey]) {
				continue
			}
			completed++
			if orphanBudget <= 0 {
				continue // GC capped this cycle — still counted
			}
			if p.deleteOrphanReport(ctx, log,
				sprawlKindRef{rk.gvr, rk.kind, rk.resource}, fullObj) {
				orphanBudget--
				deletedCount++
				deletedAny = true
			}
		}
		if deletedAny {
			p.InvalidateUnstructuredGVR(ctx, rk.gvr)
		}
		for ns, count := range perNS {
			objects.Set(apiObjectCountGauge, float64(count),
				rk.resource+"/"+ns, []string{rk.resource, ns})
		}
		if completed > 0 {
			// Same evidence surface as the report GC: the per-kind
			// orphaned gauge and a sweep finding only when GC actually deleted
			// objects (or flagging remaining when orphanBudget is exhausted).
			orphans.Set(ephemeralReportsOrphanedGauge, float64(completed),
				rk.kind, []string{rk.kind})
			if deletedCount > 0 {
				objects.Find(fmt.Sprintf("%d completed %s GC'd", deletedCount, rk.resource))
			} else {
				objects.Find(fmt.Sprintf("%d completed %s pending GC (budget exhausted)", completed, rk.resource))
			}
		}
	}
	if ciTotal > sprawlCIMax {
		objects.Find(fmt.Sprintf(
			"%d CI/CD CRs cluster-wide (>%d — Argo Rollouts retention missing)",
			ciTotal, sprawlCIMax))
	}

	if err := p.pruneHelmSecrets(ctx, log, objects, &helmRep); err != nil {
		return probefw.Result{Infra: err}
	}

	if err := p.auditOrphanScrapeCRDs(ctx, log, now, objects, &orphanScrapeRep); err != nil {
		return probefw.Result{Infra: err}
	}

	if p.historyCadence.Cycles == 0 && p.historyCadence.Interval == 0 {
		p.historyCadence.Cycles = probefw.HeavyScanCycles
	}
	if p.historyCadence.StaggerKey == "" {
		p.historyCadence.StaggerKey = CheckNameAPIObjectSprawlReportGC + "-history"
	}
	if due, _ := p.historyCadence.DueIn(ctx, now); due {
		if err := p.gcWorkloadHistorySprawl(ctx, log, now, objects, &historyRep); err != nil {
			return probefw.Result{Infra: err}
		}
		p.historyCadence.Record(now, probefw.Result{Pass: true})
	} else {
		for kind := range p.historyCarry403 {
			p.carryHistoryKind(&historyRep, kind)
		}
		for _, c := range p.historyLastCarry {
			historyRep.Set(apiObjectSprawlCountGauge, float64(c.count),
				c.kind, []string{c.kind})
		}
		for _, f := range p.historyLastFindings {
			objects.Find(f)
		}
	}

	// Kine large-object census — cluster-wide ConfigMap/Secret size
	// census on ITS OWN GaugeScope (kineRep): its tuples
	// ("kind/ns/name") live on kineLargeObjectBytesGauge, a different
	// gauge with different label values than the counts report's
	// "resource/ns" tuples — reconciling one ledger against the
	// other's report would cross-prune series and cross-pollute the
	// keyspaces. Findings still land on the shared verdict via
	// objects. Same failed-read posture as the report census above:
	// bail before any ledger Prune so live series are not dropped on
	// a flap.
	if p.kineCadence.Cycles == 0 && p.kineCadence.Interval == 0 {
		p.kineCadence.Cycles = probefw.HeavyScanCycles
	}
	if p.kineCadence.StaggerKey == "" {
		p.kineCadence.StaggerKey = CheckNameAPIObjectSprawlReportGC + "-kine"
	}
	if due, _ := p.kineCadence.DueIn(ctx, now); due {
		before := len(objects.Findings())
		if err := p.auditKineLargeObjects(ctx, objects, &kineRep, &crdGroupRep, &crdBudgetRep); err != nil {
			return probefw.Result{Infra: err}
		}
		p.kineLastFindings = append([]string(nil),
			objects.Findings()[before:]...)
		p.kineCadence.Record(now, probefw.Result{Pass: true})
	} else {
		for k, lv := range p.emittedLargeObjects.Last() {
			kineRep.Carry(k, lv)
		}
		for k, lv := range p.emittedCRDGroupBytes.Last() {
			crdGroupRep.Carry(k, lv)
		}
		for k, lv := range p.emittedCRDBudget.Last() {
			crdBudgetRep.Carry(k, lv)
		}
		for _, f := range p.kineLastFindings {
			objects.Find(f)
		}
	}

	if err := p.auditKineNodeObjects(ctx, log, now, objects, &nodeSizeRep); err != nil {
		return probefw.Result{Infra: err}
	}

	p.auditAndGCNodeHealthReportLeases(ctx, log, now, objects, &healthLeaseRep)

	orphans.Close(&p.emittedOrphans, ephemeralReportsOrphanedGauge.DeleteLabelValues)
	helmRep.Close(&p.emittedHelm, helmSecretsExcessGauge.DeleteLabelValues)
	kineRep.Close(&p.emittedLargeObjects, kineLargeObjectBytesGauge.DeleteLabelValues)
	crdGroupRep.Close(&p.emittedCRDGroupBytes, kineCRDGroupBytesGauge.DeleteLabelValues)
	crdBudgetRep.Close(&p.emittedCRDBudget, kineCRDBudgetAlertGauge.DeleteLabelValues)
	nodeSizeRep.Close(&p.emittedNodeSizes, nodeObjectSizeGauge.DeleteLabelValues)
	historyRep.Close(&p.emittedHistorySprawl, apiObjectSprawlCountGauge.DeleteLabelValues)
	orphanScrapeRep.Close(&p.emittedOrphanScrapes, orphanScrapeCRDCountGauge.DeleteLabelValues)
	healthLeaseRep.Close(&p.emittedHealthReportLeases, nodeHealthReportLeasesGauge.DeleteLabelValues)
	return sc.Finish()
}

// argoRolloutReferencedChildren returns "<ns>/<name>" sets of AnalysisRuns and
// Experiments currently referenced by any live Rollout's status so sprawl GC
// never deletes a still-referenced terminal record (which causes Argo Rollouts
// to immediately recreate a fresh Running AnalysisRun).
func (p *apiObjectSprawlReportGCCheck) argoRolloutReferencedChildren(
	ctx context.Context,
) (analysisRuns, experiments map[string]bool, err error) {
	rollouts, err := p.AllUnstructured(ctx, k8smeta.GVRArgoRollout)
	if kube.IsCRDAbsent(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("list rollouts: %w", err)
	}
	analysisRuns = map[string]bool{}
	experiments = map[string]bool{}
	for i := range rollouts {
		ro := &rollouts[i]
		ns := ro.GetNamespace()
		for _, path := range [][]string{
			{"status", "canary", "currentBackgroundAnalysisRunStatus", "name"},
			{"status", "canary", "currentStepAnalysisRunStatus", "name"},
			{"status", "blueGreen", "prePromotionAnalysisRunStatus", "name"},
			{"status", "blueGreen", "postPromotionAnalysisRunStatus", "name"},
		} {
			if name, ok := k8smeta.NestedString(ro.Object, path...); ok && name != "" {
				analysisRuns[ns+"/"+name] = true
			}
		}
		if expName, ok := k8smeta.NestedString(ro.Object, "status", "canary", "currentExperiment"); ok && expName != "" {
			experiments[ns+"/"+expName] = true
		}
	}
	return analysisRuns, experiments, nil
}

// reportOwnerGone reports whether the report's controller owner is a
// Pod or ReplicaSet that provably no longer exists — the only owner
// kinds the GC deletes on. Reports with no controller owner, or an
// owner of any other kind (Job, StatefulSet, the report's own
// parent-report), fail closed: not evidence of orphanhood. Lookup
// errors other than NotFound also fail closed.
func (p *apiObjectSprawlReportGCCheck) reportOwnerGone(ctx context.Context,
	obj metav1.Object) bool {

	// Only the Pod/ReplicaSet kinds are whitelisted — any other
	// shape (unresolvable, lookup error, no owner, object still
	// alive) fails closed as "not evidence of orphanhood".
	ref := metav1.GetControllerOf(obj)
	if ref == nil {
		return false
	}
	if p.ownerSeen == nil {
		p.ownerSeen = map[string]bool{} // lazy init — Run seeds it
	}
	// The UID joins the memo key: same-name ownerRefs with different
	// UIDs are different questions (a recreated pod/RS answers "gone"
	// for the old incarnation and "alive" for the new one).
	key := ref.Kind + "/" + obj.GetNamespace() + "/" + ref.Name +
		"/" + string(ref.UID)
	if gone, memo := p.ownerSeen[key]; memo {
		return gone // same owner already resolved this sweep
	}
	var gone bool
	if ref.Kind == "Pod" {
		// The sweep's shared pod census resolves Pod owners with
		// zero API calls; an unverifiable census fails closed the
		// same way a lookup error did (owner presumed alive). A
		// same-name pod carrying a different UID is a different
		// incarnation — the referenced pod IS gone (the
		// OwnerGone UID-match contract, applied to the census).
		pod, err := p.Pod(ctx, obj.GetNamespace(), ref.Name)
		if err != nil {
			gone = false
		} else {
			gone = pod == nil ||
				(ref.UID != "" && pod.UID != "" && pod.UID != ref.UID)
		}
	} else {
		gone, _ = p.OwnerGone(ctx, obj.GetNamespace(),
			ref, "Pod", "ReplicaSet")
	}
	p.ownerSeen[key] = gone
	return gone
}

// deleteOrphanReport removes one orphaned report (or, since rollout-scale-flap,
// one completed argo analysis/experiment) with a UID precondition —
// the "delete the object I vetted" shape every reaper in this
// codebase uses.
func (p *apiObjectSprawlReportGCCheck) deleteOrphanReport(ctx context.Context,
	log logr.Logger, rk sprawlKindRef, obj metav1.Object) bool {

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIObjectSprawlReportGC)
	now := time.Now()
	if p.Deps != nil && p.Now != nil {
		now = p.Now()
	}
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:     p.CS,
		Obj:    obj,
		Action: "gc-orphan-" + rk.kind,
		Now:    now,
		Policy: p.Policy,
	}, func(dctx context.Context) error {
		return p.Dyn.Resource(rk.gvr).Namespace(obj.GetNamespace()).Delete(dctx,
			obj.GetName(), kube.UIDDeleteOptions(obj.GetUID(), ""))
	})
	switch {
	case err == nil:
		if !executed {
			return false
		}
		ephemeralReportsDeletedTotal.WithLabelValues(rk.kind).Inc()
		log.Info("DELETE: orphaned report — owner gone",
			"kind", rk.kind, "object", obj.GetNamespace()+"/"+obj.GetName())
		return true
	case apierrors.IsNotFound(err):
		return true // already gone — GC achieved, budget consumed
	case apierrors.IsForbidden(err):
		// Expected until the RBAC rollout grants delete on the report
		// CRDs — log and skip without burning a run error.
		log.Info("WARN: orphan report delete forbidden (RBAC pending)",
			"kind", rk.kind, "object", obj.GetNamespace()+"/"+obj.GetName())
		return false
	default:
		p.IncError(ctx)
		log.Error(err, "orphan report delete failed",
			"kind", rk.kind, "object", obj.GetNamespace()+"/"+obj.GetName())
		return false
	}
}
