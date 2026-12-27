// workflow_compute_guard.go — health check "workflow-compute-guard"
// (Wave 14B.1): strictly presence-gated guard for compute/workflow CRDs:
//   - argoproj.io/v1alpha1 Workflow
//   - ray.io/v1 RayService
//   - sparkoperator.k8s.io/v1beta2 SparkApplication (in _spark_flink.go)
//   - flink.apache.org/v1beta1 FlinkDeployment (in _spark_flink.go)
//
// When none of these 4 CRDs have instances, returns Pass=true immediately
// with zero AllPods and zero PromQL queries.
//
// Emits node_automation_workflow_compute_degraded{kind,namespace,name,reason}
// and cooldown-deduped Warning Events (WorkflowComputeDegraded).
//
// Opt-in remediation (NODE_AUTOMATION_WORKFLOW_COMPUTE_GC_ENABLED, default
// false): bounded UID-deletion of aged (>24h) terminal Argo Workflows missing
// ttlStrategy (cap 10/sweep) and confirmed-orphan Spark/Flink executor/TM pods
// (cap 10/sweep), gated by HealAllowed, TargetBreaker, FluxPatchGate, and dry-run.
//
// SYMBOL HYGIENE: every package-private symbol uses the wfComp* prefix.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameWorkflowComputeGuard is the registry check name for Wave 14B.1.
	CheckNameWorkflowComputeGuard = "workflow-compute-guard"

	wfCompGCEnv                = "NODE_AUTOMATION_WORKFLOW_COMPUTE_GC_ENABLED"
	wfCompArgoArchiveFinalizer = "workflows.argoproj.io/workflow-archiving-status"
	wfCompArgoArchiveLabel     = "workflows.argoproj.io/workflow-archiving-status"

	wfCompArgoNSBloatThreshold   = 500
	wfCompArgoAgedTerminalMinAge = 24 * time.Hour
	wfCompArgoArchiveStuckMinAge = 15 * time.Minute
	wfCompRayTransitionMinAge    = 20 * time.Minute
	wfCompOrphanPodMinAge        = 10 * time.Minute
	wfCompEventCooldown          = 30 * time.Minute
	wfCompGCCooldown             = 30 * time.Minute
	wfCompMaxGCPerSweep          = 10
	wfCompMaxEventsSweep         = 20
	wfCompEventReason            = "WorkflowComputeDegraded"

	wfCompReasonArgoBloat        = "argo_terminal_bloat"
	wfCompReasonArgoAged         = "argo_terminal_aged"
	wfCompReasonArgoArchiveStuck = "argo_archiving_finalizer_stuck"
	wfCompReasonRayStuck         = "ray_transition_stalled"
	wfCompReasonSparkOrphan      = "spark_orphan_executor"
	wfCompReasonFlinkOrphan      = "flink_orphan_taskmanager"
	wfCompReasonFlinkCheckpoint  = "flink_checkpoint_failing"
)

var (
	wfCompDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_workflow_compute_degraded",
		Help: "1 while Argo Workflow, RayService, SparkApplication, or FlinkDeployment compute state is degraded.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(wfCompDegradedGauge)
}

type wfCompGuardCheck struct {
	gcEnabled           bool
	buildPlaneEmitted   state.GaugeLedger[string]
	buildPlaneFirstSeen state.FirstSeenLedger
}

// NewWorkflowComputeGuardCheck constructs the workflow-compute-guard check.
func NewWorkflowComputeGuardCheck(d *probefw.Deps) probefw.Check {
	c := &wfCompGuardCheck{
		gcEnabled: envx.Gate(wfCompGCEnv, false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameWorkflowComputeGuard,
		Gauge:         wfCompDegradedGauge,
		WhyPrefix:     "workflow compute degraded: ",
		EventCooldown: wfCompEventCooldown,
		EventMaxSweep: wfCompMaxEventsSweep,
		Run:           c.run,
	})
}

type wfCompFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

type wfCompWorkflowDelCand struct {
	wf *unstructured.Unstructured
}

type wfCompOrphanPodCand struct {
	pod        *corev1.Pod
	ownerGVR   schema.GroupVersionResource
	ownerNS    string
	ownerName  string
	isFlink    bool
	driverPodN string
}

func (c *wfCompGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d := sc.Deps
	log := sc.Log
	now := sc.Now

	if r := d.RequireDyn("workflow compute guard"); r != nil {
		return *r
	}

	wfs, _, wfBlocked := d.ListOptionalCRD(ctx, log, k8smeta.GVRArgoWorkflow, probefw.OptionalCRDOpts{
		Kind: "Workflow", Rep: &sc.Report, Ledger: sc.Check.Emitted(), CarryPred: wfCompKindPred("Workflow"),
	})
	rays, _, rayBlocked := d.ListOptionalCRD(ctx, log, k8smeta.GVRRayService, probefw.OptionalCRDOpts{
		Kind: "RayService", Rep: &sc.Report, Ledger: sc.Check.Emitted(), CarryPred: wfCompKindPred("RayService"),
	})
	sparks, _, sparkBlocked := d.ListOptionalCRD(ctx, log, k8smeta.GVRSparkApplication, probefw.OptionalCRDOpts{
		Kind: "SparkApplication", Rep: &sc.Report, Ledger: sc.Check.Emitted(), CarryPred: wfCompKindPred("SparkApplication"),
	})
	flinks, _, flinkBlocked := d.ListOptionalCRD(ctx, log, k8smeta.GVRFlinkDeployment, probefw.OptionalCRDOpts{
		Kind: "FlinkDeployment", Rep: &sc.Report, Ledger: sc.Check.Emitted(), CarryPred: wfCompKindPred("FlinkDeployment"),
	})

	anyBlocked := wfBlocked || rayBlocked || sparkBlocked || flinkBlocked

	var bpRep probefw.SweepReport
	defer bpRep.Close(&c.buildPlaneEmitted, metrics.BuildPlaneDegraded.DeleteLabelValues)

	pods, podErr := d.AllPods(ctx)
	podsOK := podErr == nil
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			log.V(1).Info("Pod list skipped (403) in workflow-compute-guard", "error", podErr)
		} else {
			sc.Report.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
		if len(sparks) > 0 || len(flinks) > 0 {
			sc.CarryLedgerWhere("pod list error", func(_ string, lv []string) bool {
				return len(lv) >= 4 && (lv[3] == wfCompReasonSparkOrphan || lv[3] == wfCompReasonFlinkOrphan)
			})
		}
		bpRep.CarryLedgerTo(&c.buildPlaneEmitted, "pod list error", &sc.Report, nil)
	} else {
		c.wfCompAuditBuildPlane(ctx, sc, pods, &bpRep)
	}

	if len(wfs) == 0 && len(rays) == 0 && len(sparks) == 0 && len(flinks) == 0 {
		if !anyBlocked {
			sc.Check.FirstSeen().Prune(func(string) bool { return false })
		}
		return sc.Report.Result(sc.Check.Emitted(), wfCompDegradedGauge.DeleteLabelValues,
			"workflow compute degraded: ", ", ")
	}

	liveFirstSeen := map[string]bool{}
	var findings []wfCompFinding
	var wfDelCands []wfCompWorkflowDelCand
	var orphanPodCands []wfCompOrphanPodCand

	fWF, wfCands := evaluateArgoWorkflows(sc, wfs, liveFirstSeen)
	findings = append(findings, fWF...)
	wfDelCands = append(wfDelCands, wfCands...)

	findings = append(findings, evaluateRayServices(sc, rays, liveFirstSeen)...)

	if podsOK && (len(sparks) > 0 || len(flinks) > 0) {
		fSF, podCands := evaluateSparkAndFlink(ctx, sc, sparks, flinks, pods, liveFirstSeen)
		findings = append(findings, fSF...)
		orphanPodCands = append(orphanPodCands, podCands...)
	} else if len(flinks) > 0 {
		findings = append(findings, evaluateFlinkPromOnly(ctx, sc, flinks)...)
	}

	sc.Check.FirstSeen().Prune(func(k string) bool {
		return liveFirstSeen[k] || anyBlocked ||
			(!podsOK && (strings.HasPrefix(k, "spark/") || strings.HasPrefix(k, "flink-tm/")))
	})

	deduped := wfCompDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		sc.Emit(tk, []string{f.kind, f.ns, f.name, f.reason}, f.detail)
		if sc.Events != nil && !sc.Events.Capped() {
			emitWfCompWarning(ctx, sc, f)
		}
	}

	if c.gcEnabled {
		deleteAgedWorkflows(ctx, d, log, now, wfDelCands)
		deleteOrphanExecutorPods(ctx, d, log, now, orphanPodCands)
	}

	return sc.Report.Result(sc.Check.Emitted(), wfCompDegradedGauge.DeleteLabelValues,
		"workflow compute degraded: ", ", ")
}

func wfCompKindPred(kind string) func(string, []string) bool {
	return func(_ string, lv []string) bool {
		return len(lv) > 0 && lv[0] == kind
	}
}

func evaluateArgoWorkflows(
	sc *probefw.SweepContext,
	wfs []unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) ([]wfCompFinding, []wfCompWorkflowDelCand) {
	if len(wfs) == 0 {
		return nil, nil
	}
	var findings []wfCompFinding
	var delCands []wfCompWorkflowDelCand

	bloatByNS := map[string]int{}
	apiVer := k8smeta.GVRArgoWorkflow.GroupVersion().String()

	for i := range wfs {
		wf := &wfs[i]
		ns, name := wf.GetNamespace(), wf.GetName()
		phase, _ := k8smeta.NestedString(wf.Object, "status", "phase")
		terminal := phase == "Succeeded" || phase == "Failed" || phase == "Error"
		hasTTL := wfCompHasTTLStrategy(wf)
		hasArchiveFin := slices.Contains(wf.GetFinalizers(), wfCompArgoArchiveFinalizer)

		if wf.GetDeletionTimestamp() != nil {
			if hasArchiveFin && sc.Now.Sub(wf.GetDeletionTimestamp().Time) >= wfCompArgoArchiveStuckMinAge {
				findings = append(findings, wfCompFinding{
					apiVersion: cmp.Or(wf.GetAPIVersion(), apiVer),
					kind:       "Workflow",
					ns:         ns,
					name:       name,
					uid:        wf.GetUID(),
					reason:     wfCompReasonArgoArchiveStuck,
					detail:     fmt.Sprintf("Argo Workflow %s/%s terminating >=%s with stuck finalizer %s", ns, name, wfCompArgoArchiveStuckMinAge, wfCompArgoArchiveFinalizer),
				})
			}
			continue
		}

		if !terminal {
			continue
		}
		if hasArchiveFin && wf.GetLabels()[wfCompArgoArchiveLabel] != "Archived" {
			since := wfCompTerminalTime(wf)
			if probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), "wf-arch/"+ns+"/"+name, since, sc.Now, wfCompArgoArchiveStuckMinAge, liveFirstSeen, sc.Log) {
				findings = append(findings, wfCompFinding{
					apiVersion: cmp.Or(wf.GetAPIVersion(), apiVer),
					kind:       "Workflow",
					ns:         ns,
					name:       name,
					uid:        wf.GetUID(),
					reason:     wfCompReasonArgoArchiveStuck,
					detail:     fmt.Sprintf("Argo Workflow %s/%s terminal >=%s still awaiting %s finalizer archival", ns, name, wfCompArgoArchiveStuckMinAge, wfCompArgoArchiveFinalizer),
				})
			}
		}

		if hasTTL {
			continue
		}
		bloatByNS[ns]++

		termAt := wfCompTerminalTime(wf)
		if !termAt.IsZero() && sc.Now.Sub(termAt) > wfCompArgoAgedTerminalMinAge {
			findings = append(findings, wfCompFinding{
				apiVersion: cmp.Or(wf.GetAPIVersion(), apiVer),
				kind:       "Workflow",
				ns:         ns,
				name:       name,
				uid:        wf.GetUID(),
				reason:     wfCompReasonArgoAged,
				detail:     fmt.Sprintf("Argo Workflow %s/%s terminal (%s) for %s without spec.ttlStrategy", ns, name, phase, sc.Now.Sub(termAt).Round(time.Minute)),
			})
			if !hasArchiveFin {
				delCands = append(delCands, wfCompWorkflowDelCand{wf: wf})
			}
		}
	}

	nss := make([]string, 0, len(bloatByNS))
	for ns, cnt := range bloatByNS {
		if cnt > wfCompArgoNSBloatThreshold {
			nss = append(nss, ns)
		}
	}
	slices.Sort(nss)
	for _, ns := range nss {
		findings = append(findings, wfCompFinding{
			apiVersion: apiVer,
			kind:       "Workflow",
			ns:         ns,
			name:       "namespace-bloat",
			reason:     wfCompReasonArgoBloat,
			detail:     fmt.Sprintf("namespace %s has %d terminal Argo Workflows missing spec.ttlStrategy (> %d)", ns, bloatByNS[ns], wfCompArgoNSBloatThreshold),
		})
	}

	return findings, delCands
}

func evaluateRayServices(
	sc *probefw.SweepContext,
	rays []unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) []wfCompFinding {
	var out []wfCompFinding
	apiVer := k8smeta.GVRRayService.GroupVersion().String()

	for i := range rays {
		rs := &rays[i]
		if rs.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := rs.GetNamespace(), rs.GetName()
		svcStatus, _ := k8smeta.NestedString(rs.Object, "status", "serviceStatus")
		pendingCluster, _ := k8smeta.NestedString(rs.Object, "status", "pendingServiceStatus", "rayClusterName")

		var transitionSince time.Time
		inTransition := pendingCluster != "" || (svcStatus != "" && svcStatus != "Running")
		for _, cond := range k8smeta.Conditions(rs.Object, "status", "conditions") {
			if cond.Type == "UpgradeInProgress" && strings.EqualFold(cond.Status, "True") {
				inTransition = true
				transitionSince = cond.LastTransitionTime
				break
			}
			if cond.Type == "Ready" && strings.EqualFold(cond.Status, "False") && transitionSince.IsZero() {
				transitionSince = cond.LastTransitionTime
			}
		}
		if !inTransition {
			continue
		}
		fsKey := "ray/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), fsKey, transitionSince, sc.Now, wfCompRayTransitionMinAge, liveFirstSeen, sc.Log) {
			continue
		}
		out = append(out, wfCompFinding{
			apiVersion: cmp.Or(rs.GetAPIVersion(), apiVer),
			kind:       "RayService",
			ns:         ns,
			name:       name,
			uid:        rs.GetUID(),
			reason:     wfCompReasonRayStuck,
			detail:     fmt.Sprintf("RayService %s/%s blue-green/serve transition stalled >=%s (serviceStatus=%q pendingCluster=%q)", ns, name, wfCompRayTransitionMinAge, svcStatus, pendingCluster),
		})
	}
	return out
}

func deleteAgedWorkflows(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	cands []wfCompWorkflowDelCand,
) {
	if len(cands) == 0 || d.Dyn == nil {
		return
	}
	slices.SortFunc(cands, func(a, b wfCompWorkflowDelCand) int {
		ta, tb := wfCompTerminalTime(a.wf), wfCompTerminalTime(b.wf)
		if !ta.Equal(tb) {
			if ta.Before(tb) {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.wf.GetNamespace(), b.wf.GetNamespace()); x != 0 {
			return x
		}
		return cmp.Compare(a.wf.GetName(), b.wf.GetName())
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameWorkflowComputeGuard)
	deleted := 0
	for _, cand := range cands {
		if deleted >= wfCompMaxGCPerSweep {
			break
		}
		wf := cand.wf
		ns, name := wf.GetNamespace(), wf.GetName()
		if probefw.IsProtectedSystemNamespace(ns) || probefw.IsCoreSystemNamespace(ns) {
			continue
		}
		targetKey := "wf/" + ns + "/" + name
		healKey := probefw.SelfHealKey(CheckNameWorkflowComputeGuard, targetKey)
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: wfCompGCCooldown, Now: now})
		if unverifiable {
			d.IncError(ctx)
			break
		}
		if !proceed {
			continue
		}
		if allowed, reason := d.TryAcquireTarget(ctx, CheckNameWorkflowComputeGuard, targetKey, now); !allowed {
			d.RefundGrant(ctx, now)
			log.Info("DEFER: argo workflow GC target circuit open", "workflow", ns+"/"+name, "reason", reason)
			continue
		}

		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            d.CS,
			Obj:           wf,
			Action:        "gc-aged-workflow",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "Workflow",
			FluxKey:       ns + "/" + name,
			TargetModule:  CheckNameWorkflowComputeGuard,
			TargetKey:     targetKey,
			Policy:        d.Policy,
		}, func(dctx context.Context) error {
			return d.Dyn.Resource(k8smeta.GVRArgoWorkflow).Namespace(ns).
				Delete(dctx, name, kube.UIDDeleteOptions(wf.GetUID(), ""))
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: argo workflow GC forbidden (403)", "workflow", ns+"/"+name, "error", err)
				continue
			}
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				log.V(1).Info("argo workflow GC raced with deletion/update", "workflow", ns+"/"+name, "error", err)
				continue
			}
			d.IncError(ctx)
			log.Error(err, "argo workflow GC delete failed", "workflow", ns+"/"+name)
			continue
		}
		if !executed {
			if heal.ResolvePolicy(ctx, d.Policy).IsDryRunContext(ctx) {
				break
			}
			continue
		}
		d.Heals.Stamp(healKey, now)
		deleted++
		log.Info("GC: deleted aged terminal Argo Workflow without ttlStrategy",
			"workflow", ns+"/"+name, "uid", wf.GetUID())
	}
	if deleted > 0 {
		d.InvalidateUnstructuredGVR(ctx, k8smeta.GVRArgoWorkflow)
	}
}

func emitWfCompWarning(ctx context.Context, sc *probefw.SweepContext, f wfCompFinding) {
	cdKey := "wfcomp." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason: wfCompEventReason,
		Note:   f.detail,
	})
}

func wfCompHasTTLStrategy(wf *unstructured.Unstructured) bool {
	m, ok := k8smeta.NestedMap(wf.Object, "spec", "ttlStrategy")
	return ok && len(m) > 0
}

func wfCompTerminalTime(wf *unstructured.Unstructured) time.Time {
	if s, ok := k8smeta.NestedString(wf.Object, "status", "finishedAt"); ok && s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
	}
	return wf.GetCreationTimestamp().Time
}

func wfCompDedupAndSort(findings []wfCompFinding) []wfCompFinding {
	seen := make(map[string]bool, len(findings))
	out := make([]wfCompFinding, 0, len(findings))
	for _, f := range findings {
		k := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b wfCompFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
