// autoscaler_nodeclaim_guard.go — health check "autoscaler-nodeclaim-guard":
// audits Karpenter karpenter.sh/v1 (and v1beta1) NodeClaims and Cluster API
// cluster.x-k8s.io/v1beta1 Machines (clean no-op when CRDs are absent) stuck
// non-Ready >=20m or Deleting >=30m, plus kube-system/cluster-autoscaler-status
// ConfigMap FailedToScaleDown sustained >=1h.
//
// Emits node_automation_autoscaler_nodeclaim_stuck{kind,namespace,name,reason}
// and cooldown-deduped Warning Events (AutoscalerNodeClaimStuck).
//
// Opt-in GC (NODE_AUTOMATION_NODECLAIM_GC_ENABLED=true): UID-deletes confirmed-
// orphan NodeClaims with no backing Node (cap 1/sweep, maintenance+dry-run gated
// via HealAllowed + heal.DeleteObject).
//
// SYMBOL HYGIENE: every package-private symbol uses the nodeClaim* prefix.
package autoscaler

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
	// CheckNameAutoscalerNodeClaimGuard is the registry check name for autoscaler-nodeclaim-guard.
	CheckNameAutoscalerNodeClaimGuard = "autoscaler-nodeclaim-guard"

	nodeClaimNotReadyMinAge      = 20 * time.Minute
	nodeClaimDeletingMinAge      = 30 * time.Minute
	nodeClaimScaleDownMinAge     = time.Hour
	nodeClaimEventCooldown       = 30 * time.Minute
	nodeClaimGCCooldown          = 30 * time.Minute
	nodeClaimGCMaxPerSweep       = 1
	nodeClaimEventReason         = "AutoscalerNodeClaimStuck"
	nodeClaimCASConfigMapNS      = "kube-system"
	nodeClaimCASConfigMapName    = "cluster-autoscaler-status"
	nodeClaimReasonNotReady      = "not_ready"
	nodeClaimReasonDeleting      = "deleting_stuck"
	nodeClaimReasonScaleDownFail = "failed_to_scale_down"
)

var (
	nodeClaimStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_autoscaler_nodeclaim_stuck",
		Help: "1 while a Karpenter NodeClaim, CAPI Machine, or ClusterAutoscaler scale-down is stuck.",
	}, []string{"kind", "namespace", "name", "reason"})

	nodeClaimPoolSaturatedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_nodepool_limit_saturated",
		Help: "1 while a Karpenter NodePool reaches >=95% of spec.limits (cpu or memory) with Unschedulable Pending pods.",
	}, []string{"nodepool", "resource"})

	nodeClaimConsolidationThrashGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_consolidation_thrash",
		Help: "1 while a Karpenter NodePool or workload suffers >=5 Disrupted/Consolidated events within 30m.",
	}, []string{"namespace", "workload"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		nodeClaimStuckGauge,
		nodeClaimPoolSaturatedGauge,
		nodeClaimConsolidationThrashGauge,
		capiPausedForgottenGauge,
		cloudNetworkQuotaExhaustedGauge,
		capiControlDegradedGauge,
		nodeClaimNodeClassDriftGauge)
}

type nodeClaimGuardCheck struct {
	gcEnabled               bool
	antiThrashEnabled       bool
	staleCATaintReapEnabled bool

	emittedPoolSat       state.GaugeLedger[string]
	emittedThrash        state.GaugeLedger[string]
	emittedCAPIPaused    state.GaugeLedger[string]
	emittedCAPIControl   state.GaugeLedger[string]
	emittedCloudQuota    state.GaugeLedger[string]
	emittedNodeClass     state.GaugeLedger[string]
	emittedCloudNode     state.GaugeLedger[string]
	emittedBudgetRisk    state.GaugeLedger[string]
	emittedDriftWave     state.GaugeLedger[string]
	emittedCloudThrottle state.GaugeLedger[string]
	budgetCadence        probefw.HeavyCadence
	lastBudgetFindings   []nodeClaimBudgetFinding
	escalateCooldown     state.CooldownSet
}

// NewAutoscalerNodeClaimGuard constructs the autoscaler-nodeclaim-guard check,
// resolving NODE_AUTOMATION_NODECLAIM_GC_ENABLED and
// NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED once at construction.
func NewAutoscalerNodeClaimGuard(d *probefw.Deps) probefw.Check {
	c := &nodeClaimGuardCheck{
		gcEnabled:               envx.Gate("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", false),
		antiThrashEnabled:       envx.Gate("NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED", false),
		staleCATaintReapEnabled: envx.Gate("NODE_AUTOMATION_STALE_CA_TAINT_REAP_ENABLED", false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameAutoscalerNodeClaimGuard,
		Gauge:         nodeClaimStuckGauge,
		WhyPrefix:     "autoscaler nodeclaim/machine issues: ",
		EventCooldown: nodeClaimEventCooldown,
		Run:           c.run,
	})
}

type nodeClaimGCCandidate struct {
	obj *unstructured.Unstructured
	gvr schema.GroupVersionResource
}

func (c *nodeClaimGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d := sc.Deps
	log := sc.Log
	now := sc.Now

	var capiPausedRep probefw.SweepReport
	var capiControlRep probefw.SweepReport
	var cloudQuotaRep probefw.SweepReport
	var nodeClassRep probefw.SweepReport
	var driftWaveRep probefw.SweepReport
	var throttleRep probefw.SweepReport
	liveFirstSeen := map[string]bool{}
	var gcCandidates []nodeClaimGCCandidate
	hasAutoscalerObjects := false
	ncOK := false
	machinesOK := false
	var capiPausedFailedKinds map[string]bool
	var capiControlFailedKinds map[string]bool
	var nodeClassFailedKinds map[string]bool

	if d.Dyn != nil {
		var claims []unstructured.Unstructured
		gcCandidates, claims, ncOK = c.scanNodeClaims(ctx, sc, liveFirstSeen)
		var hasMachines bool
		hasMachines, machinesOK = c.scanCAPIMachines(ctx, sc, liveFirstSeen)
		hasPools := c.scanKarpenterNodePoolsAndThrash(ctx, sc, claims)
		var hasCAPIObjs bool
		hasCAPIObjs, capiPausedFailedKinds = c.scanCAPIPausedForgotten(ctx, sc, &capiPausedRep, liveFirstSeen)
		var hasCAPIControlObjs bool
		hasCAPIControlObjs, capiControlFailedKinds = c.scanCAPIControlHealth(ctx, sc, &capiControlRep, liveFirstSeen)
		var hasNodeClassObjs bool
		hasNodeClassObjs, nodeClassFailedKinds = c.scanKarpenterNodeClassAndDrift(ctx, sc, claims, ncOK, &nodeClassRep, liveFirstSeen)
		c.scanKarpenterDriftWaveStorm(ctx, sc, claims, ncOK, &driftWaveRep)
		hasAutoscalerObjects = len(claims) > 0 || hasMachines || hasPools || hasCAPIObjs || hasCAPIControlObjs || hasNodeClassObjs
	}
	c.scanCloudNetworkQuotaEvents(ctx, sc, hasAutoscalerObjects, &cloudQuotaRep)
	c.scanCloudAPIThrottling(ctx, sc, hasAutoscalerObjects, &throttleRep)
	casOK := c.scanClusterAutoscalerStatus(ctx, sc, liveFirstSeen)
	cloudNodesOK := c.scanCloudNodeLifecycle(ctx, sc, liveFirstSeen)

	sc.Check.FirstSeen().Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if !cloudNodesOK && strings.HasPrefix(k, "cloudnode/") {
			return true
		}
		if !ncOK && (strings.HasPrefix(k, "nc/") || strings.HasPrefix(k, "nc-drift/")) {
			return true
		}
		if !machinesOK && strings.HasPrefix(k, "machine/") {
			return true
		}
		if d.Dyn == nil && (strings.HasPrefix(k, "capi-paused/") || strings.HasPrefix(k, "capi-ctrl/") || strings.HasPrefix(k, "nodeclass/") || strings.HasPrefix(k, "nodepool/")) {
			return true
		}
		for kind := range capiPausedFailedKinds {
			if strings.HasPrefix(k, "capi-paused/"+kind+"/") {
				return true
			}
		}
		for kind := range capiControlFailedKinds {
			if strings.HasPrefix(k, "capi-ctrl/"+kind+"/") {
				return true
			}
		}
		for kind := range nodeClassFailedKinds {
			if kind == "NodePool" && strings.HasPrefix(k, "nodepool/") {
				return true
			}
			if strings.HasPrefix(k, "nodeclass/"+kind+"/") {
				return true
			}
		}
		if !casOK && strings.HasPrefix(k, "cas/") {
			return true
		}
		return false
	})

	if c.gcEnabled && len(gcCandidates) > 0 {
		gcOrphanNodeClaims(ctx, d, log, now, gcCandidates)
	}

	capiPausedRep.Close(&c.emittedCAPIPaused, capiPausedForgottenGauge.DeleteLabelValues)
	capiControlRep.Close(&c.emittedCAPIControl, capiControlDegradedGauge.DeleteLabelValues)
	cloudQuotaRep.Close(&c.emittedCloudQuota, cloudNetworkQuotaExhaustedGauge.DeleteLabelValues)
	nodeClassRep.Close(&c.emittedNodeClass, nodeClaimNodeClassDriftGauge.DeleteLabelValues)
	driftWaveRep.Close(&c.emittedDriftWave, nodeClaimDriftWaveStormGauge.DeleteLabelValues)
	throttleRep.Close(&c.emittedCloudThrottle, nodeClaimCloudAPIThrottledGauge.DeleteLabelValues)
	return sc.Report.Result(sc.Check.Emitted(), nodeClaimStuckGauge.DeleteLabelValues,
		"autoscaler nodeclaim/machine issues: ", ", ")
}

func (c *nodeClaimGuardCheck) scanNodeClaims(
	ctx context.Context,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
) ([]nodeClaimGCCandidate, []unstructured.Unstructured, bool) {
	d := sc.Deps
	log := sc.Log
	now := sc.Now
	claims, gvr, err := kube.ListFirstGVR(ctx, k8smeta.KarpenterNodeClaimGVRs, d.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, nil, true
		}
		if apierrors.IsForbidden(err) {
			sc.CarryLedgerWhere("nodeclaim list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "NodeClaim"
			})
			return nil, nil, false
		}
		sc.CarryLedgerWhere("nodeclaim list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodeClaim"
		})
		sc.Report.InfraErr(fmt.Errorf("list nodeclaims: %w", err))
		return nil, nil, false
	}

	var gcCandidates []nodeClaimGCCandidate
	for i := range claims {
		nc := &claims[i]
		name := nc.GetName()
		if dt := nc.GetDeletionTimestamp(); dt != nil {
			if k8sevents.AgeAtLeast(dt.Time, now, nodeClaimDeletingMinAge) {
				sc.Emit("NodeClaim/"+name+"/"+nodeClaimReasonDeleting,
					[]string{"NodeClaim", "", name, nodeClaimReasonDeleting},
					fmt.Sprintf("NodeClaim/%s stuck Deleting >=%s", name, nodeClaimDeletingMinAge))
				emitNodeClaimWarning(ctx, sc, gvr.GroupVersion().String(), "NodeClaim", "", name, nc.GetUID(),
					fmt.Sprintf("Karpenter NodeClaim %s stuck Deleting >=%s", name, nodeClaimDeletingMinAge))
			}
			continue
		}

		readyCond, hasReady := nodeClaimFindCond(nc, "Ready")
		if hasReady && readyCond.Status == "True" {
			continue
		}
		since := time.Time{}
		if hasReady && !readyCond.LastTransitionTime.IsZero() {
			since = readyCond.LastTransitionTime
		} else if ct := nc.GetCreationTimestamp(); !ct.IsZero() {
			since = ct.Time
		}
		fsKey := "nc/" + name
		if !probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), fsKey, since, now, nodeClaimNotReadyMinAge, liveFirstSeen, log) {
			continue
		}
		sc.Emit("NodeClaim/"+name+"/"+nodeClaimReasonNotReady,
			[]string{"NodeClaim", "", name, nodeClaimReasonNotReady},
			fmt.Sprintf("NodeClaim/%s not Ready >=%s", name, nodeClaimNotReadyMinAge))
		emitNodeClaimWarning(ctx, sc, gvr.GroupVersion().String(), "NodeClaim", "", name, nc.GetUID(),
			fmt.Sprintf("Karpenter NodeClaim %s non-Ready >=%s", name, nodeClaimNotReadyMinAge))
		gcCandidates = append(gcCandidates, nodeClaimGCCandidate{obj: nc, gvr: gvr})
	}
	return gcCandidates, claims, true
}

func (c *nodeClaimGuardCheck) scanCAPIMachines(
	ctx context.Context,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
) (bool, bool) {
	d := sc.Deps
	log := sc.Log
	now := sc.Now
	machines, err := d.SafeAllUnstructured(ctx, k8smeta.GVRCAPIMachine)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false, true
		}
		if apierrors.IsForbidden(err) {
			sc.CarryLedgerWhere("machine list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "Machine"
			})
			return false, false
		}
		sc.CarryLedgerWhere("machine list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Machine"
		})
		sc.Report.InfraErr(fmt.Errorf("list capi machines: %w", err))
		return false, false
	}

	for i := range machines {
		m := &machines[i]
		ns, name := m.GetNamespace(), m.GetName()
		if dt := m.GetDeletionTimestamp(); dt != nil {
			if k8sevents.AgeAtLeast(dt.Time, now, nodeClaimDeletingMinAge) {
				sc.Emit("Machine/"+ns+"/"+name+"/"+nodeClaimReasonDeleting,
					[]string{"Machine", ns, name, nodeClaimReasonDeleting},
					fmt.Sprintf("Machine %s/%s stuck Deleting >=%s", ns, name, nodeClaimDeletingMinAge))
				emitNodeClaimWarning(ctx, sc, k8smeta.GVRCAPIMachine.GroupVersion().String(), "Machine", ns, name, m.GetUID(),
					fmt.Sprintf("CAPI Machine %s/%s stuck Deleting >=%s", ns, name, nodeClaimDeletingMinAge))
			}
			continue
		}

		phase, _ := k8smeta.NestedString(m.Object, "status", "phase")
		readyCond, hasReady := nodeClaimFindCond(m, "Ready")
		isReady := strings.EqualFold(phase, "Running") && (!hasReady || readyCond.Status == "True")
		if hasReady && readyCond.Status == "True" && !strings.EqualFold(phase, "Failed") {
			isReady = true
		}
		if isReady {
			continue
		}
		since := time.Time{}
		if hasReady && !readyCond.LastTransitionTime.IsZero() {
			since = readyCond.LastTransitionTime
		} else if ct := m.GetCreationTimestamp(); !ct.IsZero() {
			since = ct.Time
		}
		fsKey := "machine/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), fsKey, since, now, nodeClaimNotReadyMinAge, liveFirstSeen, log) {
			continue
		}
		sc.Emit("Machine/"+ns+"/"+name+"/"+nodeClaimReasonNotReady,
			[]string{"Machine", ns, name, nodeClaimReasonNotReady},
			fmt.Sprintf("Machine %s/%s not Ready >=%s (phase=%s)", ns, name, nodeClaimNotReadyMinAge, phase))
		emitNodeClaimWarning(ctx, sc, k8smeta.GVRCAPIMachine.GroupVersion().String(), "Machine", ns, name, m.GetUID(),
			fmt.Sprintf("CAPI Machine %s/%s non-Ready >=%s (phase=%s)", ns, name, nodeClaimNotReadyMinAge, phase))
	}
	return len(machines) > 0, true
}

func (c *nodeClaimGuardCheck) scanClusterAutoscalerStatus(
	ctx context.Context,
	sc *probefw.SweepContext,
	liveFirstSeen map[string]bool,
) bool {
	d := sc.Deps
	log := sc.Log
	now := sc.Now
	cm, err := d.GetConfigMap(ctx, nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return true
		}
		if apierrors.IsForbidden(err) {
			sc.CarryLedgerWhere("cluster-autoscaler-status forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "ConfigMap"
			})
			return false
		}
		sc.CarryLedgerWhere("cluster-autoscaler-status get error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ConfigMap"
		})
		sc.Report.InfraErr(fmt.Errorf("get %s/%s configmap: %w", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, err))
		return false
	}
	if cm == nil {
		return true
	}
	statusText := cm.Data["status"]
	if !strings.Contains(statusText, "FailedToScaleDown") {
		return true
	}
	fsKey := "cas/FailedToScaleDown"
	liveFirstSeen[fsKey] = true
	if !probefw.Persisted(sc.Check.FirstSeen(), fsKey, now, nodeClaimScaleDownMinAge, log) {
		return true
	}
	sc.Emit("ConfigMap/"+nodeClaimCASConfigMapNS+"/"+nodeClaimCASConfigMapName+"/"+nodeClaimReasonScaleDownFail,
		[]string{"ConfigMap", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, nodeClaimReasonScaleDownFail},
		fmt.Sprintf("cluster-autoscaler FailedToScaleDown >=%s", nodeClaimScaleDownMinAge))
	emitNodeClaimWarning(ctx, sc, "v1", "ConfigMap", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, cm.UID,
		fmt.Sprintf("ClusterAutoscaler FailedToScaleDown sustained >=%s", nodeClaimScaleDownMinAge))
	return true
}

func gcOrphanNodeClaims(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	candidates []nodeClaimGCCandidate,
) {
	nodes, err := d.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — orphan NodeClaim GC skipped", "error", err)
		return
	}
	liveNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		liveNodes[nodes[i].Name] = true
	}

	var orphans []nodeClaimGCCandidate
	for _, cand := range candidates {
		nodeName, _ := k8smeta.NestedString(cand.obj.Object, "status", "nodeName")
		if nodeName != "" && liveNodes[nodeName] {
			continue
		}
		orphans = append(orphans, cand)
	}
	if len(orphans) == 0 {
		return
	}

	slices.SortFunc(orphans, func(a, b nodeClaimGCCandidate) int {
		return cmp.Compare(a.obj.GetName(), b.obj.GetName())
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)
	deleted := 0
	for _, cand := range orphans {
		if deleted >= nodeClaimGCMaxPerSweep {
			break
		}
		nc := cand.obj
		healKey := probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, nc.GetName())
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: nodeClaimGCCooldown, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		liveNC, gerr := d.Dyn.Resource(cand.gvr).Get(ctx, nc.GetName(), metav1.GetOptions{})
		if gerr != nil {
			d.RefundGrant(ctx, now)
			if !apierrors.IsNotFound(gerr) && !apierrors.IsForbidden(gerr) {
				d.IncError(ctx)
				log.Error(gerr, "orphan NodeClaim live Get failed", "nodeclaim", nc.GetName())
			}
			continue
		}
		if liveNC.GetUID() != nc.GetUID() || liveNC.GetDeletionTimestamp() != nil {
			d.RefundGrant(ctx, now)
			continue
		}
		if readyCond, ok := nodeClaimFindCond(liveNC, "Ready"); ok && readyCond.Status == "True" {
			d.RefundGrant(ctx, now)
			continue
		}
		if liveNodeName, _ := k8smeta.NestedString(liveNC.Object, "status", "nodeName"); liveNodeName != "" {
			if _, nerr := d.CS.CoreV1().Nodes().Get(ctx, liveNodeName, metav1.GetOptions{}); !apierrors.IsNotFound(nerr) {
				d.RefundGrant(ctx, now)
				continue
			}
		}

		delOpts := kube.UIDDeleteOptions(liveNC.GetUID(), "")
		if rv := liveNC.GetResourceVersion(); rv != "" {
			delOpts.Preconditions.ResourceVersion = &rv
		}
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            d.CS,
			Obj:           liveNC,
			Action:        "gc-orphan-nodeclaim",
			Now:           now,
			BudgetGranted: true,
			Policy:        d.Policy,
		}, func(dctx context.Context) error {
			return d.Dyn.Resource(cand.gvr).Delete(dctx, liveNC.GetName(), delOpts)
		})
		if derr != nil {
			if !apierrors.IsNotFound(derr) && !apierrors.IsConflict(derr) && !apierrors.IsForbidden(derr) {
				d.IncError(ctx)
			}
			log.Error(derr, "orphan NodeClaim UID delete failed", "nodeclaim", nc.GetName())
			continue
		}
		if executed {
			d.Heals.Stamp(healKey, now)
			d.InvalidateUnstructuredGVR(ctx, cand.gvr)
			deleted++
			log.Info("DELETE: GC'd orphan non-Ready NodeClaim with no backing Node",
				"nodeclaim", nc.GetName())
		}
	}
}

func nodeClaimFindCond(u *unstructured.Unstructured, condType string) (k8smeta.Condition, bool) {
	for _, cond := range k8smeta.Conditions(u.Object, "status", "conditions") {
		if cond.Type == condType {
			return cond, true
		}
	}
	return k8smeta.Condition{}, false
}

func emitNodeClaimWarning(
	ctx context.Context,
	sc *probefw.SweepContext,
	apiVersion, kind, ns, name string,
	uid types.UID,
	note string,
) {
	if sc.Events == nil {
		return
	}
	eventNS := ns
	if eventNS == "" {
		eventNS = "kube-system"
	}
	cdKey := "nodeclaim." + kind + "." + ns + "." + name
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: eventNS,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:            nodeClaimEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
	})
}
