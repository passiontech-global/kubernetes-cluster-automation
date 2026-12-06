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
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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
	*probefw.Deps

	gcEnabled               bool
	antiThrashEnabled       bool
	staleCATaintReapEnabled bool

	firstSeen          state.FirstSeenLedger
	emitted            state.GaugeLedger[string]
	emittedPoolSat     state.GaugeLedger[string]
	emittedThrash      state.GaugeLedger[string]
	emittedCAPIPaused  state.GaugeLedger[string]
	emittedCAPIControl state.GaugeLedger[string]
	emittedCloudQuota  state.GaugeLedger[string]
	emittedNodeClass   state.GaugeLedger[string]
	emittedCloudNode   state.GaugeLedger[string]
	eventCooldown      state.CooldownSet
}

// NewAutoscalerNodeClaimGuard constructs the autoscaler-nodeclaim-guard check,
// resolving NODE_AUTOMATION_NODECLAIM_GC_ENABLED and
// NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED once at construction.
func NewAutoscalerNodeClaimGuard(d *probefw.Deps) probefw.Check {
	return &nodeClaimGuardCheck{
		Deps:                    d,
		gcEnabled:               envx.Gate("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", false),
		antiThrashEnabled:       envx.Gate("NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED", false),
		staleCATaintReapEnabled: envx.Gate("NODE_AUTOMATION_STALE_CA_TAINT_REAP_ENABLED", false),
	}
}

type nodeClaimGCCandidate struct {
	obj *unstructured.Unstructured
	gvr schema.GroupVersionResource
}

func (c *nodeClaimGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, nodeClaimEventCooldown)

	var rep probefw.SweepReport
	var capiPausedRep probefw.SweepReport
	var capiControlRep probefw.SweepReport
	var cloudQuotaRep probefw.SweepReport
	var nodeClassRep probefw.SweepReport
	liveFirstSeen := map[string]bool{}
	var gcCandidates []nodeClaimGCCandidate
	hasAutoscalerObjects := false
	ncOK := false
	machinesOK := false
	var capiPausedFailedKinds map[string]bool
	var capiControlFailedKinds map[string]bool
	var nodeClassFailedKinds map[string]bool

	if c.Dyn != nil {
		var claims []unstructured.Unstructured
		gcCandidates, claims, ncOK = c.scanNodeClaims(ctx, log, now, &rep, liveFirstSeen)
		var hasMachines bool
		hasMachines, machinesOK = c.scanCAPIMachines(ctx, log, now, &rep, liveFirstSeen)
		hasPools := c.scanKarpenterNodePoolsAndThrash(ctx, log, now, claims, &rep)
		var hasCAPIObjs bool
		hasCAPIObjs, capiPausedFailedKinds = c.scanCAPIPausedForgotten(ctx, log, now, &rep, &capiPausedRep, liveFirstSeen)
		var hasCAPIControlObjs bool
		hasCAPIControlObjs, capiControlFailedKinds = c.scanCAPIControlHealth(ctx, log, now, &rep, &capiControlRep, liveFirstSeen)
		var hasNodeClassObjs bool
		hasNodeClassObjs, nodeClassFailedKinds = c.scanKarpenterNodeClassAndDrift(ctx, log, now, claims, ncOK, &rep, &nodeClassRep, liveFirstSeen)
		hasAutoscalerObjects = len(claims) > 0 || hasMachines || hasPools || hasCAPIObjs || hasCAPIControlObjs || hasNodeClassObjs
	}
	c.scanCloudNetworkQuotaEvents(ctx, log, now, hasAutoscalerObjects, &rep, &cloudQuotaRep)
	casOK := c.scanClusterAutoscalerStatus(ctx, log, now, &rep, liveFirstSeen)
	cloudNodesOK := c.scanCloudNodeLifecycle(ctx, log, now, &rep, liveFirstSeen)

	c.firstSeen.Prune(func(k string) bool {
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
		if c.Dyn == nil && (strings.HasPrefix(k, "capi-paused/") || strings.HasPrefix(k, "capi-ctrl/") || strings.HasPrefix(k, "nodeclass/") || strings.HasPrefix(k, "nodepool/")) {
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
		c.gcOrphanNodeClaims(ctx, log, now, gcCandidates)
	}

	capiPausedRep.Close(&c.emittedCAPIPaused, capiPausedForgottenGauge.DeleteLabelValues)
	capiControlRep.Close(&c.emittedCAPIControl, capiControlDegradedGauge.DeleteLabelValues)
	cloudQuotaRep.Close(&c.emittedCloudQuota, cloudNetworkQuotaExhaustedGauge.DeleteLabelValues)
	nodeClassRep.Close(&c.emittedNodeClass, nodeClaimNodeClassDriftGauge.DeleteLabelValues)
	return rep.Result(&c.emitted, nodeClaimStuckGauge.DeleteLabelValues,
		"autoscaler nodeclaim/machine issues: ", ", ")
}

func (c *nodeClaimGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	return c.SafeAllUnstructured(ctx, gvr)
}

func (c *nodeClaimGuardCheck) scanNodeClaims(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) ([]nodeClaimGCCandidate, []unstructured.Unstructured, bool) {
	claims, gvr, err := kube.ListFirstGVR(ctx, k8smeta.KarpenterNodeClaimGVRs, c.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, nil, true
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "nodeclaim list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "NodeClaim"
			})
			return nil, nil, false
		}
		rep.CarryLedgerWhere(&c.emitted, "nodeclaim list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodeClaim"
		})
		rep.InfraErr(fmt.Errorf("list nodeclaims: %w", err))
		return nil, nil, false
	}

	var gcCandidates []nodeClaimGCCandidate
	for i := range claims {
		nc := &claims[i]
		name := nc.GetName()
		if dt := nc.GetDeletionTimestamp(); dt != nil {
			if k8sevents.AgeAtLeast(dt.Time, now, nodeClaimDeletingMinAge) {
				rep.Emit(nodeClaimStuckGauge, "NodeClaim/"+name+"/"+nodeClaimReasonDeleting,
					[]string{"NodeClaim", "", name, nodeClaimReasonDeleting},
					fmt.Sprintf("NodeClaim/%s stuck Deleting >=%s", name, nodeClaimDeletingMinAge))
				c.emitWarning(ctx, log, now, gvr.GroupVersion().String(), "NodeClaim", "", name, nc.GetUID(),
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
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNotReadyMinAge, liveFirstSeen, log) {
			continue
		}
		rep.Emit(nodeClaimStuckGauge, "NodeClaim/"+name+"/"+nodeClaimReasonNotReady,
			[]string{"NodeClaim", "", name, nodeClaimReasonNotReady},
			fmt.Sprintf("NodeClaim/%s not Ready >=%s", name, nodeClaimNotReadyMinAge))
		c.emitWarning(ctx, log, now, gvr.GroupVersion().String(), "NodeClaim", "", name, nc.GetUID(),
			fmt.Sprintf("Karpenter NodeClaim %s non-Ready >=%s", name, nodeClaimNotReadyMinAge))
		gcCandidates = append(gcCandidates, nodeClaimGCCandidate{obj: nc, gvr: gvr})
	}
	return gcCandidates, claims, true
}

func (c *nodeClaimGuardCheck) scanCAPIMachines(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (bool, bool) {
	machines, err := c.SafeAllUnstructured(ctx, k8smeta.GVRCAPIMachine)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return false, true
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "machine list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "Machine"
			})
			return false, false
		}
		rep.CarryLedgerWhere(&c.emitted, "machine list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Machine"
		})
		rep.InfraErr(fmt.Errorf("list capi machines: %w", err))
		return false, false
	}

	for i := range machines {
		m := &machines[i]
		ns, name := m.GetNamespace(), m.GetName()
		if dt := m.GetDeletionTimestamp(); dt != nil {
			if k8sevents.AgeAtLeast(dt.Time, now, nodeClaimDeletingMinAge) {
				rep.Emit(nodeClaimStuckGauge, "Machine/"+ns+"/"+name+"/"+nodeClaimReasonDeleting,
					[]string{"Machine", ns, name, nodeClaimReasonDeleting},
					fmt.Sprintf("Machine %s/%s stuck Deleting >=%s", ns, name, nodeClaimDeletingMinAge))
				c.emitWarning(ctx, log, now, k8smeta.GVRCAPIMachine.GroupVersion().String(), "Machine", ns, name, m.GetUID(),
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
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNotReadyMinAge, liveFirstSeen, log) {
			continue
		}
		rep.Emit(nodeClaimStuckGauge, "Machine/"+ns+"/"+name+"/"+nodeClaimReasonNotReady,
			[]string{"Machine", ns, name, nodeClaimReasonNotReady},
			fmt.Sprintf("Machine %s/%s not Ready >=%s (phase=%s)", ns, name, nodeClaimNotReadyMinAge, phase))
		c.emitWarning(ctx, log, now, k8smeta.GVRCAPIMachine.GroupVersion().String(), "Machine", ns, name, m.GetUID(),
			fmt.Sprintf("CAPI Machine %s/%s non-Ready >=%s (phase=%s)", ns, name, nodeClaimNotReadyMinAge, phase))
	}
	return len(machines) > 0, true
}

func (c *nodeClaimGuardCheck) scanClusterAutoscalerStatus(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) bool {
	cm, err := c.GetConfigMap(ctx, nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return true
		}
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "cluster-autoscaler-status forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "ConfigMap"
			})
			return false
		}
		rep.CarryLedgerWhere(&c.emitted, "cluster-autoscaler-status get error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ConfigMap"
		})
		rep.InfraErr(fmt.Errorf("get %s/%s configmap: %w", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, err))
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
	if !probefw.Persisted(&c.firstSeen, fsKey, now, nodeClaimScaleDownMinAge, log) {
		return true
	}
	rep.Emit(nodeClaimStuckGauge, "ConfigMap/"+nodeClaimCASConfigMapNS+"/"+nodeClaimCASConfigMapName+"/"+nodeClaimReasonScaleDownFail,
		[]string{"ConfigMap", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, nodeClaimReasonScaleDownFail},
		fmt.Sprintf("cluster-autoscaler FailedToScaleDown >=%s", nodeClaimScaleDownMinAge))
	c.emitWarning(ctx, log, now, "v1", "ConfigMap", nodeClaimCASConfigMapNS, nodeClaimCASConfigMapName, cm.UID,
		fmt.Sprintf("ClusterAutoscaler FailedToScaleDown sustained >=%s", nodeClaimScaleDownMinAge))
	return true
}

func (c *nodeClaimGuardCheck) gcOrphanNodeClaims(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []nodeClaimGCCandidate,
) {
	nodes, err := c.AllNodes(ctx)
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
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: nodeClaimGCCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		liveNC, gerr := c.Dyn.Resource(cand.gvr).Get(ctx, nc.GetName(), metav1.GetOptions{})
		if gerr != nil {
			c.RefundGrant(ctx, now)
			if !apierrors.IsNotFound(gerr) && !apierrors.IsForbidden(gerr) {
				c.IncError(ctx)
				log.Error(gerr, "orphan NodeClaim live Get failed", "nodeclaim", nc.GetName())
			}
			continue
		}
		if liveNC.GetUID() != nc.GetUID() || liveNC.GetDeletionTimestamp() != nil {
			c.RefundGrant(ctx, now)
			continue
		}
		if readyCond, ok := nodeClaimFindCond(liveNC, "Ready"); ok && readyCond.Status == "True" {
			c.RefundGrant(ctx, now)
			continue
		}
		if liveNodeName, _ := k8smeta.NestedString(liveNC.Object, "status", "nodeName"); liveNodeName != "" {
			if _, nerr := c.CS.CoreV1().Nodes().Get(ctx, liveNodeName, metav1.GetOptions{}); !apierrors.IsNotFound(nerr) {
				c.RefundGrant(ctx, now)
				continue
			}
		}

		delOpts := kube.UIDDeleteOptions(liveNC.GetUID(), "")
		if rv := liveNC.GetResourceVersion(); rv != "" {
			delOpts.Preconditions.ResourceVersion = &rv
		}
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           liveNC,
			Action:        "gc-orphan-nodeclaim",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.Policy,
		}, func(dctx context.Context) error {
			return c.Dyn.Resource(cand.gvr).Delete(dctx, liveNC.GetName(), delOpts)
		})
		if derr != nil {
			if !apierrors.IsNotFound(derr) && !apierrors.IsConflict(derr) && !apierrors.IsForbidden(derr) {
				c.IncError(ctx)
			}
			log.Error(derr, "orphan NodeClaim UID delete failed", "nodeclaim", nc.GetName())
			continue
		}
		if executed {
			c.Heals.Stamp(healKey, now)
			c.InvalidateUnstructuredGVR(ctx, cand.gvr)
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

func (c *nodeClaimGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	apiVersion, kind, ns, name string,
	uid types.UID,
	note string,
) {
	eventNS := ns
	if eventNS == "" {
		eventNS = "kube-system"
	}
	cdKey := "nodeclaim." + kind + "." + ns + "." + name
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, k8sevents.WarningEvent{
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
		ReportingInstance: c.Name,
	})
}
