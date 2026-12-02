// autoscaler_nodeclaim_guard_nodeclass.go — presence-gated Karpenter
// NodeClass (EC2NodeClass / AKSNodeClass / GCENodeClass) Ready=False >=10m,
// NodePool ValidationSucceeded=False / Ready=False >=10m, and NodeClaim
// Drifted=True >24h checks inside autoscaler-nodeclaim-guard.
//
// Detect-only: emits node_automation_karpenter_nodeclass_drift{kind,name,reason}
// and cooldown-deduped Warning Events (KarpenterNodeClassDegraded).
//
// SYMBOL HYGIENE: every package-private symbol uses the nodeClaim* prefix.
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	nodeClaimNodeClassMinAge      = 10 * time.Minute
	nodeClaimDriftedMinAge        = 24 * time.Hour
	nodeClaimNodeClassEventReason = "KarpenterNodeClassDegraded"

	nodeClaimReasonNodeClassNotReady  = "nodeclass_not_ready"
	nodeClaimReasonNodePoolValidation = "nodepool_validation_failed"
	nodeClaimReasonNodePoolNotReady   = "nodepool_not_ready"
	nodeClaimReasonNodeClaimDrifted   = "nodeclaim_drifted"
)

var (
	nodeClaimNodeClassTargets = []struct {
		kind string
		gvr  schema.GroupVersionResource
	}{
		{
			kind: "EC2NodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.k8s.aws", Version: "v1", Resource: "ec2nodeclasses"},
		},
		{
			kind: "AKSNodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.azure.com", Version: "v1beta1", Resource: "aksnodeclasses"},
		},
		{
			kind: "GCENodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.k8s.gcp", Version: "v1alpha1", Resource: "gcenodeclasses"},
		},
	}

	nodeClaimNodeClassDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_nodeclass_drift",
		Help: "1 while a Karpenter EC2/AKS/GCE NodeClass is Ready=False >=10m, a NodePool is ValidationSucceeded=False/Ready=False >=10m, or a NodeClaim is Drifted=True >24h.",
	}, []string{"kind", "name", "reason"})
)

func (c *nodeClaimGuardCheck) scanKarpenterNodeClassAndDrift(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	claims []unstructured.Unstructured,
	ncOK bool,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (bool, map[string]bool) {
	hasObjs := false
	failedKinds := map[string]bool{}

	for _, target := range nodeClaimNodeClassTargets {
		items, err := c.SafeAllUnstructured(ctx, target.gvr)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			failedKinds[target.kind] = true
			if apierrors.IsForbidden(err) {
				ncRep.CarryLedgerTo(&c.emittedNodeClass, target.kind+" list forbidden (403)", rep, func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == target.kind
				})
				continue
			}
			ncRep.CarryLedgerTo(&c.emittedNodeClass, target.kind+" list error", rep, func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == target.kind
			})
			rep.InfraErr(fmt.Errorf("list %s: %w", target.gvr.Resource, err))
			continue
		}
		if len(items) > 0 {
			hasObjs = true
		}
		for i := range items {
			obj := &items[i]
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodeClassReady(ctx, log, now, target.gvr, target.kind, obj, rep, ncRep, liveFirstSeen)
		}
	}

	pools, err := c.SafeAllUnstructured(ctx, nodeClaimGVRNodePool)
	switch {
	case err == nil:
		if len(pools) > 0 {
			hasObjs = true
		}
		for i := range pools {
			np := &pools[i]
			if np.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodePoolHealth(ctx, log, now, np, rep, ncRep, liveFirstSeen)
		}
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		failedKinds["NodePool"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodePool list forbidden (403)", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodePool"
		})
	default:
		failedKinds["NodePool"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodePool list error", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodePool"
		})
		rep.InfraErr(fmt.Errorf("list karpenter nodepools: %w", err))
	}

	if !ncOK {
		failedKinds["NodeClaim"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodeClaim list error", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodeClaim"
		})
	} else {
		for i := range claims {
			nc := &claims[i]
			if nc.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodeClaimDrifted(ctx, log, now, nc, rep, ncRep, liveFirstSeen)
		}
	}

	return hasObjs, failedKinds
}

func (c *nodeClaimGuardCheck) evalNodeClassReady(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gvr schema.GroupVersionResource,
	kind string,
	obj *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	cond, hasReady := nodeClaimFindCond(obj, "Ready")
	if !hasReady || !strings.EqualFold(cond.Status, "False") {
		return
	}
	since := cond.LastTransitionTime
	if since.IsZero() {
		since = obj.GetCreationTimestamp().Time
	}
	name := obj.GetName()
	fsKey := "nodeclass/" + kind + "/" + name
	if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNodeClassMinAge, liveFirstSeen, log) {
		return
	}
	tk := kind + "/" + name + "/" + nodeClaimReasonNodeClassNotReady
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{kind, name, nodeClaimReasonNodeClassNotReady})
	detail := fmt.Sprintf("%s/%s Ready=False >=%s (%s)", kind, name, nodeClaimNodeClassMinAge, cond.Message)
	rep.Find(detail)
	c.emitNodeClassWarning(ctx, log, now, gvr.GroupVersion().String(), kind, name, obj.GetUID(), detail)
}

func (c *nodeClaimGuardCheck) evalNodePoolHealth(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	np *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	name := np.GetName()
	for _, spec := range []struct {
		condType string
		reason   string
	}{
		{"ValidationSucceeded", nodeClaimReasonNodePoolValidation},
		{"Ready", nodeClaimReasonNodePoolNotReady},
	} {
		cond, ok := nodeClaimFindCond(np, spec.condType)
		if !ok || !strings.EqualFold(cond.Status, "False") {
			continue
		}
		since := cond.LastTransitionTime
		if since.IsZero() {
			since = np.GetCreationTimestamp().Time
		}
		fsKey := "nodepool/" + name + "/" + spec.condType
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNodeClassMinAge, liveFirstSeen, log) {
			continue
		}
		tk := "NodePool/" + name + "/" + spec.reason
		ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodePool", name, spec.reason})
		detail := fmt.Sprintf("NodePool/%s %s=False >=%s (%s)", name, spec.condType, nodeClaimNodeClassMinAge, cond.Message)
		rep.Find(detail)
		c.emitNodeClassWarning(ctx, log, now, nodeClaimGVRNodePool.GroupVersion().String(), "NodePool", name, np.GetUID(), detail)
	}
}

func (c *nodeClaimGuardCheck) evalNodeClaimDrifted(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nc *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	cond, ok := nodeClaimFindCond(nc, "Drifted")
	if !ok || !strings.EqualFold(cond.Status, "True") {
		return
	}
	name := nc.GetName()
	driftedLong := false
	if !cond.LastTransitionTime.IsZero() {
		driftedLong = now.Sub(cond.LastTransitionTime) > nodeClaimDriftedMinAge
	} else {
		fsKey := "nc-drift/" + name
		liveFirstSeen[fsKey] = true
		if first, tracked := c.firstSeen.Observe(fsKey, now); tracked && now.Sub(first) > nodeClaimDriftedMinAge {
			driftedLong = true
		}
		_ = log
	}
	if !driftedLong {
		return
	}
	tk := "NodeClaim/" + name + "/" + nodeClaimReasonNodeClaimDrifted
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodeClaim", name, nodeClaimReasonNodeClaimDrifted})
	detail := fmt.Sprintf("NodeClaim/%s Drifted=True >%s", name, nodeClaimDriftedMinAge)
	rep.Find(detail)
	c.emitNodeClassWarning(ctx, log, now, kube.GVRKarpenterNodeClaim.GroupVersion().String(), "NodeClaim", name, nc.GetUID(), detail)
}

func (c *nodeClaimGuardCheck) emitNodeClassWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	apiVersion, kind, name string,
	uid types.UID,
	note string,
) {
	cdKey := "nodeclass." + kind + "." + name
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
		Namespace: "kube-system",
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Name:       name,
			UID:        uid,
		},
		Reason:            nodeClaimNodeClassEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
	})
}
