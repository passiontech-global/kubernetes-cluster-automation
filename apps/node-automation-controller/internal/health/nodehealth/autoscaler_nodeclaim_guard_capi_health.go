// autoscaler_nodeclaim_guard_capi_health.go — Wave 14A.2 detect-only CAPI
// MachineHealthCheck RemediationAllowed=False lockout and KubeadmControlPlane
// rollout-wedge detection inside autoscaler-nodeclaim-guard.
//
// Presence-gated on cluster.x-k8s.io/v1beta1 MachineHealthCheck and
// controlplane.cluster.x-k8s.io/v1beta1 KubeadmControlPlane.
// Emits node_automation_capi_control_degraded{kind,namespace,name,reason} +
// cooldown-deduped Warning Events (CAPIControlDegraded).
// Detect-only (never relaxes maxUnhealthy or mutates CAPI resources).
package nodehealth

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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	capiMHCLockoutMinAge    = 15 * time.Minute
	capiKCPRolloutMinAge    = 30 * time.Minute
	capiControlEventReason  = "CAPIControlDegraded"
	capiReasonMHCBlocked    = "remediation_allowed_false"
	capiReasonKCPUnready    = "kcp_unready_replicas"
	capiReasonKCPNotUpdated = "kcp_rollout_stalled"
)

var capiControlDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_capi_control_degraded",
	Help: "1 while a CAPI MachineHealthCheck has RemediationAllowed=False (>=15m) or KubeadmControlPlane has unready/non-updated replicas (>=30m).",
}, []string{"kind", "namespace", "name", "reason"})

type capiControlFinding struct {
	kind   string
	apiVer string
	obj    *unstructured.Unstructured
	reason string
	detail string
}

func (c *nodeClaimGuardCheck) scanCAPIControlHealth(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	ctrlRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (hasObjects bool, failedKinds map[string]bool) {
	failedKinds = map[string]bool{}
	var findings []capiControlFinding

	// 1. MachineHealthCheck RemediationAllowed=False >= 15m.
	mhcs, mhcAvail, mhcBlocked := c.ListOptionalCRD(ctx, log, kube.GVRCAPIMachineHealthCheck, probefw.OptionalCRDOpts{
		Kind:       "MachineHealthCheck",
		Rep:        ctrlRep,
		SummaryRep: summaryRep,
		Ledger:     &c.emittedCAPIControl,
		CarryPred:  func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == "MachineHealthCheck" },
	})
	if mhcBlocked {
		failedKinds["MachineHealthCheck"] = true
	} else if mhcAvail && len(mhcs) > 0 {
		hasObjects = true
		for i := range mhcs {
			u := &mhcs[i]
			if u.GetDeletionTimestamp() != nil || strings.EqualFold(u.GetAnnotations()[nodeClaimCAPIPausedAnno], "true") {
				continue
			}
			cond, ok := capiCondition(u, "RemediationAllowed")
			if !ok || !strings.EqualFold(cond.status, "False") {
				continue
			}
			fsKey := "capi-ctrl/MachineHealthCheck/" + u.GetNamespace() + "/" + u.GetName()
			if !capiConditionPersisted(c, log, fsKey, cond.since, capiMHCLockoutMinAge, now, liveFirstSeen) {
				continue
			}
			findings = append(findings, capiControlFinding{
				kind:   "MachineHealthCheck",
				apiVer: "cluster.x-k8s.io/v1beta1",
				obj:    u,
				reason: capiReasonMHCBlocked,
				detail: fmt.Sprintf("RemediationAllowed=False (%s: %s)", cond.reason, cond.message),
			})
		}
	}

	// 2. KubeadmControlPlane readyReplicas < replicas or updatedReplicas < replicas >= 30m.
	kcps, kcpAvail, kcpBlocked := c.ListOptionalCRD(ctx, log, kube.GVRKubeadmControlPlane, probefw.OptionalCRDOpts{
		Kind:       "KubeadmControlPlane",
		Rep:        ctrlRep,
		SummaryRep: summaryRep,
		Ledger:     &c.emittedCAPIControl,
		CarryPred:  func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == "KubeadmControlPlane" },
	})
	if kcpBlocked {
		failedKinds["KubeadmControlPlane"] = true
	} else if kcpAvail && len(kcps) > 0 {
		hasObjects = true
		for i := range kcps {
			u := &kcps[i]
			if u.GetDeletionTimestamp() != nil || strings.EqualFold(u.GetAnnotations()[nodeClaimCAPIPausedAnno], "true") {
				continue
			}
			desired, hasReplicas, _ := unstructured.NestedInt64(u.Object, "spec", "replicas")
			if !hasReplicas || desired <= 0 {
				continue
			}
			ready, _, _ := unstructured.NestedInt64(u.Object, "status", "readyReplicas")
			updated, _, _ := unstructured.NestedInt64(u.Object, "status", "updatedReplicas")
			var reason string
			switch {
			case ready < desired:
				reason = capiReasonKCPUnready
			case updated < desired:
				reason = capiReasonKCPNotUpdated
			default:
				continue
			}
			var condSince time.Time
			if cond, ok := capiCondition(u, "Ready"); ok && strings.EqualFold(cond.status, "False") {
				condSince = cond.since
			}
			fsKey := "capi-ctrl/KubeadmControlPlane/" + u.GetNamespace() + "/" + u.GetName()
			if !capiConditionPersisted(c, log, fsKey, condSince, capiKCPRolloutMinAge, now, liveFirstSeen) {
				continue
			}
			findings = append(findings, capiControlFinding{
				kind:   "KubeadmControlPlane",
				apiVer: "controlplane.cluster.x-k8s.io/v1beta1",
				obj:    u,
				reason: reason,
				detail: fmt.Sprintf("replicas=%d readyReplicas=%d updatedReplicas=%d", desired, ready, updated),
			})
		}
	}

	slices.SortFunc(findings, func(a, b capiControlFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.obj.GetNamespace(), b.obj.GetNamespace()); x != 0 {
			return x
		}
		return cmp.Compare(a.obj.GetName(), b.obj.GetName())
	})

	events := 0
	for _, f := range findings {
		ns := cmp.Or(f.obj.GetNamespace(), "default")
		tupleKey := f.kind + "/" + ns + "/" + f.obj.GetName() + "/" + f.reason
		ctrlRep.Flag(capiControlDegradedGauge, tupleKey, []string{f.kind, ns, f.obj.GetName(), f.reason})
		summaryRep.Find(fmt.Sprintf("%s %s/%s (%s)", f.kind, ns, f.obj.GetName(), f.reason))

		if events >= nodeClaimCloudQuotaMaxBatchEmit {
			continue
		}
		cdKey := "capictrl." + f.kind + "." + ns + "." + f.obj.GetName() + "." + f.reason
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVer,
				Kind:       f.kind,
				Namespace:  ns,
				Name:       f.obj.GetName(),
				UID:        f.obj.GetUID(),
			},
			Reason:            capiControlEventReason,
			Note:              fmt.Sprintf("%s %s/%s degraded (%s): %s", f.kind, ns, f.obj.GetName(), f.reason, f.detail),
			ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
			Now:               now,
		}) {
			events++
		}
	}
	return hasObjects, failedKinds
}

type capiCondInfo struct {
	status  string
	reason  string
	message string
	since   time.Time
}

func capiCondition(u *unstructured.Unstructured, wantType string) (capiCondInfo, bool) {
	rawConds, ok := kube.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return capiCondInfo{}, false
	}
	for _, rc := range rawConds {
		cm, ok := rc.(map[string]any)
		if !ok {
			continue
		}
		t, _ := kube.NestedString(cm, "type")
		if t != wantType {
			continue
		}
		st, _ := kube.NestedString(cm, "status")
		reason, _ := kube.NestedString(cm, "reason")
		msg, _ := kube.NestedString(cm, "message")
		tsStr, _ := kube.NestedString(cm, "lastTransitionTime")
		since, _ := time.Parse(time.RFC3339, tsStr)
		return capiCondInfo{status: st, reason: reason, message: msg, since: since}, true
	}
	return capiCondInfo{}, false
}

func capiConditionPersisted(
	c *nodeClaimGuardCheck,
	log logr.Logger,
	fsKey string,
	since time.Time,
	minAge time.Duration,
	now time.Time,
	liveFirstSeen map[string]bool,
) bool {
	if !since.IsZero() {
		return now.Sub(since) >= minAge
	}
	liveFirstSeen[fsKey] = true
	return probefw.Persisted(&c.firstSeen, fsKey, now, minAge, log)
}
