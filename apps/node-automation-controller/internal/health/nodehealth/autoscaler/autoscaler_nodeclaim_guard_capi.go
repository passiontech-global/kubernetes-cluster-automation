// autoscaler_nodeclaim_guard_capi_health.go — Wave 14A.2 detect-only CAPI
// MachineHealthCheck RemediationAllowed=False lockout and KubeadmControlPlane
// rollout-wedge detection inside autoscaler-nodeclaim-guard.
//
// Presence-gated on cluster.x-k8s.io/v1beta1 MachineHealthCheck and
// controlplane.cluster.x-k8s.io/v1beta1 KubeadmControlPlane.
// Emits node_automation_capi_control_degraded{kind,namespace,name,reason} +
// cooldown-deduped Warning Events (CAPIControlDegraded).
// Detect-only (never relaxes maxUnhealthy or mutates CAPI resources).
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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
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
	mhcs, mhcAvail, mhcBlocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRCAPIMachineHealthCheck, probefw.OptionalCRDOpts{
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
	kcps, kcpAvail, kcpBlocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRKubeadmControlPlane, probefw.OptionalCRDOpts{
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
			desired, hasReplicas := k8smeta.NestedInt64(u.Object, "spec", "replicas")
			if !hasReplicas || desired <= 0 {
				continue
			}
			ready, _ := k8smeta.NestedInt64(u.Object, "status", "readyReplicas")
			updated, _ := k8smeta.NestedInt64(u.Object, "status", "updatedReplicas")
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
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, k8sevents.WarningEvent{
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
	rawConds, ok := k8smeta.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return capiCondInfo{}, false
	}
	for _, rc := range rawConds {
		cm, ok := rc.(map[string]any)
		if !ok {
			continue
		}
		t, _ := k8smeta.NestedString(cm, "type")
		if t != wantType {
			continue
		}
		st, _ := k8smeta.NestedString(cm, "status")
		reason, _ := k8smeta.NestedString(cm, "reason")
		msg, _ := k8smeta.NestedString(cm, "message")
		tsStr, _ := k8smeta.NestedString(cm, "lastTransitionTime")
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

const (
	nodeClaimCAPIPausedAnno         = "cluster.x-k8s.io/paused"
	nodeClaimCAPIPausedMinAge       = 24 * time.Hour
	nodeClaimCAPIPausedEventReason  = "CAPIPausedForgotten"
	nodeClaimCloudQuotaEventReason  = "CloudNetworkQuotaExhausted"
	nodeClaimCloudQuotaEventWindow  = 30 * time.Minute
	nodeClaimCloudQuotaMaxEvents    = 10
	nodeClaimCloudQuotaMaxBatchEmit = 10
)

var (
	nodeClaimCAPIPausedTargets = []struct {
		kind string
		gvr  schema.GroupVersionResource
	}{
		{
			kind: "Cluster",
			gvr:  schema.GroupVersionResource{Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "clusters"},
		},
		{
			kind: "MachineDeployment",
			gvr:  schema.GroupVersionResource{Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "machinedeployments"},
		},
		{
			kind: "KubeadmControlPlane",
			gvr:  schema.GroupVersionResource{Group: "controlplane.cluster.x-k8s.io", Version: "v1beta1", Resource: "kubeadmcontrolplanes"},
		},
		{
			kind: "MachineHealthCheck",
			gvr:  schema.GroupVersionResource{Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "machinehealthchecks"},
		},
	}

	nodeClaimCloudQuotaTokens = []string{
		"InsufficientFreeAddressesInSubnet",
		"RouteLimitExceeded",
		"MaxENIsExceeded",
		"QuotaExceeded",
	}

	nodeClaimCloudProviderPrefixes = []string{"aws://", "gce://", "azure://"}

	capiPausedForgottenGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_capi_paused_forgotten",
		Help: "1 while a CAPI Cluster, MachineDeployment, KubeadmControlPlane, or MachineHealthCheck holds cluster.x-k8s.io/paused=true >=24h.",
	}, []string{"kind", "namespace", "name"})

	cloudNetworkQuotaExhaustedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cloud_network_quota_exhausted",
		Help: "1 while recent Warning Events report cloud subnet IP, route-table, ENI, or quota exhaustion.",
	}, []string{"namespace", "kind", "name", "reason"})
)

func (c *nodeClaimGuardCheck) scanCAPIPausedForgotten(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	pausedRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (bool, map[string]bool) {
	if c.Dyn == nil {
		return false, nil
	}
	hasObjects := false
	failedKinds := map[string]bool{}
	for _, target := range nodeClaimCAPIPausedTargets {
		objs, err := c.safeAllUnstructured(ctx, target.gvr)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			failedKinds[target.kind] = true
			if apierrors.IsForbidden(err) {
				pausedRep.CarryLedgerTo(&c.emittedCAPIPaused, target.kind+" list forbidden (403)", rep, func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == target.kind
				})
				continue
			}
			pausedRep.CarryLedgerTo(&c.emittedCAPIPaused, target.kind+" list error", rep, func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == target.kind
			})
			rep.InfraErr(fmt.Errorf("list capi %s: %w", target.gvr.Resource, err))
			continue
		}
		if len(objs) > 0 {
			hasObjects = true
		}
		for i := range objs {
			obj := &objs[i]
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			val := strings.TrimSpace(kube.EffectiveAnno(ctx, obj, nodeClaimCAPIPausedAnno))
			if !strings.EqualFold(val, "true") {
				continue
			}
			ns, name := obj.GetNamespace(), obj.GetName()
			fsKey := "capi-paused/" + target.kind + "/" + ns + "/" + name
			liveFirstSeen[fsKey] = true
			if !probefw.Persisted(&c.firstSeen, fsKey, now, nodeClaimCAPIPausedMinAge, log) {
				continue
			}

			gaugeKey := target.kind + "/" + ns + "/" + name
			pausedRep.Flag(capiPausedForgottenGauge, gaugeKey, []string{target.kind, ns, name})
			rep.Find(fmt.Sprintf("CAPI %s %s/%s paused >=%s", target.kind, cmp.Or(ns, "cluster"), name, nodeClaimCAPIPausedMinAge))

			eventNS := cmp.Or(ns, "kube-system")
			cdKey := "capi.paused." + target.kind + "." + ns + "." + name
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, k8sevents.WarningEvent{
				Namespace: eventNS,
				Regarding: corev1.ObjectReference{
					APIVersion: target.gvr.GroupVersion().String(),
					Kind:       target.kind,
					Namespace:  ns,
					Name:       name,
					UID:        obj.GetUID(),
				},
				Reason:            nodeClaimCAPIPausedEventReason,
				Note:              fmt.Sprintf("CAPI %s %s/%s has %s=\"true\" sustained >=%s", target.kind, cmp.Or(ns, "cluster"), name, nodeClaimCAPIPausedAnno, nodeClaimCAPIPausedMinAge),
				ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
				Now:               now,
			})
		}
	}
	return hasObjects, failedKinds
}

func (c *nodeClaimGuardCheck) scanCloudNetworkQuotaEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	hasAutoscalerObjects bool,
	rep *probefw.SweepReport,
	quotaRep *probefw.SweepReport,
) {
	present := hasAutoscalerObjects
	if !present {
		nodes, err := c.AllNodes(ctx)
		if err != nil {
			if !apierrors.IsForbidden(err) {
				quotaRep.CarryLedgerTo(&c.emittedCloudQuota, "nodes list error", rep, nil)
				rep.InfraErr(fmt.Errorf("list nodes: %w", err))
			}
			return
		}
		for i := range nodes {
			if isCloudProviderID(nodes[i].Spec.ProviderID) {
				present = true
				break
			}
		}
	}
	if !present {
		return
	}

	type quotaHit struct {
		ns        string
		kind      string
		name      string
		reason    string
		regarding corev1.ObjectReference
		note      string
	}
	hits := make(map[string]quotaHit)
	events, err := c.AllEvents(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			quotaRep.CarryLedgerTo(&c.emittedCloudQuota, "warning events list error", rep, nil)
			rep.InfraErr(fmt.Errorf("list warning events: %w", err))
		}
		return
	}
	for i := range events {
		ev := &events[i]
		if ev.Type != "" && ev.Type != corev1.EventTypeWarning {
			continue
		}
		d := now.Sub(k8sevents.EventTime(ev))
		if d < 0 || d > nodeClaimCloudQuotaEventWindow {
			continue
		}
		reason := matchCloudQuotaToken(ev.Reason, ev.Message)
		if reason == "" {
			continue
		}
		ns := cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace, "default")
		kind := cmp.Or(ev.InvolvedObject.Kind, "Event")
		name := cmp.Or(ev.InvolvedObject.Name, ev.Name)
		key := ns + "/" + kind + "/" + name + "/" + reason
		if _, seen := hits[key]; !seen {
			reg := ev.InvolvedObject
			if reg.Name == "" {
				reg = corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       ns,
				}
			}
			hits[key] = quotaHit{
				ns:        ns,
				kind:      kind,
				name:      name,
				reason:    reason,
				regarding: reg,
				note:      cmp.Or(ev.Message, ev.Reason),
			}
		}
	}

	if len(hits) == 0 {
		return
	}
	keys := make([]string, 0, len(hits))
	for k := range hits {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, nodeClaimEventCooldown, nodeClaimCloudQuotaMaxBatchEmit, cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard), now)
	for _, k := range keys {
		h := hits[k]
		quotaRep.Flag(cloudNetworkQuotaExhaustedGauge, k, []string{h.ns, h.kind, h.name, h.reason})
		rep.Find(fmt.Sprintf("cloud quota %s on %s %s/%s", h.reason, h.kind, h.ns, h.name))

		if em.Capped() {
			continue
		}
		cdKey := "cloudquota." + h.ns + "." + h.kind + "." + h.name + "." + h.reason
		em.Emit(ctx, cdKey, k8sevents.WarningEvent{
			Namespace: h.ns,
			Regarding: h.regarding,
			Reason:    nodeClaimCloudQuotaEventReason,
			Note:      fmt.Sprintf("Cloud network quota exhaustion (%s) on %s %s/%s: %s", h.reason, h.kind, h.ns, h.name, h.note),
		})
	}
}

func isCloudProviderID(providerID string) bool {
	low := strings.ToLower(strings.TrimSpace(providerID))
	for _, p := range nodeClaimCloudProviderPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func matchCloudQuotaToken(reason, message string) string {
	for _, tok := range nodeClaimCloudQuotaTokens {
		if strings.Contains(reason, tok) || strings.Contains(message, tok) {
			return tok
		}
	}
	return ""
}
