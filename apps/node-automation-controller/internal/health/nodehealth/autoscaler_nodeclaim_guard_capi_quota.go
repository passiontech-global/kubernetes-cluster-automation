// autoscaler_nodeclaim_guard_capi_quota.go — Wave 12B.5 presence-gated CAPI
// forgotten cluster.x-k8s.io/paused (>=24h) and cloud network quota exhaustion
// (InsufficientFreeAddressesInSubnet, RouteLimitExceeded, MaxENIsExceeded,
// QuotaExceeded) detectors inside autoscaler-nodeclaim-guard.
//
// Detect-only: emits node_automation_capi_paused_forgotten and
// node_automation_cloud_network_quota_exhausted gauges + cooldown-deduped
// Warning Events (CAPIPausedForgotten, CloudNetworkQuotaExhausted).
//
// SYMBOL HYGIENE: every package-private symbol uses the nodeClaim* prefix.
package nodehealth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	nodeClaimCAPIPausedAnno         = "cluster.x-k8s.io/paused"
	nodeClaimCAPIPausedMinAge       = 24 * time.Hour
	nodeClaimCAPIPausedEventReason  = "CAPIPausedForgotten"
	nodeClaimCloudQuotaEventReason  = "CloudNetworkQuotaExhausted"
	nodeClaimCloudQuotaEventWindow  = 30 * time.Minute
	nodeClaimCloudQuotaMaxPages     = 10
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

	errNodeClaimQuotaScanCap = errors.New("cloud quota event scan page cap reached")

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
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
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
	pages := 0
	err := kube.ListEach(ctx,
		metav1.ListOptions{
			Limit:           probefw.HealthListPageSize,
			ResourceVersion: "0",
			FieldSelector:   "type=" + corev1.EventTypeWarning,
		},
		kube.Events(c.CS, metav1.NamespaceAll),
		func(items []corev1.Event) error {
			pages++
			for i := range items {
				ev := &items[i]
				if ev.Type != "" && ev.Type != corev1.EventTypeWarning {
					continue
				}
				d := now.Sub(kube.EventTime(ev))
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
			if pages >= nodeClaimCloudQuotaMaxPages {
				return errNodeClaimQuotaScanCap
			}
			return nil
		})
	if err != nil && !errors.Is(err, errNodeClaimQuotaScanCap) {
		if !apierrors.IsForbidden(err) {
			quotaRep.CarryLedgerTo(&c.emittedCloudQuota, "warning events list error", rep, nil)
			rep.InfraErr(fmt.Errorf("list warning events: %w", err))
		}
		return
	}

	if len(hits) == 0 {
		return
	}
	keys := make([]string, 0, len(hits))
	for k := range hits {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	eventsEmitted := 0
	for _, k := range keys {
		h := hits[k]
		quotaRep.Flag(cloudNetworkQuotaExhaustedGauge, k, []string{h.ns, h.kind, h.name, h.reason})
		rep.Find(fmt.Sprintf("cloud quota %s on %s %s/%s", h.reason, h.kind, h.ns, h.name))

		if eventsEmitted >= nodeClaimCloudQuotaMaxBatchEmit {
			continue
		}
		cdKey := "cloudquota." + h.ns + "." + h.kind + "." + h.name + "." + h.reason
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
			Namespace:         h.ns,
			Regarding:         h.regarding,
			Reason:            nodeClaimCloudQuotaEventReason,
			Note:              fmt.Sprintf("Cloud network quota exhaustion (%s) on %s %s/%s: %s", h.reason, h.kind, h.ns, h.name, h.note),
			ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
			Now:               now,
		}) {
			eventsEmitted++
		}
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
