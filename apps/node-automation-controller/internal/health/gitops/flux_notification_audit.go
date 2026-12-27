// flux_notification_audit.go — Wave 3 P2 #21 health check
// "flux-notification-audit": presence-gated, strictly observe-only auditor
// for Flux notification.toolkit.fluxcd.io Provider and Alert CRs. Flags
// non-suspended objects reporting Ready=False sustained >= 15m (via
// probefw.Persisted), emitting node_automation_flux_notification_unhealthy
// and cooldown-deduped Warning Event FluxNotificationUnhealthy.
// Clean no-op when Flux notification CRDs are absent.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameFluxNotificationAudit is the registry check name for
	// flux-notification-audit.
	CheckNameFluxNotificationAudit = "flux-notification-audit"

	fluxNotifStuckMinAge    = 15 * time.Minute
	fluxNotifEventCooldown  = 30 * time.Minute
	fluxNotifMaxEventsSweep = 20
	fluxNotifEventReason    = "FluxNotificationUnhealthy"
)

var (
	fluxNotifProviderGVRs = []schema.GroupVersionResource{
		{Group: "notification.toolkit.fluxcd.io", Version: "v1beta3", Resource: "providers"},
		{Group: "notification.toolkit.fluxcd.io", Version: "v1beta2", Resource: "providers"},
	}
	fluxNotifAlertGVRs = []schema.GroupVersionResource{
		{Group: "notification.toolkit.fluxcd.io", Version: "v1beta3", Resource: "alerts"},
		{Group: "notification.toolkit.fluxcd.io", Version: "v1beta2", Resource: "alerts"},
	}

	fluxNotifTargets = []struct {
		kind string
		gvrs []schema.GroupVersionResource
	}{
		{kind: "Provider", gvrs: fluxNotifProviderGVRs},
		{kind: "Alert", gvrs: fluxNotifAlertGVRs},
	}

	fluxNotificationUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_flux_notification_unhealthy",
		Help: "1 while a Flux notification.toolkit.fluxcd.io Provider or Alert reports Ready=False sustained >=15m — observe-only flux-notification-audit.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(fluxNotificationUnhealthyGauge)
}

type fluxNotificationAuditCheck struct {
	*probefw.ManagedCheck
	deps      *probefw.Deps
	firstSeen state.FirstSeenLedger
}

// ShedTier classifies flux-notification-audit as a Tier2Posture observe-only audit.
func (*fluxNotificationAuditCheck) ShedTier() probefw.ShedTier {
	return probefw.Tier2Posture
}

// NewFluxNotificationAudit constructs the presence-gated, strictly observe-only
// flux-notification-audit check.
func NewFluxNotificationAudit(d *probefw.Deps) probefw.Check {
	c := &fluxNotificationAuditCheck{deps: d}
	c.ManagedCheck = probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameFluxNotificationAudit,
		Gauge:         fluxNotificationUnhealthyGauge,
		WhyPrefix:     "flux notification unhealthy: ",
		JoinSep:       ", ",
		EventCooldown: fluxNotifEventCooldown,
		EventMaxSweep: fluxNotifMaxEventsSweep,
		Run:           c.run,
	})
	return c
}

func (c *fluxNotificationAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if r := c.deps.RequireDyn("flux notification audit"); r != nil {
		return *r
	}
	log, now := sc.Log, sc.Now
	liveFirstSeen := map[string]bool{}
	failedKinds := map[string]bool{}

	for _, tgt := range fluxNotifTargets {
		items, gvr, err := kube.ListFirstGVR(ctx, tgt.gvrs, c.deps.SafeAllUnstructured)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			failedKinds[tgt.kind] = true
			if apierrors.IsForbidden(err) {
				log.V(1).Info("flux notification list skipped (403)", "kind", tgt.kind, "error", err)
				sc.CarryLedgerWhere(tgt.kind+" list forbidden (403)", func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == tgt.kind
				})
				continue
			}
			sc.CarryLedgerWhere(tgt.kind+" list error", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == tgt.kind
			})
			sc.Report.InfraErr(fmt.Errorf("list %s: %w", tgt.kind, err))
			continue
		}

		sorted := make([]*unstructured.Unstructured, 0, len(items))
		for i := range items {
			sorted = append(sorted, &items[i])
		}
		slices.SortFunc(sorted, func(a, b *unstructured.Unstructured) int {
			if a.GetNamespace() != b.GetNamespace() {
				return cmp.Compare(a.GetNamespace(), b.GetNamespace())
			}
			return cmp.Compare(a.GetName(), b.GetName())
		})

		for _, obj := range sorted {
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			if suspended, _ := k8smeta.NestedBool(obj.Object, "spec", "suspend"); suspended {
				continue
			}
			cond, ok := k8smeta.ConditionOf(obj.Object, "Ready")
			if !ok || cond.Status != "False" {
				continue
			}
			reason := cmp.Or(strings.TrimSpace(cond.Reason), "NotReady")
			ns := cmp.Or(obj.GetNamespace(), "default")
			name := obj.GetName()
			fsKey := tgt.kind + "/" + ns + "/" + name
			liveFirstSeen[fsKey] = true
			if !probefw.Persisted(&c.firstSeen, fsKey, now, fluxNotifStuckMinAge, log) {
				continue
			}
			tupleKey := fsKey + "/" + reason
			detail := fmt.Sprintf("%s %s/%s Ready=False >=%s (%s: %s)",
				tgt.kind, ns, name, fluxNotifStuckMinAge, reason, kroTruncate(cond.Message, 140))
			sc.Emit(tupleKey, []string{tgt.kind, ns, name, reason}, detail)
			if sc.Events != nil && !sc.Events.Capped() {
				sc.Events.Emit(ctx, "flux-notif/"+tupleKey, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("flux-notif-"+name, tupleKey, now),
					Namespace: ns,
					Regarding: corev1.ObjectReference{
						APIVersion: gvr.GroupVersion().String(),
						Kind:       tgt.kind,
						Namespace:  ns,
						Name:       name,
						UID:        obj.GetUID(),
					},
					Reason: fluxNotifEventReason,
					Note:   detail,
				})
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		kind, _, _ := strings.Cut(k, "/")
		return failedKinds[kind]
	})

	return sc.Finish()
}
