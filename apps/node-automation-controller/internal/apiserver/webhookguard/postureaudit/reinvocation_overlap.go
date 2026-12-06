// reinvocation_overlap.go — P1-2 MutatingWebhookConfiguration
// reinvocationPolicy: IfNeeded overlap auditor for webhookguard/postureaudit.
//
// Detects >=2 distinct MutatingWebhookConfiguration webhook entries with
// reinvocationPolicy: IfNeeded whose rules and namespaceSelector overlap on
// (apiGroup, resource, operation, namespaceSelector). Emits
// node_automation_webhook_posture_risk{reason="reinvocation_ifneeded_overlap"}
// and a 1h-deduped Warning Event (WebhookReinvocationOverlap). Strictly
// detect-only.
package postureaudit

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

const (
	reasonReinvocationIfNeededOverlap = "reinvocation_ifneeded_overlap"
	reinvocationOverlapEventReason    = "WebhookReinvocationOverlap"
)

func (s *Sweeper) auditReinvocationIfNeededOverlaps(
	ctx context.Context,
	g *guardstate.Guard,
	snap *guardstate.Snapshot,
	now time.Time,
) {
	if snap.MWCErr != nil || snap.MWC == nil {
		return
	}
	matches := guardstate.FindReinvocationIfNeededOverlaps(snap.MWC)
	if len(matches) == 0 {
		return
	}

	log := logf.FromContext(ctx)
	for _, m := range matches {
		e := m.Entry
		workload := "MutatingWebhookConfiguration/" + e.CfgName
		pk := postureKey{
			webhook:   e.HookName,
			namespace: e.SvcNS,
			workload:  workload,
			reason:    reasonReinvocationIfNeededOverlap,
		}
		s.emitted.Set(metrics.WebhookPostureRisk, 1, pk, e.HookName, e.SvcNS, workload, reasonReinvocationIfNeededOverlap)

		cdKey := "reinvocation/" + e.CfgName + "/" + e.HookName
		if s.eventCooldown.CooledDown(cdKey, postureEventCooldown, now) {
			continue
		}
		eventNS := cmp.Or(e.SvcNS, metav1.NamespaceDefault)
		note := fmt.Sprintf("MutatingWebhook %q (%s) has reinvocationPolicy=IfNeeded overlapping on (%s) with %s",
			e.HookName, e.CfgName, m.SampleRule, strings.Join(m.Peers, ", "))
		if err := k8sevents.EmitWarningEvent(ctx, g.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("webhook-reinvocation."+e.CfgName, cdKey, now),
			Namespace: eventNS,
			Regarding: corev1.ObjectReference{
				APIVersion: "admissionregistration.k8s.io/v1",
				Kind:       "MutatingWebhookConfiguration",
				Name:       e.CfgName,
				UID:        e.CfgUID,
			},
			Reason:            reinvocationOverlapEventReason,
			Note:              note,
			ReportingInstance: g.Queue,
			Now:               now,
		}); err != nil {
			log.V(1).Info("webhook reinvocation overlap Warning Event emit failed",
				"webhook", e.HookName, "mwc", e.CfgName, "error", err)
			continue
		}
		s.eventCooldown.Stamp(cdKey, now)
		log.Info("EVENT: WebhookReinvocationOverlap",
			"webhook", e.HookName, "mwc", e.CfgName, "peers", m.Peers, "overlap", m.SampleRule)
	}
}
