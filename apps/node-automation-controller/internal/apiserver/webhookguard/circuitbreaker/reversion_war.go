// reversion_war.go — webhook GitOps reversion-war detection & field-manager
// attribution (W17-P0-4): detects when a circuit-broken admission webhook
// (Fail -> Ignore) is reverted back to failurePolicy=Fail within <10m while
// still having 0 Ready endpoints, attributes the reverting manager via
// metadata.managedFields, and emits Prometheus metrics, Warning Events, and
// guardrail escalations WITHOUT ever backing off Fail -> Ignore re-assertion.
package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

// ReversionWarWindow is the window after a Fail -> Ignore trip/re-assertion
// within which reverting back to Fail while 0 Ready endpoints exist triggers
// GitOps reversion-war telemetry and escalation.
const ReversionWarWindow = 10 * time.Minute

// reversionWarRetainWindow keeps lastTrippedAt entries past ReversionWarWindow
// so reversions at >=10m still know the original trip was outside the window
// rather than falling back to post-restart heuristics.
const reversionWarRetainWindow = 24 * time.Hour

const (
	warEventCooldown    = 15 * time.Minute
	warEventMaxPerSweep = 10
)

type reversionWarEvent struct {
	Webhook string
	Manager string
}

func (b *Breaker) recordTripped(key string, now time.Time) {
	if b == nil || key == "" || now.IsZero() {
		return
	}
	if b.lastTrippedAt == nil {
		b.lastTrippedAt = map[string]time.Time{}
	}
	b.lastTrippedAt[key] = now
}

func (b *Breaker) clearTripped(key string) {
	if b == nil || b.lastTrippedAt == nil {
		return
	}
	delete(b.lastTrippedAt, key)
}

func (b *Breaker) pruneTripped(now time.Time) {
	if b == nil || len(b.lastTrippedAt) == 0 {
		return
	}
	for k, ts := range b.lastTrippedAt {
		if now.Before(ts) || now.Sub(ts) >= reversionWarRetainWindow {
			delete(b.lastTrippedAt, k)
		}
	}
}

func (b *Breaker) isRecentTrip(key string, obj metav1.Object, now time.Time) bool {
	if b != nil && b.lastTrippedAt != nil {
		if ts, ok := b.lastTrippedAt[key]; ok {
			return !now.Before(ts) && now.Sub(ts) < ReversionWarWindow
		}
	}
	// Post-restart fallback when CircuitBrokenAnno persisted on the
	// WebhookConfiguration: check this controller's own managedFields timestamp.
	if obj != nil {
		for _, mf := range obj.GetManagedFields() {
			if !isSelfManager(mf.Manager) || mf.Subresource != "" || mf.Time == nil || mf.Time.IsZero() {
				continue
			}
			if !now.Before(mf.Time.Time) && now.Sub(mf.Time.Time) < ReversionWarWindow {
				return true
			}
		}
	}
	return false
}

func (b *Breaker) hasRecentInMemTrip(key string, now time.Time) bool {
	if b == nil || b.lastTrippedAt == nil {
		return false
	}
	ts, ok := b.lastTrippedAt[key]
	if !ok {
		return false
	}
	return !now.Before(ts) && now.Sub(ts) < ReversionWarWindow
}

func isSelfManager(manager string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(manager)), "node-automation-controller")
}

func isKnownGitOpsManager(manager string) bool {
	m := strings.ToLower(strings.TrimSpace(manager))
	return strings.Contains(m, "helm-controller") ||
		strings.Contains(m, "kustomize-controller") ||
		strings.Contains(m, "argocd-application-controller") ||
		strings.Contains(m, "argocd-controller")
}

// revertingManagerFromManagedFields attributes which field manager reverted
// failurePolicy back to Fail on obj, prioritizing managers whose FieldsV1
// explicitly owns webhooks[<webhookName>].failurePolicy, then known GitOps
// controllers, then the most recent non-self manager, falling back to "unknown".
func revertingManagerFromManagedFields(obj metav1.Object, webhookName string) string {
	if obj == nil {
		return "unknown"
	}
	type candidate struct {
		manager string
		tier    int // 4 = exact f:failurePolicy, 3 = whole f:webhooks["."], 2 = known GitOps, 1 = other non-self
		gitops  bool
		ts      time.Time
	}
	var best candidate
	for _, mf := range obj.GetManagedFields() {
		mgr := strings.TrimSpace(mf.Manager)
		if mgr == "" || mf.Subresource != "" || isSelfManager(mgr) {
			continue
		}
		gitops := isKnownGitOpsManager(mgr)
		tier := 1
		if gitops {
			tier = 2
		}
		switch managedFieldsWebhookOwnership(mf.FieldsV1, webhookName) {
		case ownershipExactFailurePolicy:
			tier = 4
		case ownershipCoarseWebhooks:
			tier = 3
		}
		var ts time.Time
		if mf.Time != nil && !mf.Time.IsZero() {
			ts = mf.Time.Time
		}
		if best.manager == "" ||
			tier > best.tier ||
			(tier == best.tier && ts.After(best.ts)) ||
			(tier == best.tier && ts.Equal(best.ts) && gitops && !best.gitops) {
			best = candidate{
				manager: mgr,
				tier:    tier,
				gitops:  gitops,
				ts:      ts,
			}
		}
	}
	if best.manager == "" {
		return "unknown"
	}
	return best.manager
}

type webhookFieldOwnership uint8

const (
	ownershipNone webhookFieldOwnership = iota
	ownershipCoarseWebhooks
	ownershipExactFailurePolicy
)

func managedFieldsWebhookOwnership(fv1 *metav1.FieldsV1, webhookName string) webhookFieldOwnership {
	if fv1 == nil {
		return ownershipNone
	}
	raw := fv1.GetRawBytes()
	if len(raw) == 0 {
		return ownershipNone
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return ownershipNone
	}
	webhooksVal, ok := root["f:webhooks"]
	if !ok {
		return ownershipNone
	}
	webhooksMap, ok := webhooksVal.(map[string]any)
	if !ok {
		return ownershipNone
	}
	for k, entry := range webhooksMap {
		if !strings.HasPrefix(k, "k:") {
			continue
		}
		var keyDoc struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(k, "k:")), &keyDoc); err != nil {
			continue
		}
		if keyDoc.Name != webhookName {
			continue
		}
		entryMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if _, ownsFP := entryMap["f:failurePolicy"]; ownsFP {
			return ownershipExactFailurePolicy
		}
		if _, ownsWhole := entryMap["."]; ownsWhole {
			return ownershipExactFailurePolicy
		}
	}
	if _, wholeArray := webhooksMap["."]; wholeArray {
		return ownershipCoarseWebhooks
	}
	return ownershipNone
}

func reportReversionWars(ctx context.Context, queue string,
	job guardstate.WebhookConfigView, wars []reversionWarEvent,
	warEmitter *k8sevents.EventEmitter, now time.Time) {
	if len(wars) == 0 {
		return
	}
	log := logf.FromContext(ctx)
	kindTitle := "MutatingWebhookConfiguration"
	if job.Kind == guardstate.KindValidating {
		kindTitle = "ValidatingWebhookConfiguration"
	}
	var uid types.UID
	if job.Object != nil {
		uid = job.Object.GetUID()
	}
	for _, war := range wars {
		metrics.WebhookGitOpsReversionWarTotal.WithLabelValues(war.Webhook, war.Manager).Inc()
		log.Info("CIRCUIT-REVERSION-WAR: GitOps reverted circuit-broken webhook to Fail with 0 Ready endpoints — re-asserting Ignore",
			"kind", job.Kind, "config", job.Name, "webhook", war.Webhook, "manager", war.Manager)
		heal.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      "admission-webhook-guard",
			Severity:          "critical",
			GuardrailReason:   "webhook_gitops_reversion_war",
			TargetKind:        kindTitle,
			TargetName:        job.Name,
			EvidenceSummary:   fmt.Sprintf("Field manager %q reverted circuit-broken webhook %q on %s/%s to failurePolicy=Fail within <10m while 0 Ready endpoints exist; Fail->Ignore anti-deadlock re-assertion remains active", war.Manager, war.Webhook, job.Kind, job.Name),
			ManualRunbookHint: fmt.Sprintf("Pause or update GitOps reconciliation (%s) for %s/%s until the webhook backend endpoints are Ready; do not disable webhook circuit breaker", war.Manager, kindTitle, job.Name),
		})
		if warEmitter != nil && warEmitter.CS != nil {
			cdKey := job.Kind + "/" + job.Name + "/" + war.Webhook + "/" + war.Manager
			warEmitter.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("webhook-reversion-war", cdKey, now),
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "admissionregistration.k8s.io/v1",
					Kind:       kindTitle,
					Name:       job.Name,
					UID:        uid,
				},
				Reason:            "WebhookGitOpsReversionWar",
				Note:              fmt.Sprintf("GitOps manager %q reverted circuit-broken webhook %q (%s/%s) to failurePolicy=Fail within 10m while 0 Ready endpoints exist; re-asserting failurePolicy=Ignore", war.Manager, war.Webhook, job.Kind, job.Name),
				ReportingInstance: queue,
				Now:               now,
			})
		}
	}
}
