// metrics_webhook_war.go — Prometheus counter for webhook GitOps reversion-war
// detections (W17-P0-4): tracks when a circuit-broken admission webhook
// (Fail -> Ignore) is reverted back to failurePolicy=Fail within <10m while
// still having 0 Ready endpoints.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// WebhookGitOpsReversionWarTotal counts detections of a circuit-broken
// admission webhook reverted to failurePolicy=Fail within <10m while still
// having 0 Ready endpoints, attributed via metadata.managedFields.
var WebhookGitOpsReversionWarTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_webhook_gitops_reversion_war_total",
	Help: "Total detections of a circuit-broken admission webhook reverted to failurePolicy=Fail within 10m while 0 Ready endpoints exist, by webhook and reverting field manager.",
}, []string{"webhook", "manager"})

func init() {
	ctrlmetrics.Registry.MustRegister(WebhookGitOpsReversionWarTotal)
}
