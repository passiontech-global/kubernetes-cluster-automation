// apiserver_admission_token_guard.go — health check "apiserver-admission-token-guard":
// detect-only PromQL guard identifying control-plane admission and token pressure:
//  1. Admission webhook p99 latency > 2s sustained >= 10m
//     (apiserver_admission_webhook_admission_duration_seconds_bucket), naming the webhook.
//  2. Cluster-wide TokenRequest (subresource="token") burst (> 10 req/s) or
//     sustained APF rejections (apiserver_flowcontrol_rejected_requests_total > 0)
//     sustained >= 10m, naming the client or flow_schema.
//
// Gracefully skips/passes when Prometheus is unavailable.
// Emits node_automation_apiserver_admission_token_anomaly{kind,target} and
// cooldown-deduped Warning Events (APIServerAdmissionTokenAnomaly).
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameAPIServerAdmissionTokenGuard is the registry check name for apiserver-admission-token-guard.
	CheckNameAPIServerAdmissionTokenGuard = "apiserver-admission-token-guard"

	admissionTokenMinAge         = 10 * time.Minute
	admissionTokenEventCooldown  = 30 * time.Minute
	admissionTokenMaxEventsSweep = 20
	admissionTokenEventReason    = "APIServerAdmissionTokenAnomaly"
	admissionTokenEventNamespace = "kube-system"

	admissionWebhookLatencyThreshold = 2.0  // seconds (p99)
	tokenRequestBurstThreshold       = 10.0 // requests/sec

	anomalyKindWebhookLatency = "webhook_latency"
	anomalyKindTokenBurst     = "token_request_burst"
	anomalyKindAPFRejected    = "apf_rejected_requests"

	admissionWebhookP99Query = `histogram_quantile(0.99, sum by (le, name, type) (rate(apiserver_admission_webhook_admission_duration_seconds_bucket[5m]))) > 2`
	tokenRequestBurstQuery   = `topk(5, sum by (client) (rate(apiserver_request_total{resource="serviceaccounts",subresource="token"}[5m]))) > 10`
	apfRejectedQuery         = `sum by (flow_schema, priority_level) (rate(apiserver_flowcontrol_rejected_requests_total[5m])) > 0`
)

var apiserverAdmissionTokenAnomalyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_apiserver_admission_token_anomaly",
	Help: "1 while an admission webhook p99 latency >2s, TokenRequest burst, or APF rejection anomaly persists >=10m.",
}, []string{"kind", "target"})

func init() {
	ctrlmetrics.Registry.MustRegister(apiserverAdmissionTokenAnomalyGauge)
}

// NewAPIServerAdmissionTokenGuardCheck constructs the apiserver-admission-token-guard check.
func NewAPIServerAdmissionTokenGuardCheck(d *probefw.Deps) probefw.Check {
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameAPIServerAdmissionTokenGuard,
		Gauge:           apiserverAdmissionTokenAnomalyGauge,
		WhyPrefix:       "apiserver admission/token anomaly: ",
		EventCooldown:   admissionTokenEventCooldown,
		EventMaxSweep:   admissionTokenMaxEventsSweep,
		FirstSeenMinAge: admissionTokenMinAge,
		Run:             runAPIServerAdmissionTokenGuard,
	})
}

type admissionTokenFinding struct {
	kind   string
	target string
	value  float64
}

func runAPIServerAdmissionTokenGuard(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	runProm, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
	if !runProm {
		if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			sc.Log.V(1).Info("apiserver-admission-token-guard skipped: prometheus unconfigured")
			return sc.CarryFinish("prometheus unconfigured")
		}
		if gateErr != nil {
			sc.Log.V(1).Info("apiserver-admission-token-guard skipped: prometheus unavailable", "error", gateErr)
			return sc.CarryInfraFinish("prometheus unavailable", gateErr)
		}
		sc.Log.V(1).Info("apiserver-admission-token-guard skipped: hosted control plane without apiserver metrics")
		return sc.Finish()
	}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "webhook_p99", Query: admissionWebhookP99Query},
			{Name: "token_burst", Query: tokenRequestBurstQuery},
			{Name: "apf_rejected", Query: apfRejectedQuery},
		},
	})
	if !sw.OK() {
		if sw.Degraded() {
			sc.Log.V(1).Info("apiserver-admission-token-guard skipped: prometheus unavailable", "error", sw.Err)
			return sc.CarryInfraFinish("prometheus unavailable", cmp.Or(sw.Err, errors.New("prometheus circuit open")))
		}
		sc.Log.V(1).Info("apiserver-admission-token-guard skipped: prometheus unconfigured")
		return sc.CarryFinish("prometheus unconfigured")
	}
	webhookSamples := sw.At(0).Samples
	tokenSamples := sw.At(1).Samples
	apfSamples := sw.At(2).Samples

	var raw []admissionTokenFinding
	seenRaw := map[string]bool{}
	addRaw := func(kind, target string, val float64) {
		k := kind + "/" + target
		if seenRaw[k] {
			return
		}
		seenRaw[k] = true
		raw = append(raw, admissionTokenFinding{kind: kind, target: target, value: val})
	}

	for _, s := range webhookSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= admissionWebhookLatencyThreshold {
			continue
		}
		name := cmp.Or(s.Label("name", "webhook", "target"), "unknown")
		if wtype := s.Label("type"); wtype != "" {
			name = wtype + "/" + name
		}
		addRaw(anomalyKindWebhookLatency, name, s.Value)
	}
	for _, s := range tokenSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= tokenRequestBurstThreshold {
			continue
		}
		target := cmp.Or(s.Label("client", "user"), "cluster")
		addRaw(anomalyKindTokenBurst, target, s.Value)
	}
	for _, s := range apfSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		target := cmp.Or(s.Label("flow_schema", "priority_level"), "cluster")
		addRaw(anomalyKindAPFRejected, target, s.Value)
	}

	var findings []admissionTokenFinding
	for _, f := range raw {
		key := f.kind + "/" + f.target
		if !sc.Persisted(key) {
			continue
		}
		sc.Emit(key, []string{f.kind, f.target},
			fmt.Sprintf("%s:%s (%.2f)", f.kind, f.target, f.value))
		findings = append(findings, f)
	}

	slices.SortFunc(findings, func(a, b admissionTokenFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.target, b.target)
	})

	emitAdmissionTokenEvents(ctx, sc.Events, findings)
	return sc.Finish()
}

func emitAdmissionTokenEvents(ctx context.Context, em *k8sevents.EventEmitter, findings []admissionTokenFinding) {
	for _, f := range findings {
		if em.Capped() {
			break
		}
		cooldownKey := "apitoken." + f.kind + "." + f.target
		note := fmt.Sprintf("API server %s anomaly on %q sustained >=%s (value=%.2f)",
			f.kind, f.target, admissionTokenMinAge, f.value)
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       admissionTokenEventNamespace,
			},
			Reason: admissionTokenEventReason,
			Note:   note,
		})
	}
}
