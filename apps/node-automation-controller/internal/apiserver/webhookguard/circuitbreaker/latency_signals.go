// latency_signals.go — Prometheus-backed admission webhook slow/5xx
// signal detection for #2a: queries error rate (calling_webhook_error |
// apiserver_internal_error, excluding no_error) and p99 admission
// duration per sub-webhook name. Continuous breaches >=10m emit
// node_automation_webhook_admission_degraded and trigger a stage-1
// backing-pod bounce; >=15m trips failurePolicy to Ignore (unless
// AnnoWebhookNeverFailOpen=="true") and gates recovery until both
// endpoints and metrics are clean for RecoverConfirmSweeps.
package circuitbreaker

import (
	"context"
	"errors"
	"strings"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
)

const (
	// DegradedThreshold is how long a fail-closed sub-webhook must
	// continuously breach error-rate or p99 latency before emitting
	// WebhookAdmissionDegraded and bouncing its oldest Ready pod.
	DegradedThreshold = 10 * time.Minute

	// LatencyTripThreshold is how long a degraded sub-webhook must
	// persist before tripping failurePolicy to Ignore (when enabled
	// and not opted out via AnnoWebhookNeverFailOpen).
	LatencyTripThreshold = 15 * time.Minute

	defaultErrorRateThreshold = 0.5
	defaultLatencyP99Seconds  = 5.0

	// promLatencyMaxFiniteBucket is the largest finite bucket of the
	// apiserver's apiserver_admission_webhook_admission_duration_seconds
	// histogram (0.005, 0.025, 0.1, 0.5, 1, 2.5, 10, 25, +Inf).
	// histogram_quantile can never return a value above it, so a
	// configured threshold past 25s could never fire — clamp to it.
	promLatencyMaxFiniteBucket = 25.0

	reasonErrorRate  = "error_rate"
	reasonLatencyP99 = "latency_p99"

	// promRejectRate / promFailOpenRate are the two failure signals the
	// error-rate numerator combines. Kept as named consts so the
	// inner-join rescue below is provably complete (both appear twice).
	promRejectRate   = `sum by (name) (rate(apiserver_admission_webhook_rejection_count{error_type=~"calling_webhook_error|apiserver_internal_error"}[5m]))`
	promFailOpenRate = `sum by (name) (rate(apiserver_admission_webhook_fail_open_count[5m]))`

	// promMinRequestsFilter is the request floor shared by BOTH signals:
	// fewer than 5 admitted requests in [5m] cannot trip. `and` has lower
	// precedence than `/`, so this constrains the whole ratio/quantile.
	promMinRequestsFilter = `and (sum by (name) (increase(apiserver_admission_webhook_admission_duration_seconds_count[5m])) >= 5)`

	// promErrorRateQuery measures admission failures per webhook name.
	// The numerator MUST include apiserver_admission_webhook_fail_open_count:
	// once the breaker flips failurePolicy to Ignore the apiserver stops
	// recording rejections, so rejection_count alone drops to 0 and the
	// breaker would re-close ~10m later — the 25m Fail↔Ignore sawtooth.
	// A fail-open admission is exactly the degraded state we are holding.
	//
	// A bare `X + Y` is WRONG: PromQL `+` is an inner join on {name}, so
	// when either series is absent (a Fail webhook that has never
	// fail-opened, or an Ignore webhook after apiserver restart) the
	// numerator is EMPTY and the error-rate trip can never fire. The
	// `((X + Y) or X or Y)` form rescues either one-sided case: `or`
	// keeps the left series' label sets and appends the right only where
	// no left series matched. When both exist we still sum them.
	promErrorRateQuery = `((` + promRejectRate + ` + ` + promFailOpenRate + `) or ` + promRejectRate + ` or ` + promFailOpenRate + `) / clamp_min(sum by (name) (rate(apiserver_admission_webhook_admission_duration_seconds_count[5m])), 0.001) ` + promMinRequestsFilter

	// promLatencyP99Query measures p99 admission webhook duration per name.
	// Same request floor as the error-rate signal: a low-traffic webhook
	// must not trip on a single slow admission.
	promLatencyP99Query = `histogram_quantile(0.99, sum by (name, le) (rate(apiserver_admission_webhook_admission_duration_seconds_bucket[5m]))) ` + promMinRequestsFilter
)

type latencyKey struct {
	kind, cfg, webhook, reason string
}

type latencySignals struct {
	breaches                 map[string]string  // sub-webhook name -> reason ("error_rate"|"latency_p99")
	p99Breaches              map[string]float64 // sub-webhook name -> observed p99 seconds (>= latThresh)
	queryError               bool
	promSuppressedByTopology bool
}

func (b *Breaker) effDegradedThreshold() time.Duration {
	if b.degradedThreshold > 0 {
		return b.degradedThreshold
	}
	return DegradedThreshold
}

func (b *Breaker) effLatencyTripThreshold() time.Duration {
	if b.latencyTripThreshold > 0 {
		return b.latencyTripThreshold
	}
	return LatencyTripThreshold
}

func (b *Breaker) queryLatencySignals(ctx context.Context, g *guardstate.Guard) latencySignals {
	if g == nil {
		return latencySignals{}
	}
	if g.PromEndpoint == "" {
		if g.PromUnreachable {
			metrics.IncError(g.Queue)
			logf.FromContext(ctx).Error(errors.New("prometheus endpoint temporarily unreachable"),
				"webhook latency/error-rate prometheus query skipped — failing closed")
			return latencySignals{queryError: true}
		}
		return latencySignals{}
	}
	runProm, topoErr := g.ShouldRunAPIServerPromQL(ctx)
	if topoErr != nil {
		metrics.IncError(g.Queue)
		logf.FromContext(ctx).Error(topoErr, "check apiserver metrics availability failed")
		return latencySignals{queryError: true}
	}
	if !runProm {
		logf.FromContext(ctx).V(1).Info("hosted-k0smotron child lacks apiserver metrics — apiserver_admission_webhook_* queries degraded cleanly")
		return latencySignals{promSuppressedByTopology: true}
	}
	errThresh := g.WebhookErrorRateThreshold
	if errThresh <= 0 {
		errThresh = defaultErrorRateThreshold
	}
	latThresh := g.WebhookLatencyP99Seconds
	if latThresh <= 0 {
		latThresh = defaultLatencyP99Seconds
	}
	// The apiserver histogram's last finite bucket is 25s; a higher
	// configured threshold is unobservable through histogram_quantile
	// and would silently disable the latency signal.
	if latThresh > promLatencyMaxFiniteBucket {
		latThresh = promLatencyMaxFiniteBucket
	}
	log := logf.FromContext(ctx)
	breaches := map[string]string{}
	p99Breaches := map[string]float64{}

	errSamples, err := g.PromClient.InstantQuery(ctx, g.PromEndpoint, promErrorRateQuery)
	if err != nil {
		metrics.IncError(g.Queue)
		log.Error(err, "webhook error-rate prometheus query failed")
		return latencySignals{queryError: true}
	}
	for _, s := range errSamples {
		if s.Metric["error_type"] == "no_error" {
			continue
		}
		name := s.Label("name", "webhook")
		if name != "" && s.Value >= errThresh {
			breaches[name] = reasonErrorRate
		}
	}

	latSamples, err := g.PromClient.InstantQuery(ctx, g.PromEndpoint, promLatencyP99Query)
	if err != nil {
		metrics.IncError(g.Queue)
		log.Error(err, "webhook p99 latency prometheus query failed")
		return latencySignals{queryError: true}
	}
	for _, s := range latSamples {
		name := s.Label("name", "webhook")
		if name != "" && s.Value >= latThresh {
			p99Breaches[name] = s.Value
			if _, already := breaches[name]; !already {
				breaches[name] = reasonLatencyP99
			}
		}
	}
	return latencySignals{breaches: breaches, p99Breaches: p99Breaches}
}

// latencyVerdict summarizes metric-driven degradation decisions for a single
// webhook configuration sweep.
type latencyVerdict struct {
	holdForMetrics   map[string]bool   // sub-webhook names blocked from Ignore->Fail recover
	tripForMetrics   map[string]string // sub-webhook names >=15m eligible to trip -> reason
	bounceServices   []string          // backend ns/name services >=10m to bounce
	neverFailOpen    bool              // config opted out via IsSecurityAllowlistedObject
	allowlistedHooks map[string]bool   // sub-webhook names matched via SecurityAllowlist/default allowlist
}

func (s *circuitSweep) evaluateLatency(ctx context.Context, cfg guardstate.WebhookConfigView) latencyVerdict {
	var out latencyVerdict
	// Enforce the shared security allowlist (AnnoWebhookNeverFailOpen,
	// passiontech.dev/security-critical, Guard.SecurityAllowlist, and
	// DefaultSecurityPolicyAllowlist) via EffectiveAnnos + Guard allowlist.
	var extraAllow map[string]bool
	if s.g != nil {
		extraAllow = s.g.SecurityAllowlist
	}
	neverFailOpen := guardstate.IsSecurityAllowlistedObject(ctx, extraAllow, cfg.Object, cfg.Name, cfg.Kind+"/"+cfg.Name)
	out.neverFailOpen = neverFailOpen
	broken := guardstate.ParseCircuitAnnotation(cfg.Anno)
	degradedWindow := s.b.effDegradedThreshold()
	tripWindow := s.b.effLatencyTripThreshold()

	for _, h := range cfg.Hooks {
		hookAllowlisted := neverFailOpen || guardstate.IsSecurityAllowlistedObject(
			ctx, extraAllow, nil, cfg.Kind+"/"+cfg.Name+"/"+h.Name, cfg.Name+"/"+h.Name, h.Name)
		if hookAllowlisted && !neverFailOpen {
			if out.allowlistedHooks == nil {
				out.allowlistedHooks = map[string]bool{}
			}
			out.allowlistedHooks[h.Name] = true
		}
		key := cfg.Kind + "/" + cfg.Name + "/" + h.Name
		// A latency trip must only ever apply to Service-backed
		// webhooks: a URL webhook's census ref is unmeasurable
		// (svcEffective == -1), so a tripped entry freezes in
		// evalStillBroken forever with no way to confirm recovery.
		serviceBacked := h.Service != nil && h.Service.Namespace != "" && h.Service.Name != ""
		if s.latency.queryError {
			// When Prometheus cannot be queried, hold every already-broken
			// sub-webhook (including across controller restarts before
			// degradedEmitted is populated) and every previously emitted
			// metric-degraded sub-webhook so broken entries never recover blind.
			held := broken[h.Name]
			if !held {
				for lk := range s.b.degradedEmitted.Last() {
					if lk.kind == cfg.Kind && lk.cfg == cfg.Name && lk.webhook == h.Name {
						held = true
						break
					}
				}
			}
			if held {
				if out.holdForMetrics == nil {
					out.holdForMetrics = map[string]bool{}
				}
				out.holdForMetrics[h.Name] = true
			}
			continue
		}

		reason := s.latency.breaches[h.Name]
		if reason == "" {
			continue
		}
		if !guardstate.FailClosed(h.FailurePolicy) && !broken[h.Name] {
			continue
		}
		s.latencySeen[key] = true
		first, tracked := s.b.degradedSince.Observe(key, s.now)
		if !tracked {
			continue
		}
		elapsed := s.now.Sub(first)
		if elapsed < degradedWindow {
			continue
		}
		lk := latencyKey{kind: cfg.Kind, cfg: cfg.Name, webhook: h.Name, reason: reason}
		s.b.degradedEmitted.Set(metrics.WebhookAdmissionDegraded, 1, lk,
			cfg.Kind, cfg.Name, h.Name, reason)
		if out.holdForMetrics == nil {
			out.holdForMetrics = map[string]bool{}
		}
		out.holdForMetrics[h.Name] = true

		if s.allowTrips && serviceBacked {
			out.bounceServices = append(out.bounceServices, h.Service.Namespace+"/"+h.Service.Name)
		}
		if s.allowTrips && serviceBacked && elapsed >= tripWindow && !broken[h.Name] &&
			s.g.LatencyBreakerTripEnabled && !hookAllowlisted {
			if out.tripForMetrics == nil {
				out.tripForMetrics = map[string]string{}
			}
			out.tripForMetrics[h.Name] = reason
		}
	}
	return out
}

func (b *Breaker) carryDegradedForward() {
	for k, lv := range b.degradedEmitted.Last() {
		b.degradedEmitted.Emit(k, lv...)
	}
}

func appendUniqueServices(dst []string, seen map[string]bool, src []string) []string {
	for _, svc := range src {
		if !seen[svc] {
			seen[svc] = true
			dst = append(dst, svc)
		}
	}
	return dst
}

func joinReason(r string) string {
	return strings.ReplaceAll(r, "_", "-")
}
