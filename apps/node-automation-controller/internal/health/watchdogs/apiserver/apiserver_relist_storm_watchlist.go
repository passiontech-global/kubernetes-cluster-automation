// apiserver_relist_storm_watchlist.go — Wave 20 Kubernetes 1.35-1.37
// WatchList / streaming reflector stall and watch-cache re-initialization
// storm guard (W20-9), wired into apiserver-relist-storm-breaker.
//
// Strictly observe-only: executes optional PromQL queries (graceful when
// Prometheus is unavailable or gated off on hosted control planes), exports
// node_automation_apiserver_watch_stream_anomaly{resource,reason}, emits
// deduped APIServerWatchStreamAnomaly Warning Events, and escalates via
// heal.Policy. Never suspends CronJobs or restarts apiserver pods.
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	watchStreamEventReason = "APIServerWatchStreamAnomaly"

	watchStreamReasonCacheReinit = "watch_cache_reinit_storm"
	watchStreamReasonErrorRate   = "watch_error_rate_sustained"
	watchStreamReasonStreamJump  = "watch_stream_jump"

	watchCacheReinitThreshold  = 3.0
	watchErrorRateThreshold    = 0.5
	watchErrorRateMinAge       = 5 * time.Minute
	watchBaselineMinSamples    = 2
	watchBaselineEMAAlpha      = 0.25
	watchBaselineSlowEMAAlpha  = 0.02
	watchStreamJumpFactor      = 2.0
	watchStreamJumpMinDelta    = 50.0
	watchStreamAllResourceName = "*"

	watchCacheReinitPromQL = `sum by (resource,scope) (increase(apiserver_watch_cache_initializations_total[15m])) > 3`
	watchErrorRatePromQL   = `sum by (resource) (rate(apiserver_request_total{verb="WATCH",code=~"429|5..|504"}[5m]))`
	watchLongrunningPromQL = `sum(apiserver_longrunning_requests{verb="WATCH"})`
)

type watchStreamGuard struct {
	emitted   state.GaugeLedger[string]
	errorSeen state.FirstSeenLedger
	evented   state.SeenSet

	baselineEMA     float64
	baselineSamples int
}

func (g *watchStreamGuard) run(ctx context.Context, sc *probefw.SweepContext) {
	if sc == nil || sc.Deps == nil {
		return
	}
	var wsRep probefw.SweepReport
	active := map[string]bool{}
	held := map[string]bool{}

	runProm, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
	if !runProm {
		if gateErr != nil {
			reason := "prometheus unavailable"
			if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
				reason = "prometheus unconfigured"
			}
			g.carryAll(&wsRep, &sc.Report, reason, held)
			wsRep.Close(&g.emitted, metrics.APIServerWatchStreamAnomaly.DeleteLabelValues)
			return
		}
		// Hosted control plane without apiserver metrics: stay cleanly dormant.
		wsRep.Close(&g.emitted, metrics.APIServerWatchStreamAnomaly.DeleteLabelValues)
		g.errorSeen.Prune(func(string) bool { return false })
		g.evented.Prune(func(string) bool { return false })
		return
	}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "watch_cache_reinit", Query: watchCacheReinitPromQL, Optional: true},
			{Name: "watch_error_rate", Query: watchErrorRatePromQL, Optional: true},
			{Name: "watch_longrunning", Query: watchLongrunningPromQL, Optional: true},
		},
	})
	if sw.Skipped() {
		reason := "prometheus unconfigured"
		if sw.CircuitOpen {
			reason = "prometheus circuit open"
		}
		g.carryAll(&wsRep, &sc.Report, reason, held)
		wsRep.Close(&g.emitted, metrics.APIServerWatchStreamAnomaly.DeleteLabelValues)
		return
	}

	// 1. Watch-cache re-initialization storm (>3 in 15m by resource/scope).
	reinitRes := sw.At(0)
	if reinitRes.Err != nil {
		sc.Log.V(1).Info("watch-cache reinit PromQL failed — carrying held series", "error", reinitRes.Err)
		g.carryReason(&wsRep, &sc.Report, watchStreamReasonCacheReinit, "watch_cache_reinit query error", held)
	} else {
		type reinitAgg struct {
			maxVal float64
			scope  string
		}
		byRes := map[string]reinitAgg{}
		for _, s := range reinitRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= watchCacheReinitThreshold {
				continue
			}
			resName := cmp.Or(s.Label("resource"), watchStreamAllResourceName)
			scope := s.Label("scope")
			prev, ok := byRes[resName]
			if !ok || s.Value > prev.maxVal {
				byRes[resName] = reinitAgg{maxVal: s.Value, scope: scope}
			}
		}
		for resName, agg := range byRes {
			detail := fmt.Sprintf("watch-cache re-initialized %.0f times in 15m (>3)", agg.maxVal)
			if agg.scope != "" {
				detail = fmt.Sprintf("watch-cache re-initialized %.0f times in 15m (>3, scope=%s)", agg.maxVal, agg.scope)
			}
			g.flagAnomaly(ctx, sc, &wsRep, active, resName, watchStreamReasonCacheReinit, detail)
		}
	}

	// 2. Sustained WATCH 429/5xx/504 error rate.
	errRes := sw.At(1)
	if errRes.Err != nil {
		sc.Log.V(1).Info("watch error rate PromQL failed — carrying held series", "error", errRes.Err)
		g.carryReason(&wsRep, &sc.Report, watchStreamReasonErrorRate, "watch_error_rate query error", held)
	} else {
		errKeep := map[string]bool{}
		for _, s := range errRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= watchErrorRateThreshold {
				continue
			}
			resName := cmp.Or(s.Label("resource"), watchStreamAllResourceName)
			seenKey := resName + "/" + watchStreamReasonErrorRate
			errKeep[seenKey] = true
			if !probefw.Persisted(&g.errorSeen, seenKey, sc.Now, watchErrorRateMinAge, sc.Log) {
				continue
			}
			g.flagAnomaly(ctx, sc, &wsRep, active, resName, watchStreamReasonErrorRate,
				fmt.Sprintf("sustained WATCH 429/5xx/504 error rate %.2f/s (>=%s)", s.Value, watchErrorRateMinAge))
		}
		g.errorSeen.Prune(func(k string) bool { return errKeep[k] })
	}

	// 3. Long-running WATCH stream jump vs rolling EMA baseline.
	lrRes := sw.At(2)
	if lrRes.Err != nil {
		sc.Log.V(1).Info("watch longrunning PromQL failed — carrying held series", "error", lrRes.Err)
		g.carryReason(&wsRep, &sc.Report, watchStreamReasonStreamJump, "watch_longrunning query error", held)
	} else if len(lrRes.Samples) > 0 {
		current := probefw.SumPromSamples(lrRes.Samples)
		if !math.IsNaN(current) && !math.IsInf(current, 0) && current >= 0 {
			jump := g.baselineSamples >= watchBaselineMinSamples &&
				g.baselineEMA > 0 &&
				current >= g.baselineEMA*watchStreamJumpFactor &&
				(current-g.baselineEMA) >= watchStreamJumpMinDelta
			if jump {
				g.flagAnomaly(ctx, sc, &wsRep, active, watchStreamAllResourceName, watchStreamReasonStreamJump,
					fmt.Sprintf("long-running WATCH streams jumped to %.0f (baseline=%.0f, >=%.1fx and +%.0f)",
						current, g.baselineEMA, watchStreamJumpFactor, watchStreamJumpMinDelta))
				// Adapt slowly during sustained elevation so legitimate >=2x cluster
				// scale-up eventually settles instead of permanently pinning jump=1.
				g.baselineEMA = watchBaselineSlowEMAAlpha*current + (1-watchBaselineSlowEMAAlpha)*g.baselineEMA
			} else {
				if g.baselineSamples == 0 {
					g.baselineEMA = current
				} else {
					g.baselineEMA = watchBaselineEMAAlpha*current + (1-watchBaselineEMAAlpha)*g.baselineEMA
				}
				g.baselineSamples++
			}
		}
	}

	wsRep.Close(&g.emitted, metrics.APIServerWatchStreamAnomaly.DeleteLabelValues)
	g.evented.Prune(func(k string) bool { return active[k] || held[k] })
}

func (g *watchStreamGuard) carryAll(
	wsRep, summaryRep *probefw.SweepReport, reason string, held map[string]bool,
) {
	wsRep.CarryLedgerTo(&g.emitted, reason, summaryRep, nil)
	for k := range g.emitted.Last() {
		held[k] = true
	}
}

func (g *watchStreamGuard) carryReason(
	wsRep, summaryRep *probefw.SweepReport, reasonLabel, detail string, held map[string]bool,
) {
	pred := func(_ string, lv []string) bool {
		return len(lv) >= 2 && lv[1] == reasonLabel
	}
	wsRep.CarryLedgerTo(&g.emitted, detail, summaryRep, pred)
	for k, lv := range g.emitted.Last() {
		if pred(k, lv) {
			held[k] = true
		}
	}
}

func (g *watchStreamGuard) flagAnomaly(
	ctx context.Context,
	sc *probefw.SweepContext,
	wsRep *probefw.SweepReport,
	active map[string]bool,
	resource, reason, detail string,
) {
	key := resource + "/" + reason
	active[key] = true
	wsRep.Flag(metrics.APIServerWatchStreamAnomaly, key, []string{resource, reason})
	sc.Report.Find(fmt.Sprintf("watch_stream_anomaly[%s:%s]: %s", resource, reason, detail))

	if g.evented.Has(key) {
		return
	}
	if sc.Deps.CS != nil {
		if err := k8sevents.EmitWarningEvent(ctx, sc.Deps.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("apiserver-watch-stream."+resource+"."+reason, key, sc.Now),
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       "kube-system",
			},
			Reason:            watchStreamEventReason,
			Note:              fmt.Sprintf("kube-apiserver watch-stream anomaly on %s (%s): %s", resource, reason, detail),
			ReportingInstance: sc.Check.SpecName(),
			Now:               sc.Now,
		}); err != nil {
			sc.Log.Info("WARN: APIServerWatchStreamAnomaly warning event create failed (RBAC?)",
				"resource", resource, "reason", reason, "error", err)
		} else {
			g.evented.Add(key)
		}
	} else {
		g.evented.Add(key)
	}

	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameAPIServerRelistStorm,
		Severity:          "warning",
		GuardrailReason:   "apiserver_" + reason,
		TargetKind:        "APIServer",
		TargetName:        resource,
		EvidenceSummary:   fmt.Sprintf("kube-apiserver watch-stream anomaly on %s (%s): %s", resource, reason, detail),
		ManualRunbookHint: "Inspect kube-apiserver watch-cache initializations, WatchList streaming reflectors, and 429/504 WATCH errors (APF/etcd latency). Observe-only: do not bounce kube-apiserver.",
	})
}
