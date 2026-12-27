// nhc_posture_breaker.go — W17-P0-2 Medik8s NodeHealthCheck static posture
// audit (Default-ON on HeavyCadence 30m) and opt-in self-expiring global
// partition pause breaker (NODE_AUTOMATION_NHC_CIRCUIT_BREAKER_ENABLED,
// default false, evaluated every 5m sweep inside fence-readiness-guard).
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// EnvNHCCircuitBreakerEnabled enables the opt-in self-expiring Medik8s
	// NodeHealthCheck global partition pause breaker (default false).
	EnvNHCCircuitBreakerEnabled = "NODE_AUTOMATION_NHC_CIRCUIT_BREAKER_ENABLED"

	nhcReasonMinHealthyTooLow            = "min_healthy_too_low"
	nhcReasonOverlappingSelectors        = "overlapping_selectors"
	nhcReasonShortUnhealthyDuration      = "short_unhealthy_duration"
	nhcPostureEventReason                = "NHCUnsafePosture"
	nhcBreakerTrippedEventReason         = "NHCFencingCircuitBreakerTripped"
	nhcMinHealthyPercentThreshold        = 60
	nhcMinHealthyPercentThresholdTwoPool = 50
	nhcTwoWorkerPoolSize                 = 2
	nhcMinHealthyWorkersOnLargePool      = 3
	nhcLargePoolMinWorkers               = 5
	nhcMinUnhealthyDuration              = 2 * time.Minute
	nhcBreakerPausePrefix                = "node-automation-controller:global-partition-breaker:"
	nhcBreakerPauseTTL                   = 15 * time.Minute
	nhcBreakerRefreshRemainingWindow     = 5 * time.Minute
	nhcBreakerFlipWindow                 = 5 * time.Minute
	nhcBreakerMinAffectedWorkers         = 2
	nhcBreakerRecoveryCleanMinAge        = 10 * time.Minute
	nhcBreakerNebulaHeartbeatMaxAge      = 15 * time.Minute
	nhcBreakerCPHeartbeatMaxAge          = 10 * time.Minute

	nhcTripReasonWorkersNotReady   = "workers_not_ready"
	nhcTripReasonNebulaIsolated    = "nebula_isolated"
	nhcTripReasonAPIServerDegraded = "apiserver_degraded"
)

type nhcPostureFinding struct {
	obj    *unstructured.Unstructured
	nhc    string
	reason string
	detail string
}

type parsedNHC struct {
	obj       *unstructured.Unstructured
	name      string
	selector  labels.Selector
	selString string
	workers   []corev1.Node
}

func (g *fenceReadinessGuard) scanNHCPosture(
	ctx context.Context,
	sc *probefw.SweepContext,
	nhcRep *probefw.SweepReport,
	workers []corev1.Node,
) (findings []nhcPostureFinding, blocked bool, infraErr error) {
	nhcs, avail, err := listNodeHealthChecks(ctx, sc)
	if err != nil {
		if apierrors.IsForbidden(err) {
			nhcRep.CarryLedgerTo(&g.nhcPostureEmitted, "NodeHealthCheck list forbidden (403)", &sc.Report, nil)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("list nodehealthchecks: %w", err)
	}
	if !avail || len(nhcs) == 0 {
		return nil, false, nil
	}

	parsed := make([]parsedNHC, 0, len(nhcs))
	for i := range nhcs {
		obj := &nhcs[i]
		if obj.GetDeletionTimestamp() != nil {
			continue
		}
		sel := parseNHCSelector(obj)
		var matched []corev1.Node
		for j := range workers {
			if sel.Matches(labels.Set(workers[j].Labels)) {
				matched = append(matched, workers[j])
			}
		}
		parsed = append(parsed, parsedNHC{
			obj:       obj,
			name:      obj.GetName(),
			selector:  sel,
			selString: sel.String(),
			workers:   matched,
		})
	}
	slices.SortFunc(parsed, func(a, b parsedNHC) int {
		return cmp.Compare(a.name, b.name)
	})

	overlaps := make(map[string][]string)
	for i := 0; i < len(parsed); i++ {
		for j := i + 1; j < len(parsed); j++ {
			if nhcSelectorsOverlap(&parsed[i], &parsed[j], len(workers)) {
				overlaps[parsed[i].name] = append(overlaps[parsed[i].name], parsed[j].name)
				overlaps[parsed[j].name] = append(overlaps[parsed[j].name], parsed[i].name)
			}
		}
	}

	for i := range parsed {
		p := &parsed[i]
		if unsafe, detail := checkNHCMinHealthy(p); unsafe {
			findings = append(findings, nhcPostureFinding{
				obj:    p.obj,
				nhc:    p.name,
				reason: nhcReasonMinHealthyTooLow,
				detail: detail,
			})
		}
		if peers := overlaps[p.name]; len(peers) > 0 {
			slices.Sort(peers)
			findings = append(findings, nhcPostureFinding{
				obj:    p.obj,
				nhc:    p.name,
				reason: nhcReasonOverlappingSelectors,
				detail: fmt.Sprintf("NodeHealthCheck %s selector overlaps with [%s] (independent minHealthy thresholds can stack during outages)", p.name, strings.Join(peers, ", ")),
			})
		}
		if short, detail := checkNHCUnhealthyDurations(p.obj, p.name); short {
			findings = append(findings, nhcPostureFinding{
				obj:    p.obj,
				nhc:    p.name,
				reason: nhcReasonShortUnhealthyDuration,
				detail: detail,
			})
		}
	}
	return findings, false, nil
}

func listNodeHealthChecks(ctx context.Context, sc *probefw.SweepContext) (items []unstructured.Unstructured, avail bool, err error) {
	if sc == nil || sc.Deps == nil || sc.Deps.Dyn == nil {
		return nil, false, nil
	}
	items, err = sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRNodeHealthCheck)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return items, true, nil
}

func parseNHCSelector(obj *unstructured.Unstructured) labels.Selector {
	if obj == nil {
		return labels.Everything()
	}
	rawSel, found, err := unstructured.NestedMap(obj.Object, "spec", "selector")
	if err != nil || !found || len(rawSel) == 0 {
		return labels.Everything()
	}
	var ls metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawSel, &ls); err != nil {
		return labels.Nothing()
	}
	sel, err := metav1.LabelSelectorAsSelector(&ls)
	if err != nil {
		return labels.Nothing()
	}
	return sel
}

func nhcSelectorsOverlap(a, b *parsedNHC, totalWorkers int) bool {
	if a.selector.Empty() && b.selector.Empty() {
		return true
	}
	if totalWorkers > 0 {
		bSet := make(map[string]struct{}, len(b.workers))
		for i := range b.workers {
			bSet[b.workers[i].Name] = struct{}{}
		}
		for i := range a.workers {
			if _, ok := bSet[a.workers[i].Name]; ok {
				return true
			}
		}
		return false
	}
	return a.selString != "" && a.selString == b.selString
}

// nhcMinHealthyPercentForPool returns the minimum safe minHealthy percentage
// for a NodeHealthCheck matching pool workers. On a 2-worker pool (N == 2),
// 60% rounds up to ceil(0.60*2) = 2 which disables fencing completely, so
// >= 50% (1 healthy worker) is allowed; pools with N >= 3 (and unknown/empty
// pools, fail-closed) keep the >= 60% floor.
func nhcMinHealthyPercentForPool(pool int) int {
	if pool == nhcTwoWorkerPoolSize {
		return nhcMinHealthyPercentThresholdTwoPool
	}
	return nhcMinHealthyPercentThreshold
}

func checkNHCMinHealthy(p *parsedNHC) (bool, string) {
	spec, _ := p.obj.Object["spec"].(map[string]any)
	if spec == nil {
		return false, ""
	}
	raw, exists := spec["minHealthy"]
	if !exists || raw == nil {
		return false, ""
	}
	pool := len(p.workers)
	minPct := nhcMinHealthyPercentForPool(pool)

	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if pctStr, isPct := strings.CutSuffix(s, "%"); isPct {
			pct, err := strconv.Atoi(strings.TrimSpace(pctStr))
			if err != nil {
				return false, ""
			}
			if pct < minPct {
				return true, fmt.Sprintf("NodeHealthCheck %s minHealthy=%s (< %d%% safe minimum)", p.name, s, minPct)
			}
			return false, ""
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return false, ""
		}
		return checkNHCNumericMinHealthy(p.name, n, pool)
	case int64:
		return checkNHCNumericMinHealthy(p.name, int(v), pool)
	case int:
		return checkNHCNumericMinHealthy(p.name, v, pool)
	case float64:
		return checkNHCNumericMinHealthy(p.name, int(v), pool)
	default:
		return false, ""
	}
}

func checkNHCNumericMinHealthy(nhcName string, minHealthy, pool int) (bool, string) {
	if minHealthy <= 0 {
		return true, fmt.Sprintf("NodeHealthCheck %s minHealthy=%d (allows fencing all workers)", nhcName, minHealthy)
	}
	if pool >= nhcLargePoolMinWorkers && minHealthy < nhcMinHealthyWorkersOnLargePool {
		return true, fmt.Sprintf("NodeHealthCheck %s minHealthy=%d leaves <%d healthy workers on %d-worker pool",
			nhcName, minHealthy, nhcMinHealthyWorkersOnLargePool, pool)
	}
	minPct := nhcMinHealthyPercentForPool(pool)
	if pool > 0 && minHealthy*100 < minPct*pool {
		return true, fmt.Sprintf("NodeHealthCheck %s minHealthy=%d/%d (< %d%% safe minimum)",
			nhcName, minHealthy, pool, minPct)
	}
	return false, ""
}

func checkNHCUnhealthyDurations(obj *unstructured.Unstructured, nhcName string) (bool, string) {
	conds, found, err := unstructured.NestedSlice(obj.Object, "spec", "unhealthyConditions")
	if err != nil || !found {
		return false, ""
	}
	var shortDetails []string
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		durStr, _ := m["duration"].(string)
		durStr = strings.TrimSpace(durStr)
		if durStr == "" {
			continue
		}
		dur, err := time.ParseDuration(durStr)
		if err != nil {
			continue
		}
		if dur < nhcMinUnhealthyDuration {
			typ, _ := m["type"].(string)
			status, _ := m["status"].(string)
			if typ != "" {
				shortDetails = append(shortDetails, fmt.Sprintf("%s=%s (%s)", typ, status, dur))
			} else {
				shortDetails = append(shortDetails, dur.String())
			}
		}
	}
	if len(shortDetails) == 0 {
		return false, ""
	}
	return true, fmt.Sprintf("NodeHealthCheck %s unhealthyConditions duration < %s: %s",
		nhcName, nhcMinUnhealthyDuration, strings.Join(shortDetails, ", "))
}

func (g *fenceReadinessGuard) recordNHCPostureFindings(
	ctx context.Context,
	sc *probefw.SweepContext,
	nhcRep *probefw.SweepReport,
	findings []nhcPostureFinding,
	emitEvents bool,
) {
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		tupleKey := f.nhc + "\x00" + f.reason
		if seen[tupleKey] {
			continue
		}
		seen[tupleKey] = true
		nhcRep.Flag(metrics.NHCUnsafePosture, tupleKey, []string{f.nhc, f.reason})
		sc.Report.Find(f.detail)

		if emitEvents && sc.Events != nil && !sc.Events.Capped() && f.obj != nil {
			sc.Events.Emit(ctx, "nhc-posture."+tupleKey, k8sevents.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.GVRNodeHealthCheck.Group + "/" + k8smeta.GVRNodeHealthCheck.Version,
					Kind:       "NodeHealthCheck",
					Name:       f.obj.GetName(),
					UID:        f.obj.GetUID(),
				},
				Reason: nhcPostureEventReason,
				Note:   f.detail,
			})
		}
	}
}

// ---------------------------------------------------------------------------
// Dynamic Global Partition Pause Breaker (opt-in NODE_AUTOMATION_NHC_CIRCUIT_BREAKER_ENABLED)
// ---------------------------------------------------------------------------

type nhcPartitionVerdict struct {
	tripped        bool
	reason         string
	summary        string
	cleanSustained bool
}

func (g *fenceReadinessGuard) reconcileNHCPartitionBreaker(
	ctx context.Context,
	sc *probefw.SweepContext,
	pauseRep *probefw.SweepReport,
	allNodes []corev1.Node,
	workers []corev1.Node,
) {
	if !g.nhcBreakerEnabled || sc.Deps == nil || sc.Deps.Dyn == nil {
		return
	}
	nhcs, avail, err := listNodeHealthChecks(ctx, sc)
	if err != nil {
		if apierrors.IsForbidden(err) {
			pauseRep.CarryLedgerTo(&g.nhcBreakerPausedEmitted, "NodeHealthCheck list forbidden (403)", &sc.Report, nil)
			return
		}
		pauseRep.CarryLedgerTo(&g.nhcBreakerPausedEmitted, "NodeHealthCheck list error", &sc.Report, nil)
		sc.Report.InfraErr(fmt.Errorf("list nodehealthchecks (breaker): %w", err))
		return
	}
	if !avail || len(nhcs) == 0 {
		return
	}

	verdict := g.evaluateNHCPartitionSignal(ctx, sc, allNodes, workers)
	now := sc.Now
	escalated := false
	mutatedAny := false

	nhcs = slices.Clone(nhcs)
	slices.SortFunc(nhcs, func(a, b unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	for i := range nhcs {
		nhcObj := &nhcs[i]
		if nhcObj.GetDeletionTimestamp() != nil {
			continue
		}
		nhcName := nhcObj.GetName()
		reqs, _ := k8smeta.NestedStringSlice(nhcObj.Object, "spec", "pauseRequests")
		activeUntil, hasOurEntry, hasExpired := inspectOurNHCPauseEntries(reqs, now)

		if verdict.tripped {
			// Skip patching if our tagged entry already covers >5m ahead so
			// healthy steady-state partitions do not hammer apiserver writes.
			if hasOurEntry && !hasExpired && activeUntil.Sub(now) > nhcBreakerRefreshRemainingWindow {
				pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
				continue
			}

			until := now.Add(nhcBreakerPauseTTL).UTC()
			isFreshTrip := !hasOurEntry || hasExpired
			executed, activeAfter, perr := g.patchNHCPauseEntry(ctx, sc, nhcName, until, true, now)
			if perr != nil {
				if apierrors.IsForbidden(perr) {
					sc.Log.Info("SKIP: update NodeHealthCheck pauseRequests forbidden (403)", "nhc", nhcName, "error", perr)
				} else {
					sc.Log.Error(perr, "update NodeHealthCheck pauseRequests failed", "nhc", nhcName)
					sc.Report.InfraErr(perr)
				}
				if hasOurEntry && !hasExpired {
					pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
				}
				continue
			}
			if executed {
				mutatedAny = true
				pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
				if !isFreshTrip {
					sc.Log.Info("RENEW: extended global partition breaker pause TTL on NodeHealthCheck",
						"nhc", nhcName, "until", until.Format(time.RFC3339), "reason", verdict.reason)
					continue
				}
				metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(verdict.reason).Inc()

				msg := fmt.Sprintf("Tripped global partition pause breaker on NodeHealthCheck %s until %s (%s)",
					nhcName, until.Format(time.RFC3339), verdict.summary)
				sc.Log.Info("BREAKER: "+msg, "nhc", nhcName, "reason", verdict.reason)

				if sc.Events != nil && !sc.Events.Capped() {
					sc.Events.Emit(ctx, "nhc-breaker."+nhcName, k8sevents.WarningEvent{
						Namespace: "default",
						Regarding: corev1.ObjectReference{
							APIVersion: k8smeta.GVRNodeHealthCheck.Group + "/" + k8smeta.GVRNodeHealthCheck.Version,
							Kind:       "NodeHealthCheck",
							Name:       nhcName,
							UID:        nhcObj.GetUID(),
						},
						Reason: nhcBreakerTrippedEventReason,
						Note:   msg,
					})
				}
				if !escalated {
					escalated = true
					heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
						SourceModule:      CheckNameFenceReadinessGuard,
						Severity:          "critical",
						GuardrailReason:   "nhc_global_partition_breaker_" + verdict.reason,
						TargetKind:        "NodeHealthCheck",
						TargetName:        nhcName,
						EvidenceSummary:   msg,
						ManualRunbookHint: "Verify cluster partition / apiserver / overlay health before Medik8s NodeHealthCheck resumes automated fencing; pause entry auto-expires at " + until.Format(time.RFC3339),
					})
				}
			} else if activeAfter {
				pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
			}
			continue
		}

		// Not tripped: remove ONLY our tagged prefix when <10% unhealthy for
		// >=10m OR when our entry's until= timestamp has expired.
		if !hasOurEntry {
			continue
		}
		if !verdict.cleanSustained && !hasExpired {
			pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
			continue
		}
		executed, activeAfter, perr := g.patchNHCPauseEntry(ctx, sc, nhcName, time.Time{}, false, now)
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				sc.Log.Info("SKIP: clear NodeHealthCheck pauseRequests forbidden (403)", "nhc", nhcName, "error", perr)
			} else {
				sc.Log.Error(perr, "clear expired/recovered NodeHealthCheck pauseRequests failed", "nhc", nhcName)
				sc.Report.InfraErr(perr)
			}
			if !hasExpired {
				pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
			}
			continue
		}
		if executed {
			mutatedAny = true
			whyClear := "ttl_expired"
			if verdict.cleanSustained {
				whyClear = "cluster_recovered"
			}
			sc.Log.Info("CLEAR: removed global partition breaker pause entry from NodeHealthCheck",
				"nhc", nhcName, "why", whyClear)
		} else if activeAfter {
			pauseRep.Flag(metrics.NHCCircuitBreakerPaused, nhcName, []string{nhcName})
		}
	}

	if mutatedAny {
		sc.Deps.InvalidateUnstructuredGVR(ctx, k8smeta.GVRNodeHealthCheck)
	}
}

func (g *fenceReadinessGuard) evaluateNHCPartitionSignal(
	ctx context.Context,
	sc *probefw.SweepContext,
	allNodes []corev1.Node,
	workers []corev1.Node,
) nhcPartitionVerdict {
	now := sc.Now
	if g.prevWorkerReady == nil {
		g.prevWorkerReady = make(map[string]bool, len(workers))
	}
	if g.notReadyFlipAt == nil {
		g.notReadyFlipAt = make(map[string]time.Time)
	}

	liveWorkers := make(map[string]struct{}, len(workers))
	notReadyNow := 0
	flippedInWindow := 0
	nebulaIsolatedNow := 0

	for i := range workers {
		w := &workers[i]
		liveWorkers[w.Name] = struct{}{}
		ready := kube.NodeReady(w)
		if !ready {
			notReadyNow++
			if prevReady, seen := g.prevWorkerReady[w.Name]; !seen {
				if rc := kube.NodeCondition(w, corev1.NodeReady); rc != nil &&
					!rc.LastTransitionTime.IsZero() &&
					now.Sub(rc.LastTransitionTime.Time) <= nhcBreakerFlipWindow &&
					!rc.LastTransitionTime.Time.After(now.Add(time.Minute)) {
					g.notReadyFlipAt[w.Name] = rc.LastTransitionTime.Time
				}
			} else if prevReady {
				flipAt := now
				if rc := kube.NodeCondition(w, corev1.NodeReady); rc != nil &&
					!rc.LastTransitionTime.IsZero() &&
					now.Sub(rc.LastTransitionTime.Time) <= nhcBreakerFlipWindow &&
					!rc.LastTransitionTime.Time.After(now.Add(time.Minute)) {
					flipAt = rc.LastTransitionTime.Time
				}
				g.notReadyFlipAt[w.Name] = flipAt
			}
		}
		g.prevWorkerReady[w.Name] = ready

		if ts, ok := g.notReadyFlipAt[w.Name]; ok && now.Sub(ts) > nhcBreakerFlipWindow {
			delete(g.notReadyFlipAt, w.Name)
		}
		if _, flipped := g.notReadyFlipAt[w.Name]; flipped {
			flippedInWindow++
		}

		if c := kube.NodeCondition(w, corev1.NodeConditionType(nodecond.NebulaIsolated)); c != nil &&
			c.Status == corev1.ConditionTrue &&
			nhcConditionLive(c, nhcBreakerNebulaHeartbeatMaxAge, now) {
			nebulaIsolatedNow++
		}
	}
	for name := range g.prevWorkerReady {
		if _, ok := liveWorkers[name]; !ok {
			delete(g.prevWorkerReady, name)
			delete(g.notReadyFlipAt, name)
		}
	}

	totalWorkers := len(workers)
	degradedEP, totalEP := countDegradedAPIServerBackends(ctx, sc)
	degradedCP, totalCP := countDegradedCPNodes(allNodes, now)

	workersHealthy := totalWorkers == 0 ||
		(notReadyNow*100 < totalWorkers*10 && nebulaIsolatedNow*100 < totalWorkers*10)
	apiHealthy := (totalEP == 0 || degradedEP*100 < totalEP*10) &&
		(totalCP == 0 || degradedCP*100 < totalCP*10)

	cleanSustained := false
	if workersHealthy && apiHealthy {
		if g.nhcCleanSince.IsZero() {
			g.nhcCleanSince = now
		}
		cleanSustained = now.Sub(g.nhcCleanSince) >= nhcBreakerRecoveryCleanMinAge
	} else {
		g.nhcCleanSince = time.Time{}
	}

	switch {
	case totalWorkers > 0 && flippedInWindow >= nhcBreakerMinAffectedWorkers && flippedInWindow*100 >= totalWorkers*25:
		return nhcPartitionVerdict{
			tripped: true,
			reason:  nhcTripReasonWorkersNotReady,
			summary: fmt.Sprintf("%d/%d workers flipped NotReady/Unknown within 5m (>=25%% and >=%d)", flippedInWindow, totalWorkers, nhcBreakerMinAffectedWorkers),
		}
	case totalWorkers > 0 && nebulaIsolatedNow >= nhcBreakerMinAffectedWorkers && nebulaIsolatedNow*100 >= totalWorkers*30:
		return nhcPartitionVerdict{
			tripped: true,
			reason:  nhcTripReasonNebulaIsolated,
			summary: fmt.Sprintf("%d/%d workers NebulaIsolated=True (>=30%% and >=%d)", nebulaIsolatedNow, totalWorkers, nhcBreakerMinAffectedWorkers),
		}
	case totalEP > 0 && degradedEP*100 >= totalEP*50:
		return nhcPartitionVerdict{
			tripped: true,
			reason:  nhcTripReasonAPIServerDegraded,
			summary: fmt.Sprintf("%d/%d apiserver backends degraded/quarantined (>=50%%)", degradedEP, totalEP),
		}
	case totalCP > 0 && degradedCP*100 >= totalCP*50:
		return nhcPartitionVerdict{
			tripped: true,
			reason:  nhcTripReasonAPIServerDegraded,
			summary: fmt.Sprintf("%d/%d control-plane nodes degraded (>=50%%)", degradedCP, totalCP),
		}
	default:
		return nhcPartitionVerdict{cleanSustained: cleanSustained}
	}
}

func nhcConditionLive(c *corev1.NodeCondition, maxAge time.Duration, now time.Time) bool {
	if c.LastHeartbeatTime.IsZero() {
		return true // minimal fixtures without heartbeat still signal active condition
	}
	return now.Sub(c.LastHeartbeatTime.Time) <= maxAge &&
		!c.LastHeartbeatTime.Time.After(now.Add(time.Minute))
}

func countDegradedAPIServerBackends(ctx context.Context, sc *probefw.SweepContext) (degraded, total int) {
	if sc == nil || sc.Deps == nil || sc.Deps.CS == nil {
		return 0, 0
	}
	eps, err := sc.Deps.EndpointSlicesForService(ctx, metav1.NamespaceDefault, "kubernetes")
	if err != nil {
		sc.Log.V(1).Info("WARN: EndpointSlices lookup for NHC breaker failed", "error", err)
		return 0, 0
	}
	if len(eps) == 0 {
		return 0, 0
	}

	healthyByIP := make(map[string]bool)
	quarantined := make(map[string]bool)
	for _, slice := range eps {
		if slice.DeletionTimestamp != nil {
			continue
		}
		if raw := slice.Annotations[kube.AnnoQuarantinedEndpoints]; raw != "" {
			for ip := range strings.SplitSeq(raw, ",") {
				ip = strings.TrimSpace(ip)
				if ip != "" {
					quarantined[ip] = true
					if _, seen := healthyByIP[ip]; !seen {
						healthyByIP[ip] = false
					}
				}
			}
		}
		for _, ep := range slice.Endpoints {
			ready := ptr.Deref(ep.Conditions.Ready, true) && !ptr.Deref(ep.Conditions.Terminating, false)
			for _, addr := range ep.Addresses {
				addr = strings.TrimSpace(addr)
				if addr == "" {
					continue
				}
				if ready && !quarantined[addr] {
					healthyByIP[addr] = true
				} else if _, seen := healthyByIP[addr]; !seen {
					healthyByIP[addr] = false
				}
			}
		}
	}
	for ip := range quarantined {
		healthyByIP[ip] = false
	}
	total = len(healthyByIP)
	for _, ok := range healthyByIP {
		if !ok {
			degraded++
		}
	}
	return degraded, total
}

func countDegradedCPNodes(allNodes []corev1.Node, now time.Time) (degraded, total int) {
	for i := range allNodes {
		n := &allNodes[i]
		if !kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		total++
		wc := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.ApiserverWatchCacheWedged))
		ec := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.EtcdQuorumDegraded))
		wcBad := wc != nil && wc.Status == corev1.ConditionTrue && nhcConditionLive(wc, nhcBreakerCPHeartbeatMaxAge, now)
		ecBad := ec != nil && ec.Status == corev1.ConditionTrue && nhcConditionLive(ec, nhcBreakerCPHeartbeatMaxAge, now)
		if !kube.NodeReady(n) || wcBad || ecBad {
			degraded++
		}
	}
	return degraded, total
}

func inspectOurNHCPauseEntries(reqs []string, now time.Time) (activeUntil time.Time, hasOurEntry, hasExpired bool) {
	for _, r := range reqs {
		rest, ok := strings.CutPrefix(r, nhcBreakerPausePrefix)
		if !ok {
			continue
		}
		hasOurEntry = true
		tsRaw, hasUntil := strings.CutPrefix(rest, "until=")
		if !hasUntil {
			hasExpired = true
			continue
		}
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(tsRaw))
		if err != nil {
			ts, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(tsRaw))
		}
		if err != nil || !now.Before(ts) {
			hasExpired = true
			continue
		}
		if ts.After(activeUntil) {
			activeUntil = ts
		}
	}
	return activeUntil, hasOurEntry, hasExpired
}

func (g *fenceReadinessGuard) patchNHCPauseEntry(
	ctx context.Context,
	sc *probefw.SweepContext,
	nhcName string,
	until time.Time,
	add bool,
	now time.Time,
) (executed bool, activeAfter bool, err error) {
	const maxAttempts = 2
	res := sc.Deps.Dyn.Resource(k8smeta.GVRNodeHealthCheck)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		live, err := res.Get(ctx, nhcName, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return false, false, nil
			}
			return false, false, fmt.Errorf("get nodehealthcheck %s: %w", nhcName, err)
		}
		if live.GetDeletionTimestamp() != nil {
			return false, false, nil
		}

		curReqs, _ := k8smeta.NestedStringSlice(live.Object, "spec", "pauseRequests")
		activeUntil, hasOur, hasExp := inspectOurNHCPauseEntries(curReqs, now)
		activeBefore := hasOur && !hasExp && !activeUntil.IsZero()

		if add && hasOur && !hasExp && activeUntil.Sub(now) > nhcBreakerRefreshRemainingWindow {
			return false, true, nil
		}
		if !add && !hasOur {
			return false, false, nil
		}

		nextReqs := make([]string, 0, len(curReqs)+1)
		for _, r := range curReqs {
			if strings.HasPrefix(r, nhcBreakerPausePrefix) {
				continue // remove ONLY our tagged prefix; preserve all human-owned entries verbatim
			}
			nextReqs = append(nextReqs, r)
		}
		if add {
			nextReqs = append(nextReqs, nhcBreakerPausePrefix+"until="+until.UTC().Format(time.RFC3339))
		}

		updated := live.DeepCopy()
		if err := unstructured.SetNestedStringSlice(updated.Object, nextReqs, "spec", "pauseRequests"); err != nil {
			return false, activeBefore, fmt.Errorf("set pauseRequests for %s: %w", nhcName, err)
		}

		action := "nhc-global-partition-breaker-clear"
		if add {
			action = "nhc-global-partition-breaker-pause"
		}

		// Gate on cluster-wide maintenance / Emergency Freeze (W17-P0-4) plus
		// dry-run and passiontech.dev/self-heal opt-out before mutating.
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Scope:              heal.ScopeClusterWideOnly,
			Obj:                live,
			Action:             action,
			SkipBudget:         true,
			SkipPartitionGuard: true,
			Now:                now,
			Policy:             sc.Deps.Policy,
		})
		if unverifiable {
			return false, activeBefore, fmt.Errorf("maintenance verdict unverifiable for %s", nhcName)
		}
		if !proceed {
			return false, activeBefore, nil
		}

		// Deliberately omit FluxKind/FluxKey (FluxGateExempt: emergency anti-cascade
		// partition breaker must never be blocked by GitOps SSA conflict loops,
		// matching webhookguard/bootwebhooks). Use res.Update on live with its
		// ResourceVersion for optimistic concurrency (CAS) so concurrent human
		// pauseRequests can never be overwritten.
		executed, err = heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    live,
			Action: action,
			Now:    now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			_, uerr := res.Update(pctx, updated, metav1.UpdateOptions{})
			return uerr
		})
		if err != nil {
			if apierrors.IsConflict(err) {
				if attempt+1 < maxAttempts {
					continue
				}
				sc.Log.Info("SKIP: concurrent NodeHealthCheck update conflict (409) — will retry next sweep",
					"nhc", nhcName, "action", action)
				return false, activeBefore, nil
			}
			return false, activeBefore, fmt.Errorf("update nodehealthcheck %s: %w", nhcName, err)
		}
		if !executed {
			return false, activeBefore, nil
		}
		return true, add, nil
	}
	return false, false, nil
}
