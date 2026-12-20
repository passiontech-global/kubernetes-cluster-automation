// apf_quarantine_ds_rollout.go — Wave 19 (#3): correlates sharp
// apiserver_response_sizes_sum jumps (>=5x over baseline) with DaemonSets
// updated within the last 30m (OpenAI Dec 2024 telemetry/agent rollout pattern).
//
// Always observe-only by default: emits node_automation_apf_ds_rollout_amplification,
// a Warning Event targeting the DaemonSet, and heal.Escalate.
// Opt-in fast-track (NODE_AUTOMATION_APF_DS_ROLLOUT_FASTTRACK_ENABLED, default false)
// immediately feeds the attributed non-exempt ServiceAccount into the existing
// selfheal-quarantine FlowSchema reconciler on streak >= 1, strictly preserving all
// core-NS exemptions, TTL bounds, APFBudgetGate, HealAllowed, and TargetBreaker.
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	apfDSRolloutFastTrackEnv = "NODE_AUTOMATION_APF_DS_ROLLOUT_FASTTRACK_ENABLED"

	apfDSRolloutWindow                   = 30 * time.Minute
	apfDSRolloutJumpFactor               = 5.0
	apfDSRolloutBaselineFloorBytesPerSec = 128.0 * 1024.0      // 128 KiB/s floor to avoid noise on near-zero baselines
	apfDSRolloutMinSpikeBytesPerSec      = 1024.0 * 1024.0     // 1 MiB/s minimum jump magnitude
	apfDSRolloutFirstSeenSpikeBytes      = 5.0 * 1024 * 1024.0 // 5 MiB/s spike for brand-new DS SA with no prior baseline
	apfDSRolloutBaselineMaxEntries       = 512
	apfDSRolloutEscalateCooldown         = 30 * time.Minute
	apfDSRolloutMinHold                  = 15 * time.Minute
	apfDSRolloutEventReason              = "APFDaemonSetRolloutAmplification"
	apfQuarantineMinHoldUntilAnno        = "passiontech.dev/apf-quarantine-min-hold-until"
)

var apfDSRolloutAmpGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_apf_ds_rollout_amplification",
	Help: "1 while a non-exempt ServiceAccount shows >=5x APIServer response-byte amplification correlated with a DaemonSet updated <30m ago — apf-quarantine-breaker.",
}, []string{"namespace", "daemonset", "service_account"})

func init() {
	ctrlmetrics.Registry.MustRegister(apfDSRolloutAmpGauge)
}

type apfDSRolloutFinding struct {
	stats    *apfSAStats
	ds       *appsv1.DaemonSet
	baseline float64
	ratio    float64
}

// evaluateDSRolloutAmplification updates per-SA response-byte baselines and
// correlates >=5x response-byte jumps with DaemonSets updated <30m ago.
// Returns the set of ServiceAccount keys eligible for opt-in fast-track
// quarantine (only populated when dsRolloutFastTrackEnabled is true).
func (c *apfQuarantineBreakerCheck) evaluateDSRolloutAmplification(
	ctx context.Context,
	sc *probefw.SweepContext,
	stats []*apfSAStats,
	dsRep *probefw.SweepReport,
) (fastTrack map[string]bool, extraTargets []*apfSAStats) {
	now := sc.Now
	em := sc.Events
	fastTrack = map[string]bool{}
	c.dsEscalateCooldown.PruneExpired(now, apfDSRolloutEscalateCooldown)

	if c.respBytesBaseline == nil {
		c.respBytesBaseline = map[string]float64{}
	}
	activeQuarantined := c.activeEmitted.Last()

	type spikeCandidate struct {
		st       *apfSAStats
		baseline float64
		ratio    float64
	}

	var candidates []spikeCandidate
	seenKeys := map[string]bool{}
	for _, st := range stats {
		if st.observeOnly || st.respBytesRate <= 0 {
			continue
		}
		if c.isExempt(st.namespace, st.sa, "") {
			continue
		}
		k := st.key()
		seenKeys[k] = true

		prev, hasBaseline := c.respBytesBaseline[k]
		if hasBaseline {
			effBase := max(prev, apfDSRolloutBaselineFloorBytesPerSec)
			if st.respBytesRate >= apfDSRolloutMinSpikeBytesPerSec &&
				st.respBytesRate >= apfDSRolloutJumpFactor*effBase {
				candidates = append(candidates, spikeCandidate{
					st:       st,
					baseline: effBase,
					ratio:    st.respBytesRate / effBase,
				})
				// Do not raise baseline while actively spiking.
				continue
			}
			// Slowly adapt baseline via EMA on non-spiking, non-quarantined sweeps
			// so APF 429 throttling does not artificially depress the SA baseline.
			if _, quarantined := activeQuarantined[k]; !quarantined {
				c.respBytesBaseline[k] = 0.8*prev + 0.2*st.respBytesRate
			}
		} else {
			if st.respBytesRate >= apfDSRolloutFirstSeenSpikeBytes {
				candidates = append(candidates, spikeCandidate{
					st:       st,
					baseline: apfDSRolloutMinSpikeBytesPerSec,
					ratio:    st.respBytesRate / apfDSRolloutMinSpikeBytesPerSec,
				})
			} else {
				c.respBytesBaseline[k] = st.respBytesRate
			}
		}
	}

	// Keep baseline map bounded if many transient SAs appear over time.
	if len(c.respBytesBaseline) > apfDSRolloutBaselineMaxEntries {
		for k := range c.respBytesBaseline {
			if !seenKeys[k] {
				delete(c.respBytesBaseline, k)
			}
		}
	}

	if len(candidates) == 0 {
		return fastTrack, nil
	}

	dsets, dsErr := c.AllDaemonSets(ctx)
	if dsErr != nil {
		sc.Log.V(1).Info("apf-quarantine-breaker: list DaemonSets failed for rollout correlation", "error", dsErr)
		return fastTrack, nil
	}
	if len(dsets) == 0 {
		return fastTrack, nil
	}
	pods, _ := c.AllPods(ctx)

	recentDSBySA := indexRecentDaemonSetsBySA(dsets, pods, now, c.isExempt)
	if len(recentDSBySA) == 0 {
		return fastTrack, nil
	}

	var findings []apfDSRolloutFinding
	for _, cand := range candidates {
		k := cand.st.key()
		matchedDS := recentDSBySA[k]
		if len(matchedDS) == 0 {
			continue
		}
		for _, ds := range matchedDS {
			findings = append(findings, apfDSRolloutFinding{
				stats:    cand.st,
				ds:       ds,
				baseline: cand.baseline,
				ratio:    cand.ratio,
			})
		}
		if c.cfg.dsRolloutFastTrackEnabled && !fastTrack[k] {
			fastTrack[k] = true
			extraTargets = append(extraTargets, cand.st)
		}
	}

	slices.SortFunc(findings, func(a, b apfDSRolloutFinding) int {
		if x := cmp.Compare(a.ds.Namespace, b.ds.Namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ds.Name, b.ds.Name); x != 0 {
			return x
		}
		return cmp.Compare(a.stats.sa, b.stats.sa)
	})

	policy := heal.ResolvePolicy(ctx, c.Policy)
	for _, f := range findings {
		dsKey := f.ds.Namespace + "/" + f.ds.Name + "/" + f.stats.sa
		detail := fmt.Sprintf("ds-rollout-amp %s/%s (sa=%s, resp=%.0fB/s, %.1fx baseline=%.0fB/s)",
			f.ds.Namespace, f.ds.Name, f.stats.sa, f.stats.respBytesRate, f.ratio, f.baseline)
		dsRep.Flag(apfDSRolloutAmpGauge, dsKey, []string{f.ds.Namespace, f.ds.Name, f.stats.sa})
		sc.Report.Find(detail)

		note := fmt.Sprintf("DaemonSet %s/%s (updated <30m ago, SA %s) correlated with %.1fx APIServer response-byte spike (%.0f B/s vs baseline %.0f B/s)",
			f.ds.Namespace, f.ds.Name, f.stats.sa, f.ratio, f.stats.respBytesRate, f.baseline)

		if em != nil && !em.Capped() {
			em.Emit(ctx, "ds-rollout:"+dsKey, k8sevents.WarningEvent{
				Namespace: f.ds.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "apps/v1",
					Kind:       "DaemonSet",
					Namespace:  f.ds.Namespace,
					Name:       f.ds.Name,
					UID:        f.ds.UID,
				},
				Reason: apfDSRolloutEventReason,
				Note:   note,
			})
		}

		if !c.dsEscalateCooldown.CooledDown(dsKey, apfDSRolloutEscalateCooldown, now) {
			c.dsEscalateCooldown.Stamp(dsKey, now)
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameAPFQuarantineBreaker,
				Severity:          "critical",
				GuardrailReason:   "ds_rollout_api_amplification",
				TargetKind:        "DaemonSet",
				TargetNamespace:   f.ds.Namespace,
				TargetName:        f.ds.Name,
				EvidenceSummary:   note,
				ManualRunbookHint: "Inspect recent DaemonSet rollout for runaway LIST/WATCH or telemetry config loops; roll back DaemonSet or enable NODE_AUTOMATION_APF_DS_ROLLOUT_FASTTRACK_ENABLED=true.",
			})
		}
	}

	return fastTrack, extraTargets
}

func indexRecentDaemonSetsBySA(
	dsets []appsv1.DaemonSet,
	pods []corev1.Pod,
	now time.Time,
	isExempt func(ns, sa, user string) bool,
) map[string][]*appsv1.DaemonSet {
	cutoff := now.Add(-apfDSRolloutWindow)

	// Index DaemonSets that have at least one owned pod created within the rollout window.
	recentPodByDS := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		if p.CreationTimestamp.IsZero() || p.CreationTimestamp.Time.Before(cutoff) {
			continue
		}
		for _, ref := range p.OwnerReferences {
			if ref.Kind == "DaemonSet" && ref.Name != "" {
				recentPodByDS[p.Namespace+"/"+ref.Name] = true
			}
		}
	}

	out := map[string][]*appsv1.DaemonSet{}
	for i := range dsets {
		ds := &dsets[i]
		if ds.DeletionTimestamp != nil {
			continue
		}
		sa := cmp.Or(
			strings.TrimSpace(ds.Spec.Template.Spec.ServiceAccountName),
			strings.TrimSpace(ds.Spec.Template.Spec.DeprecatedServiceAccount),
			"default",
		)
		if isExempt(ds.Namespace, sa, "") {
			continue
		}
		if !isDaemonSetRecentlyUpdated(ds, recentPodByDS[ds.Namespace+"/"+ds.Name], cutoff) {
			continue
		}
		k := ds.Namespace + "/" + sa
		out[k] = append(out[k], ds)
	}
	return out
}

func isDaemonSetRecentlyUpdated(ds *appsv1.DaemonSet, hasRecentPod bool, cutoff time.Time) bool {
	if !ds.CreationTimestamp.IsZero() && !ds.CreationTimestamp.Time.Before(cutoff) {
		return true
	}
	for _, mf := range ds.ManagedFields {
		if mf.Time != nil && !mf.Time.Time.Before(cutoff) && mf.Operation == metav1.ManagedFieldsOperationUpdate {
			return true
		}
	}
	if hasRecentPod && (ds.Generation >= 2 || ds.Status.ObservedGeneration >= 2 || ds.Status.UpdatedNumberScheduled > 0) {
		return true
	}
	return false
}
