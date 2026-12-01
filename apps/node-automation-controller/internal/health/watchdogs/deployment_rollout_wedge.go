// deployment_rollout_wedge.go — the deployment-rollout-wedge
// check (P1.9): a Deployment whose rollout gave up
// (Progressing=False/ProgressDeadlineExceeded) or whose ReplicaSets
// report ReplicaFailure=True past the persistence window is a
// wedged rollout — usually a handful of terminal pods (Failed /
// Evicted) and zero-ready old ReplicaSets still holding
// ResourceQuota slots, so the deployment can neither finish nor
// be scaled back up.
//
// Past the window the check, in order:
//   - garbage-collects the terminal pods (Failed/Evicted) owned by
//     the deployment's ReplicaSets — terminal-object GC is exempt
//     from the maintenance mutex by contract,
//   - scales to 0 every OLD ReplicaSet (not the newest revision)
//     whose readyReplicas==0 while spec.replicas>0 — the quota-
//     holding zombie RSs blocking the rollout,
//   - when the blockers are cleared but the deployment is still
//     wedged, applies kube.RestartTemplatePatch once per persisted
//     cooldown (kube.AnnoLastDeploymentUnstick, 1h) — the
//     template-nudge that forces a fresh ReplicaSet.
//
// Gauge node_automation_deployment_rollout_wedge + one deduped
// Event per window always fire; heals ride the shared gates.
package watchdogs

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// deploymentRolloutWedgeCheck is the wedged-rollout detector +
// three-stage unwedger.
type deploymentRolloutWedgeCheck struct {
	*probefw.Deps

	antiaffinityUnwedgeEnabled bool

	// emitted is the emitted-gauge ledger.
	emitted             state.GaugeLedger[string]
	antiAffinityEmitted state.GaugeLedger[string]
	// eventHealed dedupes the cluster Event per window.
	eventHealed state.CooldownSet
	// nudgeHeals is the in-RAM half of the template-nudge cooldown —
	// the persisted half rides kube.AnnoLastDeploymentUnstick on the
	// Deployment (heal.PersistedCooledDown reads the wider of both).
	nudgeHeals        state.CooldownSet
	antiAffinityHeals state.CooldownSet
}

// NewDeploymentRolloutWedgeCheck builds the check.
func NewDeploymentRolloutWedgeCheck(d *probefw.Deps) probefw.Check {
	return &deploymentRolloutWedgeCheck{
		Deps:                       d,
		antiaffinityUnwedgeEnabled: envx.Gate("NODE_AUTOMATION_DEPLOYMENT_ANTIAFFINITY_UNWEDGE_ENABLED", false),
	}
}

const (
	CheckNameDeploymentRolloutWedge = "deployment-rollout-wedge"

	// The wedge signature must hold this long before relief — a
	// rollout that is merely slow is not wedged.
	rolloutWedgeMinAge = 20 * time.Minute
	// One cluster Event per window.
	rolloutWedgeEventCooldown = 30 * time.Minute
	// Template-nudge persisted cooldown — an hour between nudges of
	// the same Deployment.
	rolloutWedgeNudgeCooldown = time.Hour
	// rolloutWedgeRSZeroCooldown rate-limits the stage-2 stale-RS
	// zeroing per Deployment — same hour shape as the nudge.
	rolloutWedgeRSZeroCooldown = time.Hour
	// Max stale ReplicaSets scaled to 0 per wedged Deployment per
	// sweep — bounds the blast radius of a pathological revision
	// history.
	rolloutWedgeMaxRSZero = 8
	// Max Deployments unwedged via anti-affinity old-RS scale-down per sweep.
	rolloutWedgeMaxAntiAffinityUnwedge = 3
)

var (
	// deployment-rollout-wedge — 1 per wedged Deployment, labelled
	// by reason.
	deploymentRolloutWedgeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_deployment_rollout_wedge",
		Help: "1 while a Deployment holds ProgressDeadlineExceeded or ReplicaFailure past the window — deployment-rollout-wedge.",
	}, []string{"namespace", "name", "reason"})

	deploymentAntiAffinityWedgeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_deployment_antiaffinity_wedge",
		Help: "1 while a non-Helm Deployment is deadlocked at ProgressDeadlineExceeded by required PodAntiAffinity + maxSurge>0 + maxUnavailable==0.",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(deploymentRolloutWedgeGauge, deploymentAntiAffinityWedgeGauge)
}

// rsCensusRow is one ReplicaSet's wedge-relevant fields, grouped
// under its owning Deployment UID.
type rsCensusRow struct {
	name         string
	uid          types.UID
	failed       bool
	failedSince  time.Time // ReplicaFailure condition's LastTransitionTime
	replicas     int32
	ready        int32
	revision     int64
	creationTime time.Time
}

// Run scans every Deployment for the wedge signatures and runs the
// three-stage unwedger on each confirmed target.
func (p *deploymentRolloutWedgeCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventHealed.PruneExpired(now, rolloutWedgeEventCooldown)
	p.nudgeHeals.PruneExpired(now, max(rolloutWedgeNudgeCooldown, rolloutWedgeRSZeroCooldown))
	p.antiAffinityHeals.PruneExpired(now, rolloutWedgeRSZeroCooldown)
	var rep, aaRep probefw.SweepReport

	deps, err := p.AllDeployments(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list deployments: %w", err)}
	}
	// Typed RS census — AllReplicaSets is metadata-only; the wedge
	// signature needs spec.replicas/status.conditions, so this
	// check reads the sweep's lazy AllTypedReplicaSets census
	// (ResourceVersion="0", memoized once per sweep).
	rss, err := p.AllTypedReplicaSets(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list replicasets: %w", err)}
	}

	// Group RSs under their owning Deployment UID.
	rsByDep := map[types.UID][]rsCensusRow{}
	for i := range rss {
		rs := &rss[i]
		c := metav1.GetControllerOf(rs)
		if c == nil || c.Kind != "Deployment" {
			continue
		}
		row := rsCensusRow{
			name:         rs.Name,
			uid:          rs.UID,
			creationTime: rs.CreationTimestamp.Time,
		}
		if rev, err := strconv.ParseInt(
			kube.EffectiveAnnos(ctx, rs)["deployment.kubernetes.io/revision"],
			10, 64); err == nil {
			row.revision = rev
		}
		if rs.Spec.Replicas != nil {
			row.replicas = *rs.Spec.Replicas
		}
		row.ready = rs.Status.ReadyReplicas
		for _, cond := range rs.Status.Conditions {
			if cond.Type == appsv1.ReplicaSetReplicaFailure &&
				cond.Status == corev1.ConditionTrue {
				row.failed = true
				row.failedSince = cond.LastTransitionTime.Time
			}
		}
		rsByDep[c.UID] = append(rsByDep[c.UID], row)
	}

	type wedgedDep struct {
		dep          *appsv1.Deployment
		rsList       []rsCensusRow
		antiAffinity bool
	}
	var (
		wedged             []wedgedDep
		findings           []string
		workersChecked     bool
		schedulableWorkers int
	)
	for i := range deps {
		d := &deps[i]
		// An explicit zero is not a wedged rollout — there is nothing
		// to roll, so no stage may act on it. Read annotations through
		// the sweep overlay so a stamp recorded earlier this sweep is
		// visible to the downscaler verdict too.
		if d.Spec.Paused || (d.Spec.Replicas != nil && *d.Spec.Replicas == 0) ||
			kube.IsIntentionallyDownscaled(kube.EffectiveAnnos(ctx, d), d.Spec.Replicas) {
			continue
		}
		rsList := rsByDep[d.UID]
		var reasons []string
		hasPDE := false
		for _, c := range d.Status.Conditions {
			if c.Type == appsv1.DeploymentProgressing &&
				c.Status == corev1.ConditionFalse &&
				c.Reason == "ProgressDeadlineExceeded" &&
				!c.LastTransitionTime.IsZero() &&
				now.Sub(c.LastTransitionTime.Time) >= rolloutWedgeMinAge {
				reasons = append(reasons, "progress_deadline_exceeded")
				hasPDE = true
			}
		}
		for _, rs := range rsList {
			// ReplicaFailure needs the SAME persistence window as
			// ProgressDeadlineExceeded — a condition that just
			// flipped is a rollout in progress, not a wedge.
			if rs.failed && !rs.failedSince.IsZero() &&
				now.Sub(rs.failedSince) >= rolloutWedgeMinAge {
				reasons = append(reasons, "replica_failure")
				break
			}
		}
		if len(reasons) == 0 {
			continue
		}
		key := d.Namespace + "/" + d.Name
		for _, reason := range reasons {
			rep.Flag(deploymentRolloutWedgeGauge, key+"/"+reason,
				[]string{d.Namespace, d.Name, reason})
		}
		antiAffinity := false
		if hasPDE && !isHelmManagedDeployment(ctx, d) && rollingUpdateMaxSurgeZeroUnavail(d) && len(rsList) > 1 {
			if !workersChecked {
				workersChecked = true
				if nodes, nerr := p.AllNodes(ctx); nerr == nil {
					for ni := range nodes {
						n := &nodes[ni]
						if kube.NodeReady(n) && !n.Spec.Unschedulable && !kube.IsControlPlane(n) {
							schedulableWorkers++
						}
					}
				}
			}
			if schedulableWorkers > 0 && d.Spec.Replicas != nil && int(*d.Spec.Replicas) >= schedulableWorkers &&
				p.hasAntiAffinityPendingPod(ctx, d.Namespace, rsList) {
				antiAffinity = true
				aaRep.Flag(deploymentAntiAffinityWedgeGauge, key, []string{d.Namespace, d.Name})
				reasons = append(reasons, "antiaffinity_maxsurge_deadlock")
				p.emitAntiAffinityWedgeEvent(ctx, log, d, schedulableWorkers, now)
			}
		}
		finding := key + "(" + strings.Join(reasons, ",") + ")"
		findings = append(findings, finding)
		rep.Find(finding)
		wedged = append(wedged, wedgedDep{dep: d, rsList: rsList, antiAffinity: antiAffinity})
	}
	aaUnwedges := 0
	for _, w := range wedged {
		actedAA, err := p.unwedgeDeployment(ctx, log, w.dep, w.rsList, w.antiAffinity, aaUnwedges < rolloutWedgeMaxAntiAffinityUnwedge, now)
		if actedAA {
			aaUnwedges++
		}
		if err != nil {
			rep.InfraErr(err)
			break
		}
	}
	p.emitWedgeEvent(ctx, log, findings, now)
	aaRep.Close(&p.antiAffinityEmitted, deploymentAntiAffinityWedgeGauge.DeleteLabelValues)
	return rep.Result(&p.emitted, deploymentRolloutWedgeGauge.DeleteLabelValues,
		"deployments rollout-wedged: ", ", ")
}

// unwedgeDeployment runs at most ONE stage per sweep for one wedged
// Deployment: terminal-pod GC (mutex-exempt), stale-RS zeroing,
// then the persisted template nudge. A stage that actually mutated
// returns immediately — the next sweep re-lists against the new
// state instead of stacking a nudge on a just-deleted pod census.
