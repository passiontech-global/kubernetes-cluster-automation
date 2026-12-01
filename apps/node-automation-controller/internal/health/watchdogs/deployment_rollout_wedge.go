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
	json "encoding/json/v2"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
func (p *deploymentRolloutWedgeCheck) unwedgeDeployment(ctx context.Context,
	log logr.Logger, d *appsv1.Deployment, rsList []rsCensusRow,
	antiAffinity bool, allowAAUnwedge bool, now time.Time) (bool, error) {

	ns, name := d.Namespace, d.Name
	// Stage 1 — terminal pod GC: Failed-phase or Evicted pods owned
	// by this Deployment's ReplicaSets. Terminal-object GC is
	// exempt from the maintenance mutex by contract.
	pods, err := p.PodsIn(ctx, ns)
	if err != nil {
		return false, fmt.Errorf("list pods: %w", err)
	}
	rsUIDs := map[types.UID]bool{}
	for _, rs := range rsList {
		rsUIDs[rs.uid] = true
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameDeploymentRolloutWedge)
	deletedPods := 0
	for _, pod := range pods {
		terminal := pod.Status.Phase == corev1.PodFailed ||
			pod.Status.Reason == "Evicted"
		if !terminal || pod.DeletionTimestamp != nil {
			continue
		}
		owner := metav1.GetControllerOf(pod)
		if owner == nil || owner.Kind != "ReplicaSet" || !rsUIDs[owner.UID] {
			continue
		}
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    pod,
			Action: "gc-terminal-rollout-pod",
			Now:    now,
		}, func(dctx context.Context) error {
			return p.CS.CoreV1().Pods(ns).Delete(dctx, pod.Name,
				metav1.DeleteOptions{
					Preconditions: metav1.NewUIDPreconditions(string(pod.UID)),
				})
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				continue
			}
			metrics.IncError(p.Name)
			log.Error(err, "rollout wedge terminal pod delete failed",
				"pod", ns+"/"+pod.Name)
			continue
		}
		if !executed {
			continue
		}
		deletedPods++
		// Tombstone the UID in the sweep overlay: later checks in the
		// same sweep must not act on (or re-delete) this pod without
		// paying for another pod census LIST.
		kube.MarkPodDeleted(ctx, pod.UID)
		log.Info("GC: deleted terminal pod blocking rollout",
			"pod", ns+"/"+pod.Name, "deployment", ns+"/"+name)
	}
	if deletedPods > 0 {
		// ONE stage per sweep: MarkPodDeleted already tombstoned the
		// deleted pods in the sweep overlay, and the RS-zeroing /
		// nudge verdicts below must wait for the next sweep instead of
		// riding stale ReplicaSet state.
		return false, nil
	}
	// Stage 2 — stale ReplicaSet zeroing: old revisions with
	// spec.replicas>0 but readyReplicas==0 hold ResourceQuota
	// slots the new rollout needs. Sort ascending by (revision, creationTime, name)
	// so the NEWEST RS stays untouched at the end. Pre-filter candidates
	// before requesting HealAllowed so no grant is spent when nothing qualifies.
	if len(rsList) > 1 {
		sorted := sortedRSCensus(rsList)
		var toZero []rsCensusRow
		for i := 0; i < len(sorted)-1 && len(toZero) < rolloutWedgeMaxRSZero; i++ {
			rs := sorted[i]
			if rs.replicas > 0 && rs.ready == 0 {
				toZero = append(toZero, rs)
			}
		}
		if len(toZero) > 0 {
			ck2 := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge,
				ns+"/"+name+"/rs-zero")
			proceed2, unverifiable2 := p.HealAllowed(ctx, log, &p.nudgeHeals,
				ck2, rolloutWedgeRSZeroCooldown, now)
			if unverifiable2 {
				metrics.IncError(p.Name)
				return false, nil
			}
			if proceed2 {
				zeroed := 0
				nonExec := 0
				for _, rs := range toZero {
					payload, _ := json.Marshal(map[string]any{
						"spec": map[string]any{"replicas": int32(0)},
					})
					executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
						CS:     p.CS,
						Obj:    d,
						Action: "zero-stale-rs",
						Now:    now,
					}, func(ctx context.Context) error {
						_, e := p.CS.AppsV1().ReplicaSets(ns).Patch(ctx, rs.name,
							types.MergePatchType, payload, metav1.PatchOptions{})
						return e
					})
					if perr != nil {
						if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
							nonExec++
							continue
						}
						metrics.IncError(p.Name)
						log.Error(perr, "rollout wedge stale RS zero failed",
							"replicaset", ns+"/"+rs.name)
						continue
					}
					if !executed {
						nonExec++
						continue
					}
					zeroed++
					log.Info("ACTION: scaled stale ReplicaSet to 0 (quota release)",
						"replicaset", ns+"/"+rs.name, "deployment", ns+"/"+name)
				}
				if zeroed > 0 {
					p.nudgeHeals.Stamp(ck2, now)
					p.InvalidateReplicaSets(ctx)
					// ONE stage per sweep — the quota picture changed.
					return false, nil
				}
				if nonExec == len(toZero) {
					heal.RefundGrant(now)
				}
			}
		}
	}
	if antiAffinity {
		if p.antiaffinityUnwedgeEnabled && allowAAUnwedge {
			return p.maybeScaleDownOldRSForAntiAffinity(ctx, log, d, rsList, now), nil
		}
		// Never apply Stage 3 template nudge to an anti-affinity deadlock:
		// spinning up another ReplicaSet worsens the node-slot bottleneck.
		return false, nil
	}
	// Stage 3 — template nudge: skip intentionally-downscaled
	// Deployments (the wedge signature is expected there) and
	// Git-owned objects (a template nudge on a Flux-managed
	// Deployment ping-pongs the source every reconcile).
	if kube.IsIntentionallyDownscaled(kube.EffectiveAnnos(ctx, d), d.Spec.Replicas) {
		return false, nil
	}
	// Only when the persisted cooldown clears AND the maintenance
	// gate allows. The wider-of in-RAM+annotation window keeps a
	// restarted operator honest.
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, ns+"/"+name)
	proceed, unverifiable := p.HealAllowedPersisted(ctx, log,
		&p.nudgeHeals, d, kube.AnnoLastDeploymentUnstick, ck,
		rolloutWedgeNudgeCooldown, now)
	if unverifiable {
		metrics.IncError(p.Name)
		return false, nil
	}
	if !proceed {
		return false, nil
	}
	wKey := ns + "/Deployment/" + name
	if !kube.TryReserveWorkloadKey(ctx, wKey) {
		heal.RefundGrant(now)
		log.Info("SKIP: rollout wedge nudge — workload already disrupted this sweep",
			"deployment", ns+"/"+name)
		return false, nil
	}
	if !heal.FluxPatchGate("deployment", d, CheckNameDeploymentRolloutWedge+":"+ns+"/"+name, now) {
		kube.ReleaseWorkloadKey(ctx, wKey)
		heal.RefundGrant(now)
		log.Info("SKIP: rollout wedge nudge — Flux Heal-Revert Loop",
			"deployment", ns+"/"+name)
		return false, nil
	}
	patch := kube.RestartTemplatePatch(now)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           d,
		Action:        "nudge-deployment-rollout",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		_, perr := p.CS.AppsV1().Deployments(ns).Patch(ctx, name,
			types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		metrics.IncError(p.Name)
		log.Error(err, "rollout wedge template nudge failed",
			"deployment", ns+"/"+name)
		return false, nil
	}
	if !executed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return false, nil
	}
	if err := heal.StampPersisted(ctx, d,
		func(ctx context.Context, data []byte) error {
			_, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    d,
				Action: "stamp-deployment-unstick",
				Now:    now,
			}, func(pctx context.Context) error {
				_, perr := p.CS.AppsV1().Deployments(ns).Patch(pctx, name,
					types.MergePatchType, data, metav1.PatchOptions{})
				return perr
			})
			return err
		}, kube.AnnoLastDeploymentUnstick, &p.nudgeHeals, ck, now); err != nil {
		metrics.IncError(p.Name)
		log.Error(err, "rollout wedge nudge stamp failed",
			"deployment", ns+"/"+name)
	}
	log.Info("ACTION: deployment rollout wedge template nudge",
		"deployment", ns+"/"+name)
	p.InvalidateDeployments(ctx)
	return false, nil
}

// emitWedgeEvent fires ONE deduped Warning event per window naming
// the wedged Deployments.
func (p *deploymentRolloutWedgeCheck) emitWedgeEvent(ctx context.Context,
	log logr.Logger, findings []string, now time.Time) {

	if len(findings) == 0 {
		return
	}
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "event")
	if p.eventHealed.CooledDown(ck, rolloutWedgeEventCooldown, now) {
		return
	}
	msg := fmt.Sprintf("deployment rollout wedge: %d deployment(s) (%s)",
		len(findings), findings[0])
	if err := kube.EmitWarningEvent(ctx, p.CS, kube.WarningEvent{
		Name:      "deployment-rollout-wedge-" + now.Format("20060102-150405"),
		Namespace: "kube-system",
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason:            "DeploymentRolloutWedged",
		Note:              msg,
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: rollout wedge event create failed (RBAC?)",
			"error", err)
		return
	}
	p.eventHealed.Stamp(ck, now)
	log.Info("EVENT: DeploymentRolloutWedged", "detail", msg)
}

func sortedRSCensus(rsList []rsCensusRow) []rsCensusRow {
	sorted := append([]rsCensusRow{}, rsList...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].revision != sorted[j].revision {
			return sorted[i].revision < sorted[j].revision
		}
		if !sorted[i].creationTime.Equal(sorted[j].creationTime) {
			return sorted[i].creationTime.Before(sorted[j].creationTime)
		}
		return sorted[i].name < sorted[j].name
	})
	return sorted
}

func isHelmManagedDeployment(ctx context.Context, d *appsv1.Deployment) bool {
	if d.Labels["app.kubernetes.io/managed-by"] == "Helm" {
		return true
	}
	return kube.EffectiveAnnos(ctx, d)["meta.helm.sh/release-name"] != ""
}

func intOrStringPositive(v *intstr.IntOrString, defaultPositive bool) bool {
	if v == nil {
		return defaultPositive
	}
	if v.Type == intstr.Int {
		return v.IntVal > 0
	}
	s := strings.TrimSpace(strings.TrimSuffix(v.StrVal, "%"))
	n, err := strconv.Atoi(s)
	return err == nil && n > 0
}

func intOrStringZero(v *intstr.IntOrString) bool {
	if v == nil {
		return false
	}
	if v.Type == intstr.Int {
		return v.IntVal == 0
	}
	s := strings.TrimSpace(strings.TrimSuffix(v.StrVal, "%"))
	return s == "0"
}

func rollingUpdateMaxSurgeZeroUnavail(d *appsv1.Deployment) bool {
	if d.Spec.Strategy.Type != "" && d.Spec.Strategy.Type != appsv1.RollingUpdateDeploymentStrategyType {
		return false
	}
	ru := d.Spec.Strategy.RollingUpdate
	if ru == nil {
		return false
	}
	return intOrStringZero(ru.MaxUnavailable) && intOrStringPositive(ru.MaxSurge, true)
}

func (p *deploymentRolloutWedgeCheck) hasAntiAffinityPendingPod(
	ctx context.Context,
	ns string,
	rsList []rsCensusRow,
) bool {
	if len(rsList) < 2 {
		return false
	}
	sorted := sortedRSCensus(rsList)
	newestUID := sorted[len(sorted)-1].uid
	hasOldReady := false
	for i := 0; i < len(sorted)-1; i++ {
		if sorted[i].replicas > 0 && sorted[i].ready > 0 {
			hasOldReady = true
			break
		}
	}
	if !hasOldReady {
		return false
	}
	pods, err := p.PodsIn(ctx, ns)
	if err != nil {
		return false
	}
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind != "ReplicaSet" || ctrl.UID != newestUID {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse &&
				strings.Contains(strings.ToLower(cond.Message), "anti-affinity") {
				return true
			}
		}
	}
	return false
}

func (p *deploymentRolloutWedgeCheck) emitAntiAffinityWedgeEvent(
	ctx context.Context,
	log logr.Logger,
	d *appsv1.Deployment,
	schedulableWorkers int,
	now time.Time,
) {
	key := d.Namespace + "/" + d.Name
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "antiaffinity/"+key)
	probefw.EmitWarningDeduped(ctx, p.CS, log, &p.eventHealed, ck, rolloutWedgeEventCooldown, now, kube.WarningEvent{
		Name:      kube.TruncatedEventName("deploy-antiaffinity."+d.Name, key, now),
		Namespace: d.Namespace,
		Reason:    "DeploymentAntiAffinityWedge",
		Note: fmt.Sprintf(
			"Deployment %s/%s deadlocked by PodAntiAffinity with maxSurge>0 and maxUnavailable=0 (replicas=%d >= schedulableWorkers=%d)",
			d.Namespace, d.Name, ptrInt32(d.Spec.Replicas), schedulableWorkers),
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  d.Namespace,
			Name:       d.Name,
			UID:        d.UID,
		},
		ReportingInstance: p.Name,
	})
}

func ptrInt32(v *int32) int32 {
	if v == nil {
		return 0
	}
	return *v
}

func (p *deploymentRolloutWedgeCheck) deploymentPDBAllowsDisruption(
	ctx context.Context,
	d *appsv1.Deployment,
) bool {
	pdbs, err := p.AllPDBs(ctx)
	if err != nil {
		return false // fail closed on PDB check error
	}
	tplLabels := labels.Set(d.Spec.Template.Labels)
	for i := range pdbs {
		pdb := &pdbs[i]
		if pdb.Namespace != d.Namespace || pdb.DeletionTimestamp != nil || pdb.Spec.Selector == nil {
			continue
		}
		sel, selErr := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if selErr != nil || !sel.Matches(tplLabels) {
			continue
		}
		if pdb.Status.DisruptionsAllowed <= 0 {
			return false
		}
	}
	return true
}

func (p *deploymentRolloutWedgeCheck) maybeScaleDownOldRSForAntiAffinity(
	ctx context.Context,
	log logr.Logger,
	d *appsv1.Deployment,
	rsList []rsCensusRow,
	now time.Time,
) bool {
	if probefw.IsProtectedSystemNamespace(d.Namespace) || probefw.IsDBQuorumWorkload(d.Spec.Template.Labels) {
		return false
	}
	if !p.deploymentPDBAllowsDisruption(ctx, d) {
		log.Info("SKIP: anti-affinity unwedge blocked by PodDisruptionBudget",
			"deployment", d.Namespace+"/"+d.Name)
		return false
	}
	sorted := sortedRSCensus(rsList)
	var oldTarget *rsCensusRow
	for i := 0; i < len(sorted)-1; i++ {
		if sorted[i].replicas > 1 && sorted[i].ready > 0 {
			oldTarget = &sorted[i]
			break
		}
	}
	if oldTarget == nil {
		return false
	}
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge,
		d.Namespace+"/"+d.Name+"/antiaffinity-scale")
	proceed, unverifiable := p.HealAllowed(ctx, log, &p.antiAffinityHeals,
		ck, rolloutWedgeRSZeroCooldown, now)
	if unverifiable {
		metrics.IncError(p.Name)
		return false
	}
	if !proceed {
		return false
	}
	targetReplicas := oldTarget.replicas - 1
	payload, err := json.Marshal(map[string]any{
		"spec": map[string]any{"replicas": targetReplicas},
	})
	if err != nil {
		heal.RefundGrant(now)
		metrics.IncError(p.Name)
		return false
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           d,
		Action:        "scale-down-old-rs",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		_, perr := p.CS.AppsV1().ReplicaSets(d.Namespace).Patch(ctx, oldTarget.name,
			types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: anti-affinity old ReplicaSet scale-down forbidden (RBAC)",
				"replicaset", d.Namespace+"/"+oldTarget.name, "deployment", d.Namespace+"/"+d.Name,
				"error", err)
			return false
		}
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			return false
		}
		metrics.IncError(p.Name)
		log.Error(err, "anti-affinity old ReplicaSet scale-down failed",
			"replicaset", d.Namespace+"/"+oldTarget.name, "deployment", d.Namespace+"/"+d.Name)
		return false
	}
	if !executed {
		return false
	}
	p.antiAffinityHeals.Stamp(ck, now)
	p.InvalidateReplicaSets(ctx)
	log.Info("ACTION: scaled down old ReplicaSet by 1 to unblock PodAntiAffinity+maxSurge deadlock",
		"replicaset", d.Namespace+"/"+oldTarget.name, "deployment", d.Namespace+"/"+d.Name,
		"from", oldTarget.replicas, "to", targetReplicas)
	return true
}
