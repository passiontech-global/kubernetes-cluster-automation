// deployment_rollout_wedge_heal.go — remediation stages, RS/PDB helpers, and events for deployment-rollout-wedge.
// Split from deployment_rollout_wedge.go.
package rollout

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (p *deploymentRolloutWedgeCheck) unwedgeDeployment(ctx context.Context,
	deps *probefw.Deps, log logr.Logger, d *appsv1.Deployment, rsList []rsCensusRow,
	antiAffinity bool, allowAAUnwedge bool, now time.Time) (bool, error) {

	ns, name := d.Namespace, d.Name
	// Stage 1 — terminal pod GC: Failed-phase or Evicted pods owned
	// by this Deployment's ReplicaSets. Terminal-object GC is
	// exempt from the maintenance mutex by contract.
	pods, err := deps.PodsIn(ctx, ns)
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
			CS:     deps.CS,
			Obj:    pod,
			Action: "gc-terminal-rollout-pod",
			Now:    now,
			Policy: deps.Policy,
		}, func(dctx context.Context) error {
			return deps.CS.CoreV1().Pods(ns).Delete(dctx, pod.Name,
				metav1.DeleteOptions{
					Preconditions: metav1.NewUIDPreconditions(string(pod.UID)),
				})
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				continue
			}
			if apierrors.IsForbidden(err) {
				log.V(1).Info("rollout wedge terminal pod delete skipped (403)",
					"pod", ns+"/"+pod.Name, "error", err)
				break
			}
			deps.IncError(ctx)
			log.Error(err, "rollout wedge terminal pod delete failed",
				"pod", ns+"/"+pod.Name)
			continue
		}
		if !executed {
			continue
		}
		deletedPods++
		// Tombstone the UID in the sweep overlay and shared census: later
		// checks in the same sweep must not act on (or re-delete) this pod.
		kube.MarkPodDeleted(ctx, pod.UID)
		deps.Census.MarkPodDeleted(pod.UID)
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
			proceed2, unverifiable2 := deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.nudgeHeals, Key: ck2, Cooldown: rolloutWedgeRSZeroCooldown, Now: now})
			if unverifiable2 {
				deps.IncError(ctx)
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
						CS:     deps.CS,
						Obj:    d,
						Action: "zero-stale-rs",
						Now:    now,
						Policy: deps.Policy,
					}, func(ctx context.Context) error {
						_, e := deps.CS.AppsV1().ReplicaSets(ns).Patch(ctx, rs.name,
							types.MergePatchType, payload, metav1.PatchOptions{})
						return e
					})
					if perr != nil {
						if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
							nonExec++
							continue
						}
						deps.IncError(ctx)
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
					deps.InvalidateReplicaSets(ctx)
					// ONE stage per sweep — the quota picture changed.
					return false, nil
				}
				if nonExec == len(toZero) {
					deps.RefundGrant(ctx, now)
				}
			}
		}
	}
	if antiAffinity {
		if p.antiaffinityUnwedgeEnabled && allowAAUnwedge {
			return p.maybeScaleDownOldRSForAntiAffinity(ctx, deps, log, d, rsList, now), nil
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
	proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{Obj: d, AnnoKey: kube.AnnoLastDeploymentUnstick, Heals: &p.nudgeHeals, Key: ck, Cooldown: rolloutWedgeNudgeCooldown, Now: now})
	if unverifiable {
		deps.IncError(ctx)
		return false, nil
	}
	if !proceed {
		return false, nil
	}
	patched, attempted, err := deps.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
		Kind:          "Deployment",
		Namespace:     ns,
		Name:          name,
		Obj:           d,
		Action:        "nudge-deployment-rollout",
		PatchType:     types.StrategicMergePatchType,
		Payload:       kube.RestartTemplatePatch(now),
		Now:           now,
		FluxGateKey:   CheckNameDeploymentRolloutWedge + ":" + ns + "/" + name,
		WorkloadKey:   ns + "/Deployment/" + name,
		BudgetGranted: true,
		Heals:         &p.nudgeHeals,
		HealKey:       ck,
		StampAnno:     kube.AnnoLastDeploymentUnstick,
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("rollout wedge template nudge skipped (403)",
				"deployment", ns+"/"+name, "error", err)
			return false, nil
		}
		if attempted {
			deps.IncError(ctx)
		}
		log.Error(err, "rollout wedge template nudge failed",
			"deployment", ns+"/"+name)
		return false, nil
	}
	if !patched {
		return false, nil
	}
	log.Info("ACTION: deployment rollout wedge template nudge",
		"deployment", ns+"/"+name)
	return false, nil
}

// emitWedgeEvent fires ONE deduped Warning event per window naming
// the wedged Deployments.
func emitWedgeEvent(ctx context.Context, sc *probefw.SweepContext, findings []string) {
	if len(findings) == 0 || sc.Events == nil {
		return
	}
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "event")
	sc.Events.OnError = func() { sc.Deps.IncError(ctx) }
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      "deployment-rollout-wedge-" + sc.Now.Format("20060102-150405"),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason: "DeploymentRolloutWedged",
		Note: fmt.Sprintf("deployment rollout wedge: %d deployment(s) (%s)",
			len(findings), findings[0]),
	})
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
	return kube.EffectiveAnno(ctx, d, "meta.helm.sh/release-name") != ""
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

func hasAntiAffinityPendingPod(
	ctx context.Context,
	deps *probefw.Deps,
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
	pods, err := deps.PodsIn(ctx, ns)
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

func emitAntiAffinityWedgeEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	d *appsv1.Deployment,
	schedulableWorkers int,
) {
	if sc.Events == nil {
		return
	}
	key := d.Namespace + "/" + d.Name
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "antiaffinity/"+key)
	sc.Events.OnError = nil
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("deploy-antiaffinity."+d.Name, key, sc.Now),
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
		ReportingInstance: sc.Deps.Name,
	})
}

func ptrInt32(v *int32) int32 {
	if v == nil {
		return 0
	}
	return *v
}

func deploymentPDBAllowsDisruption(
	ctx context.Context,
	deps *probefw.Deps,
	d *appsv1.Deployment,
) bool {
	pdbs, err := deps.AllPDBs(ctx)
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
	deps *probefw.Deps,
	log logr.Logger,
	d *appsv1.Deployment,
	rsList []rsCensusRow,
	now time.Time,
) bool {
	if probefw.IsProtectedSystemNamespace(d.Namespace) ||
		probefw.IsK0smotronHostedCPNamespace(d.Namespace) ||
		probefw.IsDBQuorumWorkload(d.Spec.Template.Labels) {
		return false
	}
	if !deploymentPDBAllowsDisruption(ctx, deps, d) {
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
	proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.antiAffinityHeals, Key: ck, Cooldown: rolloutWedgeRSZeroCooldown, Now: now})
	if unverifiable {
		deps.IncError(ctx)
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
		deps.RefundGrant(ctx, now)
		deps.IncError(ctx)
		return false
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            deps.CS,
		Obj:           d,
		Action:        "scale-down-old-rs",
		Now:           now,
		BudgetGranted: true,
		Policy:        deps.Policy,
	}, func(ctx context.Context) error {
		_, perr := deps.CS.AppsV1().ReplicaSets(d.Namespace).Patch(ctx, oldTarget.name,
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
		deps.IncError(ctx)
		log.Error(err, "anti-affinity old ReplicaSet scale-down failed",
			"replicaset", d.Namespace+"/"+oldTarget.name, "deployment", d.Namespace+"/"+d.Name)
		return false
	}
	if !executed {
		return false
	}
	p.antiAffinityHeals.Stamp(ck, now)
	deps.InvalidateReplicaSets(ctx)
	log.Info("ACTION: scaled down old ReplicaSet by 1 to unblock PodAntiAffinity+maxSurge deadlock",
		"replicaset", d.Namespace+"/"+oldTarget.name, "deployment", d.Namespace+"/"+d.Name,
		"from", oldTarget.replicas, "to", targetReplicas)
	return true
}
