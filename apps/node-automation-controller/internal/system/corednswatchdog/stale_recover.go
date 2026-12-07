// stale_recover.go — the heal action of coredns-stale-watchdog:
// cooldown/storm-gate/watch-cache-wedge/maintenance-mutex/rollout
// gates, then either a
// Deployment rollout-restart (whole fleet stale) or surgical deletes
// of only the stale pods, plus stamping the cooldown annotation.
package corednswatchdog

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// corednsLocalRemediationLease is the protocol's L1 self-heal lease —
// the same 3m window heal.localRemediationHold uses for the agent's
// LocalRemediationInProgress heartbeat.
const corednsLocalRemediationLease = 3 * time.Minute

const (
	corednsReloadFailedEventCooldown = 30 * time.Minute
	corednsReloadFailedEventReason   = "CoreDNSReloadFailed"
	// corednsReloadFailedClearSweeps is the number of consecutive sweeps with
	// delta == 0 on coredns_reload_failed_total before clearing the recovery
	// inhibit, since coredns_reload_failed_total is a cumulative counter.
	corednsReloadFailedClearSweeps = 2
)

var coreDNSReloadFailedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_coredns_reload_failed",
	Help: "1 while a CoreDNS pod reports coredns_reload_failed_total > 0 (inhibits stale-pod restart/eviction to preserve last-good Corefile).",
}, []string{"pod"})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSReloadFailedGauge)
}

func (w *coreDNSWatchdog) nowTime() time.Time {
	if w.now != nil {
		return w.now.Now()
	}
	return time.Now()
}

func (w *coreDNSWatchdog) observeReloadFailed(log logr.Logger, podName string, reloadFailed float64) {
	if w.reloadFailedPrev == nil {
		w.reloadFailedPrev = map[string]float64{}
	}
	if w.reloadFailedActive == nil {
		w.reloadFailedActive = map[string]bool{}
	}
	if w.reloadFailedZeroStreak == nil {
		w.reloadFailedZeroStreak = map[string]int{}
	}

	if reloadFailed <= 0 {
		w.reloadFailedPrev[podName] = 0
		delete(w.reloadFailedActive, podName)
		delete(w.reloadFailedZeroStreak, podName)
		return
	}

	prev, seen := w.reloadFailedPrev[podName]
	delta := reloadFailed
	if seen && reloadFailed >= prev {
		delta = reloadFailed - prev
	}
	w.reloadFailedPrev[podName] = reloadFailed

	if !seen || delta > 0 {
		w.reloadFailedZeroStreak[podName] = 0
		w.reloadFailedActive[podName] = true
		log.Info("metrics: coredns_reload_failed_total increased — Corefile reload failed",
			"pod", podName, "total", reloadFailed, "delta", delta)
		return
	}

	if !w.reloadFailedActive[podName] {
		return
	}
	w.reloadFailedZeroStreak[podName]++
	if w.reloadFailedZeroStreak[podName] >= corednsReloadFailedClearSweeps {
		delete(w.reloadFailedActive, podName)
		delete(w.reloadFailedZeroStreak, podName)
		log.Info("metrics: coredns_reload_failed_total stabilized — clearing reload-failure inhibit",
			"pod", podName, "total", reloadFailed, "quietSweeps", corednsReloadFailedClearSweeps)
	}
}

func (w *coreDNSWatchdog) reloadFailedPodNames() []string {
	if len(w.reloadFailedActive) == 0 {
		return nil
	}
	names := make([]string, 0, len(w.reloadFailedActive))
	for name, active := range w.reloadFailedActive {
		if active {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (w *coreDNSWatchdog) reconcileReloadFailedMetrics(ctx context.Context) {
	failedPods := w.reloadFailedPodNames()
	desired := make(map[string][]string, len(failedPods))
	for _, name := range failedPods {
		desired[name] = []string{name}
		coreDNSReloadFailedGauge.WithLabelValues(name).Set(1)
	}
	w.reloadFailedLedger.Reconcile(desired, coreDNSReloadFailedGauge.DeleteLabelValues)
	if len(failedPods) == 0 {
		return
	}
	objReader, _ := w.nodeReader.(kube.CachedObjectReader)
	deploy, err := kube.GetDeploymentCached(ctx, objReader, w.cs, corednsNS, "coredns")
	if err != nil {
		deploy = nil
	}
	w.emitReloadFailedEvent(ctx, logf.FromContext(ctx), deploy, failedPods)
}

func (w *coreDNSWatchdog) emitReloadFailedEvent(
	ctx context.Context,
	log logr.Logger,
	deploy *appsv1.Deployment,
	failedPods []string,
) {
	now := w.nowTime()
	var uid types.UID
	if deploy != nil {
		uid = deploy.UID
	}
	em := k8sevents.NewEventEmitter(w.cs, log, &w.reloadFailedEvents,
		corednsReloadFailedEventCooldown, 1, cmp.Or(w.queue, "coredns-stale-watchdog"), now)
	em.Emit(ctx, "coredns-reload-failed", k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("coredns-reload-failed", "kube-system/coredns", now),
		Namespace: corednsNS,
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  corednsNS,
			Name:       "coredns",
			UID:        uid,
		},
		Reason: corednsReloadFailedEventReason,
		Note: fmt.Sprintf("CoreDNS pod(s) [%s] report coredns_reload_failed_total > 0; inhibiting stale-pod restart/eviction to preserve last-good in-memory config",
			strings.Join(failedPods, ", ")),
		ReportingInstance: cmp.Or(w.queue, "coredns-stale-watchdog"),
		Now:               now,
	})
}

// recover applies cooldown/storm-gate/watch-cache-wedge/
// maintenance-mutex/rollout gates, then either rollout-restarts the
// Deployment (whole fleet stale) or deletes only the stale pods, and
// stamps the cooldown annotation. podUID maps pod name → the UID
// the sweep's pod list saw — the deletes carry it as a UID
// precondition. podNode carries the SAME census's Spec.NodeName:
// heal.EvictPod's L1↔L3 local-remediation yield reads
// pod.Spec.NodeName, so a synthetic pod built without it would
// silently skip the yield and evict a pod whose node-host-agent is
// mid self-heal. Hard API failures are returned so the wrapper
// counts them.
func (w *coreDNSWatchdog) recover(ctx context.Context, suspects []string,
	podUID map[string]types.UID, podNode map[string]string, nPods int) error {
	return w.recoverWithPods(ctx, suspects, podUID, podNode, nil, nPods)
}

func (w *coreDNSWatchdog) recoverWithPods(ctx context.Context, suspects []string,
	podUID map[string]types.UID, podNode map[string]string,
	podMap map[string]*corev1.Pod, nPods int) error {
	log := logf.FromContext(ctx)
	objReader, _ := w.nodeReader.(kube.CachedObjectReader)
	deploy, err := kube.GetDeploymentCached(ctx, objReader, w.cs, corednsNS, "coredns")
	if err != nil {
		if failedPods := w.reloadFailedPodNames(); len(failedPods) > 0 {
			log.Info("SKIP recovery: CoreDNS Corefile reload failed — refusing to restart pods running last-good config",
				"pods", suspects, "reloadFailedPods", failedPods)
			desired := make(map[string][]string, len(failedPods))
			for _, name := range failedPods {
				desired[name] = []string{name}
				coreDNSReloadFailedGauge.WithLabelValues(name).Set(1)
			}
			w.reloadFailedLedger.Reconcile(desired, coreDNSReloadFailedGauge.DeleteLabelValues)
			w.emitReloadFailedEvent(ctx, log, nil, failedPods)
			return nil
		}
		return fmt.Errorf("get deployment %s/coredns: %w", corednsNS, err)
	}
	if failedPods := w.reloadFailedPodNames(); len(failedPods) > 0 {
		log.Info("SKIP recovery: CoreDNS Corefile reload failed — refusing to restart pods running last-good config",
			"pods", suspects, "reloadFailedPods", failedPods)
		desired := make(map[string][]string, len(failedPods))
		for _, name := range failedPods {
			desired[name] = []string{name}
			coreDNSReloadFailedGauge.WithLabelValues(name).Set(1)
		}
		w.reloadFailedLedger.Reconcile(desired, coreDNSReloadFailedGauge.DeleteLabelValues)
		w.emitReloadFailedEvent(ctx, log, deploy, failedPods)
		return nil
	}
	// Cooldown lives on Deployment metadata — patching it does not
	// roll the pods (unlike a pod-template annotation). AnnoTime
	// accepts the new RFC3339 stamps AND the legacy unix ones still
	// live on older objects.
	if last, ok := kube.AnnoTime(deploy, corednsTSAnno); ok {
		if ago := w.now.Now().Sub(last); ago >= -time.Minute && ago < corednsCooldownS*time.Second {
			// Legitimate skip — the cooldown IS the pacing doing its
			// job, not a failure; no IncError (a 30m cooldown wrongly
			// counted as a run error would page on every recovery).
			log.Info("SKIP recovery: inside cooldown",
				"pods", suspects, "agoS", int64(ago.Seconds()), "cooldownS", corednsCooldownS)
			return nil
		}
	}
	pol := heal.ResolvePolicy(ctx, nil)
	if heal.ObjectSelfHealMode(ctx, deploy) != "" {
		pol.CheckDryRunAt(ctx, w.cs, deploy, "recover-stale-coredns", w.now.Now())
		return nil
	}
	// Storm-gate: never evict while nodes are NotReady — eviction
	// only slows recovery during a cluster storm.
	notReady, err := kube.CountNotReadyNodesCached(ctx, w.nodeReader, w.cs)
	if err != nil {
		return fmt.Errorf("count not-ready nodes (storm gate): %w", err)
	}
	if notReady > 0 {
		// Legitimate skip — the storm gate holding is the guard
		// working as designed.
		log.Info("SKIP recovery: nodes NotReady — cluster storm",
			"pods", suspects, "notReady", notReady)
		return nil
	}
	// Watch-cache wedge gate (watch-cache-wedge-gate): a fresh
	// ApiserverWatchCacheWedged=True on any node means the apiserver
	// is serving stale watch-cache data — deleting coredns pods or
	// restarting the Deployment would strip the last DNS answers
	// while the control plane is already degraded. Defer the whole
	// recovery (pod deletes AND rollout restart) until the wedge
	// clears; the heartbeat-freshness check keeps a dead reporter's
	// zombie True from suppressing recovery forever.
	wedged, err := w.watchCacheWedgedNode(ctx)
	if err != nil {
		return fmt.Errorf("check apiserver watch-cache wedge: %w", err)
	}
	if wedged != "" {
		// Legitimate skip — same class as the storm gate: the
		// cluster is degraded and churn makes it worse.
		log.Info("SKIP recovery: apiserver watch-cache wedged — deferring DNS pod churn",
			"pods", suspects, "node", wedged)
		return nil
	}
	// Fleet not fully ready = a rollout is already recreating pods —
	// check BEFORE the maintenance mutex/budget so a mid-rollout
	// sweep never spends a heal token on a skip it already knows.
	desired := int32(1)
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	if deploy.Generation != deploy.Status.ObservedGeneration ||
		deploy.Status.UpdatedReplicas < desired ||
		deploy.Status.ReadyReplicas < deploy.Status.Replicas {
		// Legitimate skip — recovery would stack on the in-flight
		// rollout it is waiting for.
		log.Info("SKIP recovery: coredns not fully ready",
			"pods", suspects,
			"generation", deploy.Generation, "observed", deploy.Status.ObservedGeneration,
			"updated", deploy.Status.UpdatedReplicas, "ready", deploy.Status.ReadyReplicas,
			"replicas", deploy.Status.Replicas)
		return nil
	}
	// Maintenance mutex — a SECOND, different storm signal alongside
	// the NotReady gate above: cordon/kured/autopilot mean a drain
	// or k0s upgrade is in flight and pod deletes must not race it.
	// heal.AllowedV runs with a nil heals ledger — the cooldown
	// above is annotation-persisted on the Deployment, not a
	// CooldownSet — and shares w.verdict so the run pays one
	// evaluation. A held mutex defers with no error (the defer log
	// with the why comes from AllowedV); only UNVERIFIABLE fails
	// closed as an error and IncErrors the queue below.
	// gateNow is captured ONCE: the budget grant AllowedV consumes is
	// stamped with this instant, and RefundGrant's un-consume matches
	// on time.Equal — a second w.now.Now() call would miss the stamp
	// by nanoseconds and silently keep the grant.
	gateNow := w.now.Now()
	proceed, unverifiable := heal.Gate(ctx, log, w.verdict,
		w.cs, w.dyn, "coredns", gateNow)
	if unverifiable {
		metrics.IncError(w.queue)
		return nil
	}
	if !proceed {
		return nil
	}
	// New stamps are always RFC3339 — the unix branch of
	// ParseAnnoTime is read-compat only.
	stamp := gateNow.UTC().Format(time.RFC3339)
	if nPods == 0 || len(suspects) >= nPods {
		// Quorum guard: reserve the Deployment disruption slot ONLY on the
		// whole-fleet rollout path; partial pod eviction below delegates slot
		// reservation per pod inside heal.EvictPodNotFound -> EvictPod.
		deployKey := corednsNS + "/Deployment/coredns"
		if !kube.TryReserveWorkloadKey(ctx, deployKey) {
			pol.RefundGrant(gateNow)
			log.Info("SKIP restart: workload disruption slot already spent this sweep")
			return nil
		}
		// Whole fleet stale (or empty pod list) — restart the
		// Deployment once; a short outage beats stale answers. Both
		// stamps land in ONE merge doc on the same object: the
		// pod-template restartedAt triggers the rollout while the
		// Deployment-level cooldown stays metadata-only (it does
		// not roll pods).
		log.Info("ACTION: rollout restart deploy/coredns",
			"suspects", len(suspects), "total", nPods)
		// The pod-template restartedAt half comes from the shared
		// kube.RestartTemplatePatch builder (the same doc fluentbit
		// roller patches with); the Deployment-level cooldown stamp
		// merges into the SAME doc so both stamps land in one write
		// (metadata-only — it does not roll pods).
		var doc map[string]any
		if err := json.Unmarshal(kube.RestartTemplatePatch(gateNow), &doc); err != nil {
			kube.ReleaseWorkloadKey(ctx, deployKey)
			pol.RefundGrant(gateNow)
			return fmt.Errorf("render restart patch: %w", err)
		}
		doc["metadata"] = map[string]any{
			"annotations": map[string]string{corednsTSAnno: stamp},
		}
		patch, err := json.Marshal(doc)
		if err != nil {
			kube.ReleaseWorkloadKey(ctx, deployKey)
			pol.RefundGrant(gateNow)
			return err
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            w.cs,
			Obj:           deploy,
			Action:        "rollout-restart-coredns",
			Now:           gateNow,
			BudgetGranted: true,
		}, func(ctx context.Context) error {
			_, perr := w.cs.AppsV1().Deployments(corednsNS).Patch(ctx, "coredns",
				types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			kube.ReleaseWorkloadKey(ctx, deployKey)
			return fmt.Errorf("rollout-restart patch deployment %s/coredns: %w", corednsNS, err)
		}
		if !executed {
			kube.ReleaseWorkloadKey(ctx, deployKey)
			return nil
		}
	} else {
		// Evict only the stale pods through the PDB-respecting
		// Eviction API — a raw Delete would bypass every
		// PodDisruptionBudget and could strip the last Ready DNS
		// replica mid-outage (the same contract heal.EvictPodV
		// enforces elsewhere; here the maintenance/budget preamble
		// already ran once above, so the plain EvictPod half is the
		// right pairing — one grant covers the batch). The UID
		// precondition closes the TOCTOU between the sweep's pod
		// list and the eviction: a same-named pod recreated since
		// is a fresh replica, not ours to kill. Every suspect name
		// has a podUID entry (same list); an absent entry yields an
		// empty-UID precondition that can never match a live pod —
		// fail closed, evict nothing.
		log.Info("ACTION: evict stale pods", "pods", suspects)
		// Per-pass eviction cap: max(1, ready/4). The batch shares
		// ONE AllowedV grant, but the pods it evicts do NOT all sit
		// under a PDB on clusters that never installed one — an
		// uncapped loop could take N-1 of N CoreDNS replicas down
		// in a single pass and blackhole DNS exactly while the
		// cluster needs it most. Quarter-of-ready keeps a floor of
		// surviving replicas; the remainder is picked up next
		// sweep.
		evictCap := max(1, int(deploy.Status.ReadyReplicas)/4)
		deleted := 0
		var evictErr error
		for _, name := range suspects {
			if deleted >= evictCap {
				log.Info("DEFER: per-pass CoreDNS eviction cap reached — rest next sweep",
					"cap", evictCap, "deleted", deleted, "remaining", len(suspects)-deleted)
				break
			}
			// Per-UID/pod cooldown: a pod this watchdog already
			// evicted inside the window is skipped — its
			// replacement arrives under a NEW UID and is judged on
			// fresh evidence, not this stamp. Keyed on the UID the
			// sweep listed (name fallback for UID-less fixtures).
			coolKey := string(podUID[name])
			if coolKey == "" {
				coolKey = name
			}
			if w.podHeals.CooledDown(coolKey,
				corednsCooldownS*time.Second, gateNow) {
				continue
			}
			pod := podMap[name]
			if pod == nil {
				pod = &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name: name, Namespace: corednsNS, UID: podUID[name],
					},
					// The node from the census makes the local-
					// remediation hold inside heal.EvictPod effective:
					// without Spec.NodeName it reads "unscheduled" and
					// yields to nobody.
					Spec: corev1.PodSpec{NodeName: podNode[name]},
				}
			}
			evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, w.cs, nil, "",
				pod, gateNow)
			switch {
			case notFound:
				// Already gone — a previous cycle's eviction (or the
				// Deployment controller) got there first. Not a
				// failure; the fleet is exactly where we wanted it.
				log.Info("stale pod already gone", "pod", corednsNS+"/"+name)
				continue
			case refused:
				// PDB at its floor or UID conflict — a deferral, not a failure:
				// the replica budget is spoken for, the pod stays,
				// and nothing is metered (same contract as
				// heal.EvictPodV's refund path).
				log.Info("DEFER: stale pod eviction deferred (PDB/conflict/hold) — keeping pod alive",
					"pod", corednsNS+"/"+name)
				continue
			case err != nil:
				evictErr = fmt.Errorf("evict stale pod %s/%s: %w", corednsNS, name, err)
			case !evicted:
				continue
			}
			if evictErr != nil {
				break
			}
			deleted++
			w.podHeals.Stamp(coolKey, gateNow)
		}
		// The cooldown annotation is stamped only for recovery we
		// DELIVERED — zero deletes means nothing happened this cycle,
		// and stamping anyway would suppress a needed recovery for a
		// full cooldown window. The DEPLOYMENT-level 30m stamp lands
		// only when EVERY suspect was evicted this pass: a partial
		// pass (cap reached, PDB refusals, per-UID cooldowns) leaves
		// stale siblings the next sweep must still evaluate — the
		// per-UID stamps above pace those, not the fleet stamp. If
		// at least one eviction landed before a later pod errored,
		// still evaluate the stamp before returning the error so a
		// fully-delivered pass is cooled down.
		if deleted == 0 {
			pol.RefundGrant(gateNow)
			if evictErr != nil {
				return evictErr
			}
			log.Info("sweep done: no stale pod deleted (all already gone)", "pods", suspects)
			return nil
		}
		if deleted < len(suspects) {
			log.Info("partial recovery — per-UID cooldowns pace the remainder, Deployment stamp withheld",
				"deleted", deleted, "suspects", len(suspects))
			if evictErr != nil {
				return evictErr
			}
			return nil
		}
		patch, err := kube.MergePatchAnnos(map[string]any{corednsTSAnno: stamp})
		if err != nil {
			return err
		}
		if _, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     w.cs,
			Obj:    deploy,
			Action: "stamp-coredns-cooldown",
			Now:    gateNow,
		}, func(ctx context.Context) error {
			_, perr := w.cs.AppsV1().Deployments(corednsNS).Patch(ctx, "coredns",
				types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		}); err != nil {
			return fmt.Errorf("stamp cooldown annotation on deployment %s/coredns: %w", corednsNS, err)
		}
		if evictErr != nil {
			return evictErr
		}
	}
	log.Info("sweep done: stale coredns recovery issued", "pods", suspects)
	return nil
}

// loopPodRemediationHold reports whether the pod or its node is inside a
// node-host-agent L1 self-heal window (Signal-1 pod annotation + node
// annotation/condition). recoverLoopCrashPods uses a raw UID-delete (the
// pause sandbox must go, which an Eviction cannot guarantee), so it must
// perform the L1↔L3 yield itself — the hold check inside heal.EvictPod is not
// on this path.
func (w *coreDNSWatchdog) loopPodRemediationHold(ctx context.Context, pod *corev1.Pod, nodeName string, now time.Time) (bool, error) {
	if pod != nil {
		if t, ok := kube.AnnoTime(pod, nodecond.AnnoLastPodHealedAt); ok &&
			now.Sub(t) >= -time.Minute && now.Sub(t) < nodecond.LocalRemediationLease {
			return true, nil
		}
	}
	if nodeName == "" {
		return false, nil // unscheduled — no agent to race
	}
	node, err := w.cs.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err // "cannot verify" fails closed
	}
	if until, ok := kube.ParseAnnoTime(
		node.Annotations[nodecond.AnnoLocalRemediationUntil]); ok && until.After(now) {
		return true, nil
	}
	if c := kube.NodeCondition(node,
		corev1.NodeConditionType(nodecond.CondLocalRemediation)); c != nil &&
		c.Status == corev1.ConditionTrue &&
		kube.CondHeartbeatLive(c, corednsLocalRemediationLease, now) {
		return true, nil
	}
	return false, nil
}

// recoverLoopCrashPods deletes CrashLoopBackOff CoreDNS pods stuck in
// plugin/loop so kubelet recreates both the Pod and its pause sandbox with a
// clean /etc/resolv.conf. Unlike recover(), it does NOT block when
// ReadyReplicas < Replicas (CrashLoopBackOff always drops ReadyReplicas below
// desired Replicas); instead it requires Generation == ObservedGeneration,
// UpdatedReplicas == Replicas, and >=1 Ready replica (unless ALL pods are stuck
// in plugin/loop), plus the shared NotReady, watch-cache wedge, and heal.Gate
// checks. The per-target cooldown and the non-convergent target breaker are
// keyed by NODE ("loop-node/<nodeName>"): a delete gives the pod a fresh UID,
// so a UID key never matched the replacement and the watchdog re-killed the
// same node every minute.
func (w *coreDNSWatchdog) recoverLoopCrashPods(ctx context.Context, loopPods []string,
	podUID map[string]types.UID, loopNode map[string]string, totalPods int) error {
	return w.recoverLoopCrashPodsWithPods(ctx, loopPods, podUID, loopNode, nil, totalPods)
}

func (w *coreDNSWatchdog) recoverLoopCrashPodsWithPods(ctx context.Context, loopPods []string,
	podUID map[string]types.UID, loopNode map[string]string,
	podMap map[string]*corev1.Pod, totalPods int) error {
	log := logf.FromContext(ctx)
	objReader, _ := w.nodeReader.(kube.CachedObjectReader)
	deploy, err := kube.GetDeploymentCached(ctx, objReader, w.cs, corednsNS, "coredns")
	if err != nil {
		return fmt.Errorf("get deployment %s/coredns: %w", corednsNS, err)
	}
	pol := heal.ResolvePolicy(ctx, nil)
	if heal.ObjectSelfHealMode(ctx, deploy) != "" {
		pol.CheckDryRunAt(ctx, w.cs, deploy, "delete-loop-coredns-pod", w.now.Now())
		return nil
	}
	desired := int32(1)
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	if deploy.Generation != deploy.Status.ObservedGeneration ||
		deploy.Status.UpdatedReplicas != desired {
		log.Info("SKIP loop recovery: coredns rollout in progress",
			"pods", loopPods,
			"generation", deploy.Generation, "observed", deploy.Status.ObservedGeneration,
			"updated", deploy.Status.UpdatedReplicas, "desired", desired)
		return nil
	}
	if deploy.Status.ReadyReplicas < 1 && len(loopPods) < totalPods {
		log.Info("SKIP loop recovery: no Ready CoreDNS replica serving DNS and not all pods are in plugin/loop",
			"pods", loopPods, "ready", deploy.Status.ReadyReplicas, "total", totalPods)
		return nil
	}
	notReady, err := kube.CountNotReadyNodesCached(ctx, w.nodeReader, w.cs)
	if err != nil {
		return fmt.Errorf("count not-ready nodes (storm gate): %w", err)
	}
	if notReady > 0 {
		log.Info("SKIP loop recovery: nodes NotReady — cluster storm",
			"pods", loopPods, "notReady", notReady)
		return nil
	}
	wedged, err := w.watchCacheWedgedNode(ctx)
	if err != nil {
		return fmt.Errorf("check apiserver watch-cache wedge: %w", err)
	}
	if wedged != "" {
		log.Info("SKIP loop recovery: apiserver watch-cache wedged",
			"pods", loopPods, "node", wedged)
		return nil
	}

	gateNow := w.now.Now()
	proceed, unverifiable := heal.Gate(ctx, log, w.verdict, w.cs, w.dyn, "coredns", gateNow)
	if unverifiable {
		metrics.IncError(w.queue)
		return nil
	}
	if !proceed {
		return nil
	}

	// Fleet-wide cap: max(1, half the CoreDNS fleet). Without it a
	// plugin/loop episode could delete every replica in one pass and
	// blackhole DNS while the replacement pods are still starting.
	evictCap := max(1, totalPods/2)
	deleted := 0
	var delErr error
loopPods:
	for _, name := range loopPods {
		if deleted >= evictCap {
			log.Info("DEFER: per-pass plugin/loop delete cap reached — rest next sweep",
				"cap", evictCap, "deleted", deleted, "remaining", len(loopPods)-deleted)
			break
		}
		pod := podMap[name]
		if pod == nil {
			pod = &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: corednsNS, UID: podUID[name]},
				Spec:       corev1.PodSpec{NodeName: loopNode[name]},
			}
		}
		// Node-keyed, NOT UID-keyed: a delete recreates the pod with
		// a new UID, so a UID stamp could never pace the next crash.
		nodeName := loopNode[name]
		coolKey := "loop-node/" + nodeName
		if w.podHeals.CooledDown(coolKey, corednsCooldownS*time.Second, gateNow) {
			continue
		}
		held, holdErr := w.loopPodRemediationHold(ctx, pod, nodeName, gateNow)
		if holdErr != nil {
			delErr = fmt.Errorf("check L1 local remediation on node %s: %w", nodeName, holdErr)
			break
		}
		if held {
			log.Info("YIELD: node-host-agent local remediation in flight — loop pod delete deferred",
				"pod", corednsNS+"/"+name, "node", nodeName)
			continue
		}
		if allowed, reason := pol.TryAcquireTarget(w.queue, coolKey, gateNow); !allowed {
			log.Info("DEFER: loop heal target circuit open — pod delete skipped",
				"pod", corednsNS+"/"+name, "node", nodeName, "reason", reason)
			continue
		}
		if w.loopHealedKeys == nil {
			w.loopHealedKeys = map[string]bool{}
		}
		w.loopHealedKeys[coolKey] = true
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:           w.cs,
			Obj:          pod,
			Action:       "delete-loop-coredns-pod",
			Now:          gateNow,
			TargetModule: w.queue,
			TargetKey:    coolKey,
		}, func(ctx context.Context) error {
			return w.cs.CoreV1().Pods(corednsNS).Delete(ctx, name,
				kube.UIDDeleteOptions(podUID[name], metav1.DeletePropagationBackground))
		})
		switch {
		case err == nil && !executed:
			continue
		case apierrors.IsNotFound(err), apierrors.IsConflict(err):
			// Already gone, or a concurrent controller changed the
			// object between our census and the preconditioned
			// delete. Both are benign races, not heal failures —
			// heal.DeleteObject already refunded TargetBreaker.
			continue
		case err != nil:
			delErr = fmt.Errorf("delete loop-crashing coredns pod %s/%s: %w", corednsNS, name, err)
			break loopPods
		}
		deleted++
		w.podHeals.Stamp(coolKey, gateNow)
		log.Info("ACTION: deleted CrashLoopBackOff plugin/loop coredns pod", "pod", corednsNS+"/"+name)
	}
	if deleted == 0 {
		pol.RefundGrant(gateNow)
		return delErr
	}
	return delErr
}

// watchCacheWedgedHeartbeatMax bounds the LastHeartbeatTime age that
// still counts as live evidence for the watch-cache-wedge gate — the
// same 10m freshness window the other heartbeat-gated condition
// consumers use (mesh watchdog's ciliumIPAMCondHeartbeatMax).
const watchCacheWedgedHeartbeatMax = 10 * time.Minute

// watchCacheWedgedNode returns the name of the first node holding a
// FRESH ApiserverWatchCacheWedged=True, or "" when none does — the
// coredns-stale-watchdog's defer signal while the apiserver serves
// stale watch-cache reads. A frozen heartbeat means the reporter
// that owned the True is dead (a zombie the node-condition-sweeper
// clears), so it does not count.
func (w *coreDNSWatchdog) watchCacheWedgedNode(ctx context.Context) (string, error) {
	// Direct apiserver read, NOT the informer cache: this gate only
	// runs when CoreDNS is already proven stale, which is exactly
	// when an ApiserverWatchCacheWedged=True condition is live — and
	// a wedged watch cache freezes the informer cache too, so the
	// cached read would never see the condition it exists to check.
	nodes, err := kube.ListNodes(ctx, w.cs)
	if err != nil {
		return "", err
	}
	now := w.now.Now()
	for i := range nodes {
		c := kube.NodeCondition(&nodes[i], nodecond.ApiserverWatchCacheWedged)
		if c != nil && c.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(c, watchCacheWedgedHeartbeatMax, now) {
			return nodes[i].Name, nil
		}
	}
	return "", nil
}
