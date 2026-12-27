// connect_pod_heal.go — the externalsecret-storm-guard 1Password Connect auto-heal of
// externalsecret-nudge: when a ClusterSecretStore outage or an
// ExternalSecret failure storm persists past esConnectHealMinAge, the
// oldest running onepassword-connect pod is deleted — maintenance-
// gated, UID-preconditioned, and capped at one bounce per
// esConnectHealCooldown.
package externalsecretnudge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// externalsecret-storm-guard — 1Password Connect auto-heal
// ---------------------------------------------------------------------------

// maybeHealConnect bounces a onepassword-connect pod when the ESO
// data path has been broken long enough that a stuck connect pod is
// the likely culprit: either a ClusterSecretStore has reported
// Ready=False for >=esConnectHealMinAge, the ExternalSecret storm
// has persisted that long, or a connect-sync container has sat
// degraded that long. A degraded-pod trigger deletes THE POD
// CARRYING the failing container; the store-outage/storm triggers
// (which name no pod) fall back to the oldest running pod. The
// delete is maintenance-gated, UID-preconditioned, and capped at
// one bounce per esConnectHealCooldown — and it NEVER fires on a
// transient first observation, because all three clocks only start
// after the first sweep that sees the bad state.
func (n *externalSecretNudge) maybeHealConnect(ctx context.Context,
	storm bool, esList *unstructured.UnstructuredList, rateLimitedStores map[string]bool, now time.Time) {
	log := logf.FromContext(ctx)

	// Trigger 1 — a 1Password ClusterSecretStore down past the persistence
	// window (excluding stores currently under 429 rate-limit pressure so
	// Connect bounces do not amplify upstream rate limits).
	storeDown := false
	for key := range n.storeReady {
		if !strings.HasPrefix(key, "ClusterSecretStore/") {
			continue
		}
		if info, ok := n.passStores[key]; !ok || !info.isOnePassword {
			continue
		}
		if rateLimitedStores[key] {
			continue
		}
		if downFor, ok := n.storeDownSince.Seen(key, now); ok &&
			downFor >= esConnectHealMinAge {
			storeDown = true
			break
		}
	}
	// Trigger 2 — the ES storm persisting past the window, scoped to storms
	// involving at least one 1Password store and suppressed when any 1Password
	// store (or the storm's failing 1Password stores) is under a 429 rate-limit.
	onePassword429 := false
	for sk := range rateLimitedStores {
		if info, ok := n.passStores[sk]; ok && info.isOnePassword {
			onePassword429 = true
			break
		}
	}
	stormOnePasswordFailing := false
	if storm && !onePassword429 && esList != nil {
		for i := range esList.Items {
			es := &esList.Items[i]
			c, _ := k8smeta.ConditionOf(es.Object, "Ready")
			if c.Status != "False" {
				continue
			}
			for _, sk := range esDistinctStoreKeys(es) {
				if info, ok := n.passStores[sk]; ok && info.isOnePassword && !rateLimitedStores[sk] {
					stormOnePasswordFailing = true
					break
				}
			}
			if stormOnePasswordFailing {
				break
			}
		}
	}
	stormLong := storm && !onePassword429 && stormOnePasswordFailing && now.Sub(n.stormSince) >= esConnectHealMinAge

	// Trigger 3 — a connect-sync container degraded past the same
	// window. The census runs every sweep (it feeds the unhealthy
	// gauge and the persistence ledger) even when no other trigger
	// is armed: a wedged connect-sync leaves every store Ready=True
	// while connect-api answers from its stale SQLite cache — the
	// exact outage the heal exists for, invisible to triggers 1-2.
	degraded, oldest := n.scanConnectSyncPods(ctx, now)
	syncDegraded := false
	var degradedPod *corev1.Pod
	keys := make([]string, 0, len(degraded))
	for key := range degraded {
		keys = append(keys, key)
	}
	slices.Sort(keys) // deterministic target when several pods degraded
	for _, key := range keys {
		if age, ok := n.syncDegradedSince.Seen(key, now); ok &&
			age >= esConnectHealMinAge {
			syncDegraded = true
			degradedPod = degraded[key]
			break
		}
	}
	if !storeDown && !stormLong && !syncDegraded {
		return
	}
	// The cooldown check stays a manual CooledDown (not inside
	// heal.AllowedV) so the DEFER log keeps its trigger context —
	// storeDown/stormLong and the last-heal age the shared preamble
	// cannot know.
	if n.connectHeals.CooledDown(esConnectPodPrefix, esConnectHealCooldown, now) {
		lastHeal, _ := n.connectHeals.Last(esConnectPodPrefix)
		log.Info("DEFER: connect pod heal inside cooldown",
			"storeDown", storeDown, "stormLong", stormLong,
			"syncDegraded", syncDegraded,
			"lastHeal", now.Sub(lastHeal).Truncate(time.Minute))
		return
	}

	// Resolve the heal target BEFORE the gated preamble: when the
	// trigger is a degraded connect-sync, delete the pod CARRYING
	// the failing container — the oldest pod may be the healthy
	// replica. Only store-outage/storm triggers (which name no pod)
	// fall back to the oldest running pod found by the same sweep.
	// A trigger with NO running connect pod behind it can never
	// deliver — discovering that after the budget grant burned a
	// fleet token every sweep for the whole outage.
	pod := degradedPod
	if pod == nil {
		pod = oldest
	}
	if pod == nil {
		log.Info("connect heal: no running onepassword-connect pod found")
		return
	}

	// Same fail-closed gate as every pod kill in this module: pass
	// Obj: pod (with empty AnnoKey since the ledger check above is the
	// whole cooldown) so per-object self-heal/dry-run annotations and
	// the registry auth freeze guard evaluate before spending a grant.
	// Cordon/drain/kured or an in-flight upgrade defers the bounce,
	// and "cannot verify" (unverifiable) skips it AND IncErrors the
	// queue.
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
		Obj:      pod,
		Action:   "delete-connect-pod",
		AnnoKey:  "",
		Verdict:  n.verdict,
		CS:       n.cs,
		Dyn:      n.dyn,
		Heals:    &n.connectHeals,
		Key:      esConnectPodPrefix,
		Cooldown: esConnectHealCooldown,
		Now:      now,
	})
	switch {
	case unverifiable:
		if ctx.Err() == nil {
			metrics.IncError(n.queue)
		}
		return
	case !proceed:
		return
	}

	// DeletePod UID-preconditions the delete and stamps the cooldown
	// on a DELIVERED delete only — a failed delete leaves the pod
	// stuck and the next sweep retries. The Allowed gate above already
	// spent one fleet grant: a (false, nil) return — local-remediation
	// hold, dry-run suppression, or the sweep's one-disruption
	// reservation — delivered no heal, so the grant goes back
	// (refund-on-skip contract; an API error is an attempted
	// actuation and keeps it).
	deleted, err := heal.DeletePod(ctx, n.cs, &n.connectHeals,
		esConnectPodPrefix, pod, now)
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(n.queue)
		}
		log.Error(err, "connect pod delete failed",
			"pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if !deleted {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "delete-connect-pod", now)
		log.Info("DEFER: connect pod delete refused (hold/disruption reservation)",
			"pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if degradedPod != nil {
		log.Info("ACTION: deleting degraded onepassword-connect pod — "+
			"connect-sync sustained degraded", "pod",
			pod.Namespace+"/"+pod.Name,
			"storeDown", storeDown, "stormLong", stormLong)
	} else {
		log.Info("ACTION: deleting oldest running onepassword-connect pod — "+
			"sustained store outage/storm", "pod",
			pod.Namespace+"/"+pod.Name,
			"storeDown", storeDown, "stormLong", stormLong)
	}
}

// scanConnectSyncPods censuses the connect-sync container inside
// every Running onepassword-connect* pod across the candidate
// namespaces and tracks the oldest running connect pod from the same
// single pass (avoiding a duplicate per-namespace Pod LIST when
// store-outage/storm fallback needs oldest). A pod whose connect-sync
// container status reports !Ready or a live crashloop (restarts past
// the ceiling while in CrashLoopBackOff or with a recent last
// termination) is a stalled sync plane — connect-api keeps serving
// the stale SQLite cache, so pod-level readiness stays green while
// every secret pull ages out (the exact blind spot this module's
// storm census cannot see when the sync failure is not a store
// outage). Degraded pods stamp syncDegradedSince (the heal trigger's
// persistence clock); a pod back to healthy, gone, or no longer
// Running forgets it. Returns the pods degraded THIS pass by "ns/pod"
// key plus the oldest running connect pod (or nil when none).
// Per-namespace list failures are tolerated (IncError + carry-forward
// via the ledger): an unverifiable namespace must not flap live
// series or the heal clock.
func (n *externalSecretNudge) scanConnectSyncPods(ctx context.Context,
	now time.Time) (map[string]*corev1.Pod, *corev1.Pod) {

	log := logf.FromContext(ctx)
	degraded := map[string]*corev1.Pod{}
	var oldest *corev1.Pod
	if n.cs == nil {
		return degraded, nil // no typed client wired — cannot inspect pods
	}
	// live/listedOK feed the ledger prune below: a pod that VANISHED
	// entirely is never visited by the loop, so without the prune its
	// syncDegradedSince entry leaks forever (FirstSeen clocks must
	// re-arm for a same-named pod recreated months later). A
	// namespace whose list failed keeps its entries — an unverifiable
	// census must not reset live heal clocks.
	live := map[string]bool{}
	listedOK := map[string]bool{}
	visitConnectPod := func(ns string, p *corev1.Pod) {
		key := ns + "/" + p.Name
		live[key] = true
		if p.DeletionTimestamp != nil ||
			p.Status.Phase != corev1.PodRunning ||
			!strings.HasPrefix(p.Name, esConnectPodPrefix) {
			n.syncDegradedSince.Forget(key)
			return
		}
		if oldest == nil ||
			p.CreationTimestamp.Time.Before(oldest.CreationTimestamp.Time) {
			oldest = p
		}
		if why, bad := connectSyncDegraded(p, now); bad {
			degraded[key] = p
			n.syncDegradedSince.Observe(key, now)
			if since, ok := n.syncDegradedSince.Seen(key, now); ok {
				log.Info("connect-sync degraded",
					"pod", key, "why", why,
					"degradedFor", since.Truncate(time.Minute))
			}
		} else {
			n.syncDegradedSince.Forget(key)
		}
	}
	if warmPods, warm := n.census.WarmPods(); warm {
		wantNS := make(map[string]bool, len(esConnectNamespaces))
		for _, ns := range esConnectNamespaces {
			wantNS[ns] = true
			listedOK[ns] = true
		}
		for i := range warmPods {
			p := &warmPods[i]
			if wantNS[p.Namespace] {
				visitConnectPod(p.Namespace, p)
			}
		}
	} else {
		for _, ns := range esConnectNamespaces {
			pods, err := kube.ListAll(ctx,
				metav1.ListOptions{ResourceVersion: "0", Limit: kube.DefaultListPageSize},
				kube.Pods(n.cs, ns))
			if err != nil {
				if apierrors.IsNotFound(err) {
					// A 404 namespace is VERIFIED gone — its pods are
					// gone with it, so the prune below must clear this
					// namespace's syncDegradedSince entries instead of
					// keeping them as "unverifiable" forever.
					listedOK[ns] = true
				} else {
					if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
						metrics.IncError(n.queue)
					}
					log.Error(err, "connect pod list failed", "namespace", ns)
				}
				continue
			}
			listedOK[ns] = true
			for i := range pods {
				visitConnectPod(ns, &pods[i])
			}
		}
	}
	// Prune vanished-pod keys — but ONLY inside namespaces whose pod
	// list succeeded this pass (the empty-keep-set wipe hazard).
	n.syncDegradedSince.Prune(func(key string) bool {
		ns, _, _ := strings.Cut(key, "/")
		return !listedOK[ns] || live[key]
	})
	return degraded, oldest
}

// connectSyncDegraded reports whether the pod's connect-sync
// container is unhealthy — the status entry is !Ready, missing
// while the container is declared (kubelet never started it), or
// past the crashloop restart ceiling WHILE the loop is live: the
// container sits in CrashLoopBackOff, or its last termination
// finished within esConnectSyncCrashloopWindow. A restart count
// above the ceiling with neither signature is stale history (the
// container recovered), and a pod younger than
// esConnectSyncCrashloopGrace is exempt from the restart-based
// trigger entirely. Pods that do not declare a connect-sync
// container at all are skipped: a different connect image variant
// is not ours to judge.
func connectSyncDegraded(p *corev1.Pod, now time.Time) (why string, bad bool) {
	declared := false
	for _, c := range p.Spec.Containers {
		if c.Name == esConnectSyncContainer {
			declared = true
			break
		}
	}
	if !declared {
		return "", false
	}
	for _, cs := range p.Status.ContainerStatuses {
		if cs.Name != esConnectSyncContainer {
			continue
		}
		switch {
		case !cs.Ready:
			return "connect-sync container not Ready", true
		case cs.RestartCount >= esConnectSyncRestartMax:
			if now.Sub(p.CreationTimestamp.Time) < esConnectSyncCrashloopGrace {
				return "", false // freshly-created pod — startup retries
			}
			if cs.State.Waiting != nil &&
				cs.State.Waiting.Reason == "CrashLoopBackOff" {
				return "connect-sync container crashlooping", true
			}
			if lt := cs.LastTerminationState.Terminated; lt != nil &&
				!lt.FinishedAt.IsZero() &&
				now.Sub(lt.FinishedAt.Time) <= esConnectSyncCrashloopWindow {
				return "connect-sync container crashlooping", true
			}
			return "", false // stale restarts — the loop is over
		}
		return "", false
	}
	return "connect-sync container status missing", true
}
