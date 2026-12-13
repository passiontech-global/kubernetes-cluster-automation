// stale_recover.go — the heal action of coredns-stale-watchdog:
// cooldown/storm-gate/watch-cache-wedge/maintenance-mutex/rollout
// gates, then either a Deployment rollout-restart (whole fleet stale) or
// surgical evictions of only the stale pods, plus stamping the cooldown
// annotation.
//
// Companion files: reload_inhibit.go (CoreDNS reload-failure tracking and
// recovery inhibition) and loop_recover.go (CrashLoopBackOff plugin/loop
// pod deletion).
package corednswatchdog

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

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
		if w.inhibitRecoveryOnReloadFailed(ctx, log, nil, suspects) {
			return nil
		}
		return fmt.Errorf("get deployment %s/coredns: %w", corednsNS, err)
	}
	if w.inhibitRecoveryOnReloadFailed(ctx, log, deploy, suspects) {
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
	// Watch-cache wedge & control-plane brownout gate:
	//  - ApiserverWatchCacheWedged=True / EtcdQuorumDegraded=True on any node, OR
	//  - apiserver-endpoint-guard reporting degraded/quarantined control-plane
	//    backends on default/kubernetes EndpointSlice or Endpoints.
	// Deleting CoreDNS pods or restarting the Deployment during a control-plane
	// brownout would strip warm DNS caches while replacement pods cannot watch
	// or sync cleanly. Defer the whole recovery until control-plane health clears.
	if reason, err := w.apiserverDegradedReason(ctx); err != nil {
		return fmt.Errorf("check apiserver degraded state: %w", err)
	} else if reason != "" {
		log.Info("SKIP recovery: control plane degraded — preserving warm CoreDNS caches",
			"pods", suspects, "reason", reason)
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
		// replica mid-outage.
		log.Info("ACTION: evict stale pods", "pods", suspects)
		evictCap := max(1, int(deploy.Status.ReadyReplicas)/4)
		deleted := 0
		var evictErr error
		for _, name := range suspects {
			if deleted >= evictCap {
				log.Info("DEFER: per-pass CoreDNS eviction cap reached — rest next sweep",
					"cap", evictCap, "deleted", deleted, "remaining", len(suspects)-deleted)
				break
			}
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
					Spec: corev1.PodSpec{NodeName: podNode[name]},
				}
			}
			evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, w.cs, nil, "",
				pod, gateNow)
			switch {
			case notFound:
				log.Info("stale pod already gone", "pod", corednsNS+"/"+name)
				continue
			case refused:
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

// apiserverDegradedReason checks both node-level control-plane wedge/quorum
// conditions and apiserver-endpoint-guard's default/kubernetes EndpointSlice /
// Endpoints quarantine/readiness state so warm CoreDNS caches are preserved
// during control-plane brownouts.
func (w *coreDNSWatchdog) apiserverDegradedReason(ctx context.Context) (string, error) {
	nodes, err := kube.ListNodes(ctx, w.cs)
	if err != nil {
		return "", err
	}
	now := w.now.Now()
	for i := range nodes {
		if c := kube.NodeCondition(&nodes[i], nodecond.ApiserverWatchCacheWedged); c != nil &&
			c.Status == corev1.ConditionTrue && kube.CondHeartbeatLive(c, watchCacheWedgedHeartbeatMax, now) {
			return fmt.Sprintf("node %s %s=True", nodes[i].Name, nodecond.ApiserverWatchCacheWedged), nil
		}
		if c := kube.NodeCondition(&nodes[i], nodecond.EtcdQuorumDegraded); c != nil &&
			c.Status == corev1.ConditionTrue && kube.CondHeartbeatLive(c, watchCacheWedgedHeartbeatMax, now) {
			return fmt.Sprintf("node %s %s=True", nodes[i].Name, nodecond.EtcdQuorumDegraded), nil
		}
	}

	slices, err := w.cs.DiscoveryV1().EndpointSlices(metav1.NamespaceDefault).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=kubernetes",
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) {
			return "", fmt.Errorf("list default/kubernetes endpointslices: %w", err)
		}
	} else {
		for i := range slices.Items {
			sl := &slices.Items[i]
			if sl.DeletionTimestamp != nil {
				continue
			}
			if raw := strings.TrimSpace(sl.Annotations[kube.AnnoQuarantinedEndpoints]); len(kube.ParseCommaSet(raw)) > 0 {
				return fmt.Sprintf("apiserver-endpoint-guard quarantined backend(s) on EndpointSlice %s: %s", sl.Name, raw), nil
			}
			for _, ep := range sl.Endpoints {
				ready := ep.Conditions.Ready == nil || *ep.Conditions.Ready
				terminating := ep.Conditions.Terminating != nil && *ep.Conditions.Terminating
				if !ready || terminating {
					return fmt.Sprintf("degraded apiserver backend in EndpointSlice %s (ready=%v, terminating=%v)", sl.Name, ready, terminating), nil
				}
			}
		}
	}

	if w.dyn != nil {
		endpointsGVR := schema.GroupVersionResource{Version: "v1", Resource: "endpoints"}
		ep, err := w.dyn.Resource(endpointsGVR).Namespace(metav1.NamespaceDefault).Get(ctx, "kubernetes", metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
				return "", fmt.Errorf("get default/kubernetes endpoints: %w", err)
			}
		} else if ep != nil && ep.GetDeletionTimestamp() == nil {
			if raw := strings.TrimSpace(ep.GetAnnotations()[kube.AnnoQuarantinedEndpoints]); len(kube.ParseCommaSet(raw)) > 0 {
				return "apiserver-endpoint-guard quarantined backend(s) on Endpoints default/kubernetes: " + raw, nil
			}
			subs, _ := k8smeta.NestedSlice(ep.Object, "subsets")
			for _, subRaw := range subs {
				sub, ok := subRaw.(map[string]any)
				if !ok {
					continue
				}
				notReady, _ := k8smeta.NestedSlice(sub, "notReadyAddresses")
				if len(notReady) > 0 {
					return fmt.Sprintf("degraded apiserver backend in Endpoints default/kubernetes notReadyAddresses (%d)", len(notReady)), nil
				}
			}
		}
	}

	// Observe-only / safety-floor-blocked apiserver-endpoint-guard signals:
	// when <2 backends or quarantine cannot mutate objects, apiserver-endpoint-guard
	// still reports degraded backends via node_automation_apiserver_{quarantined,rv_gap,jwks_kid_skew}.
	if mfs, gerr := ctrlmetrics.Registry.Gather(); gerr == nil {
		for _, mf := range mfs {
			switch mf.GetName() {
			case "node_automation_apiserver_quarantined":
				for _, m := range mf.GetMetric() {
					if m.GetGauge() != nil && m.GetGauge().GetValue() > 0 {
						return "apiserver-endpoint-guard gauge node_automation_apiserver_quarantined>0", nil
					}
				}
			case "node_automation_apiserver_rv_gap":
				for _, m := range mf.GetMetric() {
					if m.GetGauge() != nil && m.GetGauge().GetValue() < 0 {
						return "apiserver-endpoint-guard gauge node_automation_apiserver_rv_gap<0 (backend probe failed)", nil
					}
				}
			case "node_automation_apiserver_jwks_kid_skew":
				for _, m := range mf.GetMetric() {
					if m.GetGauge() != nil && m.GetGauge().GetValue() > 0 {
						return "apiserver-endpoint-guard gauge node_automation_apiserver_jwks_kid_skew>0", nil
					}
				}
			}
		}
	}

	return "", nil
}
