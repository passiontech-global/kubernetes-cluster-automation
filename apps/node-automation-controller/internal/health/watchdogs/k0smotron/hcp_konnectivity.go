// hcp_konnectivity.go — G3 hub-side direct per-pod Konnectivity tunnel health
// probing and fenced single-pod recovery for k0smotron hosted control planes.
//
// Motivation: When konnectivity-server drops or churns agent tunnels cleanly in
// backend_manager.go ("Removed connection that is not the first connection") or
// leaves a split-brain tunnel behind a Service LB, /readyz stays 200 on the
// poisoned kmc-* pod while kubectl/apiserver node-proxy calls hang 30s with
// "Dial cancelled (DIAL_CLS) by frontend".
//
// Probing bypasses the apiserver Service LB by hitting each running kmc-* pod IP
// directly on GET https://<kmc-pod-ip>:<port>/api/v1/nodes/<sample>/proxy/healthz
// against 1-2 Ready, non-unreachable workload nodes per site/zone. Only
// differential failures (kmc-A fails node X while healthy sibling kmc-B passes
// node X) trigger pod recovery; if ALL probed pods fail node X, it is treated
// as a site/node/network outage and NEVER deletes any pod.
package k0smotron

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	konnProbeTimeout      = 8 * time.Second
	konnProbeRetryBackoff = 500 * time.Millisecond
	konnErrorBodyMaxBytes = 4096
	konnProbeWorkers      = 6
	konnMaxSamplesPerZone = 2
	konnLogCorrobWindow   = 10 * time.Minute
	konnPoisonedWarmupAge = 3 * time.Minute
	konnMinPodAge         = 10 * time.Minute
	konnHealCPCooldown    = 30 * time.Minute
	eventReasonKonnHealed = "K0smotronHCPKonnectivityHealed"
	eventReasonKonnDryRun = "K0smotronHCPKonnectivityDryRun"
	eventReasonKonnOutage = "K0smotronHCPKonnectivityOutage"

	konnOutcomeHealed         = "healed"
	konnOutcomeDryRun         = "dry_run"
	konnOutcomeBlockedQuorum  = "blocked_quorum"
	konnOutcomeBlockedBreaker = "blocked_breaker"
	konnOutcomeBlockedMaint   = "blocked_maintenance"
	konnOutcomeBlockedRollout = "blocked_rollout"
	konnOutcomeBlockedAge     = "blocked_age"
)

var (
	hcpKonnPodPoisonedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_hcp_konnectivity_pod_poisoned",
		Help: "1 while a k0smotron HCP pod fails direct Konnectivity node-proxy healthz while a sibling passes.",
	}, []string{"cluster", "pod", "sample_node"})

	hcpKonnHealsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_hcp_konnectivity_heals_total",
		Help: "k0smotron HCP Konnectivity single-pod heal attempts and hard-fence outcomes.",
	}, []string{"cluster", "pod", "outcome"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		hcpKonnPodPoisonedGauge,
		hcpKonnHealsTotal,
	)
}

type hcpKonnClusterTarget struct {
	kcp         *unstructured.Unstructured
	clusterKey  string
	clusterName string
	port        string
	restCfg     *rest.Config
	hcpPods     []*corev1.Pod
}

func (c *HCPGuardianCheck) ensureKonnState() {
	if c.konnDiffStreak == nil {
		c.konnDiffStreak = map[types.UID]int{}
	}
	if c.konnRemovedLogAt == nil {
		c.konnRemovedLogAt = map[types.UID]time.Time{}
	}
}

func (c *HCPGuardianCheck) clearKonnMemoryState() {
	clear(c.konnDiffStreak)
	clear(c.konnRemovedLogAt)
}

func (c *HCPGuardianCheck) pruneKonnPodState(activeUIDs map[types.UID]bool) {
	for uid := range c.konnDiffStreak {
		if !activeUIDs[uid] {
			delete(c.konnDiffStreak, uid)
		}
	}
	for uid := range c.konnRemovedLogAt {
		if !activeUIDs[uid] {
			delete(c.konnRemovedLogAt, uid)
		}
	}
}

func (c *HCPGuardianCheck) reconcileKonnectivityHealth(
	ctx context.Context,
	log logr.Logger,
	targets []hcpKonnClusterTarget,
	pausedClusters map[string]bool,
	activeUIDs map[types.UID]bool,
	now time.Time,
	unhealthyRep, poisonedRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) {
	c.ensureKonnState()
	c.pruneKonnPodState(activeUIDs)

	if len(targets) == 0 {
		return
	}

	// Preserve zero-network behavior for legacy RV-probe-only unit tests that
	// stub podProbeFn with synthetic hostnames like k8s-child.example.com.
	if c.podProbeFn != nil && c.workloadNodesFn == nil && c.konnProbeFn == nil {
		return
	}

	for _, tgt := range targets {
		c.reconcileClusterKonnectivity(ctx, log, tgt, pausedClusters, now, unhealthyRep, poisonedRep, emitter)
	}
}

func (c *HCPGuardianCheck) reconcileClusterKonnectivity(
	ctx context.Context,
	log logr.Logger,
	tgt hcpKonnClusterTarget,
	pausedClusters map[string]bool,
	now time.Time,
	unhealthyRep, poisonedRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) {
	probedPods := make([]*corev1.Pod, 0, len(tgt.hcpPods))
	for _, p := range tgt.hcpPods {
		if p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil && p.Status.PodIP != "" {
			probedPods = append(probedPods, p)
		}
	}
	if len(probedPods) == 0 {
		return
	}

	nodes, err := c.fetchWorkloadNodes(ctx, tgt.clusterKey, probedPods, tgt.port, tgt.restCfg)
	if err != nil {
		log.V(1).Info("k0smotron workload node list unavailable — skipping konnectivity probe",
			"cluster", tgt.clusterKey, "error", err)
		c.carryKonnPoisonedForCluster(tgt.clusterKey, poisonedRep)
		return
	}
	samples := selectKonnectivitySampleNodes(nodes)
	if len(samples) == 0 {
		return
	}

	// probeMatrix[sampleNode][podUID] = nil on pass, error on fail.
	type konnProbeJob struct {
		si         int
		pi         int
		sampleNode string
		pod        *corev1.Pod
		port       string
	}
	jobs := make([]konnProbeJob, 0, len(samples)*len(probedPods))
	probeErrs := make([][]error, len(samples))
	for si, sampleNode := range samples {
		probeErrs[si] = make([]error, len(probedPods))
		for pi, pod := range probedPods {
			jobs = append(jobs, konnProbeJob{
				si:         si,
				pi:         pi,
				sampleNode: sampleNode,
				pod:        pod,
				port:       podContainerPort(pod, tgt.port),
			})
		}
	}
	var nextJob atomic.Int64
	workers := min(konnProbeWorkers, len(jobs))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				idx := int(nextJob.Add(1) - 1)
				if idx >= len(jobs) {
					return
				}
				j := jobs[idx]
				probeErrs[j.si][j.pi] = c.runKonnProbe(ctx, tgt.clusterKey, j.pod, j.port, j.sampleNode, tgt.restCfg)
			}
		}()
	}
	wg.Wait()

	results := make(map[string]map[types.UID]error, len(samples))
	for si, sampleNode := range samples {
		perPod := make(map[types.UID]error, len(probedPods))
		for pi, pod := range probedPods {
			perPod[pod.UID] = probeErrs[si][pi]
		}
		results[sampleNode] = perPod
	}

	degradedSampleNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		if isKonnectivityDegradedNode(&nodes[i]) {
			degradedSampleNodes[nodes[i].Name] = true
		}
	}

	// Determine per-sample-node passing siblings and detect site-wide failure
	// vs differential per-pod Konnectivity tunnel poisoning.
	readyPassByNode := make(map[string][]*corev1.Pod, len(samples))
	anyPassByNode := make(map[string]bool, len(samples))
	poisonedNodesByPod := make(map[types.UID][]string)
	siteOutageNodes := make([]string, 0)

	for _, sampleNode := range samples {
		// Zones with only degraded nodes skip differential poisoning (and false
		// site-outage escalation caused by the sample node's own netstack/load pressure).
		if degradedSampleNodes[sampleNode] {
			continue
		}
		perPod := results[sampleNode]
		allFailed := true
		for _, pod := range probedPods {
			if perPod[pod.UID] == nil {
				allFailed = false
				anyPassByNode[sampleNode] = true
				if kube.PodReadyCond(pod) {
					readyPassByNode[sampleNode] = append(readyPassByNode[sampleNode], pod)
				}
			}
		}
		if allFailed {
			siteOutageNodes = append(siteOutageNodes, sampleNode)
			continue
		}
		if len(readyPassByNode[sampleNode]) == 0 {
			// Sibling passed probe while NotReady; do not treat as strong differential proof.
			continue
		}
		for _, pod := range probedPods {
			if perPod[pod.UID] == nil {
				continue
			}
			poisonedNodesByPod[pod.UID] = append(poisonedNodesByPod[pod.UID], sampleNode)
		}
	}

	if len(siteOutageNodes) > 0 {
		outageMsg := fmt.Sprintf("cluster %s: ALL %d kmc pods failed direct Konnectivity probe to node(s) %s — alert only (site/node outage)",
			tgt.clusterKey, len(probedPods), strings.Join(siteOutageNodes, ","))
		outageKey := tgt.clusterKey + "/konnectivity/" + reasonKonnSiteOutage
		unhealthyRep.Emit(hcpUnhealthyGauge, outageKey, []string{tgt.clusterKey, tgt.clusterName, reasonKonnSiteOutage}, outageMsg)
		emitter.Emit(ctx, outageKey, k8sevents.WarningEvent{
			Namespace: tgt.kcp.GetNamespace(),
			Regarding: corev1.ObjectReference{
				APIVersion: tgt.kcp.GetAPIVersion(),
				Kind:       "K0smotronControlPlane",
				Namespace:  tgt.kcp.GetNamespace(),
				Name:       tgt.kcp.GetName(),
				UID:        tgt.kcp.GetUID(),
			},
			Reason: eventReasonKonnOutage,
			Note:   outageMsg,
		})
	}

	// Update per-pod differential streak and select at most one confirmed pod to heal.
	healedThisCluster := false
	for _, pod := range probedPods {
		failedNodes := poisonedNodesByPod[pod.UID]
		if len(failedNodes) == 0 {
			// Reset streak when this pod had zero differential failures (either healthy
			// or all siblings also failed during a site outage).
			delete(c.konnDiffStreak, pod.UID)
			if len(siteOutageNodes) == 0 {
				c.RecordTargetHealthy(ctx, CheckNameHCPGuardian, "hcp-konn/"+pod.Namespace+"/"+pod.Name)
			}
			continue
		}

		c.konnDiffStreak[pod.UID]++
		streak := c.konnDiffStreak[pod.UID]
		logCorrob := c.hasRecentKonnRemovedLog(pod.UID, now)

		issueKey := tgt.clusterKey + "/" + pod.Name + "/" + reasonKonnPoisoned
		issueMsg := fmt.Sprintf("pod %s/%s differentially failed Konnectivity proxy healthz on %s (streak=%d logCorroborated=%t)",
			pod.Namespace, pod.Name, strings.Join(failedNodes, ","), streak, logCorrob)
		unhealthyRep.Emit(hcpUnhealthyGauge, issueKey, []string{tgt.clusterKey, pod.Name, reasonKonnPoisoned}, issueMsg)

		confirmed := streak >= 2 || (streak >= 1 && logCorrob)
		warmedUp := !pod.CreationTimestamp.IsZero() && now.Sub(pod.CreationTimestamp.Time) >= konnPoisonedWarmupAge
		if confirmed && warmedUp {
			for _, sampleNode := range failedNodes {
				key := tgt.clusterKey + "/" + pod.Name + "/" + sampleNode
				msg := fmt.Sprintf("pod %s/%s failed direct Konnectivity probe to sample node %s (%v) while %d sibling(s) passed",
					pod.Namespace, pod.Name, sampleNode, results[sampleNode][pod.UID], len(readyPassByNode[sampleNode]))
				poisonedRep.Emit(hcpKonnPodPoisonedGauge, key, []string{tgt.clusterKey, pod.Name, sampleNode}, msg)
			}
		}
		if !confirmed || healedThisCluster {
			continue
		}
		if c.attemptKonnPodHeal(ctx, log, tgt, pod, probedPods, samples, results, failedNodes, readyPassByNode, pausedClusters, now, unhealthyRep, emitter) {
			healedThisCluster = true
		}
	}
}

func (c *HCPGuardianCheck) carryKonnPoisonedForCluster(clusterKey string, poisonedRep *probefw.SweepReport) {
	for k, lv := range c.konnPoisonedEmitted.Last() {
		if len(lv) > 0 && lv[0] == clusterKey {
			poisonedRep.Carry(k, lv)
		}
	}
}

func (c *HCPGuardianCheck) hasRecentKonnRemovedLog(uid types.UID, now time.Time) bool {
	ts, ok := c.konnRemovedLogAt[uid]
	if !ok || ts.IsZero() {
		return false
	}
	return now.Sub(ts) <= konnLogCorrobWindow
}

func (c *HCPGuardianCheck) attemptKonnPodHeal(
	ctx context.Context,
	log logr.Logger,
	tgt hcpKonnClusterTarget,
	pod *corev1.Pod,
	probedPods []*corev1.Pod,
	samples []string,
	results map[string]map[types.UID]error,
	failedNodes []string,
	readyPassByNode map[string][]*corev1.Pod,
	pausedClusters map[string]bool,
	now time.Time,
	unhealthyRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) bool {
	recordOutcome := func(outcome string) {
		hcpKonnHealsTotal.WithLabelValues(tgt.clusterKey, pod.Name, outcome).Inc()
	}

	// Fence 1: At least 1 healthy sibling passed the same failed node X,
	// deleting this pod must NOT orphan any sample node this pod currently
	// reaches (every sampleNode where pod passed must have >= 1 OTHER Ready
	// sibling in readyPassByNode), AND matching PDBs allow >= 1 disruption.
	hasPassingSibling := false
	for _, nodeName := range failedNodes {
		for _, sib := range readyPassByNode[nodeName] {
			if sib.UID != pod.UID {
				hasPassingSibling = true
				break
			}
		}
		if hasPassingSibling {
			break
		}
	}
	orphansReachedNode := false
	var orphanedNodes []string
	for _, sampleNode := range samples {
		perPod := results[sampleNode]
		if perPod == nil || perPod[pod.UID] != nil {
			continue
		}
		hasOtherReady := false
		for _, sib := range readyPassByNode[sampleNode] {
			if sib.UID != pod.UID {
				hasOtherReady = true
				break
			}
		}
		if !hasOtherReady {
			orphansReachedNode = true
			orphanedNodes = append(orphanedNodes, sampleNode)
		}
	}
	if !hasPassingSibling || orphansReachedNode {
		log.Info("k0smotron HCP Konnectivity heal blocked: quorum/split-brain fence",
			"cluster", tgt.clusterKey, "pod", pod.Name, "failedNodes", failedNodes, "orphanedNodes", orphanedNodes)
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}
	pdbOK, pdbErr := c.konnPDBAllowsPod(ctx, pod)
	if pdbErr != nil {
		log.Error(pdbErr, "k0smotron HCP Konnectivity heal blocked: PDB check failed",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		unhealthyRep.InfraErr(fmt.Errorf("cluster %s read PDBs for %s/%s: %w", tgt.clusterKey, pod.Namespace, pod.Name, pdbErr))
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}
	if !pdbOK {
		log.Info("k0smotron HCP Konnectivity heal blocked: PDB disruptionsAllowed < 1",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedQuorum)
		return false
	}

	// Fence 2: Pod age >= 10m.
	if pod.CreationTimestamp.IsZero() || now.Sub(pod.CreationTimestamp.Time) < konnMinPodAge {
		log.Info("k0smotron HCP Konnectivity heal blocked: pod younger than 10m",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedAge)
		return false
	}

	// Fence 3: No StatefulSet rollout active.
	rolloutBlocked, stsErr := c.konnStatefulSetRollingOut(ctx, pod, tgt.kcp)
	if stsErr != nil {
		log.Error(stsErr, "k0smotron HCP Konnectivity heal blocked: StatefulSet read failed",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		unhealthyRep.InfraErr(fmt.Errorf("cluster %s read StatefulSets for %s/%s: %w", tgt.clusterKey, pod.Namespace, pod.Name, stsErr))
		recordOutcome(konnOutcomeBlockedRollout)
		return false
	}
	if rolloutBlocked {
		log.Info("k0smotron HCP Konnectivity heal blocked: StatefulSet rollout active",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedRollout)
		return false
	}

	// Fence 4: CAPI unpaused & self-heal disabled opt-out.
	if kube.IsCAPIObjOrClusterPaused(ctx, tgt.kcp, pausedClusters, tgt.clusterName) {
		log.Info("k0smotron HCP Konnectivity heal blocked: CAPI Cluster/KCP paused",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}
	if heal.ObjectSelfHealMode(ctx, tgt.kcp) == "disabled" || heal.ObjectSelfHealMode(ctx, pod) == "disabled" {
		log.Info("k0smotron HCP Konnectivity heal blocked: self-heal disabled opt-out",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}

	healCtx := heal.WithModuleIfUnset(ctx, CheckNameHCPGuardian)
	if c.Policy != nil {
		healCtx = heal.WithPolicy(healCtx, c.Policy)
	}
	pol := heal.ResolvePolicy(healCtx, c.Policy)

	// Fence 5: Maintenance / PartitionGuard (check without burning fleet budget).
	proceedMaint, unverifiable := c.HealAllowed(healCtx, log, heal.GateOpts{
		Scope:      heal.ScopeClusterWideOnly,
		SkipBudget: true,
		Now:        now,
	})
	if unverifiable {
		c.IncError(healCtx)
	}
	if unverifiable || !proceedMaint {
		log.Info("k0smotron HCP Konnectivity heal blocked: maintenance/partition guard",
			"cluster", tgt.clusterKey, "pod", pod.Name, "unverifiable", unverifiable)
		recordOutcome(konnOutcomeBlockedMaint)
		return false
	}

	// Fence 6: 30m per-CP durable cooldown (passiontech.dev/hcp-konn-heal-last).
	if heal.PersistedCooledDown(ctx, &c.konnCPCooldown, tgt.kcp, kube.AnnoLastHCPKonnHeal, tgt.clusterKey, konnHealCPCooldown, now) {
		log.Info("k0smotron HCP Konnectivity heal blocked: 30m per-CP cooldown active",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedBreaker)
		return false
	}

	// Per-cluster shadow mode (HCP_KONNECTIVITY_DRY_RUN_CLUSTERS) OR module/audit dry-run.
	kcpNS, kcpName := "", ""
	if tgt.kcp != nil {
		kcpNS = tgt.kcp.GetNamespace()
		kcpName = tgt.kcp.GetName()
	}
	isClusterDryRun := c.isKonnDryRunCluster(kcpNS, tgt.clusterKey, tgt.clusterName, kcpName)
	isAudit := heal.ObjectSelfHealMode(ctx, tgt.kcp) == "audit" || heal.ObjectSelfHealMode(ctx, pod) == "audit"
	if isClusterDryRun || isAudit || pol.IsDryRunContext(healCtx) {
		if isAudit || pol.IsDryRunContext(healCtx) {
			pol.CheckDryRunAt(healCtx, c.CS, pod, "delete-pod", now)
		} else if isClusterDryRun {
			pol.CheckDryRunAt(heal.WithForceDryRun(healCtx), c.CS, pod, "delete-pod", now)
		}
		note := fmt.Sprintf("DRY-RUN: would UID-delete k0smotron HCP pod %s/%s due to differential Konnectivity failure on %s",
			pod.Namespace, pod.Name, strings.Join(failedNodes, ","))
		log.Info(note, "cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeDryRun)
		emitter.Emit(ctx, "konn-dryrun/"+tgt.clusterKey+"/"+pod.Name, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: eventReasonKonnDryRun,
			Note:   note,
		})
		return false
	}

	// Fence 7: Policy TargetBreaker + fleet HealAllowed budget.
	breakerTarget := "hcp-konn/" + pod.Namespace + "/" + pod.Name
	allowedBreaker, breakerReason := c.TryAcquireTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
	if !allowedBreaker {
		log.Info("k0smotron HCP Konnectivity heal blocked: TargetBreaker open",
			"cluster", tgt.clusterKey, "pod", pod.Name, "reason", breakerReason)
		recordOutcome(konnOutcomeBlockedBreaker)
		return false
	}
	proceedBudget, budgetUnverifiable := c.HealAllowed(healCtx, log, heal.GateOpts{
		Scope: heal.ScopeClusterWideOnly,
		Now:   now,
	})
	if budgetUnverifiable {
		c.IncError(healCtx)
		c.RefundTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
		log.Info("k0smotron HCP Konnectivity heal blocked: maintenance/budget unverifiable",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedBreaker)
		return false
	}
	if !proceedBudget {
		c.RefundTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
		log.Info("k0smotron HCP Konnectivity heal blocked: fleet heal budget exhausted",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		recordOutcome(konnOutcomeBlockedBreaker)
		return false
	}

	if c.CS == nil {
		c.RefundTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
		c.RefundGrant(healCtx, now)
		return false
	}

	deleted, delErr := heal.DeletePod(healCtx, c.CS, &c.konnCPCooldown, tgt.clusterKey, pod, now)
	if delErr != nil {
		if apierrors.IsForbidden(delErr) || apierrors.IsNotFound(delErr) || apierrors.IsConflict(delErr) {
			c.RefundTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
			c.RefundGrant(healCtx, now)
		} else {
			c.IncError(healCtx)
		}
		log.Error(delErr, "k0smotron HCP Konnectivity pod delete failed",
			"cluster", tgt.clusterKey, "pod", pod.Name)
		return false
	}
	if !deleted {
		c.RefundTarget(healCtx, CheckNameHCPGuardian, breakerTarget, now)
		c.RefundGrant(healCtx, now)
		return false
	}
	c.Census.MarkPodDeleted(pod.UID)

	// Note: heal.DeletePod already stamped c.konnCPCooldown[tgt.clusterKey];
	// also persist durable AnnoLastHCPKonnHeal on the K0smotronControlPlane.
	c.stampKCPKonnHeal(healCtx, log, tgt.kcp, now)
	delete(c.konnDiffStreak, pod.UID)
	recordOutcome(konnOutcomeHealed)

	note := fmt.Sprintf("UID-deleted k0smotron HCP pod %s/%s (uid=%s) after differential Konnectivity failure on %s",
		pod.Namespace, pod.Name, pod.UID, strings.Join(failedNodes, ","))
	log.Info("HEAL: "+note, "cluster", tgt.clusterKey, "siblings", len(probedPods)-1)
	emitter.Emit(ctx, "konn-heal/"+tgt.clusterKey+"/"+pod.Name, k8sevents.WarningEvent{
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason: eventReasonKonnHealed,
		Note:   note,
	})
	c.escalateIssue(ctx, now, "konn/"+pod.Namespace+"/"+pod.Name, "warning", reasonKonnPoisoned,
		"Pod", pod.Namespace, pod.Name, note,
		fmt.Sprintf("Verify new %s/%s kmc pod re-establishes Konnectivity agent connections", pod.Namespace, pod.Name))
	return true
}

func (c *HCPGuardianCheck) isKonnDryRunCluster(ns, clusterKey, clusterName, kcpName string) bool {
	if len(c.konnDryRunClusters) == 0 {
		return false
	}
	if c.konnDryRunClusters[clusterKey] ||
		(clusterName != "" && c.konnDryRunClusters[clusterName]) ||
		(kcpName != "" && c.konnDryRunClusters[kcpName]) {
		return true
	}
	if ns != "" {
		if c.konnDryRunClusters[ns] {
			return true
		}
		if shortNS, ok := strings.CutPrefix(ns, defaultKMCNamespacePrefix); ok && shortNS != "" && c.konnDryRunClusters[shortNS] {
			return true
		}
	}
	return false
}

func (c *HCPGuardianCheck) stampKCPKonnHeal(ctx context.Context, log logr.Logger, kcp *unstructured.Unstructured, now time.Time) {
	if kcp == nil || c.Dyn == nil {
		return
	}
	gvr := kcpGVRForObject(kcp)
	if serr := heal.StampPersisted(ctx, kcp,
		func(sctx context.Context, data []byte) error {
			_, perr := c.Dyn.Resource(gvr).Namespace(kcp.GetNamespace()).Patch(
				sctx, kcp.GetName(), types.MergePatchType, data, metav1.PatchOptions{},
			)
			return perr
		},
		kube.AnnoLastHCPKonnHeal, nil, "", now); serr != nil {
		log.Error(serr, "stamp KCP konn heal annotation",
			"kcp", kcp.GetNamespace()+"/"+kcp.GetName())
	}
}

func kcpGVRForObject(kcp *unstructured.Unstructured) schema.GroupVersionResource {
	av := kcp.GetAPIVersion()
	for _, gvr := range k8smeta.K0smotronControlPlaneGVRs {
		if gvr.GroupVersion().String() == av {
			return gvr
		}
	}
	return k8smeta.GVRK0smotronControlPlane
}

func (c *HCPGuardianCheck) konnPDBAllowsPod(ctx context.Context, pod *corev1.Pod) (bool, error) {
	all, err := c.AllPDBs(ctx)
	if err != nil {
		return false, err
	}
	for i := range all {
		pdb := &all[i]
		if pdb.Namespace != pod.Namespace {
			continue
		}
		if !pdbMatchesPod(pdb, pod) {
			continue
		}
		if pdb.Status.DisruptionsAllowed < 1 {
			return false, nil
		}
	}
	return true, nil
}

func pdbMatchesPod(pdb *policyv1.PodDisruptionBudget, pod *corev1.Pod) bool {
	sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
	if err != nil {
		// Unparseable selector fails closed.
		return true
	}
	if sel.Empty() {
		return false
	}
	return sel.Matches(labels.Set(pod.Labels))
}

func (c *HCPGuardianCheck) konnStatefulSetRollingOut(ctx context.Context, pod *corev1.Pod, kcp *unstructured.Unstructured) (bool, error) {
	all, err := c.AllStatefulSets(ctx)
	if err != nil {
		return true, err
	}
	var matched []*appsv1.StatefulSet
	ownerSTSName := ""
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Kind == "StatefulSet" {
		ownerSTSName = ref.Name
	}
	for i := range all {
		sts := &all[i]
		if sts.Namespace != pod.Namespace {
			continue
		}
		if ownerSTSName != "" {
			if sts.Name == ownerSTSName {
				matched = append(matched, sts)
			}
			continue
		}
		if kcp != nil && (sts.Name == "kmc-"+kcp.GetName() || sts.Name == kcp.GetName()) {
			matched = append(matched, sts)
			continue
		}
		if sts.Spec.Selector != nil {
			if sel, err := metav1.LabelSelectorAsSelector(sts.Spec.Selector); err == nil && !sel.Empty() && sel.Matches(labels.Set(pod.Labels)) {
				matched = append(matched, sts)
			}
		}
	}
	if ownerSTSName != "" && len(matched) == 0 {
		return true, nil
	}
	for _, sts := range matched {
		if sts.DeletionTimestamp != nil {
			return true, nil
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		} else if sts.Status.Replicas > 0 {
			desired = sts.Status.Replicas
		}
		if sts.Status.ObservedGeneration != sts.Generation ||
			sts.Status.UpdateRevision != sts.Status.CurrentRevision ||
			sts.Status.ReadyReplicas != desired {
			return true, nil
		}
	}
	return false, nil
}

func (c *HCPGuardianCheck) fetchWorkloadNodes(ctx context.Context, clusterKey string, pods []*corev1.Pod, defaultPort string, cfg *rest.Config) ([]corev1.Node, error) {
	if c.workloadNodesFn != nil {
		return c.workloadNodesFn(ctx, clusterKey, cfg)
	}
	if cfg == nil {
		return nil, errors.New("nil cluster rest.Config")
	}
	client, err := c.httpClientForCluster(clusterKey, cfg)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, pod := range pods {
		if pod == nil || pod.Status.PodIP == "" {
			continue
		}
		port := podContainerPort(pod, defaultPort)
		reqURL := "https://" + net.JoinHostPort(pod.Status.PodIP, port) + "/api/v1/nodes"
		nodes, ferr := fetchWorkloadNodesFromURL(ctx, client, reqURL)
		if ferr == nil {
			return nodes, nil
		}
		lastErr = ferr
	}
	if lastErr == nil {
		return nil, errors.New("no running kmc pod with PodIP for /api/v1/nodes")
	}
	return nil, lastErr
}

func fetchWorkloadNodesFromURL(ctx context.Context, client *http.Client, reqURL string) ([]corev1.Node, error) {
	probeCtx, cancel := context.WithTimeout(ctx, konnProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, reqURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var nl corev1.NodeList
	if err := json.Unmarshal(body, &nl); err != nil {
		return nil, fmt.Errorf("decode NodeList: %w", err)
	}
	return nl.Items, nil
}

func (c *HCPGuardianCheck) runKonnProbe(ctx context.Context, clusterKey string, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error {
	if c.konnProbeFn != nil {
		return c.konnProbeFn(ctx, pod, port, sampleNode, cfg)
	}
	return c.probePodKonnectivityNode(ctx, clusterKey, pod, port, sampleNode, cfg)
}

func (c *HCPGuardianCheck) effectiveKonnRetryBackoff() time.Duration {
	if c.konnRetryBackoff > 0 {
		return c.konnRetryBackoff
	}
	return konnProbeRetryBackoff
}

func (c *HCPGuardianCheck) probePodKonnectivityNode(ctx context.Context, clusterKey string, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error {
	if pod == nil || pod.Status.PodIP == "" {
		return errors.New("pod has no PodIP")
	}
	client, err := c.httpClientForCluster(clusterKey, cfg)
	if err != nil {
		return err
	}
	endpoint := "https://" + net.JoinHostPort(pod.Status.PodIP, port) +
		"/api/v1/nodes/" + url.PathEscape(sampleNode) + "/proxy/healthz"

	err = c.probePodKonnectivityOnce(ctx, client, endpoint)
	if err == nil || ctx.Err() != nil {
		return err
	}
	timer := time.NewTimer(c.effectiveKonnRetryBackoff())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	return c.probePodKonnectivityOnce(ctx, client, endpoint)
}

func (c *HCPGuardianCheck) probePodKonnectivityOnce(ctx context.Context, client *http.Client, endpoint string) error {
	probeCtx, cancel := context.WithTimeout(ctx, konnProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, konnErrorBodyMaxBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	body := strings.TrimSpace(string(bodyBytes))
	if isKonnKubeletAuthReachable(resp.StatusCode, body) {
		return nil
	}
	if body == "" {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
}

// isKonnKubeletAuthReachable reports whether a non-2xx /proxy/healthz response
// came from the remote kubelet rejecting unauthenticated requests (proving the
// Konnectivity tunnel reached the node) rather than a Konnectivity proxy/dial failure.
func isKonnKubeletAuthReachable(statusCode int, body string) bool {
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return true
	}
	if statusCode != http.StatusInternalServerError {
		return false
	}
	lower := strings.ToLower(body)
	for _, proxyErr := range []string{
		"error trying to reach service",
		"dial tcp",
		"dial cancelled",
		"dial_cls",
		"dial timeout",
		"dial error",
		"dial unix",
		"no agent",
	} {
		if strings.Contains(lower, proxyErr) {
			return false
		}
	}
	return strings.Contains(lower, "authorization error") || strings.Contains(lower, "unauthorized")
}

// selectKonnectivitySampleNodes selects up to 2 Ready, non-unreachable sample
// nodes per site/zone in deterministic order, excluding degraded nodes
// (pressure/overload/network faults or passiontech.dev/* remediation taints)
// whenever clean nodes exist in that zone. Zones with only degraded nodes
// deprioritize to fallback candidates (whose differential poisoning is skipped).
func selectKonnectivitySampleNodes(nodes []corev1.Node) []string {
	type zoneBucket struct {
		clean    []corev1.Node
		degraded []corev1.Node
	}
	byZone := map[string]*zoneBucket{}
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || !kube.NodeReady(n) || nodeHasUnreachableTaint(n) {
			continue
		}
		zone := nodeSiteOrZone(n)
		b := byZone[zone]
		if b == nil {
			b = &zoneBucket{}
			byZone[zone] = b
		}
		if isKonnectivityDegradedNode(n) {
			b.degraded = append(b.degraded, *n)
		} else {
			b.clean = append(b.clean, *n)
		}
	}
	if len(byZone) == 0 {
		return nil
	}
	zones := make([]string, 0, len(byZone))
	for z := range byZone {
		zones = append(zones, z)
	}
	slices.Sort(zones)

	sortCandidates := func(candidates []corev1.Node) {
		slices.SortFunc(candidates, func(a, b corev1.Node) int {
			aCP := kube.IsControlPlane(&a)
			bCP := kube.IsControlPlane(&b)
			if aCP != bCP {
				if aCP {
					return 1 // Prefer workers ahead of control-plane nodes.
				}
				return -1
			}
			return cmp.Compare(a.Name, b.Name)
		})
	}

	var out []string
	for _, z := range zones {
		b := byZone[z]
		candidates := b.clean
		if len(candidates) == 0 {
			candidates = b.degraded
		}
		sortCandidates(candidates)
		limit := min(konnMaxSamplesPerZone, len(candidates))
		for i := range limit {
			out = append(out, candidates[i].Name)
		}
	}
	return out
}

func isKonnectivityDegradedNode(n *corev1.Node) bool {
	if kube.HasRemediationOrFenceTaint(n) {
		return true
	}
	for _, t := range n.Spec.Taints {
		if strings.HasPrefix(t.Key, "passiontech.dev/") {
			return true
		}
	}
	for _, condType := range []corev1.NodeConditionType{
		nodecond.NetstackDropPressure,
		nodecond.ClusterNetworkProblem,
		nodecond.ClusterNetworkProblems,
		nodecond.NodeOverloaded,
		corev1.NodeNetworkUnavailable,
	} {
		if cond := kube.NodeCondition(n, condType); cond != nil && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func nodeSiteOrZone(n *corev1.Node) string {
	for _, k := range []string{
		"topology.kubernetes.io/zone",
		"failure-domain.beta.kubernetes.io/zone",
		"topology.kubernetes.io/region",
		"passiontech.dev/site",
	} {
		if v := strings.TrimSpace(n.Labels[k]); v != "" {
			return v
		}
	}
	return "default"
}

func nodeHasUnreachableTaint(n *corev1.Node) bool {
	for _, t := range n.Spec.Taints {
		switch t.Key {
		case corev1.TaintNodeUnreachable,
			corev1.TaintNodeNotReady,
			kube.TaintApiserverUnreachable,
			kube.TaintNetworkPartitioned,
			kube.TaintKubeletUnresponsive:
			return true
		}
	}
	return false
}
