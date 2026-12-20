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
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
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
	jobResults := poolx.ForEachBounded(ctx, konnProbeWorkers, jobs, func(wctx context.Context, j konnProbeJob) (error, error) {
		return c.runKonnProbe(wctx, tgt.clusterKey, j.pod, j.port, j.sampleNode, tgt.restCfg), nil
	})
	for idx, jr := range jobResults {
		j := jobs[idx]
		var pe *poolx.PanicError
		if errors.As(jr.Err, &pe) {
			log.Error(fmt.Errorf("konnectivity probe worker panic: %v", pe.Value),
				"worker panic recovered",
				"cluster", tgt.clusterKey, "pod", j.pod.Name, "sampleNode", j.sampleNode,
				"stack", string(pe.Stack))
			probeErrs[j.si][j.pi] = fmt.Errorf("konnectivity probe panicked: %v", pe.Value)
			continue
		}
		if jr.Err != nil {
			probeErrs[j.si][j.pi] = jr.Err
			continue
		}
		probeErrs[j.si][j.pi] = jr.Value
	}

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
