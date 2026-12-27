// Package k0smotron implements cluster-health watchdogs for k0smotron
// hosted control planes and CAPI RemoteMachine workloads.
package k0smotron

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameHCPGuardian is the registry check name for k0smotron-hcp-guardian.
	CheckNameHCPGuardian = "k0smotron-hcp-guardian"

	defaultKMCNamespacePrefix = "kmc-"
	defaultWedgeCycles        = 3
	defaultHealCooldown       = 30 * time.Minute
	defaultPKIWarnDays        = 30
	defaultStallMinAge        = 15 * time.Minute
	defaultHCPPort            = "6443"
	defaultLogTailWorkers     = 4
	defaultLogSinceSeconds    = int64(600)
	restartStormWindow        = 30 * time.Minute
	restartStormMinCount      = int32(5)
	hcpProbeTimeout           = 8 * time.Second
	hcpMaxBodyBytes           = 4 << 20
	hcpEventCooldown          = 30 * time.Minute
	hcpMaxEventsSweep         = 20
	hcpEscalateCooldown       = time.Hour
	hcpMemoryPressureRatio    = 0.80

	reasonWatchCacheWedged    = "watch_cache_wedged"
	reasonOOMKilled           = "oom_killed"
	reasonRestartStorm        = "restart_storm"
	reasonCCMLeaseLoss        = "ccm_lease_loss"
	reasonKineTTL             = "kine_ttl"
	reasonKonnDupBackend      = "konn_dup_backend"
	reasonKonnDialCancelled   = "konn_dial_cancelled"
	reasonKonnPoisoned        = "konn_pod_poisoned"
	reasonKonnSiteOutage      = "konn_site_outage"
	reasonPKICertExpiring     = "pki_cert_expiring"
	reasonPKICertExpired      = "pki_cert_expired"
	reasonPKISecretMissing    = "pki_secret_missing"
	reasonKCPNotReady         = "kcp_not_ready"
	reasonRemoteMachineStall  = "remote_machine_not_ready"
	reasonMemoryPressure      = "memory_pressure"
	eventReasonUnhealthy      = "K0smotronHCPUnhealthy"
	eventReasonWatchCacheHeal = "K0smotronWatchCacheHealed"
	eventReasonCertExpiring   = "K0smotronPKICertExpiring"
)

var (
	hcpUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_k0smotron_hcp_unhealthy",
		Help: "1 while a k0smotron hosted control plane pod, certificate, or CAPI control-plane/machine resource is unhealthy.",
	}, []string{"cluster", "pod", "reason"})

	hcpRVGapGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_k0smotron_hcp_rv_gap",
		Help: "Per-hosted-control-plane-pod live_rv - cache_rv (-1 on probe failure).",
	}, []string{"cluster", "pod"})

	hcpPKICertExpirySecondsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_k0smotron_hcp_pki_cert_expiry_seconds",
		Help: "Seconds remaining until earliest NotAfter in a K0smotronControlPlane certificateRefs Secret (negative when expired).",
	}, []string{"cluster", "secret"})

	hcpPodHealsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_k0smotron_hcp_pod_heals_total",
		Help: "Hosted control-plane pods UID-deleted to recover a wedged apiserver watch cache.",
	}, []string{"cluster", "reason"})

	hcpPodMemoryRatioGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_k0smotron_hcp_memory_ratio",
		Help: "Working-set memory ratio (usage/limit) for kmc-* k0smotron hosted control-plane pods.",
	}, []string{"cluster", "pod"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		hcpUnhealthyGauge,
		hcpRVGapGauge,
		hcpPKICertExpirySecondsGauge,
		hcpPodHealsTotal,
		hcpPodMemoryRatioGauge,
	)
}

type hcpPodProbeState struct {
	uid          types.UID
	frozenStreak int
	lastLiveRV   int64
	lastCacheRV  int64
	haveLast     bool
}

type podRVProbeResult struct {
	liveRV  int64
	cacheRV int64
	err     error
}

type cachedClusterClient struct {
	secretRV string
	client   *http.Client
}

// HCPGuardianCheck monitors k0smotron hosted control planes and CAPI resources.
type HCPGuardianCheck struct {
	*probefw.Deps

	targetNamespaces   map[string]bool
	konnDryRunClusters map[string]bool
	logTailEnabled     bool
	wedgeCycles        int
	healCooldown       time.Duration
	pkiWarnWindow      time.Duration
	stallMinAge        time.Duration

	probeStates      map[string]*hcpPodProbeState
	logCursor        map[types.UID]time.Time
	konnDiffStreak   map[types.UID]int
	konnRemovedLogAt map[types.UID]time.Time
	konnCPCooldown   state.CooldownSet
	clientMu         sync.Mutex
	clusterClient    map[string]cachedClusterClient

	firstSeen           state.FirstSeenLedger
	rvGapEmitted        state.GaugeLedger[string]
	pkiExpiryEmitted    state.GaugeLedger[string]
	memRatioEmitted     state.GaugeLedger[string]
	konnPoisonedEmitted state.GaugeLedger[string]
	escalateCooldown    state.CooldownSet

	// Test seams (nil/zero in production -> standard implementations).
	podProbeFn       func(ctx context.Context, pod *corev1.Pod, port string, cfg *rest.Config) podRVProbeResult
	podLogFn         func(ctx context.Context, pod *corev1.Pod, o kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error)
	workloadNodesFn  func(ctx context.Context, clusterKey string, cfg *rest.Config) ([]corev1.Node, error)
	konnProbeFn      func(ctx context.Context, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error
	konnRetryBackoff time.Duration
}

// NewHCPGuardianCheck constructs the k0smotron-hcp-guardian check and resolves
// all NODE_AUTOMATION_K0SMOTRON_HCP_* env knobs once.
func NewHCPGuardianCheck(d *probefw.Deps) probefw.Check {
	_, mc := newHCPGuardianCheckWithSpec(d)
	return mc
}

func newHCPGuardianCheckWithSpec(d *probefw.Deps) (*HCPGuardianCheck, *probefw.ManagedCheck) {
	nsCSV := envx.Getenv("NODE_AUTOMATION_K0SMOTRON_HCP_NAMESPACES", "")
	nsSet := envx.ParseCommaSet(nsCSV)
	konnDryRunCSV := envx.Getenv("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS", "")
	konnDryRunSet := envx.ParseCommaSet(konnDryRunCSV)
	logEnabled := envx.Gate("NODE_AUTOMATION_K0SMOTRON_HCP_LOG_TAIL_ENABLED", true)
	wedgeCycles := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_WEDGE_CYCLES", defaultWedgeCycles, 1)
	healCooldown := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_HEAL_COOLDOWN", defaultHealCooldown)
	pkiDays := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_PKI_WARN_DAYS", defaultPKIWarnDays, 1)
	stallMinAge := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_STALL_MIN_AGE", defaultStallMinAge)

	c := &HCPGuardianCheck{
		Deps:               d,
		targetNamespaces:   nsSet,
		konnDryRunClusters: konnDryRunSet,
		logTailEnabled:     logEnabled,
		wedgeCycles:        wedgeCycles,
		healCooldown:       healCooldown,
		pkiWarnWindow:      time.Duration(pkiDays) * 24 * time.Hour,
		stallMinAge:        stallMinAge,
		probeStates:        map[string]*hcpPodProbeState{},
		logCursor:          map[types.UID]time.Time{},
		konnDiffStreak:     map[types.UID]int{},
		konnRemovedLogAt:   map[types.UID]time.Time{},
		clusterClient:      map[string]cachedClusterClient{},
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameHCPGuardian,
		Gauge:         hcpUnhealthyGauge,
		WhyPrefix:     CheckNameHCPGuardian + ": ",
		JoinSep:       "; ",
		EventCooldown: hcpEventCooldown,
		EventMaxSweep: hcpMaxEventsSweep,
		Run:           c.run,
	})
	return c, mc
}

func (c *HCPGuardianCheck) matchesNamespace(ns string) bool {
	if len(c.targetNamespaces) > 0 {
		return c.targetNamespaces[ns]
	}
	return strings.HasPrefix(ns, defaultKMCNamespacePrefix)
}

// run executes one sweep of k0smotron HCP watch-cache probing, container/log
// fault detection, PKI certificate audit, and CAPI readiness checks.
func (c *HCPGuardianCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	var rvGapRep, pkiRep, memRatioRep, konnPoisonedRep probefw.SweepReport
	unhealthyRep := &sc.Report
	unhealthyEmitted := sc.Check.Emitted()
	closeSideReports := func() {
		rvGapRep.Close(&c.rvGapEmitted, hcpRVGapGauge.DeleteLabelValues)
		pkiRep.Close(&c.pkiExpiryEmitted, hcpPKICertExpirySecondsGauge.DeleteLabelValues)
		memRatioRep.Close(&c.memRatioEmitted, hcpPodMemoryRatioGauge.DeleteLabelValues)
		konnPoisonedRep.Close(&c.konnPoisonedEmitted, hcpKonnPodPoisonedGauge.DeleteLabelValues)
	}
	if !c.ClusterTopology(ctx).IsK0smotronManagement {
		c.firstSeen.Clear()
		c.clearKonnMemoryState()
		c.pruneClients(nil)
		closeSideReports()
		return sc.Finish()
	}
	if r := c.RequireDyn("k0smotron control planes unverifiable"); r != nil {
		return *r
	}
	log := sc.Log
	now := sc.Now
	c.ensureKonnState()

	kcps, kcpErr := c.listFirstNonEmptyGVR(ctx, k8smeta.K0smotronControlPlaneGVRs)
	if kube.IsCRDAbsent(kcpErr) {
		c.firstSeen.Clear()
		c.clearKonnMemoryState()
		c.pruneClients(nil)
		closeSideReports()
		return sc.Finish()
	}
	if kcpErr != nil {
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		if apierrors.IsForbidden(kcpErr) {
			log.V(1).Info("K0smotronControlPlane list skipped (403)", "error", kcpErr)
			sc.CarryLedger(CheckNameHCPGuardian)
			return sc.Finish()
		}
		return sc.CarryInfraFinish(CheckNameHCPGuardian, fmt.Errorf("list K0smotronControlPlanes: %w", kcpErr))
	}

	filteredKCPs := make([]*unstructured.Unstructured, 0, len(kcps))
	for i := range kcps {
		if c.matchesNamespace(kcps[i].GetNamespace()) {
			filteredKCPs = append(filteredKCPs, &kcps[i])
		}
	}

	rmCarryPred := func(_ string, lv []string) bool {
		return len(lv) >= 3 && lv[2] == reasonRemoteMachineStall
	}
	remoteMachines, rmAvail, rmBlocked := c.ListOptionalCRD(ctx, log, k8smeta.RemoteMachineGVRs[0], probefw.OptionalCRDOpts{
		Kind:      "RemoteMachine",
		Rep:       unhealthyRep,
		Ledger:    unhealthyEmitted,
		CarryPred: rmCarryPred,
	})
	if (!rmAvail || len(remoteMachines) == 0) && !rmBlocked {
		// Fall back to v1beta1 if v1beta2 is absent or empty.
		if fb, ok, blocked := c.ListOptionalCRD(ctx, log, k8smeta.RemoteMachineGVRs[1], probefw.OptionalCRDOpts{
			Kind:      "RemoteMachine",
			Rep:       unhealthyRep,
			Ledger:    unhealthyEmitted,
			CarryPred: rmCarryPred,
		}); blocked {
			rmBlocked = true
		} else if ok && len(fb) > 0 {
			remoteMachines = fb
			rmAvail = true
		}
	}

	var filteredRMs []*unstructured.Unstructured
	if rmAvail {
		for i := range remoteMachines {
			if c.matchesNamespace(remoteMachines[i].GetNamespace()) {
				filteredRMs = append(filteredRMs, &remoteMachines[i])
			}
		}
	}

	if len(filteredKCPs) == 0 && len(filteredRMs) == 0 {
		if rmBlocked {
			c.firstSeen.Prune(func(k string) bool { return strings.HasPrefix(k, "rm/") })
		} else {
			c.firstSeen.Clear()
		}
		c.pruneClients(nil)
		closeSideReports()
		return sc.Finish()
	}

	pausedClusters, clErr := c.LoadPausedCAPIClusters(ctx, log)
	if clErr != nil {
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		if apierrors.IsForbidden(clErr) {
			log.V(1).Info("CAPI Cluster list skipped (403)", "error", clErr)
			sc.CarryLedger(CheckNameHCPGuardian)
			return sc.Finish()
		}
		return sc.CarryInfraFinish(CheckNameHCPGuardian, fmt.Errorf("list CAPI Clusters: %w", clErr))
	}
	filteredKCPs = filterUnpausedCAPI(ctx, filteredKCPs, pausedClusters, true)
	filteredRMs = filterUnpausedCAPI(ctx, filteredRMs, pausedClusters, false)
	if len(filteredKCPs) == 0 && len(filteredRMs) == 0 {
		if rmBlocked {
			c.firstSeen.Prune(func(k string) bool { return strings.HasPrefix(k, "rm/") })
		} else {
			c.firstSeen.Clear()
		}
		c.clearKonnMemoryState()
		c.pruneClients(nil)
		closeSideReports()
		return sc.Finish()
	}

	allPods, err := c.AllPods(ctx)
	if err != nil {
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		if apierrors.IsForbidden(err) {
			log.V(1).Info("pod list for k0smotron HCP audit skipped (403)", "error", err)
			sc.CarryLedger(CheckNameHCPGuardian)
			return sc.Finish()
		}
		return sc.CarryInfraFinish(CheckNameHCPGuardian, fmt.Errorf("list pods for k0smotron HCP audit: %w", err))
	}

	podsByNS := map[string][]*corev1.Pod{}
	activePodUIDs := map[types.UID]bool{}
	for i := range allPods {
		p := &allPods[i]
		if c.matchesNamespace(p.Namespace) {
			podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
			activePodUIDs[p.UID] = true
		}
	}
	for uid := range c.logCursor {
		if !activePodUIDs[uid] {
			delete(c.logCursor, uid)
		}
	}

	emitter := sc.Events
	liveKeys := map[string]bool{}
	activeProbeKeys := map[string]bool{}
	activeClusters := map[string]bool{}
	podsToLogScan := make([]logScanTarget, 0)
	konnTargets := make([]hcpKonnClusterTarget, 0, len(filteredKCPs))

	for _, kcp := range filteredKCPs {
		ns := kcp.GetNamespace()
		clusterName := kcpClusterName(kcp)
		clusterKey := ns + "/" + clusterName
		activeClusters[clusterKey] = true
		emitIssue := func(targetName, reason, detail, evReason, evNote string, kind string, obj *unstructured.Unstructured, pod *corev1.Pod) {
			key := clusterKey + "/" + targetName + "/" + reason
			unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, targetName, reason}, detail)
			if pod != nil {
				emitter.Emit(ctx, key, k8sevents.WarningEvent{
					Namespace: pod.Namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  pod.Namespace,
						Name:       pod.Name,
						UID:        pod.UID,
					},
					Reason: evReason,
					Note:   evNote,
				})
				return
			}
			if obj != nil {
				emitter.Emit(ctx, key, k8sevents.WarningEvent{
					Namespace: obj.GetNamespace(),
					Regarding: corev1.ObjectReference{
						APIVersion: obj.GetAPIVersion(),
						Kind:       kind,
						Namespace:  obj.GetNamespace(),
						Name:       obj.GetName(),
						UID:        obj.GetUID(),
					},
					Reason: evReason,
					Note:   evNote,
				})
			}
		}

		// 1. KCP Readiness stall persistence check.
		if !kcpReady(kcp) {
			seenKey := "kcp/" + ns + "/" + kcp.GetName()
			liveKeys[seenKey] = true
			if first, _ := c.firstSeen.Observe(seenKey, now); now.Sub(first) >= c.stallMinAge {
				msg := fmt.Sprintf("K0smotronControlPlane %s/%s not Ready >=%s", ns, kcp.GetName(), c.stallMinAge)
				emitIssue(kcp.GetName(), reasonKCPNotReady, msg, eventReasonUnhealthy, msg, "K0smotronControlPlane", kcp, nil)
				c.escalateIssue(ctx, now, "kcp/"+clusterKey+"/"+kcp.GetName(), "critical", reasonKCPNotReady,
					"K0smotronControlPlane", ns, kcp.GetName(), msg,
					fmt.Sprintf("Inspect K0smotronControlPlane %s/%s conditions and kmc control-plane pods", ns, kcp.GetName()))
			}
		}

		// 2. PKI certificateRefs expiry audit (<30d warning).
		c.auditCertificateRefs(ctx, log, kcp, clusterKey, now, unhealthyRep, unhealthyEmitted, &pkiRep, emitter, liveKeys)

		// 3. Per-pod watch-cache RV probe, container status & bounded log scan.
		hcpPods := selectHCPPods(kcp, clusterName, podsByNS[ns])
		if len(hcpPods) == 0 {
			continue
		}
		restCfg, cfgErr := c.loadClusterKubeconfig(ctx, ns, clusterName, kcp.GetName())
		if cfgErr != nil {
			if apierrors.IsForbidden(cfgErr) {
				log.V(1).Info("k0smotron kubeconfig secret skipped (403)", "cluster", clusterKey, "error", cfgErr)
			} else {
				log.Error(cfgErr, "k0smotron kubeconfig unavailable — skipping RV probe",
					"cluster", clusterKey)
				unhealthyRep.InfraErr(fmt.Errorf("cluster %s kubeconfig: %w", clusterKey, cfgErr))
			}
			for _, pod := range hcpPods {
				activeProbeKeys[clusterKey+"/"+pod.Name] = true
			}
			for k, lv := range c.rvGapEmitted.Last() {
				if len(lv) > 0 && lv[0] == clusterKey {
					rvGapRep.Carry(k, lv)
				}
			}
			unhealthyRep.CarryLedgerWhere(unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == clusterKey &&
					(lv[2] == reasonWatchCacheWedged || lv[2] == reasonKonnPoisoned || lv[2] == reasonKonnSiteOutage)
			})
			c.carryKonnPoisonedForCluster(clusterKey, &konnPoisonedRep)
		} else {
			port := kcpAPIPort(kcp)
			outcomes := c.probeClusterPods(ctx, log, clusterKey, hcpPods, port, restCfg, activeProbeKeys, &rvGapRep)
			c.reconcileWedgeHeals(ctx, log, clusterKey, hcpPods, outcomes, now, unhealthyRep, emitter)
			konnTargets = append(konnTargets, hcpKonnClusterTarget{
				kcp:         kcp,
				clusterKey:  clusterKey,
				clusterName: clusterName,
				port:        port,
				restCfg:     restCfg,
				hcpPods:     hcpPods,
			})
		}

		for _, pod := range hcpPods {
			if oom, crashLoop, desc := inspectPodContainers(pod, now); oom || crashLoop {
				reason := reasonRestartStorm
				if oom {
					reason = reasonOOMKilled
				}
				detail := fmt.Sprintf("pod %s/%s %s: %s", pod.Namespace, pod.Name, reason, desc)
				emitIssue(pod.Name, reason, detail, eventReasonUnhealthy, detail, "", nil, pod)
				if oom {
					c.escalateIssue(ctx, now, "oom/"+pod.Namespace+"/"+pod.Name, "critical", reasonOOMKilled,
						"Pod", pod.Namespace, pod.Name, detail,
						fmt.Sprintf("Inspect memory usage/limits and OOM events for k0smotron HCP pod %s/%s", pod.Namespace, pod.Name))
				}
			}
			if c.logTailEnabled && pod.Status.Phase == corev1.PodRunning && pod.DeletionTimestamp == nil {
				podsToLogScan = append(podsToLogScan, logScanTarget{
					clusterKey: clusterKey,
					pod:        pod,
				})
			}
		}
	}

	c.auditKMCMemoryPressure(ctx, log, now, podsByNS, filteredKCPs, pausedClusters, unhealthyRep, unhealthyEmitted, &memRatioRep, emitter)

	// Prune gone pods from probeStates.
	for key := range c.probeStates {
		if !activeProbeKeys[key] {
			delete(c.probeStates, key)
		}
	}

	// 4. Bounded parallel log-tail signature scan for ccm-lease-loss, kine TTL,
	// and Konnectivity backend churn corroboration.
	if len(podsToLogScan) > 0 {
		c.scanHCPLogs(ctx, log, podsToLogScan, now, unhealthyRep, unhealthyEmitted, emitter)
	}

	// 4b. Direct per-pod Konnectivity tunnel health probe + fenced recovery.
	c.reconcileKonnectivityHealth(ctx, log, konnTargets, pausedClusters, activePodUIDs, now, unhealthyRep, &konnPoisonedRep, emitter)

	// 5. RemoteMachine readiness stall persistence check.
	for _, rm := range filteredRMs {
		ns := rm.GetNamespace()
		clusterName := remoteMachineClusterName(rm)
		clusterKey := ns + "/" + clusterName
		if !remoteMachineReady(rm) {
			seenKey := "rm/" + ns + "/" + rm.GetName()
			liveKeys[seenKey] = true
			if first, _ := c.firstSeen.Observe(seenKey, now); now.Sub(first) >= c.stallMinAge {
				msg := fmt.Sprintf("RemoteMachine %s/%s not Ready >=%s", ns, rm.GetName(), c.stallMinAge)
				key := clusterKey + "/" + rm.GetName() + "/" + reasonRemoteMachineStall
				unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, rm.GetName(), reasonRemoteMachineStall}, msg)
				emitter.Emit(ctx, key, k8sevents.WarningEvent{
					Namespace: ns,
					Regarding: corev1.ObjectReference{
						APIVersion: rm.GetAPIVersion(),
						Kind:       "RemoteMachine",
						Namespace:  ns,
						Name:       rm.GetName(),
						UID:        rm.GetUID(),
					},
					Reason: eventReasonUnhealthy,
					Note:   msg,
				})
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool {
		return liveKeys[k] || (rmBlocked && strings.HasPrefix(k, "rm/"))
	})
	c.escalateCooldown.PruneExpired(now, hcpEscalateCooldown)
	c.pruneClients(activeClusters)
	closeSideReports()
	return sc.Finish()
}
