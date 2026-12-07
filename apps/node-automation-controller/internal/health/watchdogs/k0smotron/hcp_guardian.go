// Package k0smotron implements cluster-health watchdogs for k0smotron
// hosted control planes and CAPI RemoteMachine workloads.
package k0smotron

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
	konnBreaker      *heal.TargetBreaker
	clientMu         sync.Mutex
	clusterClient    map[string]cachedClusterClient

	firstSeen           state.FirstSeenLedger
	unhealthyEmitted    state.GaugeLedger[string]
	rvGapEmitted        state.GaugeLedger[string]
	pkiExpiryEmitted    state.GaugeLedger[string]
	memRatioEmitted     state.GaugeLedger[string]
	konnPoisonedEmitted state.GaugeLedger[string]
	eventCooldown       state.CooldownSet
	escalateCooldown    state.CooldownSet

	// Test seams (nil in production -> standard implementations).
	podProbeFn      func(ctx context.Context, pod *corev1.Pod, port string, cfg *rest.Config) podRVProbeResult
	podLogFn        func(ctx context.Context, pod *corev1.Pod, o kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error)
	workloadNodesFn func(ctx context.Context, clusterKey string, cfg *rest.Config) ([]corev1.Node, error)
	konnProbeFn     func(ctx context.Context, pod *corev1.Pod, port, sampleNode string, cfg *rest.Config) error
}

// NewHCPGuardianCheck constructs the k0smotron-hcp-guardian check and resolves
// all NODE_AUTOMATION_K0SMOTRON_HCP_* env knobs once.
func NewHCPGuardianCheck(d *probefw.Deps) probefw.Check {
	nsCSV := envx.Getenv("NODE_AUTOMATION_K0SMOTRON_HCP_NAMESPACES", "")
	nsSet := envx.ParseCommaSet(nsCSV)
	konnDryRunCSV := envx.Getenv("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS", "")
	konnDryRunSet := envx.ParseCommaSet(konnDryRunCSV)
	logEnabled := envx.Gate("NODE_AUTOMATION_K0SMOTRON_HCP_LOG_TAIL_ENABLED", true)
	wedgeCycles := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_WEDGE_CYCLES", defaultWedgeCycles, 1)
	healCooldown := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_HEAL_COOLDOWN", defaultHealCooldown)
	pkiDays := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_PKI_WARN_DAYS", defaultPKIWarnDays, 1)
	stallMinAge := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_STALL_MIN_AGE", defaultStallMinAge)

	return &HCPGuardianCheck{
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
		konnBreaker:        heal.NewTargetBreaker(konnBreakerMaxHeals, konnBreakerWindow),
		clusterClient:      map[string]cachedClusterClient{},
	}
}

func (c *HCPGuardianCheck) matchesNamespace(ns string) bool {
	if len(c.targetNamespaces) > 0 {
		return c.targetNamespaces[ns]
	}
	return strings.HasPrefix(ns, defaultKMCNamespacePrefix)
}

// Run executes one sweep of k0smotron HCP watch-cache probing, container/log
// fault detection, PKI certificate audit, and CAPI readiness checks.
func (c *HCPGuardianCheck) Run(ctx context.Context) probefw.Result {
	var unhealthyRep, rvGapRep, pkiRep, memRatioRep, konnPoisonedRep probefw.SweepReport
	closeAll := func() probefw.Result {
		rvGapRep.Close(&c.rvGapEmitted, hcpRVGapGauge.DeleteLabelValues)
		pkiRep.Close(&c.pkiExpiryEmitted, hcpPKICertExpirySecondsGauge.DeleteLabelValues)
		memRatioRep.Close(&c.memRatioEmitted, hcpPodMemoryRatioGauge.DeleteLabelValues)
		konnPoisonedRep.Close(&c.konnPoisonedEmitted, hcpKonnPodPoisonedGauge.DeleteLabelValues)
		return unhealthyRep.Result(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues, CheckNameHCPGuardian+": ", "; ")
	}
	if !c.ClusterTopology(ctx).IsK0smotronManagement {
		c.firstSeen.Clear()
		c.clearKonnMemoryState()
		c.pruneClients(nil)
		return closeAll()
	}
	if r := c.RequireDyn("k0smotron control planes unverifiable"); r != nil {
		return *r
	}
	log := logf.FromContext(ctx)
	now := c.Now()
	c.ensureKonnState()

	kcps, kcpErr := c.listFirstNonEmptyGVR(ctx, k8smeta.K0smotronControlPlaneGVRs)
	closeSideReports := func() {
		rvGapRep.Close(&c.rvGapEmitted, hcpRVGapGauge.DeleteLabelValues)
		pkiRep.Close(&c.pkiExpiryEmitted, hcpPKICertExpirySecondsGauge.DeleteLabelValues)
		memRatioRep.Close(&c.memRatioEmitted, hcpPodMemoryRatioGauge.DeleteLabelValues)
		konnPoisonedRep.Close(&c.konnPoisonedEmitted, hcpKonnPodPoisonedGauge.DeleteLabelValues)
	}
	if kube.IsCRDAbsent(kcpErr) {
		c.firstSeen.Clear()
		c.clearKonnMemoryState()
		c.pruneClients(nil)
		return closeAll()
	}
	if kcpErr != nil {
		unhealthyRep.CarryLedger(&c.unhealthyEmitted, CheckNameHCPGuardian)
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		unhealthyRep.Close(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues)
		return probefw.Result{Infra: fmt.Errorf("list K0smotronControlPlanes: %w", kcpErr)}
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
		Rep:       &unhealthyRep,
		Ledger:    &c.unhealthyEmitted,
		CarryPred: rmCarryPred,
	})
	if (!rmAvail || len(remoteMachines) == 0) && !rmBlocked {
		// Fall back to v1beta1 if v1beta2 is absent or empty.
		if fb, ok, blocked := c.ListOptionalCRD(ctx, log, k8smeta.RemoteMachineGVRs[1], probefw.OptionalCRDOpts{
			Kind:      "RemoteMachine",
			Rep:       &unhealthyRep,
			Ledger:    &c.unhealthyEmitted,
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
		return unhealthyRep.Result(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues, CheckNameHCPGuardian+": ", "; ")
	}

	pausedClusters, clErr := c.loadPausedCAPIClusters(ctx, log)
	if clErr != nil {
		unhealthyRep.CarryLedger(&c.unhealthyEmitted, CheckNameHCPGuardian)
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		unhealthyRep.Close(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues)
		return probefw.Result{Infra: fmt.Errorf("list CAPI Clusters: %w", clErr)}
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
		return unhealthyRep.Result(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues, CheckNameHCPGuardian+": ", "; ")
	}

	allPods, err := c.AllPods(ctx)
	if err != nil {
		unhealthyRep.CarryLedger(&c.unhealthyEmitted, CheckNameHCPGuardian)
		rvGapRep.CarryLedger(&c.rvGapEmitted, CheckNameHCPGuardian)
		pkiRep.CarryLedger(&c.pkiExpiryEmitted, CheckNameHCPGuardian)
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		konnPoisonedRep.CarryLedger(&c.konnPoisonedEmitted, CheckNameHCPGuardian)
		closeSideReports()
		unhealthyRep.Close(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues)
		return probefw.Result{Infra: fmt.Errorf("list pods for k0smotron HCP audit: %w", err)}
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

	emitter := k8sevents.NewEventEmitter(
		c.CS, log, &c.eventCooldown, hcpEventCooldown, hcpMaxEventsSweep, CheckNameHCPGuardian, now)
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
		c.auditCertificateRefs(ctx, log, kcp, clusterKey, now, &unhealthyRep, &pkiRep, emitter, liveKeys)

		// 3. Per-pod watch-cache RV probe, container status & bounded log scan.
		hcpPods := selectHCPPods(kcp, clusterName, podsByNS[ns])
		if len(hcpPods) == 0 {
			continue
		}
		restCfg, cfgErr := c.loadClusterKubeconfig(ctx, ns, clusterName, kcp.GetName())
		if cfgErr != nil {
			log.Error(cfgErr, "k0smotron kubeconfig unavailable — skipping RV probe",
				"cluster", clusterKey)
			unhealthyRep.InfraErr(fmt.Errorf("cluster %s kubeconfig: %w", clusterKey, cfgErr))
			for _, pod := range hcpPods {
				activeProbeKeys[clusterKey+"/"+pod.Name] = true
			}
			for k, lv := range c.rvGapEmitted.Last() {
				if len(lv) > 0 && lv[0] == clusterKey {
					rvGapRep.Carry(k, lv)
				}
			}
			unhealthyRep.CarryLedgerWhere(&c.unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == clusterKey &&
					(lv[2] == reasonWatchCacheWedged || lv[2] == reasonKonnPoisoned || lv[2] == reasonKonnSiteOutage)
			})
			c.carryKonnPoisonedForCluster(clusterKey, &konnPoisonedRep)
		} else {
			port := kcpAPIPort(kcp)
			outcomes := c.probeClusterPods(ctx, log, clusterKey, hcpPods, port, restCfg, activeProbeKeys, &rvGapRep)
			c.reconcileWedgeHeals(ctx, log, clusterKey, hcpPods, outcomes, now, &unhealthyRep, emitter)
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

	c.auditKMCMemoryPressure(ctx, log, now, podsByNS, filteredKCPs, pausedClusters, &unhealthyRep, &memRatioRep, emitter)

	// Prune gone pods from probeStates.
	for key := range c.probeStates {
		if !activeProbeKeys[key] {
			delete(c.probeStates, key)
		}
	}

	// 4. Bounded parallel log-tail signature scan for ccm-lease-loss, kine TTL,
	// and Konnectivity backend churn corroboration.
	if len(podsToLogScan) > 0 {
		c.scanHCPLogs(ctx, log, podsToLogScan, now, &unhealthyRep, emitter)
	}

	// 4b. Direct per-pod Konnectivity tunnel health probe + fenced recovery.
	c.reconcileKonnectivityHealth(ctx, log, konnTargets, pausedClusters, activePodUIDs, now, &unhealthyRep, &konnPoisonedRep, emitter)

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
	return unhealthyRep.Result(&c.unhealthyEmitted, hcpUnhealthyGauge.DeleteLabelValues, CheckNameHCPGuardian+": ", "; ")
}

func (c *HCPGuardianCheck) escalateIssue(ctx context.Context, now time.Time, dedupeKey, severity, reason, targetKind, targetNS, targetName, summary, hint string) {
	if c.escalateCooldown.CooledDown(dedupeKey, hcpEscalateCooldown, now) {
		return
	}
	c.escalateCooldown.Stamp(dedupeKey, now)
	heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameHCPGuardian,
		Severity:          severity,
		GuardrailReason:   reason,
		TargetKind:        targetKind,
		TargetNamespace:   targetNS,
		TargetName:        targetName,
		EvidenceSummary:   summary,
		ManualRunbookHint: hint,
	})
}

func (c *HCPGuardianCheck) auditKMCMemoryPressure(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	podsByNS map[string][]*corev1.Pod,
	filteredKCPs []*unstructured.Unstructured,
	pausedClusters map[string]bool,
	unhealthyRep, memRatioRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) {
	type kmcPodTarget struct {
		pod        *corev1.Pod
		clusterKey string
		limits     map[string]float64
	}

	targets := make(map[string]kmcPodTarget)
	for _, kcp := range filteredKCPs {
		ns := kcp.GetNamespace()
		clusterName := kcpClusterName(kcp)
		clusterKey := ns + "/" + clusterName
		for _, pod := range selectHCPPods(kcp, clusterName, podsByNS[ns]) {
			if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
				continue
			}
			podCluster := cmp.Or(pod.Labels[kube.CAPIClusterLabel], pod.Labels["cluster"], clusterName)
			if kube.HasCAPIPausedAnno(ctx, pod) || pausedClusters[ns+"/"+podCluster] {
				continue
			}
			limits := make(map[string]float64, len(pod.Spec.Containers))
			for i := range pod.Spec.Containers {
				ctr := &pod.Spec.Containers[i]
				if q, ok := ctr.Resources.Limits[corev1.ResourceMemory]; ok && q.Value() > 0 {
					limits[ctr.Name] = float64(q.Value())
				}
			}
			targets[pod.Namespace+"/"+pod.Name] = kmcPodTarget{
				pod:        pod,
				clusterKey: clusterKey,
				limits:     limits,
			}
		}
	}
	if len(targets) == 0 {
		return
	}

	nsFilter := `namespace=~"kmc-.*"`
	if len(c.targetNamespaces) > 0 {
		nsList := make([]string, 0, len(c.targetNamespaces))
		for ns := range c.targetNamespaces {
			nsList = append(nsList, ns)
		}
		slices.Sort(nsList)
		nsFilter = fmt.Sprintf(`namespace=~"%s"`, strings.Join(nsList, "|"))
	}

	usageQuery := fmt.Sprintf(`max by (namespace, pod, container) (container_memory_working_set_bytes{%s,container!="",container!="POD"})`, nsFilter)
	usageSamples, err := c.PromQuery(ctx, usageQuery)
	if err != nil {
		// Prom unavailable is non-fatal for HCP Guardian: carry held memory
		// gauges without turning healthy cluster sweeps into Infra errors.
		log.V(1).Info("k0smotron kmc pod memory metrics unavailable — carrying prior state", "error", err)
		unhealthyRep.CarryLedgerWhere(&c.unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == reasonMemoryPressure
		})
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		return
	}
	if len(usageSamples) == 0 {
		return
	}

	promLimits := make(map[string]map[string]float64)
	limitQuery := fmt.Sprintf(`max by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory",%s})`, nsFilter)
	if limitSamples, lerr := c.PromQuery(ctx, limitQuery); lerr == nil {
		for _, ls := range limitSamples {
			if math.IsNaN(ls.Value) || math.IsInf(ls.Value, 0) || ls.Value <= 0 {
				continue
			}
			key := ls.Metric["namespace"] + "/" + ls.Metric["pod"]
			ctr := ls.Metric["container"]
			if ctr == "" || ls.Metric["namespace"] == "" || ls.Metric["pod"] == "" {
				continue
			}
			if promLimits[key] == nil {
				promLimits[key] = make(map[string]float64)
			}
			promLimits[key][ctr] = ls.Value
		}
	}

	type podMemMax struct {
		target    kmcPodTarget
		ratio     float64
		container string
		usedBytes float64
		limBytes  float64
	}
	maxByPod := make(map[string]podMemMax)
	for _, s := range usageSamples {
		podNS := s.Metric["namespace"]
		podName := s.Metric["pod"]
		ctr := s.Metric["container"]
		if podNS == "" || podName == "" || ctr == "" || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
			continue
		}
		podKey := podNS + "/" + podName
		tgt, ok := targets[podKey]
		if !ok {
			continue
		}
		lim := tgt.limits[ctr]
		if pl, ok := promLimits[podKey]; ok && pl[ctr] > 0 {
			lim = pl[ctr]
		}
		if lim <= 0 {
			continue
		}
		ratio := s.Value / lim
		if cur, exists := maxByPod[podKey]; !exists || ratio > cur.ratio {
			maxByPod[podKey] = podMemMax{
				target:    tgt,
				ratio:     ratio,
				container: ctr,
				usedBytes: s.Value,
				limBytes:  lim,
			}
		}
	}

	podKeys := make([]string, 0, len(maxByPod))
	for k := range maxByPod {
		podKeys = append(podKeys, k)
	}
	slices.Sort(podKeys)
	for _, podKey := range podKeys {
		info := maxByPod[podKey]
		pod := info.target.pod
		clusterKey := info.target.clusterKey
		memRatioRep.Set(hcpPodMemoryRatioGauge, info.ratio, clusterKey+"/"+pod.Name, []string{clusterKey, pod.Name})
		if info.ratio < hcpMemoryPressureRatio {
			continue
		}

		msg := fmt.Sprintf("kmc pod %s/%s container %s memory working_set %.1f%% of limit (%.0fMi/%.0fMi >= 80%%)",
			pod.Namespace, pod.Name, info.container, info.ratio*100, info.usedBytes/(1<<20), info.limBytes/(1<<20))
		key := clusterKey + "/" + pod.Name + "/" + reasonMemoryPressure
		unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, pod.Name, reasonMemoryPressure}, msg)
		emitter.Emit(ctx, key, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: eventReasonUnhealthy,
			Note:   msg,
		})
		severity := "warning"
		if info.ratio >= 0.90 {
			severity = "critical"
		}
		c.escalateIssue(ctx, now, "mem/"+podKey, severity, reasonMemoryPressure,
			"Pod", pod.Namespace, pod.Name, msg,
			fmt.Sprintf("Inspect memory growth and raise container limit or reduce object churn on kmc pod %s/%s", pod.Namespace, pod.Name))
	}
}

func (c *HCPGuardianCheck) loadPausedCAPIClusters(ctx context.Context, log logr.Logger) (map[string]bool, error) {
	paused := map[string]bool{}
	for _, gvr := range k8smeta.CAPIClusterGVRs {
		items, err := c.SafeAllUnstructured(ctx, gvr)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			if apierrors.IsForbidden(err) {
				log.V(1).Info("CAPI Cluster list skipped (403) — using per-object paused annotations only",
					"gvr", gvr.String(), "error", err)
				continue
			}
			return nil, err
		}
		for i := range items {
			cl := &items[i]
			if !c.matchesNamespace(cl.GetNamespace()) {
				continue
			}
			if kube.CAPIClusterPaused(ctx, cl) {
				paused[cl.GetNamespace()+"/"+cl.GetName()] = true
			}
		}
		if len(items) > 0 {
			break
		}
	}
	return paused, nil
}

func filterUnpausedCAPI(ctx context.Context, objs []*unstructured.Unstructured, pausedClusters map[string]bool, fallbackObjName bool) []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(objs))
	for _, obj := range objs {
		fallback := ""
		if fallbackObjName {
			fallback = obj.GetName()
		}
		if kube.IsCAPIObjOrClusterPaused(ctx, obj, pausedClusters, fallback) {
			continue
		}
		out = append(out, obj)
	}
	return out
}

func (c *HCPGuardianCheck) pruneClients(active map[string]bool) {
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	for k, entry := range c.clusterClient {
		if active != nil && active[k] {
			continue
		}
		if entry.client != nil {
			entry.client.CloseIdleConnections()
		}
		delete(c.clusterClient, k)
	}
}

func kcpClusterName(kcp *unstructured.Unstructured) string {
	if c := kcp.GetLabels()["cluster.x-k8s.io/cluster-name"]; c != "" {
		return c
	}
	return kcp.GetName()
}

func (c *HCPGuardianCheck) listFirstNonEmptyGVR(ctx context.Context, gvrs []schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	var (
		anyAvail bool
		firstErr error
	)
	for _, gvr := range gvrs {
		items, err := c.SafeAllUnstructured(ctx, gvr)
		if err == nil {
			anyAvail = true
			if len(items) > 0 {
				return items, nil
			}
			continue
		}
		if kube.IsCRDAbsent(err) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return nil, err
	}
	if anyAvail {
		return nil, nil
	}
	return nil, firstErr
}

func remoteMachineClusterName(rm *unstructured.Unstructured) string {
	if c := rm.GetLabels()["cluster.x-k8s.io/cluster-name"]; c != "" {
		return c
	}
	return rm.GetNamespace()
}

func kcpAPIPort(kcp *unstructured.Unstructured) string {
	if p, ok := k8smeta.NestedInt64(kcp.Object, "spec", "service", "apiPort"); ok && p > 0 && p <= 65535 {
		return strconv.FormatInt(p, 10)
	}
	return defaultHCPPort
}

func kcpReady(kcp *unstructured.Unstructured) bool {
	if cond, ok := k8smeta.ConditionOf(kcp.Object, "Available"); ok {
		return cond.Status == "True"
	}
	if r, ok := k8smeta.NestedBool(kcp.Object, "status", "ready"); ok && r {
		return true
	}
	if cond, ok := k8smeta.ConditionOf(kcp.Object, "Ready"); ok && cond.Status == "True" {
		return true
	}
	return false
}

func remoteMachineReady(rm *unstructured.Unstructured) bool {
	if r, ok := k8smeta.NestedBool(rm.Object, "status", "ready"); ok && r {
		return true
	}
	if p, ok := k8smeta.NestedBool(rm.Object, "status", "initialization", "provisioned"); ok && p {
		return true
	}
	if cond, ok := k8smeta.ConditionOf(rm.Object, "Ready"); ok && cond.Status == "True" {
		return true
	}
	return false
}

func selectHCPPods(kcp *unstructured.Unstructured, clusterName string, nsPods []*corev1.Pod) []*corev1.Pod {
	kcpName := kcp.GetName()
	kmcName := "kmc-" + clusterName
	var out []*corev1.Pod
	for _, pod := range nsPods {
		if pod.Labels["cnpg.io/cluster"] != "" || pod.Labels["postgresql.cnpg.io/cluster"] != "" {
			continue
		}
		capiCluster := pod.Labels["cluster.x-k8s.io/cluster-name"]
		if capiCluster != "" && capiCluster != clusterName {
			continue
		}
		k0sCluster := pod.Labels["cluster"]
		if k0sCluster != "" && k0sCluster != kcpName && k0sCluster != clusterName && k0sCluster != kmcName {
			continue
		}
		hasIdentity := capiCluster != "" || k0sCluster != ""
		matched := false
		if hasIdentity {
			if pod.Labels["app"] == "k0smotron" ||
				(capiCluster == clusterName && strings.HasPrefix(pod.Name, "kmc-")) {
				matched = true
			}
		} else if strings.HasPrefix(pod.Name, kmcName+"-") ||
			strings.HasPrefix(pod.Name, "kmc-"+kcpName+"-") {
			matched = true
		}
		if matched {
			out = append(out, pod)
		}
	}
	slices.SortFunc(out, func(a, b *corev1.Pod) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
