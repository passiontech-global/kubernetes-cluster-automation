// cilium_policy_bgp_guard.go — health check "cilium-policy-bgp-guard" (#70):
// detect-only guard monitoring Cilium policy application health and Cilium BGP
// Control Plane peering state:
//  1. CiliumNetworkPolicy / CiliumClusterwideNetworkPolicy: detects policy
//     application errors via legacy status.nodes.<node>.ok == false AND Cilium
//     1.17+ status.conditions (type=Valid, status=False) /
//     status.derivativePolicies.<k>.ok == false, sustained >= 10m.
//  2. CiliumBGPNodeConfig (v2 / v2alpha1 fallback): detects BGP peers whose
//     status.bgpInstances[].peers[].sessionState != "established" (case-
//     insensitive), sustained >= 5m.
//
// CRD absence (404/NoMatch) skips cleanly and prunes stale series/timers;
// RBAC 403 Forbidden logs at V(1) and carries held series without failing or
// incrementing error counters.
package cilium

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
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
	// CheckNameCiliumPolicyBGPGuard is the registry check name for #5B/#70.
	CheckNameCiliumPolicyBGPGuard = "cilium-policy-bgp-guard"

	// EnvCiliumBGPHealEnabled controls automatic single-node GoBGP cilium-agent
	// eviction when exactly 1 node has Connect/Active BGP peers >10m (O2H-2).
	EnvCiliumBGPHealEnabled = "NODE_AUTOMATION_CILIUM_BGP_HEAL_ENABLED"

	ciliumPolicyErrorMinAge  = 10 * time.Minute
	ciliumBGPPeerDownMinAge  = 5 * time.Minute
	ciliumBGPHealMinAge      = 10 * time.Minute
	ciliumBGPHealCooldown    = 30 * time.Minute
	ciliumBGPHealEventReason = "CiliumBGPPeerHealed"
)

var (
	ciliumPolicyErrorGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_policy_error",
		Help: "1 while a CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy has node status errors or Valid=False past 10m.",
	}, []string{"kind", "namespace", "name"})

	ciliumBGPPeerDownGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_bgp_peer_down",
		Help: "1 while a CiliumBGPNodeConfig BGP peer sessionState is not established past 5m.",
	}, []string{"node", "asn", "peer"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumPolicyErrorGauge,
		ciliumBGPPeerDownGauge,
	)
}

type ciliumPolicyBGPGuardCheck struct {
	*probefw.Deps

	bgpHealEnabled bool

	policySeen  state.FirstSeenLedger
	bgpSeen     state.FirstSeenLedger
	bgpHealSeen state.FirstSeenLedger

	policyEmitted state.GaugeLedger[string]
	bgpEmitted    state.GaugeLedger[string]
	envoyGuard    ciliumEnvoyConfigGuard
}

// NewCiliumPolicyBGPGuardCheck builds the cilium-policy-bgp-guard check
// backed by probefw.NewManagedCheck.
func NewCiliumPolicyBGPGuardCheck(d *probefw.Deps) probefw.Check {
	c := &ciliumPolicyBGPGuardCheck{
		Deps:           d,
		bgpHealEnabled: envx.Gate(EnvCiliumBGPHealEnabled, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameCiliumPolicyBGPGuard,
		WhyPrefix: "cilium policy/bgp guard: ",
		Run:       c.run,
	})
}

func (c *ciliumPolicyBGPGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	if r := c.RequireDyn("cilium policy and bgp guard"); r != nil {
		return *r
	}
	log := sc.Log
	now := sc.Now

	var policyRep, bgpRep probefw.SweepReport

	c.scanCiliumPolicies(ctx, log, now, &policyRep, &sc.Report)
	c.scanCiliumBGP(ctx, log, now, &bgpRep, &sc.Report)
	c.envoyGuard.run(ctx, sc, &sc.Report)

	policyRep.Close(&c.policyEmitted, ciliumPolicyErrorGauge.DeleteLabelValues)
	bgpRep.Close(&c.bgpEmitted, ciliumBGPPeerDownGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *ciliumPolicyBGPGuardCheck) scanCiliumPolicies(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	policyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	targets := []struct {
		gvr  schema.GroupVersionResource
		kind string
	}{
		{gvr: k8smeta.GVRCiliumNetworkPolicy, kind: "CiliumNetworkPolicy"},
		{gvr: k8smeta.GVRCiliumClusterwideNetworkPolicy, kind: "CiliumClusterwideNetworkPolicy"},
	}

	policySeenKeep := map[string]bool{}
	holdKinds := map[string]bool{}

	for _, t := range targets {
		items, err := c.AllUnstructured(ctx, t.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			// CRD absent — skip without carrying so stale tuples and timers prune.
			continue
		case apierrors.IsForbidden(err):
			log.V(1).Info(t.kind+" list skipped (403)", "error", err)
			carryPolicyByKind(policyRep, summaryRep, &c.policyEmitted, t.kind)
			holdKinds[t.kind] = true
			continue
		case err != nil:
			summaryRep.InfraErr(fmt.Errorf("list %s: %w", t.kind, err))
			carryPolicyByKind(policyRep, summaryRep, &c.policyEmitted, t.kind)
			holdKinds[t.kind] = true
			continue
		}

		for i := range items {
			u := &items[i]
			detail, since, errored := ciliumPolicyStatusError(u)
			if !errored {
				continue
			}
			ns := u.GetNamespace()
			name := u.GetName()
			key := t.kind + "/" + ns + "/" + name
			persisted := false
			if !since.IsZero() {
				persisted = now.Sub(since) >= ciliumPolicyErrorMinAge
			} else {
				policySeenKeep[key] = true
				persisted = probefw.Persisted(&c.policySeen, key, now, ciliumPolicyErrorMinAge, log)
			}
			if !persisted {
				continue
			}
			policyRep.Flag(ciliumPolicyErrorGauge, key, []string{t.kind, ns, name})
			target := name
			if ns != "" {
				target = ns + "/" + name
			}
			if detail != "" {
				summaryRep.Find(fmt.Sprintf("%s %s (%s)", t.kind, target, detail))
			} else {
				summaryRep.Find(fmt.Sprintf("%s %s", t.kind, target))
			}
		}
	}

	c.policySeen.Prune(func(k string) bool {
		if policySeenKeep[k] {
			return true
		}
		kind, _, _ := strings.Cut(k, "/")
		return holdKinds[kind]
	})
}

func (c *ciliumPolicyBGPGuardCheck) scanCiliumBGP(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	bgpRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	items, _, err := c.AllUnstructuredFirst(ctx, k8smeta.CiliumBGPNodeConfigGVRs)
	switch {
	case kube.IsCRDAbsent(err):
		// CRD absent — prune any stale series and first-seen entries.
		c.bgpSeen.Prune(func(string) bool { return false })
		c.bgpHealSeen.Prune(func(string) bool { return false })
		return
	case apierrors.IsForbidden(err):
		log.V(1).Info("CiliumBGPNodeConfig list skipped (403)", "error", err)
		bgpRep.CarryLedgerTo(&c.bgpEmitted, "ciliumbgpnodeconfig list forbidden (403)", summaryRep, nil)
		return
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list ciliumbgpnodeconfigs: %w", err))
		bgpRep.CarryLedgerTo(&c.bgpEmitted, "ciliumbgpnodeconfig list error", summaryRep, nil)
		return
	}

	bgpSeenKeep := map[string]bool{}
	bgpHealKeep := map[string]bool{}
	downNodes := map[string]bool{}
	stuckStaleNodes := map[string]string{}
	for i := range items {
		cfg := &items[i]
		node := cfg.GetName()
		nodeDownSince := ciliumBGPNodeConditionDownSince(cfg)
		if !nodeDownSince.IsZero() || ciliumBGPNodeHasDownCondition(cfg) {
			downNodes[node] = true
		}
		instances, ok := k8smeta.NestedSlice(cfg.Object, "status", "bgpInstances")
		if !ok {
			continue
		}
		for _, instRaw := range instances {
			inst, ok := instRaw.(map[string]any)
			if !ok {
				continue
			}
			asn := "unknown"
			if n, ok := k8smeta.NestedNumber(inst, "localASN"); ok {
				asn = strconv.FormatInt(n, 10)
			}
			peers, ok := k8smeta.NestedSlice(inst, "peers")
			if !ok {
				continue
			}
			for _, peerRaw := range peers {
				peerMap, ok := peerRaw.(map[string]any)
				if !ok {
					continue
				}
				sessionState, _ := k8smeta.NestedString(peerMap, "sessionState")
				if strings.EqualFold(sessionState, "established") {
					continue
				}
				downNodes[node] = true
				peer, _ := k8smeta.NestedString(peerMap, "peerAddress")
				if peer == "" {
					peer, _ = k8smeta.NestedString(peerMap, "name")
				}
				if peer == "" {
					peer = "unknown"
				}
				since, ok := k8smeta.NestedTime(peerMap, "lastTransitionTime")
				if !ok || since.IsZero() {
					since = nodeDownSince
				}
				key := node + "/" + asn + "/" + peer
				if strings.EqualFold(sessionState, "connect") || strings.EqualFold(sessionState, "active") {
					healElapsed := false
					if !since.IsZero() {
						healElapsed = now.Sub(since) > ciliumBGPHealMinAge
					} else {
						bgpHealKeep[key] = true
						if first, _ := c.bgpHealSeen.Observe(key, now); now.Sub(first) > ciliumBGPHealMinAge {
							healElapsed = true
						}
					}
					if healElapsed {
						if _, seen := stuckStaleNodes[node]; !seen {
							stuckStaleNodes[node] = fmt.Sprintf("asn=%s peer=%s state=%s", asn, peer, sessionState)
						}
					}
				}
				persisted := false
				if !since.IsZero() {
					persisted = now.Sub(since) >= ciliumBGPPeerDownMinAge
				} else {
					bgpSeenKeep[key] = true
					persisted = probefw.Persisted(&c.bgpSeen, key, now, ciliumBGPPeerDownMinAge, log)
				}
				if !persisted {
					continue
				}
				bgpRep.Flag(ciliumBGPPeerDownGauge, key, []string{node, asn, peer})
				stateLabel := sessionState
				if stateLabel == "" {
					stateLabel = "unknown"
				}
				summaryRep.Find(fmt.Sprintf("bgp %s asn=%s peer=%s state=%s", node, asn, peer, stateLabel))
			}
		}
	}

	c.bgpSeen.Prune(func(k string) bool { return bgpSeenKeep[k] })
	c.bgpHealSeen.Prune(func(k string) bool { return bgpHealKeep[k] })

	c.maybeHealSingleNodeGoBGP(ctx, log, now, downNodes, stuckStaleNodes)
}

func (c *ciliumPolicyBGPGuardCheck) maybeHealSingleNodeGoBGP(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	downNodes map[string]bool,
	stuckStaleNodes map[string]string,
) {
	if !c.bgpHealEnabled || len(downNodes) == 0 || len(stuckStaleNodes) == 0 {
		return
	}
	// CRITICAL GUARD: >=2 nodes losing BGP simultaneously signals an upstream
	// TOR/router outage, never a single wedged GoBGP instance — abort immediately.
	if len(downNodes) >= 2 {
		nodes := make([]string, 0, len(downNodes))
		for n := range downNodes {
			nodes = append(nodes, n)
		}
		slices.Sort(nodes)
		log.Info("abort cilium GoBGP heal: >=2 nodes lost BGP peers simultaneously (upstream TOR/router outage guard)",
			"downNodes", nodes)
		return
	}

	var targetNode, detail string
	for n, d := range stuckStaleNodes {
		targetNode, detail = n, d
		break
	}
	if c.CS == nil {
		return
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		log.V(1).Info("skip cilium GoBGP heal: list pods failed", "node", targetNode, "error", err)
		return
	}
	agents := ciliumAgentPodsByNode(pods)
	targetPod := agents[targetNode]
	if targetPod == nil || targetPod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, targetPod.UID) {
		return
	}
	if metav1.GetControllerOf(targetPod) == nil {
		log.Info("skip cilium GoBGP heal: cilium-agent pod has no controller ownerReference",
			"node", targetNode, "pod", targetPod.Namespace+"/"+targetPod.Name)
		return
	}
	readySiblings := 0
	for nodeName, p := range agents {
		if nodeName == targetNode || p == nil || p.DeletionTimestamp != nil {
			continue
		}
		if p.Status.Phase == corev1.PodRunning && kube.PodReadyCond(p) {
			readySiblings++
		}
	}
	if readySiblings < 1 {
		log.Info("skip cilium GoBGP heal: no Ready sibling cilium-agent pod",
			"node", targetNode, "pod", targetPod.Namespace+"/"+targetPod.Name)
		return
	}

	if c.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
		Check:            CheckNameCiliumPolicyBGPGuard,
		HealKey:          probefw.SelfHealKey(CheckNameCiliumPolicyBGPGuard, "bgp/"+targetNode),
		TargetKey:        targetNode,
		Pod:              targetPod,
		Heals:            &c.Heals,
		Cooldown:         ciliumBGPHealCooldown,
		Now:              now,
		Scope:            heal.ScopeNode,
		UseTargetBreaker: true,
	}) == probefw.EvictApplied {
		if evErr := k8sevents.EmitNormalEvent(ctx, c.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("cilium-bgp-heal", targetPod.Namespace+"/"+targetPod.Name, now),
			Namespace: targetPod.Namespace,
			Reason:    ciliumBGPHealEventReason,
			Note: fmt.Sprintf("Evicted cilium-agent pod %s/%s on node %s for single-node GoBGP peer stuck in Connect/Active >%s (%s; %d Ready siblings active)",
				targetPod.Namespace, targetPod.Name, targetNode, ciliumBGPHealMinAge, detail, readySiblings),
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  targetPod.Namespace,
				Name:       targetPod.Name,
				UID:        targetPod.UID,
			},
			ReportingInstance: c.Name,
			Now:               now,
		}); evErr != nil {
			log.Info("WARN: cilium GoBGP heal normal event failed (RBAC?)",
				"pod", targetPod.Namespace+"/"+targetPod.Name, "error", evErr)
		}
	}
}

func carryPolicyByKind(rep, summaryRep *probefw.SweepReport, ledger *state.GaugeLedger[string], kind string) {
	rep.CarryLedgerTo(ledger, kind+" list skipped", summaryRep, func(_ string, lv []string) bool {
		return len(lv) >= 1 && lv[0] == kind
	})
}

func ciliumBGPNodeHasDownCondition(cfg *unstructured.Unstructured) bool {
	cond, ok := k8smeta.ConditionOf(cfg.Object, "BGPPeerDown")
	return ok && strings.EqualFold(cond.Status, "True")
}

func ciliumBGPNodeConditionDownSince(cfg *unstructured.Unstructured) time.Time {
	if cond, ok := k8smeta.ConditionOf(cfg.Object, "BGPPeerDown"); ok &&
		strings.EqualFold(cond.Status, "True") && !cond.LastTransitionTime.IsZero() {
		return cond.LastTransitionTime
	}
	return time.Time{}
}

func earlierTime(cur, candidate time.Time) time.Time {
	if candidate.IsZero() {
		return cur
	}
	if cur.IsZero() || candidate.Before(cur) {
		return candidate
	}
	return cur
}

// ciliumPolicyStatusError inspects both legacy per-node status
// (status.nodes.<node>.ok == false) and Cilium 1.17+ conditions / derivative
// policy status (status.conditions[type=Valid].status == False or
// status.derivativePolicies.<k>.ok == false). It returns the highest-priority
// detail string, the earliest observed error timestamp across all errored
// entries (zero if none carry a timestamp), and whether an error was found.
func ciliumPolicyStatusError(u *unstructured.Unstructured) (detail string, since time.Time, errored bool) {
	if nodesMap, ok := k8smeta.NestedMap(u.Object, "status", "nodes"); ok {
		nodeNames := make([]string, 0, len(nodesMap))
		for k := range nodesMap {
			nodeNames = append(nodeNames, k)
		}
		sort.Strings(nodeNames)
		for _, node := range nodeNames {
			nm, ok := nodesMap[node].(map[string]any)
			if !ok {
				continue
			}
			okVal, hasOK := k8smeta.NestedBool(nm, "ok")
			if hasOK && !okVal {
				errored = true
				if detail == "" {
					errMsg, _ := k8smeta.NestedString(nm, "error")
					if errMsg != "" {
						detail = "node=" + node + ": " + errMsg
					} else {
						detail = "node=" + node + " ok=false"
					}
				}
				if ts, ok := k8smeta.NestedTime(nm, "lastUpdated"); ok {
					since = earlierTime(since, ts)
				}
			}
		}
	}

	if cond, ok := k8smeta.ConditionOf(u.Object, "Valid"); ok && strings.EqualFold(cond.Status, "False") {
		errored = true
		if detail == "" {
			switch {
			case cond.Message != "":
				detail = cond.Message
			case cond.Reason != "":
				detail = cond.Reason
			default:
				detail = "Valid=False"
			}
		}
		since = earlierTime(since, cond.LastTransitionTime)
	}

	if derivMap, ok := k8smeta.NestedMap(u.Object, "status", "derivativePolicies"); ok {
		names := make([]string, 0, len(derivMap))
		for k := range derivMap {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			dm, ok := derivMap[k].(map[string]any)
			if !ok {
				continue
			}
			okVal, hasOK := k8smeta.NestedBool(dm, "ok")
			if hasOK && !okVal {
				errored = true
				if detail == "" {
					errMsg, _ := k8smeta.NestedString(dm, "error")
					if errMsg != "" {
						detail = "derivative=" + k + ": " + errMsg
					} else {
						detail = "derivative=" + k + " ok=false"
					}
				}
				if ts, ok := k8smeta.NestedTime(dm, "lastUpdated"); ok {
					since = earlierTime(since, ts)
				}
			}
		}
	}

	return detail, since, errored
}
