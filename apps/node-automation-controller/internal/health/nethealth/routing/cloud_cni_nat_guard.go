// cloud_cni_nat_guard.go — health check "cloud-cni-nat-guard" (Wave 14B.2):
// presence-gated guard detecting AWS VPC CNI IPAM exhaustion/aws-node wedges
// and Cloud NAT / SNAT port exhaustion:
//  1. kube-system/aws-node DaemonSet pods unready >= 5m on Ready nodes.
//  2. FailedCreatePodSandBox events with IPAM/subnet exhaustion messages within 15m.
//  3. PromQL awscni_assigned_ip_addresses / awscni_total_ip_addresses >= 90% and
//     Cloud NAT port allocation errors / dropped packets (AWS NAT GW / GCP Cloud NAT).
//
// Emits node_automation_cloud_cni_nat_degraded{component,target,reason} and
// cooldown-deduped Warning Event CloudCNINATDegraded.
//
// Remediation:
//   - Default-ON (NODE_AUTOMATION_AWS_CNI_BOUNCE_ENABLED, default true): bounces at
//     most 1 wedged aws-node pod per sweep (DeletePodHealOnNode, 30m cooldown,
//     TargetBreaker, budget, dry-run) and reaps terminal pods holding IPs on
//     IP-exhausted nodes (cap 20/node, 30m cooldown, garbage collection).
//   - Default-ON (NODE_AUTOMATION_AWS_CNI_TAINT_ENABLED, default true; opt-out with "false"): applies temporary
//     PreferNoSchedule taint passiontech.dev/aws-cni-ipam-exhausted on affected
//     worker nodes during subnet IP exhaustion, and untaints unconditionally once
//     recovered.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCloudCNINATGuard is the registry check name for cloud-cni-nat-guard.
	CheckNameCloudCNINATGuard = "cloud-cni-nat-guard"

	cloudCNIBounceEnv = "NODE_AUTOMATION_AWS_CNI_BOUNCE_ENABLED"
	cloudCNITaintEnv  = "NODE_AUTOMATION_AWS_CNI_TAINT_ENABLED"

	cloudCNITaintKey   = kube.TaintAWSCNIIPAMExhausted
	cloudCNITaintValue = "true"

	cloudCNIComponentAWSNode  = "aws-node"
	cloudCNIComponentCloudNAT = "cloud-nat"

	cloudCNIReasonPodUnready        = "ipamd_pod_unready"
	cloudCNIReasonIPAMExhausted     = "ipam_exhausted"
	cloudCNIReasonSubnetExhausted   = "subnet_ip_exhausted"
	cloudCNIReasonIPAMHighUtil      = "ipam_utilization_high"
	cloudCNIReasonNATPortAllocError = "nat_port_allocation_errors"
	cloudCNIReasonNATDroppedPackets = "nat_dropped_packets"
	cloudCNIEventReason             = "CloudCNINATDegraded"

	cloudCNIPersistMinAge  = 5 * time.Minute
	cloudCNIEventWindow    = 15 * time.Minute
	cloudCNIHealCooldown   = 30 * time.Minute
	cloudCNITaintCooldown  = 30 * time.Minute
	cloudCNIEventCooldown  = 30 * time.Minute
	cloudCNIMaxEventsSweep = 20
	cloudCNIMaxReaps       = 20
	cloudCNIHighUtilRatio  = 0.90

	cloudCNIAssignedIPsPromQL = `sum by (node, instance) (awscni_assigned_ip_addresses)`
	cloudCNITotalIPsPromQL    = `sum by (node, instance) (awscni_total_ip_addresses)`
	cloudCNIAWSNATPromQL      = `sum by (nat_gateway_id, gateway_name, instance) (aws_natgateway_error_port_allocation_sum) > 0`
	cloudCNIGCPNATPromQL      = `sum by (gateway_name, router_id, instance) (nat_dropped_sent_packets_count) > 0`
)

var cloudCNINATDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cloud_cni_nat_degraded",
	Help: "1 while AWS CNI IPAM or Cloud NAT/SNAT port allocation is degraded.",
}, []string{"component", "target", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(cloudCNINATDegradedGauge)
}

type cloudCNIFinding struct {
	component string
	target    string
	reason    string
	detail    string
	ns        string
	regarding corev1.ObjectReference
}

type cloudCNINATGuardCheck struct {
	*probefw.Deps

	bounceEnabled bool
	taintEnabled  bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewCloudCNINATGuardCheck constructs the cloud-cni-nat-guard check, resolving
// NODE_AUTOMATION_AWS_CNI_BOUNCE_ENABLED (default true) and
// NODE_AUTOMATION_AWS_CNI_TAINT_ENABLED (default true) once at startup.
func NewCloudCNINATGuardCheck(d *probefw.Deps) probefw.Check {
	return &cloudCNINATGuardCheck{
		Deps:          d,
		bounceEnabled: envx.Gate(cloudCNIBounceEnv, true),
		taintEnabled:  envx.Gate(cloudCNITaintEnv, true),
	}
}

func (c *cloudCNINATGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, cloudCNIEventCooldown, cloudCNIMaxEventsSweep, cmp.Or(c.Name, CheckNameCloudCNINATGuard), now)

	var rep probefw.SweepReport
	var findings []cloudCNIFinding
	liveFirstSeen := map[string]bool{}

	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil {
		if !apierrors.IsForbidden(nodeErr) {
			rep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
		}
		rep.CarryLedgerWhere(&c.emitted, "node list skipped", func(_ string, lv []string) bool {
			return len(lv) > 2 && (lv[2] == cloudCNIReasonPodUnready || lv[2] == cloudCNIReasonSubnetExhausted)
		})
	}
	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "pod list skipped", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == cloudCNIComponentAWSNode
		})
		if !apierrors.IsForbidden(podErr) {
			rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
	}
	events, evErr := c.AllEvents(ctx)
	if evErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "event list skipped", func(_ string, lv []string) bool {
			return len(lv) > 2 && (lv[2] == cloudCNIReasonIPAMExhausted || lv[2] == cloudCNIReasonSubnetExhausted)
		})
		if !apierrors.IsForbidden(evErr) {
			rep.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	nodeNameByIP := make(map[string]string, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
		for _, addr := range nodes[i].Status.Addresses {
			if addr.Address != "" {
				nodeNameByIP[addr.Address] = nodes[i].Name
			}
		}
	}

	awsPodsByNode := map[string]*corev1.Pod{}
	podNodeByRef := map[string]string{}
	if podErr == nil {
		awsPodsByNode, podNodeByRef = indexCloudCNIPods(pods)
	}

	ipamNodes := map[string]bool{}
	subnetNodes := map[string]bool{}
	bounceNodes := map[string]bool{}

	if podErr == nil && len(awsPodsByNode) > 0 {
		findings = c.scanAWSNodePods(now, log, nodeByName, awsPodsByNode, liveFirstSeen, bounceNodes, findings)
	}
	if evErr == nil {
		findings = scanIPAMEvents(now, events, podNodeByRef, ipamNodes, subnetNodes, findings)
	}

	hasCloudCNI := len(awsPodsByNode) > 0
	if !hasCloudCNI {
		for i := range nodes {
			pid := strings.ToLower(strings.TrimSpace(nodes[i].Spec.ProviderID))
			if strings.HasPrefix(pid, "aws://") || strings.HasPrefix(pid, "gce://") {
				hasCloudCNI = true
				break
			}
		}
	}

	carryProm := func(_ string, lv []string) bool {
		return len(lv) > 2 && (lv[0] == cloudCNIComponentCloudNAT || lv[2] == cloudCNIReasonIPAMHighUtil)
	}
	promOK := true
	if hasCloudCNI || nodeErr != nil || podErr != nil {
		queries := []probefw.PromSweepQuery{
			{Name: cloudCNIReasonNATPortAllocError, Query: cloudCNIAWSNATPromQL},
			{Name: cloudCNIReasonNATDroppedPackets, Query: cloudCNIGCPNATPromQL},
		}
		if len(awsPodsByNode) > 0 {
			queries = append(queries,
				probefw.PromSweepQuery{Name: "assigned", Query: cloudCNIAssignedIPsPromQL},
				probefw.PromSweepQuery{Name: "total", Query: cloudCNITotalIPsPromQL},
			)
		}
		sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
			Queries:            queries,
			Report:             &rep,
			Ledger:             &c.emitted,
			CarryPred:          carryProm,
			UnconfiguredReason: "prometheus unconfigured",
			QueryErrorReason:   "prometheus unavailable",
		})
		promOK = sw.OK()
		if promOK {
			findings = c.collectPromMetrics(sw, len(awsPodsByNode) > 0, nodeByName, nodeNameByIP, ipamNodes, findings)
		} else if sw.Unconfigured {
			log.V(1).Info("cloud-cni-nat-guard: prometheus unconfigured — skipping PromQL scans")
		} else {
			log.V(1).Info("cloud-cni-nat-guard: prometheus query failed", "error", sw.Err)
		}
	} else {
		rep.CarryLedgerWhere(&c.emitted, "cloud CNI absent", carryProm)
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if podErr != nil && strings.HasPrefix(k, "awsnode/") {
			return true
		}
		if !promOK && strings.HasPrefix(k, "prom/") {
			return true
		}
		return false
	})

	slices.SortFunc(findings, func(a, b cloudCNIFinding) int {
		if x := cmp.Compare(a.component, b.component); x != 0 {
			return x
		}
		if x := cmp.Compare(a.target, b.target); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		key := f.component + "/" + f.target + "/" + f.reason
		rep.Emit(cloudCNINATDegradedGauge, key, []string{f.component, f.target, f.reason}, f.detail)
		if !em.Capped() {
			c.emitWarning(ctx, em, f)
		}
	}

	if c.bounceEnabled && nodeErr == nil && podErr == nil {
		c.maybeBounceAWSNode(ctx, log, now, nodeByName, awsPodsByNode, bounceNodes)
		c.reapTerminalPodsOnIPAMNodes(ctx, log, now, ipamNodes)
	}
	if nodeErr == nil && evErr == nil {
		c.reconcileSubnetTaints(ctx, log, now, nodes, subnetNodes)
	}

	return rep.Result(&c.emitted, cloudCNINATDegradedGauge.DeleteLabelValues,
		"cloud CNI/NAT degraded: ", ", ")
}

func indexCloudCNIPods(pods []corev1.Pod) (awsPodsByNode map[string]*corev1.Pod, podNodeByRef map[string]string) {
	awsPodsByNode = map[string]*corev1.Pod{}
	podNodeByRef = make(map[string]string, len(pods))
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != "" {
			podNodeByRef[p.Namespace+"/"+p.Name] = p.Spec.NodeName
		}
		if p.DeletionTimestamp != nil || p.Namespace != metav1.NamespaceSystem || p.Spec.NodeName == "" {
			continue
		}
		ctrl := metav1.GetControllerOf(p)
		if ctrl != nil && ctrl.Kind == "DaemonSet" && ctrl.Name == cloudCNIComponentAWSNode {
			awsPodsByNode[p.Spec.NodeName] = p
		}
	}
	return awsPodsByNode, podNodeByRef
}

func (c *cloudCNINATGuardCheck) scanAWSNodePods(
	now time.Time,
	log logr.Logger,
	nodeByName map[string]*corev1.Node,
	awsPodsByNode map[string]*corev1.Pod,
	liveFirstSeen map[string]bool,
	bounceNodes map[string]bool,
	findings []cloudCNIFinding,
) []cloudCNIFinding {
	for nodeName, pod := range awsPodsByNode {
		if n := nodeByName[nodeName]; n != nil && !kube.NodeReady(n) {
			continue
		}
		if pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod) {
			continue
		}
		fsKey := "awsnode/" + nodeName
		liveFirstSeen[fsKey] = true
		if !probefw.Persisted(&c.firstSeen, fsKey, now, cloudCNIPersistMinAge, log) {
			continue
		}
		bounceNodes[nodeName] = true
		findings = append(findings, cloudCNIFinding{
			component: cloudCNIComponentAWSNode,
			target:    nodeName,
			reason:    cloudCNIReasonPodUnready,
			detail:    fmt.Sprintf("aws-node pod %s/%s on node %s unready >=%s", pod.Namespace, pod.Name, nodeName, cloudCNIPersistMinAge),
			ns:        metav1.NamespaceSystem,
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
		})
	}
	return findings
}

func scanIPAMEvents(
	now time.Time,
	events []corev1.Event,
	podNodeByRef map[string]string,
	ipamNodes map[string]bool,
	subnetNodes map[string]bool,
	findings []cloudCNIFinding,
) []cloudCNIFinding {
	seenTargetReason := map[string]bool{}
	for i := range events {
		ev := &events[i]
		if ev.Reason != "FailedCreatePodSandBox" {
			continue
		}
		evTime := cloudCNIEventTime(ev)
		if !evTime.IsZero() && now.Sub(evTime) > cloudCNIEventWindow {
			continue
		}
		isSubnet, isIPAM := classifyIPAMMessage(ev.Message)
		if !isIPAM {
			continue
		}
		node := cmp.Or(ev.Source.Host, podNodeByRef[ev.InvolvedObject.Namespace+"/"+ev.InvolvedObject.Name])
		target := cmp.Or(node, ev.InvolvedObject.Namespace+"/"+ev.InvolvedObject.Name)
		reason := cloudCNIReasonIPAMExhausted
		if isSubnet {
			reason = cloudCNIReasonSubnetExhausted
			if node != "" {
				subnetNodes[node] = true
			}
		}
		if node != "" {
			ipamNodes[node] = true
		}
		dedup := target + "/" + reason
		if seenTargetReason[dedup] {
			continue
		}
		seenTargetReason[dedup] = true
		findings = append(findings, cloudCNIFinding{
			component: cloudCNIComponentAWSNode,
			target:    target,
			reason:    reason,
			detail:    fmt.Sprintf("FailedCreatePodSandBox (%s): %s", reason, ev.Message),
			ns:        cmp.Or(ev.InvolvedObject.Namespace, metav1.NamespaceDefault),
			regarding: ev.InvolvedObject,
		})
	}
	return findings
}

func cloudCNIEventTime(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	return ev.CreationTimestamp.Time
}

func classifyIPAMMessage(msg string) (isSubnet bool, isIPAM bool) {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "insufficientfreeaddressesinsubnet") {
		return true, true
	}
	for _, sig := range []string{
		"failed to assign an ip address",
		"no available ip",
		"ipamd",
		"too many pods",
		"addresspoolexhausted",
	} {
		if strings.Contains(lower, sig) {
			return false, true
		}
	}
	return false, false
}

func cloudCNINormalizeNodeTarget(nodeLabel, inst string, nodeByName map[string]*corev1.Node, nodeNameByIP map[string]string) (target string, nodeName string) {
	if n := strings.TrimSpace(nodeLabel); n != "" {
		return n, n
	}
	raw := strings.TrimSpace(inst)
	if raw == "" {
		return "", ""
	}
	var host string
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else {
		host = strings.Trim(raw, "[]")
	}
	if nodeByName[host] != nil {
		return host, host
	}
	if mapped := nodeNameByIP[host]; mapped != "" {
		return mapped, mapped
	}
	return host, ""
}

func (c *cloudCNINATGuardCheck) collectPromMetrics(
	sw probefw.PromSweepResult,
	hasAWSNode bool,
	nodeByName map[string]*corev1.Node,
	nodeNameByIP map[string]string,
	ipamNodes map[string]bool,
	findings []cloudCNIFinding,
) []cloudCNIFinding {
	if hasAWSNode {
		assignedRes, _ := sw.ByName("assigned")
		totalRes, _ := sw.ByName("total")
		totalByNode := map[string]float64{}
		for _, s := range totalRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			target, _ := cloudCNINormalizeNodeTarget(s.Node(), s.Label("instance"), nodeByName, nodeNameByIP)
			if target != "" {
				totalByNode[target] = s.Value
			}
		}
		for _, s := range assignedRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
				continue
			}
			target, resolvedNode := cloudCNINormalizeNodeTarget(s.Node(), s.Label("instance"), nodeByName, nodeNameByIP)
			tot := totalByNode[target]
			if target == "" || tot <= 0 {
				continue
			}
			ratio := s.Value / tot
			if ratio < cloudCNIHighUtilRatio {
				continue
			}
			if resolvedNode != "" {
				ipamNodes[resolvedNode] = true
			}
			findings = append(findings, cloudCNIFinding{
				component: cloudCNIComponentAWSNode,
				target:    target,
				reason:    cloudCNIReasonIPAMHighUtil,
				detail:    fmt.Sprintf("aws-node IPAM utilization %.0f%% (%.0f/%.0f) >= 90%% on %s", ratio*100, s.Value, tot, target),
				ns:        metav1.NamespaceDefault,
				regarding: corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: target},
			})
		}
	}

	for _, reason := range []string{cloudCNIReasonNATPortAllocError, cloudCNIReasonNATDroppedPackets} {
		res, _ := sw.ByName(reason)
		seen := map[string]bool{}
		for _, s := range res.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			target := cmp.Or(strings.TrimSpace(s.Label("nat_gateway_id", "gateway_name", "router_id", "instance")), "cluster")
			if seen[target] {
				continue
			}
			seen[target] = true
			findings = append(findings, cloudCNIFinding{
				component: cloudCNIComponentCloudNAT,
				target:    target,
				reason:    reason,
				detail:    fmt.Sprintf("Cloud NAT %s value=%.2f on %s", reason, s.Value, target),
				ns:        metav1.NamespaceDefault,
				regarding: corev1.ObjectReference{APIVersion: "v1", Kind: "Namespace", Name: metav1.NamespaceSystem},
			})
		}
	}
	return findings
}

func (c *cloudCNINATGuardCheck) emitWarning(ctx context.Context, em *k8sevents.EventEmitter, f cloudCNIFinding) bool {
	cdKey := "cloudcninat." + f.component + "." + f.target + "." + f.reason
	evNS := cmp.Or(f.ns, metav1.NamespaceDefault)
	if f.regarding.Namespace == "" {
		evNS = metav1.NamespaceDefault
	}
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: evNS,
		Regarding: f.regarding,
		Reason:    cloudCNIEventReason,
		Note:      f.detail,
	})
}

func (c *cloudCNINATGuardCheck) maybeBounceAWSNode(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	awsPodsByNode map[string]*corev1.Pod,
	bounceNodes map[string]bool,
) {
	if len(bounceNodes) == 0 {
		return
	}
	candidates := make([]string, 0, len(bounceNodes))
	for nodeName := range bounceNodes {
		candidates = append(candidates, nodeName)
	}
	slices.Sort(candidates)
	for _, nodeName := range candidates {
		node := nodeByName[nodeName]
		pod := awsPodsByNode[nodeName]
		if node == nil || !kube.NodeReady(node) || pod == nil || pod.DeletionTimestamp != nil {
			continue
		}
		targetKey := kube.PodControllerKey(pod)
		if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" {
			targetKey += "/" + nodeName
		}
		selfHealKey := probefw.SelfHealKey(CheckNameCloudCNINATGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, cloudCNIHealCooldown, now) {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCloudCNINATGuard, targetKey, now); !allowed {
			log.Info("DEFER: aws-node bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName, "reason", reason)
			continue
		}
		if c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCloudCNINATGuard, TargetKey: targetKey, Pod: pod, Cooldown: cloudCNIHealCooldown, Now: now, Scope: heal.ScopeNode}) {
			return
		}
		c.RefundTarget(ctx, CheckNameCloudCNINATGuard, targetKey, now)
		if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)) {
			return
		}
	}
}

func (c *cloudCNINATGuardCheck) reapTerminalPodsOnIPAMNodes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ipamNodes map[string]bool,
) {
	if len(ipamNodes) == 0 {
		return
	}
	nodeNames := make([]string, 0, len(ipamNodes))
	for n := range ipamNodes {
		nodeNames = append(nodeNames, n)
	}
	slices.Sort(nodeNames)
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)
	for _, node := range nodeNames {
		key := probefw.SelfHealKey(CheckNameCloudCNINATGuard, "reap/"+node)
		if c.Heals.CooledDown(key, cloudCNIHealCooldown, now) {
			continue
		}
		pods, err := c.PodsOnNode(ctx, node)
		if err != nil {
			c.IncError(ctx)
			log.Info("WARN: list pods failed — aws-cni terminal reap deferred", "node", node, "error", err)
			continue
		}
		reaped := 0
		for _, pod := range pods {
			if pod.DeletionTimestamp != nil ||
				(pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed) {
				continue
			}
			if reaped >= cloudCNIMaxReaps {
				break
			}
			var rawErr error
			executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    pod,
				Action: "reap-terminal-pod",
				Now:    now,
				Policy: c.Policy,
			}, func(dctx context.Context) error {
				rawErr = c.CS.CoreV1().Pods(pod.Namespace).Delete(dctx, pod.Name,
					kube.UIDDeleteOptions(pod.UID, ""))
				return rawErr
			})
			switch {
			case apierrors.IsNotFound(rawErr), apierrors.IsConflict(rawErr):
				kube.MarkPodDeleted(ctx, pod.UID)
				c.Census.MarkPodDeleted(pod.UID)
			case derr != nil:
				c.IncError(ctx)
				log.Error(derr, "terminal pod reap failed", "pod", pod.Namespace+"/"+pod.Name)
			case executed:
				kube.MarkPodDeleted(ctx, pod.UID)
				c.Census.MarkPodDeleted(pod.UID)
				reaped++
			}
		}
		if reaped > 0 {
			c.Heals.Stamp(key, now)
			log.Info("REAP: deleted terminal pods on aws-cni IP-exhausted node", "node", node, "count", reaped)
		}
	}
}

func (c *cloudCNINATGuardCheck) reconcileSubnetTaints(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	subnetNodes map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)
	untainted := false
	tainted := false

	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		hasTaint := kube.HasTaint(n.Spec.Taints, cloudCNITaintKey)
		if subnetNodes[n.Name] {
			if !c.taintEnabled || hasTaint {
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameCloudCNINATGuard, "taint/"+n.Name)
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeNode, NodeName: n.Name, Heals: &c.Heals, Key: healKey, Cooldown: cloudCNITaintCooldown, Now: now})
			if unverifiable {
				c.IncError(ctx)
				continue
			}
			if !proceed {
				continue
			}
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           n,
				Action:        "taint-aws-cni-ipam-exhausted",
				Now:           now,
				Policy:        c.Policy,
				BudgetGranted: true,
			}, func(pctx context.Context) error {
				return kube.TaintNode(pctx, c.CS, n.Name, cloudCNITaintKey, cloudCNITaintValue, corev1.TaintEffectPreferNoSchedule)
			})
			if err != nil {
				c.IncError(ctx)
				log.Error(err, "aws-cni subnet taint failed", "node", n.Name)
				continue
			}
			if executed {
				c.Heals.Stamp(healKey, now)
				tainted = true
				log.Info("TAINT: applied aws-cni subnet exhaustion PreferNoSchedule taint", "node", n.Name)
			}
		} else if hasTaint {
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    n,
				Action: "untaint-aws-cni-ipam-exhausted",
				Now:    now,
				Policy: c.Policy,
			}, func(pctx context.Context) error {
				return kube.UntaintNode(pctx, c.CS, n.Name, cloudCNITaintKey)
			})
			if err != nil {
				c.IncError(ctx)
				log.Error(err, "aws-cni subnet untaint failed", "node", n.Name)
				continue
			}
			if executed {
				c.Heals.Forget(probefw.SelfHealKey(CheckNameCloudCNINATGuard, "taint/"+n.Name))
				untainted = true
				log.Info("UNTAINT: removed aws-cni subnet exhaustion taint", "node", n.Name)
			}
		}
	}
	if tainted || untainted {
		c.InvalidateNodes(ctx)
	}
}
