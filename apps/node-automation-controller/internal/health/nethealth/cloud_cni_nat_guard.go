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
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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
	c.eventCooldown.PruneExpired(now, cloudCNIEventCooldown)

	var rep probefw.SweepReport
	var findings []cloudCNIFinding
	liveFirstSeen := map[string]bool{}

	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil {
		rep.InfraErr(nodeErr)
	}
	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == cloudCNIComponentAWSNode
		})
		rep.InfraErr(podErr)
	}
	events, evErr := c.AllEvents(ctx)
	if evErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "event list error", func(_ string, lv []string) bool {
			return len(lv) > 2 && (lv[2] == cloudCNIReasonIPAMExhausted || lv[2] == cloudCNIReasonSubnetExhausted)
		})
		rep.InfraErr(evErr)
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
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

	promOK := true
	if _, epErr := c.PromEndpointCtx(ctx); epErr != nil {
		promOK = false
		log.V(1).Info("cloud-cni-nat-guard: prometheus unconfigured — skipping PromQL scans", "error", epErr)
		rep.CarryLedgerWhere(&c.emitted, "prometheus unconfigured", func(_ string, lv []string) bool {
			return len(lv) > 2 && (lv[0] == cloudCNIComponentCloudNAT || lv[2] == cloudCNIReasonIPAMHighUtil)
		})
	} else {
		promFindings, promErr := c.scanPromMetrics(ctx, now, len(awsPodsByNode) > 0, ipamNodes, findings)
		if promErr != nil {
			promOK = false
			log.V(1).Info("cloud-cni-nat-guard: prometheus query failed", "error", promErr)
			rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
				return len(lv) > 2 && (lv[0] == cloudCNIComponentCloudNAT || lv[2] == cloudCNIReasonIPAMHighUtil)
			})
			rep.InfraErr(promErr)
		} else {
			findings = promFindings
		}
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

	eventsSent := 0
	for _, f := range findings {
		key := f.component + "/" + f.target + "/" + f.reason
		rep.Emit(cloudCNINATDegradedGauge, key, []string{f.component, f.target, f.reason}, f.detail)
		if eventsSent < cloudCNIMaxEventsSweep && c.emitWarning(ctx, log, now, f) {
			eventsSent++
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
			ns:        cmp.Or(ev.InvolvedObject.Namespace, metav1.NamespaceSystem),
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

func (c *cloudCNINATGuardCheck) scanPromMetrics(
	ctx context.Context,
	_ time.Time,
	hasAWSNode bool,
	ipamNodes map[string]bool,
	findings []cloudCNIFinding,
) ([]cloudCNIFinding, error) {
	if hasAWSNode {
		assigned, err := c.PromQuery(ctx, cloudCNIAssignedIPsPromQL)
		if err != nil {
			return nil, fmt.Errorf("promql awscni_assigned_ip_addresses: %w", err)
		}
		total, err := c.PromQuery(ctx, cloudCNITotalIPsPromQL)
		if err != nil {
			return nil, fmt.Errorf("promql awscni_total_ip_addresses: %w", err)
		}
		totalByNode := map[string]float64{}
		for _, s := range total {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			target := strings.TrimSpace(s.Label("node", "instance"))
			if target != "" {
				totalByNode[target] = s.Value
			}
		}
		for _, s := range assigned {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
				continue
			}
			target := strings.TrimSpace(s.Label("node", "instance"))
			tot := totalByNode[target]
			if target == "" || tot <= 0 {
				continue
			}
			ratio := s.Value / tot
			if ratio < cloudCNIHighUtilRatio {
				continue
			}
			ipamNodes[target] = true
			findings = append(findings, cloudCNIFinding{
				component: cloudCNIComponentAWSNode,
				target:    target,
				reason:    cloudCNIReasonIPAMHighUtil,
				detail:    fmt.Sprintf("aws-node IPAM utilization %.0f%% (%.0f/%.0f) >= 90%% on %s", ratio*100, s.Value, tot, target),
				ns:        metav1.NamespaceSystem,
				regarding: corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: target},
			})
		}
	}

	for _, spec := range []struct {
		query  string
		reason string
	}{
		{cloudCNIAWSNATPromQL, cloudCNIReasonNATPortAllocError},
		{cloudCNIGCPNATPromQL, cloudCNIReasonNATDroppedPackets},
	} {
		samples, err := c.PromQuery(ctx, spec.query)
		if err != nil {
			return nil, fmt.Errorf("promql %s: %w", spec.reason, err)
		}
		seen := map[string]bool{}
		for _, s := range samples {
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
				reason:    spec.reason,
				detail:    fmt.Sprintf("Cloud NAT %s value=%.2f on %s", spec.reason, s.Value, target),
				ns:        metav1.NamespaceSystem,
				regarding: corev1.ObjectReference{APIVersion: "v1", Kind: "Namespace", Name: metav1.NamespaceSystem},
			})
		}
	}
	return findings, nil
}

func (c *cloudCNINATGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f cloudCNIFinding) bool {
	cdKey := "cloudcninat." + f.component + "." + f.target + "." + f.reason
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, cloudCNIEventCooldown, now, kube.WarningEvent{
		Namespace:         cmp.Or(f.ns, metav1.NamespaceSystem),
		Regarding:         f.regarding,
		Reason:            cloudCNIEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameCloudCNINATGuard),
	})
}
