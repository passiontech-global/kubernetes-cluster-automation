// istio_ambient_envoy_guard.go — health check "istio-ambient-envoy-guard" (12B.4):
// strictly presence-gated guard for Istio Ambient mesh (istio-cni-node /
// ztunnel) post-restart probe-drop wedges and Envoy Gateway / istiod xDS
// update rejection storms.
//
// Presence gate:
//   - Scans AllNamespaces for istio.io/dataplane-mode=ambient and AllPods for
//     istio-cni-node, ztunnel, envoy-gateway, or istiod.
//   - When NONE exist in the cluster, returns Pass=true immediately with ZERO
//     PromQL queries and zero mutations.
//
// Ambient probe-drop pattern:
//   - On nodes running istio-cni-node where >=2 ambient-enrolled Running pods
//     experience readiness/probe failures or recent container restarts sustained
//     across 2 sweeps (>=5m), emits node_automation_istio_envoy_issue and
//     IstioAmbientProbeDrop Warning Events, and auto-heals (ON by default) by
//     bouncing istio-cni-node on at most 1 node/sweep via DeletePodHeal
//     (30m cooldown, TargetBreaker, maintenance mutex, dry-run/self-heal).
//
// xDS update rejections:
//   - When envoy-gateway or istiod is present and Prometheus is configured,
//     queries sustained CDS/xDS reject increases and emits
//     node_automation_istio_envoy_issue + EnvoyXDSUpdateRejected Events.
//
// SYMBOL HYGIENE: every package-private symbol uses the istioAmbient* prefix.
package routing

import (
	"context"
	"fmt"
	"math"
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
)

const (
	// CheckNameIstioAmbientEnvoyGuard is the registry check name for 12B.4.
	CheckNameIstioAmbientEnvoyGuard = "istio-ambient-envoy-guard"

	istioAmbientLabelDataplaneMode = "istio.io/dataplane-mode"
	istioAmbientValAmbient         = "ambient"
	istioAmbientAnnoRedirection    = "ambient.istio.io/redirection"
	istioAmbientOwningGWLabel      = "gateway.envoyproxy.io/owning-gateway-name"

	istioAmbientReasonProbeDrop = "ambient_probe_drop"
	istioAmbientReasonXDSReject = "xds_update_rejected"

	istioAmbientEventProbeDrop = "IstioAmbientProbeDrop"
	istioAmbientEventXDSReject = "EnvoyXDSUpdateRejected"

	istioAmbientProbeDropMinAge = 5 * time.Minute
	istioAmbientCNIRecentWindow = 1 * time.Hour
	istioAmbientMinAffectedPods = 2
	istioAmbientHealCooldown    = 30 * time.Minute
	istioAmbientHealCap         = 1
	istioAmbientEventCooldown   = 30 * time.Minute
	istioAmbientXDSRejectMinAge = 5 * time.Minute

	istioAmbientEnvoyCDSRejectQuery = `sum by (namespace, pod) (increase(envoy_cluster_manager_cds_update_rejected[10m])) > 0`
	istioAmbientPilotXDSRejectQuery = `sum by (namespace, pod) (increase(pilot_xds_pushes{type=~".*reject.*"}[10m]) or increase(pilot_xds_pushes{err!=""}[10m])) > 0`
)

var istioAmbientIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_istio_envoy_issue",
	Help: "1 while an Istio Ambient probe-drop wedge or Envoy/istiod xDS update rejection is active.",
}, []string{"component", "namespace", "target", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(istioAmbientIssueGauge)
}

type istioAmbientEnvoyGuardCheck struct {
	*probefw.Deps

	probeDropSeen state.FirstSeenLedger
	xdsRejectSeen state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewIstioAmbientEnvoyGuardCheck constructs the istio-ambient-envoy-guard check.
func NewIstioAmbientEnvoyGuardCheck(d *probefw.Deps) probefw.Check {
	return &istioAmbientEnvoyGuardCheck{Deps: d}
}

func (c *istioAmbientEnvoyGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, istioAmbientEventCooldown)

	nss, err := c.AllNamespaces(ctx)
	if err != nil {
		var rep probefw.SweepReport
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "namespace list forbidden (403)")
			return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
				"istio ambient/envoy issues: ", ", ")
		}
		rep.CarryAsInfra(&c.emitted, "namespace list error", fmt.Errorf("list namespaces: %w", err))
		return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
			"istio ambient/envoy issues: ", ", ")
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		var rep probefw.SweepReport
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "pod list forbidden (403)")
			return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
				"istio ambient/envoy issues: ", ", ")
		}
		rep.CarryAsInfra(&c.emitted, "pod list error", fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
			"istio ambient/envoy issues: ", ", ")
	}

	ambientNS := make(map[string]bool)
	for i := range nss {
		if nss[i].Labels[istioAmbientLabelDataplaneMode] == istioAmbientValAmbient {
			ambientNS[nss[i].Name] = true
		}
	}

	var hasIstioCNI, hasZtunnel, hasEnvoyGW, hasIstiod bool
	cniPodByNode := make(map[string]*corev1.Pod)
	podByNSName := make(map[string]*corev1.Pod)
	for i := range pods {
		p := &pods[i]
		podByNSName[p.Namespace+"/"+p.Name] = p
		switch {
		case istioAmbientIsCNINodePod(p):
			hasIstioCNI = true
			if p.Spec.NodeName != "" {
				cniPodByNode[p.Spec.NodeName] = istioAmbientPickBetterCNIPod(cniPodByNode[p.Spec.NodeName], p)
			}
		case istioAmbientIsZtunnelPod(p):
			hasZtunnel = true
		case istioAmbientIsEnvoyGatewayPod(p):
			hasEnvoyGW = true
		case istioAmbientIsIstiodPod(p):
			hasIstiod = true
		}
	}

	hasAmbient := len(ambientNS) > 0 || hasIstioCNI || hasZtunnel
	hasXDS := hasEnvoyGW || hasIstiod

	var rep probefw.SweepReport
	// Strictly presence-gated: no Istio Ambient / Envoy Gateway / istiod -> clean Pass, zero PromQL.
	if !hasAmbient && !hasXDS {
		c.probeDropSeen.Prune(func(string) bool { return false })
		c.xdsRejectSeen.Prune(func(string) bool { return false })
		return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
			"istio ambient/envoy issues: ", ", ")
	}

	if hasAmbient {
		c.auditAmbientProbeDrops(ctx, log, now, ambientNS, pods, cniPodByNode, &rep)
	} else {
		c.probeDropSeen.Prune(func(string) bool { return false })
	}

	if hasXDS {
		c.auditXDSRejects(ctx, log, now, hasEnvoyGW, hasIstiod, podByNSName, &rep)
	} else {
		c.xdsRejectSeen.Prune(func(string) bool { return false })
	}

	return rep.Result(&c.emitted, istioAmbientIssueGauge.DeleteLabelValues,
		"istio ambient/envoy issues: ", ", ")
}

func (c *istioAmbientEnvoyGuardCheck) auditAmbientProbeDrops(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ambientNS map[string]bool,
	pods []corev1.Pod,
	cniPodByNode map[string]*corev1.Pod,
	rep *probefw.SweepReport,
) {
	affectedByNode := make(map[string]int)
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning || p.Spec.NodeName == "" {
			continue
		}
		if _, hasCNI := cniPodByNode[p.Spec.NodeName]; !hasCNI {
			continue
		}
		if !istioAmbientPodEnrolled(p, ambientNS) || istioAmbientIsInfraPod(p) {
			continue
		}
		if istioAmbientPodHasProbeIssue(p) {
			affectedByNode[p.Spec.NodeName]++
		}
	}

	liveNodes := make(map[string]bool)
	var healCandidates []string
	for nodeName, cniPod := range cniPodByNode {
		cnt := affectedByNode[nodeName]
		if cnt < istioAmbientMinAffectedPods {
			c.RecordTargetHealthy(ctx, CheckNameIstioAmbientEnvoyGuard, nodeName)
			continue
		}
		liveNodes[nodeName] = true
		if !probefw.Persisted(&c.probeDropSeen, nodeName, now, istioAmbientProbeDropMinAge, log) {
			continue
		}
		key := "ambient/" + cniPod.Namespace + "/" + nodeName
		rep.Emit(istioAmbientIssueGauge, key,
			[]string{"istio-cni-node", cniPod.Namespace, nodeName, istioAmbientReasonProbeDrop},
			fmt.Sprintf("%s (%d ambient pods failing probes/restarting >=%s)",
				nodeName, cnt, istioAmbientProbeDropMinAge))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
			probefw.SelfHealKey(CheckNameIstioAmbientEnvoyGuard, "ev/"+nodeName),
			istioAmbientEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("istio-ambient-"+nodeName, key, now),
				Namespace: cniPod.Namespace,
				Reason:    istioAmbientEventProbeDrop,
				Note: fmt.Sprintf("Node %s has %d Istio Ambient pods failing readiness/probes or restarting with istio-cni-node %s/%s",
					nodeName, cnt, cniPod.Namespace, cniPod.Name),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  cniPod.Namespace,
					Name:       cniPod.Name,
					UID:        cniPod.UID,
				},
				ReportingInstance: c.Name,
			})
		healCandidates = append(healCandidates, nodeName)
	}
	c.probeDropSeen.Prune(func(k string) bool { return liveNodes[k] })

	slices.Sort(healCandidates)
	healed := 0
	for _, nodeName := range healCandidates {
		if healed >= istioAmbientHealCap {
			break
		}
		cniPod := cniPodByNode[nodeName]
		if cniPod == nil || cniPod.DeletionTimestamp != nil ||
			cniPod.Status.Phase != corev1.PodRunning || kube.IsPodDeleted(ctx, cniPod.UID) {
			continue
		}
		if !istioAmbientCNIRecentlyStartedOrRestarted(cniPod, now) {
			continue
		}
		healKey := probefw.SelfHealKey(CheckNameIstioAmbientEnvoyGuard, nodeName)
		if c.Heals.CooledDown(healKey, istioAmbientHealCooldown, now) {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameIstioAmbientEnvoyGuard, nodeName, now); !allowed {
			log.Info("DEFER: istio-cni-node target circuit open — bounce skipped",
				"node", nodeName, "reason", reason)
			continue
		}
		if c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameIstioAmbientEnvoyGuard, TargetKey: nodeName, Pod: cniPod, Cooldown: istioAmbientHealCooldown, Now: now, Scope: heal.ScopeNode}) {
			healed++
			log.Info("ACTION: bounced istio-cni-node pod after sustained ambient probe drops",
				"node", nodeName, "pod", cniPod.Namespace+"/"+cniPod.Name)
		} else {
			c.RefundTarget(ctx, CheckNameIstioAmbientEnvoyGuard, nodeName, now)
		}
	}
}

func (c *istioAmbientEnvoyGuardCheck) auditXDSRejects(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	hasEnvoyGW, hasIstiod bool,
	podByNSName map[string]*corev1.Pod,
	rep *probefw.SweepReport,
) {
	type xdsTarget struct {
		component string
		query     string
		defaultNS string
	}
	var targets []xdsTarget
	if hasEnvoyGW {
		targets = append(targets, xdsTarget{
			component: "envoy-gateway",
			query:     istioAmbientEnvoyCDSRejectQuery,
			defaultNS: "envoy-gateway-system",
		})
	}
	if hasIstiod {
		targets = append(targets, xdsTarget{
			component: "istiod",
			query:     istioAmbientPilotXDSRejectQuery,
			defaultNS: "istio-system",
		})
	}
	if len(targets) == 0 {
		return
	}

	queries := make([]probefw.PromSweepQuery, len(targets))
	for i, t := range targets {
		queries[i] = probefw.PromSweepQuery{Name: t.component, Query: t.query, Optional: true}
	}
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{Queries: queries})
	if sw.Skipped() {
		rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == istioAmbientReasonXDSReject
		})
		return
	}

	liveXDS := make(map[string]bool)
	var failedComponents []string
	for i, t := range targets {
		res := sw.At(i)
		if res.Err != nil {
			failedComponents = append(failedComponents, t.component)
			rep.CarryLedgerWhere(&c.emitted, "prometheus xds query failed", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[0] == t.component && lv[3] == istioAmbientReasonXDSReject
			})
			rep.InfraErr(fmt.Errorf("prometheus %s xds reject query: %w", t.component, res.Err))
			continue
		}
		for _, s := range res.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			ns := s.Namespace()
			if ns == "" {
				ns = t.defaultNS
			}
			target := s.Pod()
			if target == "" {
				target = s.Label("gateway", "service", "instance")
			}
			if target == "" {
				target = t.component
			}
			key := "xds/" + t.component + "/" + ns + "/" + target
			liveXDS[key] = true
			if !probefw.Persisted(&c.xdsRejectSeen, key, now, istioAmbientXDSRejectMinAge, log) {
				continue
			}
			rep.Emit(istioAmbientIssueGauge, key,
				[]string{t.component, ns, target, istioAmbientReasonXDSReject},
				fmt.Sprintf("%s %s/%s xds rejects (+%.2f)", t.component, ns, target, s.Value))
			ref := corev1.ObjectReference{APIVersion: "v1", Kind: "Namespace", Name: ns}
			if pod := podByNSName[ns+"/"+target]; pod != nil {
				ref = corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				}
			}
			evNS := ns
			if ref.Namespace == "" {
				evNS = metav1.NamespaceDefault
			}
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
				probefw.SelfHealKey(CheckNameIstioAmbientEnvoyGuard, "ev/"+key),
				istioAmbientEventCooldown, now, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("xds-reject-"+target, key, now),
					Namespace: evNS,
					Reason:    istioAmbientEventXDSReject,
					Note: fmt.Sprintf("%s %s/%s sustained xDS update rejections (increase=%.2f)",
						t.component, ns, target, s.Value),
					Regarding:         ref,
					ReportingInstance: c.Name,
				})
		}
	}
	c.xdsRejectSeen.Prune(func(k string) bool {
		if liveXDS[k] {
			return true
		}
		for _, comp := range failedComponents {
			if strings.HasPrefix(k, "xds/"+comp+"/") {
				return true
			}
		}
		return false
	})
}

func istioAmbientIsCNINodePod(p *corev1.Pod) bool {
	switch p.Namespace {
	case "istio-system", "kube-system", "istio-cni":
	default:
		return false
	}
	ctrl := metav1.GetControllerOf(p)
	if ctrl == nil || ctrl.Kind != "DaemonSet" {
		return false
	}
	return p.Name == "istio-cni-node" ||
		strings.HasPrefix(p.Name, "istio-cni-node-") ||
		p.Labels["app"] == "istio-cni-node" ||
		p.Labels["app.kubernetes.io/name"] == "istio-cni-node" ||
		p.Labels["k8s-app"] == "istio-cni-node"
}

func istioAmbientIsZtunnelPod(p *corev1.Pod) bool {
	return p.Name == "ztunnel" ||
		strings.HasPrefix(p.Name, "ztunnel-") ||
		p.Labels["app"] == "ztunnel" ||
		p.Labels["app.kubernetes.io/name"] == "ztunnel"
}

func istioAmbientIsEnvoyGatewayPod(p *corev1.Pod) bool {
	return p.Name == "envoy-gateway" ||
		strings.HasPrefix(p.Name, "envoy-gateway-") ||
		p.Labels["app"] == "envoy-gateway" ||
		p.Labels["app.kubernetes.io/name"] == "envoy-gateway" ||
		p.Labels["control-plane"] == "envoy-gateway" ||
		p.Labels["app.kubernetes.io/managed-by"] == "envoy-gateway" ||
		p.Labels[istioAmbientOwningGWLabel] != ""
}

func istioAmbientIsIstiodPod(p *corev1.Pod) bool {
	return p.Name == "istiod" ||
		strings.HasPrefix(p.Name, "istiod-") ||
		p.Labels["app"] == "istiod" ||
		p.Labels["istio"] == "pilot" ||
		p.Labels["app.kubernetes.io/name"] == "istiod"
}

func istioAmbientIsInfraPod(p *corev1.Pod) bool {
	return istioAmbientIsCNINodePod(p) || istioAmbientIsZtunnelPod(p) || istioAmbientIsIstiodPod(p)
}

func istioAmbientPickBetterCNIPod(cur, cand *corev1.Pod) *corev1.Pod {
	if cur == nil {
		return cand
	}
	curReady := cur.DeletionTimestamp == nil && cur.Status.Phase == corev1.PodRunning
	candReady := cand.DeletionTimestamp == nil && cand.Status.Phase == corev1.PodRunning
	if !curReady && candReady {
		return cand
	}
	return cur
}

func istioAmbientPodEnrolled(p *corev1.Pod, ambientNS map[string]bool) bool {
	if p.Labels[istioAmbientLabelDataplaneMode] == "none" ||
		p.Annotations[istioAmbientAnnoRedirection] == "disabled" {
		return false
	}
	if p.Labels[istioAmbientLabelDataplaneMode] == istioAmbientValAmbient ||
		p.Annotations[istioAmbientAnnoRedirection] == "enabled" {
		return true
	}
	return ambientNS[p.Namespace]
}

func istioAmbientPodHasProbeIssue(p *corev1.Pod) bool {
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return false
		}
	}
	for _, cs := range p.Status.InitContainerStatuses {
		if cs.State.Waiting != nil && istioAmbientIsAppOrImageWaitingReason(cs.State.Waiting.Reason) {
			return false
		}
	}
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Waiting != nil && istioAmbientIsAppOrImageWaitingReason(cs.State.Waiting.Reason) {
			return false
		}
	}
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionFalse {
			return true
		}
	}
	for _, cs := range p.Status.ContainerStatuses {
		if cs.Started != nil && *cs.Started && !cs.Ready {
			return true
		}
	}
	return false
}

func istioAmbientIsAppOrImageWaitingReason(reason string) bool {
	switch reason {
	case "CrashLoopBackOff",
		"ImagePullBackOff",
		"ErrImagePull",
		"CreateContainerConfigError",
		"CreateContainerError",
		"InvalidImageName",
		"RunContainerError":
		return true
	default:
		return false
	}
}

func istioAmbientCNIRecentlyStartedOrRestarted(p *corev1.Pod, now time.Time) bool {
	inWindow := func(t time.Time) bool {
		if t.IsZero() {
			return false
		}
		d := now.Sub(t)
		return d >= -time.Minute && d <= istioAmbientCNIRecentWindow
	}
	if inWindow(p.CreationTimestamp.Time) {
		return true
	}
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Running != nil && inWindow(cs.State.Running.StartedAt.Time) {
			return true
		}
		if cs.RestartCount > 0 && cs.LastTerminationState.Terminated != nil &&
			inWindow(cs.LastTerminationState.Terminated.FinishedAt.Time) {
			return true
		}
	}
	return false
}
