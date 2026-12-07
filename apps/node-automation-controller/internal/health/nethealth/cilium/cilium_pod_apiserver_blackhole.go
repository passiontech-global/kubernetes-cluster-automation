// cilium_pod_apiserver_blackhole.go — silent pod-to-apiserver
// (10.96.0.1:443) BPF/datapath blackhole detector and minority healer
// inside cilium-datapath-map-guard.
//
// Failure mode (live nonprod incident): cilium-agent passes its own
// /healthz and BPF map counters stay quiet, yet pods on a single
// Ready worker cannot reach the kubernetes Service VIP (10.96.0.1:443)
// — NPD's ClusterNetworkProblem reports "https-p2api-int" continuously
// while CiliumAgentDown is False. Deleting that worker's local
// kube-system/cilium-* DaemonSet pod rebuilds the BPF service/LB maps
// and restores pod->apiserver connectivity immediately.
//
// Safety:
//   - Only activates on Cilium clusters (at least one k8s-app=cilium
//     pod in kube-system).
//   - Requires Ready=True worker, ClusterNetworkProblem(s)=True with
//     "https-p2api-int" persisted >= 10m, CiliumAgentDown != True, and
//     NodeOverloaded != True.
//   - Always emits node_automation_cilium_datapath_degraded{reason="pod_apiserver_blackhole"}.
//   - Minority blast-radius guard: only heals when readyWorkers >= 2
//     and flagged*2 < readyWorkers (a cluster-wide apiserver outage
//     must never bounce cilium agents across the fleet).
//   - At most 1 cilium agent pod deleted per sweep, 30m per-node
//     cooldown, maintenance-mutex + UID-preconditioned via
//     DeletePodHealOnNode, skipping freshly started (<5m) agents.
package cilium

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	ciliumPodAPIServerBlackholeReason = "pod_apiserver_blackhole"
	ciliumPodAPIServerCondToken       = "https-p2api-int"
	ciliumPodAPIServerMinAge          = 10 * time.Minute
	ciliumPodAPIServerHealCool        = 30 * time.Minute
)

func checkPodAPIServerBlackhole(
	ctx context.Context, sc *probefw.SweepContext, last map[string][]string,
) {
	kubeSystemPods, ksErr := sc.Deps.PodsIn(ctx, "kube-system")
	ciliumNSPods, cilErr := sc.Deps.PodsIn(ctx, "cilium")
	if ksErr != nil && cilErr != nil {
		sc.Log.Info("WARN: cilium pod-apiserver blackhole check skipped — kube-system/cilium pods list failed",
			"error", ksErr)
		sc.Report.InfraErr(ksErr)
		if lv, held := last[ciliumPodAPIServerBlackholeReason]; held {
			sc.Report.Carry(ciliumPodAPIServerBlackholeReason, lv)
		}
		return
	}
	agentPods := make([]*corev1.Pod, 0, len(kubeSystemPods)+len(ciliumNSPods))
	agentPods = append(agentPods, kubeSystemPods...)
	agentPods = append(agentPods, ciliumNSPods...)
	if !hasCiliumAgentPod(agentPods) {
		if ksErr != nil || cilErr != nil {
			err := ksErr
			if err == nil {
				err = cilErr
			}
			sc.Log.Info("WARN: cilium pod-apiserver blackhole check skipped — agent namespace list failed",
				"error", err)
			sc.Report.InfraErr(err)
			if lv, held := last[ciliumPodAPIServerBlackholeReason]; held {
				sc.Report.Carry(ciliumPodAPIServerBlackholeReason, lv)
			}
		}
		return // non-Cilium cluster (e.g. Calico) or empty test fixture
	}

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		sc.Log.Info("WARN: cilium pod-apiserver blackhole check skipped — nodes list failed",
			"error", err)
		sc.Report.InfraErr(err)
		if lv, held := last[ciliumPodAPIServerBlackholeReason]; held {
			sc.Report.Carry(ciliumPodAPIServerBlackholeReason, lv)
		}
		return
	}

	now := sc.Now
	readyWorkers := 0
	var flagged []string
	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) || !kube.NodeReady(n) {
			continue
		}
		readyWorkers++
		if !nodeHasPodAPIServerBlackhole(n, now) {
			continue
		}
		if nodeCondTrue(n, nodecond.CiliumAgentDown) || nodeCondTrue(n, nodecond.NodeOverloaded) {
			continue
		}
		flagged = append(flagged, n.Name)
	}
	if len(flagged) == 0 {
		return
	}
	slices.Sort(flagged)

	sc.Emit(ciliumPodAPIServerBlackholeReason,
		[]string{ciliumPodAPIServerBlackholeReason},
		fmt.Sprintf("%s (pod->apiserver 10.96.0.1:443 blackhole on %s)",
			ciliumPodAPIServerBlackholeReason, strings.Join(flagged, ",")))

	if readyWorkers < 2 || len(flagged)*2 >= readyWorkers {
		sc.Log.Info("SKIP cilium pod-apiserver blackhole heal: majority/single-worker blast-radius guard",
			"flagged", flagged, "readyWorkers", readyWorkers)
		return
	}

	for _, nodeName := range flagged {
		agent := ciliumAgentPodPtrOnNode(agentPods, nodeName)
		if agent == nil {
			continue
		}
		if !agent.CreationTimestamp.IsZero() && now.Sub(agent.CreationTimestamp.Time) < ciliumAgentFreshMinAge {
			sc.Log.Info("SKIP cilium pod-apiserver blackhole heal: agent pod already fresh",
				"node", nodeName, "pod", agent.Name)
			continue
		}
		if sc.Deps.DeletePodHeal(ctx, sc.Log, probefw.PodHealOpts{Check: CheckNameCiliumDatapathMapGuard, TargetKey: "pod-apiserver-blackhole/" + nodeName, Pod: agent, Cooldown: ciliumPodAPIServerHealCool, Now: now, Scope: heal.ScopeNode}) {
			break // cap 1 agent restart per sweep
		}
	}
}

func hasCiliumAgentPod(pods []*corev1.Pod) bool {
	for _, pod := range pods {
		if isCiliumAgentPod(pod) {
			return true
		}
	}
	return false
}

// ciliumClusterPresent returns false only when kube-system has pods (a real
// non-Cilium cluster) and neither kube-system nor cilium holds any Cilium
// agent/operator pod. Empty test fixtures (zero kube-system pods) return true
// so pure PromQL unit tests continue to exercise the query paths.
func ciliumClusterPresent(ctx context.Context, d *probefw.Deps) bool {
	ksPods, err := d.PodsIn(ctx, "kube-system")
	if err != nil || len(ksPods) == 0 {
		return true
	}
	if hasCiliumAgentPod(ksPods) {
		return true
	}
	for _, p := range ksPods {
		if p != nil && (strings.HasPrefix(p.Name, "cilium-") || p.Labels["app.kubernetes.io/part-of"] == "cilium") {
			return true
		}
	}
	if ciliumNS, cerr := d.PodsIn(ctx, "cilium"); cerr == nil && len(ciliumNS) > 0 {
		return true
	}
	return false
}

func ciliumAgentPodPtrOnNode(pods []*corev1.Pod, node string) *corev1.Pod {
	for _, pod := range pods {
		if pod == nil || pod.DeletionTimestamp != nil ||
			pod.Spec.NodeName != node ||
			pod.Status.Phase != corev1.PodRunning ||
			!isCiliumAgentPod(pod) {
			continue
		}
		return pod
	}
	return nil
}

func nodeCondTrue(n *corev1.Node, condType corev1.NodeConditionType) bool {
	c := kube.NodeCondition(n, condType)
	return c != nil && c.Status == corev1.ConditionTrue
}

func nodeHasPodAPIServerBlackhole(n *corev1.Node, now time.Time) bool {
	for _, ct := range []corev1.NodeConditionType{
		nodecond.ClusterNetworkProblem,
		nodecond.ClusterNetworkProblems,
	} {
		c := kube.NodeCondition(n, ct)
		if c == nil || c.Status != corev1.ConditionTrue {
			continue
		}
		if !strings.Contains(strings.ToLower(c.Message), ciliumPodAPIServerCondToken) {
			continue
		}
		if !c.LastTransitionTime.IsZero() && now.Sub(c.LastTransitionTime.Time) >= ciliumPodAPIServerMinAge {
			return true
		}
	}
	return false
}
