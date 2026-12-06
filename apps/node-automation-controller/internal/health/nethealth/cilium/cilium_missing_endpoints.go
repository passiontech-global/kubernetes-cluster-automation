// cilium_missing_endpoints.go — the cilium-missing-endpoint check:
// Running pod-networked pods with no CiliumEndpoint (or an
// unprogrammed one — identity 0/reserved:world) get their pod
// deleted so the CNI re-issues a clean endpoint; a same-node mass
// miss bounces the cilium agent instead.
package cilium

import (
	"context"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// ciliumMissingEndpointsCheck is the CiliumEndpoint split-brain
// watchdog.
type ciliumMissingEndpointsCheck struct {
	*probefw.Deps

	// streak counts consecutive sweeps each pod lacked a programmed
	// CEP — the 2-cycle persistence the signature requires before the
	// gauge or a delete fires (UID-keyed so a recreate re-arms).
	streak state.StreakLedger
	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	emitted state.GaugeLedger[string]
}

// NewCiliumMissingEndpointsCheck builds the missing-CEP check — its
// state is the streak/emitted ledgers; pod and agent-delete
// cooldowns ride the shared Deps.Heals set.
func NewCiliumMissingEndpointsCheck(d *probefw.Deps) probefw.Check {
	return &ciliumMissingEndpointsCheck{Deps: d}
}

const (
	CheckNameCiliumMissingEndpoints = "cilium-missing-endpoint"

	// cilium-missing-endpoint knobs.
	ciliumCEPPodMinAge   = 5 * time.Minute
	ciliumCEPMinStreak   = 2
	ciliumCEPHealCool    = 30 * time.Minute
	ciliumCEPNodeMinPods = 3
	// ciliumAgentFreshMinAge: an agent pod younger than this means a
	// heal already landed — its informer resync covers the node.
	ciliumAgentFreshMinAge = 5 * time.Minute
)

var (
	// Pods persisting without a programmed CiliumEndpoint.
	ciliumMissingCEPPodsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_missing_cep_pods",
		Help: "1 while the pod has no CiliumEndpoint or an unprogrammed one (identity 0/world) across sweeps.",
	}, []string{"namespace", "pod", "node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumMissingCEPPodsGauge)
}

// ciliumCEPUnprogrammed reports whether the CiliumEndpoint is present
// but useless or stale relative to pod:
//   - the security identity is unassigned or pinned to a reserved value
//     (0 = unassigned, 2 = reserved:world — the Monzo-style split-brain
//     where the pod gets world-classified and intra-cluster network
//     policies drop its traffic),
//   - the endpoint carries no addressing IP at all,
//   - PodIP mismatch: pod.Status.PodIP is populated and none of
//     status.networking.addressing[].{ipv4,ipv6} matches it (incident
//     2026-11-27 production lanit-02: CEP held stale IP 10.0.0.74 while
//     live pod held 10.0.0.89 and cilium failed CEP ownership sync),
//   - HostIP/node mismatch: pod.Status.HostIP and status.networking.node
//     are both populated and differ, or
//   - OwnerReference Pod UID mismatch: pod.UID is populated and the CEP
//     carries a Kind=Pod ownerReference with a different non-empty UID.
func ciliumCEPUnprogrammed(cep *unstructured.Unstructured, pod *corev1.Pod) bool {
	id, ok := k8smeta.NestedInt64(cep.Object, "status", "identity", "id")
	if !ok || id == 0 || id == 2 {
		return true
	}
	addrs, _ := k8smeta.NestedSlice(cep.Object, "status", "networking", "addressing")
	if len(addrs) == 0 {
		return true
	}
	hasAddr := false
	podIP := ""
	if pod != nil {
		podIP = pod.Status.PodIP
	}
	// Do not treat an empty PodIP as healthy when PodSandboxNotReady indicates
	// the sandbox itself lost its IP while a stale CEP still advertises the old IP.
	podIPMatched := podIP == "" && !kube.IsPodSandboxNoIP(pod)
	for _, a := range addrs {
		m, ok := a.(map[string]any)
		if !ok {
			continue
		}
		v4, _ := k8smeta.NestedString(m, "ipv4")
		v6, _ := k8smeta.NestedString(m, "ipv6")
		if v4 != "" || v6 != "" {
			hasAddr = true
		}
		if podIP != "" && (v4 == podIP || v6 == podIP) {
			podIPMatched = true
		}
	}
	if !hasAddr || !podIPMatched {
		return true
	}
	if pod == nil {
		return false
	}
	if pod.Status.HostIP != "" {
		if cepNode, _ := k8smeta.NestedString(cep.Object, "status", "networking", "node"); cepNode != "" && cepNode != pod.Status.HostIP {
			return true
		}
	}
	if pod.UID != "" {
		for _, ref := range cep.GetOwnerReferences() {
			if ref.Kind == "Pod" && ref.UID != "" && ref.UID != pod.UID {
				return true
			}
		}
	}
	return false
}

// checkCiliumMissingEndpoints cross-references every Running
// pod-networked pod older than 5m against the CiliumEndpoint census.
// A missing or unprogrammed CEP must persist 2 sweeps before it
// counts — a fresh pod's endpoint appears within a cycle. Once
// confirmed: >=ciliumCEPNodeMinPods pods on the SAME node restart that
// node's cilium agent (the agent's informer died — restarting one
// daemon heals every workload on the node at once); fewer than that
// delete each affected pod so its replacement lands a clean CEP.
func (p *ciliumMissingEndpointsCheck) Run(ctx context.Context) probefw.Result {
	// The CEP census needs dyn — a missing client is a wiring bug,
	// not "no signal" (same posture as the scylla check).
	if r := p.RequireDyn("cilium endpoint check"); r != nil {
		return *r
	}
	log := logf.FromContext(ctx)
	now := p.Now()
	// Paged like every cluster-wide list — the CEP census rides the
	// per-sweep unstructured snapshot (one memoized LIST per sweep,
	// raw error kept for the NoMatch/NotFound interpretation below).
	ceps, err := p.AllUnstructured(ctx, k8smeta.GVRCiliumEndpoint)
	switch {
	case kube.IsCRDAbsent(err):
		// No Cilium on this cluster — still reconcile the ledgers:
		// a tuple/streak held from when Cilium existed is resolved,
		// and returning Pass early would leak the series pinned at
		// 1. (The Infra path below deliberately skips the reconcile —
		// an unevaluated sweep carries last state, per Carry.)
		var rep probefw.SweepReport
		p.streak.Prune(func(string) bool { return false })
		return rep.Result(&p.emitted, ciliumMissingCEPPodsGauge.DeleteLabelValues,
			fmt.Sprintf("pods missing a programmed CiliumEndpoint across %d sweeps: ",
				ciliumCEPMinStreak), ", ")
	case apierrors.IsForbidden(err):
		// RBAC denies the CEP census — expected wherever the opt-in
		// cilium-identity grant is absent (Calico clusters never get
		// it), and an Infra error would reconcile-error every sweep.
		// "Can't tell" carries the held tuples instead of reading as
		// resolved; streaks stay frozen until a sweep can evaluate.
		// CarryLedger leaves empty ledgers as Pass=true while keeping
		// non-empty carried failures at FAIL consistent with the gauge.
		log.V(1).Info("cilium endpoint census skipped (403)", "error", err)
		var rep probefw.SweepReport
		rep.CarryLedger(&p.emitted, "ciliumendpoint list forbidden (403)")
		return rep.Result(&p.emitted, ciliumMissingCEPPodsGauge.DeleteLabelValues,
			fmt.Sprintf("pods missing a programmed CiliumEndpoint across %d sweeps: ",
				ciliumCEPMinStreak), ", ")
	case err != nil:
		return probefw.Result{Infra: fmt.Errorf("list ciliumendpoints: %w", err)}
	}
	cepByKey := map[string]*unstructured.Unstructured{}
	for i := range ceps {
		cep := &ceps[i]
		cepByKey[cep.GetNamespace()+"/"+cep.GetName()] = cep
	}
	pods, err := p.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	var rep probefw.SweepReport
	streakKeep := map[string]bool{}
	missingByNode := map[string]int{}
	var confirmed []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Spec.HostNetwork ||
			pod.Spec.NodeName == "" ||
			pod.Status.Phase != corev1.PodRunning ||
			!k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, now, ciliumCEPPodMinAge) {
			continue
		}
		key := pod.Namespace + "/" + pod.Name
		cep, found := cepByKey[key]
		if found && !ciliumCEPUnprogrammed(cep, pod) {
			continue // programmed endpoint — healthy
		}
		sig := key + "/" + string(pod.UID)
		streakKeep[sig] = true
		if p.streak.Hit(sig) < ciliumCEPMinStreak {
			continue // inside the persistence window
		}
		rep.Flag(ciliumMissingCEPPodsGauge, key,
			[]string{pod.Namespace, pod.Name, pod.Spec.NodeName})
		missingByNode[pod.Spec.NodeName]++
		confirmed = append(confirmed, pod)
	}
	p.streak.Prune(func(k string) bool { return streakKeep[k] })
	rep.Close(&p.emitted, ciliumMissingCEPPodsGauge.DeleteLabelValues)

	// Heal — a node-level miss pattern means the agent lost its
	// endpoint informer; per-pod deletes there would churn workloads
	// without touching the root cause.
	agentHealed := map[string]bool{}
	for node, n := range missingByNode {
		if n < ciliumCEPNodeMinPods {
			continue
		}
		agent := ciliumAgentPodOnNode(pods, node)
		if agent == nil {
			continue
		}
		// A sub-5m agent pod means a heal already landed (this
		// check's earlier delete or the DaemonSet's own
		// reschedule) — its informer resync covers the node's
		// missing CEPs; bouncing it again just churns.
		if age, ok := k8sevents.AgeSince(agent.CreationTimestamp.Time, now); !ok || age < ciliumAgentFreshMinAge {
			agentHealed[node] = true
			continue
		}
		// Only a DELIVERED delete covers the node's pods — a
		// denied, cooled-down or failed heal leaves the wedge
		// live, and marking the node healed would suppress the
		// per-pod deletes that are the remaining remedy.
		if p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCiliumMissingEndpoints, TargetKey: "agent/" + node, Pod: agent, Cooldown: ciliumCEPHealCool, Now: now, Scope: heal.ScopeNode}) {
			agentHealed[node] = true
		}
	}
	for _, pod := range confirmed {
		if agentHealed[pod.Spec.NodeName] {
			continue // the node agent restart covers this pod
		}
		// A lone pod delete needs a controller owner: an ownerless
		// pod is never recreated, so deleting it is destruction, not
		// healing — skip (the finding/gauge still reported it).
		if metav1.GetControllerOf(pod) == nil {
			log.Info("skip CEP-missing pod delete: no controller owner — the pod would not be recreated",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		// The cooldown keys on the pod's controller — the recreated
		// pod carries a fresh suffix, so a "<ns>/<pod>" key lets the
		// same workload's re-heal fire every sweep.
		p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCiliumMissingEndpoints, TargetKey: kube.PodControllerKey(pod), Pod: pod, Cooldown: ciliumCEPHealCool, Now: now, Scope: probefw.ScopeForPodOwner(pod)})
	}
	for _, pod := range confirmed {
		rep.Find(pod.Namespace + "/" + pod.Name + "@" + pod.Spec.NodeName)
	}
	return rep.Verdict(fmt.Sprintf(
		"pods missing a programmed CiliumEndpoint across %d sweeps: ",
		ciliumCEPMinStreak), ", ")
}

// ciliumAgentPodOnNode finds the Running cilium agent pod scheduled
// on node — the k8s-app=cilium DaemonSet member.
func ciliumAgentPodOnNode(pods []corev1.Pod, node string) *corev1.Pod {
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Spec.NodeName != node ||
			pod.Status.Phase != corev1.PodRunning ||
			pod.Labels["k8s-app"] != "cilium" {
			continue
		}
		return pod
	}
	return nil
}
