// cilium_l2_lease_guard_test.go — coverage for the
// cilium-l2-lease-guard check (cilium-l2-lease-guard): the stale-holder predicate
// matrix (every reason), the healthy-holder pass, the two-cycle
// cilium-agent not-Ready streak, and the heal-gated Lease delete.
package cilium

import (
	"errors"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// l2Lease builds a cilium-l2announce Lease held by holder.
func l2Lease(name, holder string) *coordinationv1.Lease {
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: name,
			UID: types.UID("lease-uid-" + name),
		},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To(holder)},
	}
}

// l2Node builds a node with the given shapes flipped on.
func l2Node(name string, notReady, netUnavail, unsched, controlPlane bool) *corev1.Node {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name,
		Labels: map[string]string{}}}
	ready := corev1.NodeCondition{Type: corev1.NodeReady,
		Status: corev1.ConditionTrue}
	if notReady {
		ready.Status = corev1.ConditionFalse
	}
	n.Status.Conditions = append(n.Status.Conditions, ready)
	if netUnavail {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type: corev1.NodeNetworkUnavailable, Status: corev1.ConditionTrue})
	}
	n.Spec.Unschedulable = unsched
	if controlPlane {
		n.Labels[l2ControlPlaneRoleLabel] = ""
	}
	return n
}

// TestCiliumL2StaleHolderReasons — the predicate matrix: each
// stale-holder reason fires alone; a fully healthy holder reads
// empty.
func TestCiliumL2StaleHolderReasons(t *testing.T) {
	lease := l2Lease("cilium-l2announce-web_apps", "node-a")

	cases := []struct {
		name         string
		node         *corev1.Node
		agentNotRedy bool
		want         []string
	}{
		{"node gone", nil, false,
			[]string{l2ReasonNodeMissing}},
		{"not ready", l2Node("a", true, false, false, false), false,
			[]string{l2ReasonNodeNotReady}},
		{"network unavailable", l2Node("a", false, true, false, false), false,
			[]string{l2ReasonNetUnavail}},
		{"unschedulable", l2Node("a", false, false, true, false), false,
			[]string{l2ReasonUnschedulable}},
		{"control plane", l2Node("a", false, false, false, true), false,
			[]string{l2ReasonControlPlane}},
		{"agent not ready", l2Node("a", false, false, false, false), true,
			[]string{l2ReasonAgentNotReady}},
		{"healthy holder", l2Node("a", false, false, false, false), false,
			nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ciliumL2StaleHolderReasons(lease, tc.node,
				tc.agentNotRedy)
			if len(got) != len(tc.want) {
				t.Fatalf("reasons = %v, want %v", got, tc.want)
			}
			for i, r := range tc.want {
				if got[i] != r {
					t.Fatalf("reasons = %v, want %v", got, tc.want)
				}
			}
		})
	}
	// An empty holderIdentity is the node_missing class too.
	if got := ciliumL2StaleHolderReasons(
		l2Lease("cilium-l2announce-x_y", ""), nil, false); len(got) != 1 ||
		got[0] != l2ReasonNodeMissing {
		t.Fatalf("empty holder reasons = %v, want [node_missing]", got)
	}
	// Multiple reasons fire together on one holder.
	node := l2Node("a", true, false, true, true)
	got := ciliumL2StaleHolderReasons(lease, node, false)
	if len(got) != 3 {
		t.Fatalf("compound reasons = %v, want 3", got)
	}
}

// TestCiliumL2LeaseGuardFlagsAndDeletes — a lease held by a gone
// node flags node_missing and is deleted under the heal gate; a
// healthy holder passes clean.
func TestCiliumL2LeaseGuardFlagsAndDeletes(t *testing.T) {
	healthy := l2Node("w-ok", false, false, false, false)
	cs := fake.NewSimpleClientset(
		l2Lease("cilium-l2announce-web_dead", "w-gone"),
		l2Lease("cilium-l2announce-web_ok", "w-ok"),
		healthy)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("stale holder must fail the check: %+v", res)
	}
	if !ciliumL2StaleLeaseGauge.DeleteLabelValues(
		"cilium-l2announce-web_dead", "w-gone", l2ReasonNodeMissing) {
		t.Fatal("missing node_missing series for the stale lease")
	}
	if ciliumL2StaleLeaseGauge.DeleteLabelValues(
		"cilium-l2announce-web_ok", "w-ok", "") {
		t.Fatal("healthy holder flagged")
	}
	// The heal gate ran: the stale lease is gone, the healthy one
	// survives, and the delivered delete stamped the cooldown.
	if _, err := cs.CoordinationV1().Leases("kube-system").
		Get(t.Context(), "cilium-l2announce-web_dead", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("stale lease should be deleted, err=%v", err)
	}
	if _, err := cs.CoordinationV1().Leases("kube-system").
		Get(t.Context(), "cilium-l2announce-web_ok", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy lease must survive: %v", err)
	}
	if !p.Heals.CooledDown("selfheal/"+CheckNameCiliumL2LeaseGuard+
		"/lease/cilium-l2announce-web_dead",
		ciliumL2LeaseHealCool-time.Minute, time.Now()) {
		t.Fatal("delivered delete did not stamp the heal cooldown")
	}
	// The ledger reconciled: after the heal the flagged tuple no
	// longer re-asserts, so a second sweep passes (lease gone).
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("post-heal sweep must pass: %+v", res)
	}
	ciliumL2StaleLeaseGauge.DeleteLabelValues("cilium-l2announce-web_dead",
		"w-gone", l2ReasonNodeMissing)
}

// TestCiliumL2LeaseGuardAgentStreak — the cilium_agent_not_ready
// reason fires only after the holder's cilium-agent pod reads
// not-Ready for >= 2 consecutive sweep cycles; a Ready sweep resets.
func TestCiliumL2LeaseGuardAgentStreak(t *testing.T) {
	node := l2Node("w-ag", false, false, false, false)
	agent := probetest.PodWithPhase("kube-system", "cilium-w-ag",
		corev1.PodRunning, false, time.Hour)
	agent.Labels = map[string]string{"k8s-app": "cilium"}
	agent.Spec.NodeName = "w-ag"
	cs := fake.NewSimpleClientset(
		l2Lease("cilium-l2announce-web_apps", "w-ag"), node, agent)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	for cycle := 1; cycle <= 3; cycle++ {
		res := probetest.Drive(t, t.Context(), p, chk)
		flagged := ciliumL2StaleLeaseGauge.DeleteLabelValues(
			"cilium-l2announce-web_apps", "w-ag", l2ReasonAgentNotReady)
		if cycle == 1 && flagged {
			t.Fatal("cycle 1: one not-Ready sweep must not flag yet")
		}
		if cycle == 1 && !res.Pass {
			t.Fatalf("cycle 1 must pass: %+v", res)
		}
		if cycle == 2 && !flagged {
			t.Fatal("cycle 2: two consecutive not-Ready sweeps must flag")
		}
		// Cycle 3: heal the agent pod — the Ready sweep resets the
		// streak, and the following lone not-Ready cycle must NOT
		// flag again (streak re-armed at 1).
		if cycle == 2 {
			agent.Status.Conditions = []corev1.PodCondition{{
				Type: corev1.PodReady, Status: corev1.ConditionTrue}}
			if _, err := cs.CoreV1().Pods("kube-system").
				UpdateStatus(t.Context(), agent, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
				t.Fatalf("ready agent sweep must pass: %+v", res)
			}
			agent.Status.Conditions = nil
			if _, err := cs.CoreV1().Pods("kube-system").
				UpdateStatus(t.Context(), agent, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			res := probetest.Drive(t, t.Context(), p, chk)
			if flagged := ciliumL2StaleLeaseGauge.DeleteLabelValues(
				"cilium-l2announce-web_apps", "w-ag", l2ReasonAgentNotReady); flagged || !res.Pass {
				t.Fatalf("reset streak: one not-Ready cycle must not flag (res=%+v)", res)
			}
			return
		}
	}
}

// TestCiliumL2LeaseGuardOperatorNotReadyNeverFlags — cilium-operator
// shares the `cilium-` name prefix but is a DIFFERENT workload: its
// not-Ready window during an operator restart/upgrade must not poison
// the per-node agent streak into flagging (and deleting) a healthy
// holder's lease.
func TestCiliumL2LeaseGuardOperatorNotReadyNeverFlags(t *testing.T) {
	node := l2Node("w-op", false, false, false, false)
	operator := probetest.PodWithPhase("kube-system", "cilium-operator-abcde",
		corev1.PodRunning, false, time.Hour)
	operator.Spec.NodeName = "w-op"
	cs := fake.NewSimpleClientset(
		l2Lease("cilium-l2announce-web_apps", "w-op"), node, operator)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	// Well past the streak threshold — an operator not-Ready never
	// accumulates, so agent_not_ready never flags on a healthy node.
	for range 4 {
		res := probetest.Drive(t, t.Context(), p, chk)
		if flagged := ciliumL2StaleLeaseGauge.DeleteLabelValues(
			"cilium-l2announce-web_apps", "w-op", l2ReasonAgentNotReady); flagged || !res.Pass {
			t.Fatalf("operator not-Ready must never flag agent_not_ready (res=%+v)", res)
		}
	}
}

// TestCiliumL2LeaseGuardAgentStreakPrunesGoneNodes — a node that
// vanishes while its not-Ready streak is live is never revisited by
// the pod loop (its agent pod is gone with it), so the sweep must
// prune the dead key against the live node census while a present
// node's streak survives and keeps accumulating.
func TestCiliumL2LeaseGuardAgentStreakPrunesGoneNodes(t *testing.T) {
	gone := l2Node("w-gone", false, false, false, false)
	keep := l2Node("w-keep", false, false, false, false)
	agent := func(node string) *corev1.Pod {
		pod := probetest.PodWithPhase("kube-system", "cilium-"+node,
			corev1.PodRunning, false, time.Hour)
		pod.Labels = map[string]string{"k8s-app": "cilium"}
		pod.Spec.NodeName = node
		return pod
	}
	cs := fake.NewSimpleClientset(
		l2Lease("cilium-l2announce-web_apps", "w-keep"),
		gone, keep, agent("w-gone"), agent("w-keep"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	st := &ciliumL2LeaseGuardCheck{Deps: p}
	chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameCiliumL2LeaseGuard,
		Gauge:     ciliumL2StaleLeaseGauge,
		WhyPrefix: "cilium L2 announce leases with stale holders: ",
		Run:       st.run,
	})

	probetest.Drive(t, t.Context(), p, chk)
	if st.agentNotReadyStreak.Count("w-gone") != 1 ||
		st.agentNotReadyStreak.Count("w-keep") != 1 {
		t.Fatalf("streaks after one not-Ready sweep = %d/%d, want both 1",
			st.agentNotReadyStreak.Count("w-gone"),
			st.agentNotReadyStreak.Count("w-keep"))
	}

	// w-gone leaves the cluster; its streak must not outlive it.
	if err := cs.CoreV1().Nodes().Delete(t.Context(), "w-gone",
		metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.Drive(t, t.Context(), p, chk)
	if got := st.agentNotReadyStreak.Count("w-gone"); got != 0 {
		t.Fatalf("streak for a deleted node must be pruned, got %d", got)
	}
	if got := st.agentNotReadyStreak.Count("w-keep"); got != 2 {
		t.Fatalf("present node streak must survive and accumulate, got %d", got)
	}
}

// During a maxSurge RollingUpdate a node briefly hosts both a Ready
// old cilium-agent pod and a NotReady new pod. Regardless of pod slice
// order, the node has a Ready agent so its streak must stay 0.
func TestCiliumL2LeaseGuardMaxSurgeDeterminism(t *testing.T) {
	makeAgent := func(name string, ready bool) *corev1.Pod {
		p := probetest.PodWithPhase("kube-system", name, corev1.PodRunning, ready, time.Hour)
		p.Labels = map[string]string{"k8s-app": "cilium"}
		p.Spec.NodeName = "w-surge"
		return p
	}
	for _, tc := range []struct {
		name     string
		readyPod string
		surgePod string
	}{
		{"ready-then-notready", "cilium-aaa", "cilium-zzz"},
		{"notready-then-ready", "cilium-zzz", "cilium-aaa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := l2Node("w-surge", false, false, false, false)
			cs := fake.NewSimpleClientset(
				l2Lease("cilium-l2announce-web_apps", "w-surge"),
				node,
				makeAgent(tc.readyPod, true),
				makeAgent(tc.surgePod, false),
			)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			st := &ciliumL2LeaseGuardCheck{Deps: p}
			chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
				Name:      CheckNameCiliumL2LeaseGuard,
				Gauge:     ciliumL2StaleLeaseGauge,
				WhyPrefix: "cilium L2 announce leases with stale holders: ",
				Run:       st.run,
			})
			for range 3 {
				res := probetest.Drive(t, t.Context(), p, chk)
				if !res.Pass {
					t.Fatalf("maxSurge node with ready agent flagged: %+v", res)
				}
				if got := st.agentNotReadyStreak.Count("w-surge"); got != 0 {
					t.Fatalf("maxSurge streak = %d, want 0", got)
				}
			}
		})
	}
}

func TestCiliumL2LeaseGuardDeleteErrorIncrementsIncError(t *testing.T) {
	t.Cleanup(ciliumL2StaleLeaseGauge.Reset)
	cs := fake.NewSimpleClientset(l2Lease("cilium-l2announce-web_dead", "w-gone"))
	cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver delete failed")
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	before := testutil.QueueErrorCount(t, p.Name)
	probetest.Drive(t, t.Context(), p, chk)
	if got := testutil.QueueErrorCount(t, p.Name) - before; got != 1 {
		t.Fatalf("Lease delete error incremented IncError by %v, want 1", got)
	}
}

func TestCiliumL2LeaseGuard403AndNodeErrCarryEmitted(t *testing.T) {
	t.Cleanup(ciliumL2StaleLeaseGauge.Reset)
	cs := fake.NewSimpleClientset(l2Lease("cilium-l2announce-web_apps", "w-gone"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	// Sweep 1: emits stale lease gauge for node_missing.
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("expected missing holder node to fail: %+v", res)
	}
	if v := ptestutil.ToFloat64(ciliumL2StaleLeaseGauge.WithLabelValues(
		"cilium-l2announce-web_apps", "w-gone", l2ReasonNodeMissing)); v != 1 {
		t.Fatalf("stale gauge after sweep 1 = %v, want 1", v)
	}

	// Sweep 2: 403 on AllLeases carries emitted gauge without setting InfraErr.
	var leasesForbidden, nodesErr bool
	cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		if leasesForbidden {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
				"", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		if nodesErr {
			return true, nil, errors.New("node apiserver error")
		}
		return false, nil, nil
	})

	leasesForbidden = true
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Infra != nil {
		t.Fatalf("403 AllLeases must not set Infra: %v", res.Infra)
	}
	if res.Pass {
		t.Fatalf("carried lease gauge must keep SweepReport failing: %+v", res)
	}
	if v := ptestutil.ToFloat64(ciliumL2StaleLeaseGauge.WithLabelValues(
		"cilium-l2announce-web_apps", "w-gone", l2ReasonNodeMissing)); v != 1 {
		t.Fatalf("carried gauge dropped on 403 AllLeases: %v", v)
	}

	// Sweep 3: transient AllNodes error carries gauge AND sets InfraErr.
	leasesForbidden = false
	nodesErr = true
	res = probetest.Drive(t, t.Context(), p, chk)
	if res.Infra == nil {
		t.Fatal("non-403 AllNodes error must set Infra")
	}
	if v := ptestutil.ToFloat64(ciliumL2StaleLeaseGauge.WithLabelValues(
		"cilium-l2announce-web_apps", "w-gone", l2ReasonNodeMissing)); v != 1 {
		t.Fatalf("carried gauge dropped on AllNodes error: %v", v)
	}
}

func TestCiliumL2LeaseGuardReadyEnvoyAndCiliumNamespace(t *testing.T) {
	t.Cleanup(ciliumL2StaleLeaseGauge.Reset)

	// Ready cilium-envoy-* alongside NotReady cilium-agent in namespace "cilium"
	// must NOT reset agentNotReadyStreak; 2 sweeps must flag agent_not_ready.
	node := l2Node("w-env", false, false, false, false)
	agent := probetest.PodWithPhase("cilium", "cilium-agent-w-env",
		corev1.PodRunning, false, time.Hour)
	agent.Labels = map[string]string{"k8s-app": "cilium"}
	agent.Spec.NodeName = "w-env"
	envoy := probetest.PodWithPhase("cilium", "cilium-envoy-abcde",
		corev1.PodRunning, true, time.Hour)
	envoy.Spec.NodeName = "w-env"
	nodeInit := probetest.PodWithPhase("kube-system", "cilium-node-init-12345",
		corev1.PodRunning, true, time.Hour)
	nodeInit.Spec.NodeName = "w-env"

	cs := fake.NewSimpleClientset(
		l2Lease("cilium-l2announce-web_apps", "w-env"),
		node, agent, envoy, nodeInit)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCiliumL2LeaseGuardCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 (<2) must pass: %+v", res)
	}
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("sweep 2 must flag agent_not_ready despite Ready cilium-envoy: %+v", res)
	}
	if !ciliumL2StaleLeaseGauge.DeleteLabelValues(
		"cilium-l2announce-web_apps", "w-env", l2ReasonAgentNotReady) {
		t.Fatal("missing agent_not_ready series for cilium-namespace agent with Ready envoy")
	}
}
