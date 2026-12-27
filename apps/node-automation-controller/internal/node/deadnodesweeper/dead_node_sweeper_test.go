package deadnodesweeper

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// ctx is the sweep context every test in the package shares.
var ctx = context.Background()

// outOfServiceTaint is the taint the sweeper applies to confirmed-dead
// nodes; node controller then force-deletes pods + detaches volumes.
var outOfServiceTaint = corev1.Taint{
	Key:    kube.TaintNodeOutOfService,
	Value:  outOfServiceTaintValue,
	Effect: corev1.TaintEffectNoExecute,
}

// stuckTerminatingPod is a pod that has been in Terminating for `age`.
func stuckTerminatingPod(ns, name, nodeName string, age time.Duration) *corev1.Pod {
	ts := metav1.NewTime(time.Now().Add(-age))
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			DeletionTimestamp: &ts,
			Finalizers:        []string{"test/stuck"},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
}

// unknownNode is a node whose Ready=Unknown transition is `age` old.
func unknownNode(name string, age time.Duration) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionUnknown, nil)
	n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-age))
	return n
}

// remediationObj builds a medik8s remediation CR (unstructured).
// Fixtures default to a COMPLETED fence — status.conditions carries
// Succeeded=True, the evidence hasRemediationCR now requires (CR
// existence alone is a drain in flight, not fencing). Callers
// building a not-yet-fenced CR clear the status afterwards.
func remediationObj(gvr schema.GroupVersionResource, kind, ns, name string) *unstructured.Unstructured {
	// remediation CRs are named after the node.
	cr := testutil.Unstructured(gvr.GroupVersion().WithKind(kind), ns, name, map[string]any{
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":   "Succeeded",
				"status": "True",
			}},
		},
	})
	return cr
}

func selfNodeRemediation(ns, name string) *unstructured.Unstructured {
	return remediationObj(selfNodeRemediationGVR, "SelfNodeRemediation", ns, name)
}

func fenceAgentsRemediation(ns, name string) *unstructured.Unstructured {
	return remediationObj(fenceAgentsRemediationGVR, "FenceAgentsRemediation", ns, name)
}

// deadNodeDynFake returns a dynamic fake that knows the list kinds for
// both medik8s GVRs (and every other CRD the sweep may touch).
func deadNodeDynFake(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return testutil.NewDynamicClient(objs...)
}

// healthyProbe is the default stub — kubelet answers /healthz "ok",
// so path (b) can never confirm death.
func healthyProbe(context.Context, string) (bool, error) { return true, nil }

func deadNodeSweeperFor(cs *fake.Clientset, dyn *dynamicfake.FakeDynamicClient,
	probe func(context.Context, string) (bool, error)) *deadNodeSweeper {
	if probe == nil {
		probe = healthyProbe
	}
	return &deadNodeSweeper{cs: cs, dyn: dyn, probeFn: probe}
}

func TestDeadNodeSweeperTaintsFencedNode(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	got := testutil.GetNode(t, cs, "w1")
	if !kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("fenced node with stuck Terminating pods not tainted")
	}
	for _, tn := range got.Spec.Taints {
		if tn.Key == kube.TaintNodeOutOfService &&
			(tn.Value != outOfServiceTaintValue || tn.Effect != corev1.TaintEffectNoExecute) {
			t.Fatalf("wrong taint shape: %+v", tn)
		}
	}
}

func TestDeadNodeSweeperSkipsReadyNode(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil),
		// w2 keeps hasNotReady true so the pod list still runs and
		// w1's skip comes from the in-loop Ready check, not the
		// all-Ready early return (w2 has no stuck pods of its own).
		testutil.Node("w2", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	// Even with a remediation CR present — a Ready node is the host
	// watchdog's problem, never ours.
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"w1", "w2"} {
		if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatalf("node %s tainted — should have been skipped", name)
		}
	}
}

func TestDeadNodeSweeperFailClosedNoEvidence(t *testing.T) {
	t.Run("NotReady without remediation CR", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		// A CR for a DIFFERENT node must not count as evidence.
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "other-node"))
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node tainted with zero fencing evidence")
		}
	})

	t.Run("Unknown under the 30m window", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 10*time.Minute),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		probeCalled := false
		s := deadNodeSweeperFor(cs, dyn, func(context.Context, string) (bool, error) {
			probeCalled = true
			return false, nil // even a dead probe must not help inside the window
		})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if probeCalled {
			t.Fatal("probe invoked before the 30m Unknown window elapsed")
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node tainted inside the 30m Unknown window")
		}
	})

	t.Run("fresh Terminating pods are ignored", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 5*time.Minute)) // < 15m
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node tainted for a pod still inside its grace window")
		}
	})
}

func TestDeadNodeSweeperProbePath(t *testing.T) {
	t.Run("Unknown>30m + probe fails + healthy canary -> tainted", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(_ context.Context, node string) (bool, error) { return node == "w-canary", nil })

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("Unknown>30m + dead kubelet not tainted")
		}
	})

	t.Run("Unknown>30m + probe timeout + healthy canary -> tainted", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			// The canary: a Ready node whose kubelet still answers —
			// it certifies the proxy path for the suspect's verdict.
			testutil.Node("cp1", corev1.ConditionTrue, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(_ context.Context, node string) (bool, error) {
				if node == "cp1" {
					return true, nil
				}
				// The shape rest.DoRaw surfaces when nothing answers
				// the probe inside kubeletHealthzTimeout — dead
				// evidence.
				return false, context.DeadlineExceeded
			})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("probe timeout with a certifying canary not treated as death evidence")
		}
	})

	t.Run("Unknown>30m + probe timeout + canary failing too -> skipped", func(t *testing.T) {
		// A global konnectivity proxy outage fails every node the same
		// way — the canary vetoes the fence.
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(context.Context, string) (bool, error) {
				return false, context.DeadlineExceeded
			})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("canary failing the same way must not fence the node")
		}
	})

	t.Run("Unknown>30m + proxy 500 naming kubelet + healthy canary -> tainted", func(t *testing.T) {
		// The apiserver answered AND named the kubelet hop — a death
		// certificate, certified by a canary that still gets answers.
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			testutil.Node("cp1", corev1.ConditionTrue, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(_ context.Context, node string) (bool, error) {
				if node == "cp1" {
					return true, nil
				}
				return false, apierrors.NewGenericServerResponse(500, "GET",
					schema.GroupResource{Resource: "nodes"}, "w1",
					"error trying to reach service: dial tcp 10.0.0.7:10250: connect: connection refused", 0, true)
			})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("proxy 500 with unreachable-kubelet markers not treated as death evidence")
		}
	})

	t.Run("Unknown>30m + markerless proxy 5xx -> skipped", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(context.Context, string) (bool, error) {
				// The apiserver's own 5xx without an
				// unreachable-kubelet marker says nothing about the
				// kubelet — no death certificate, no fence.
				return false, apierrors.NewServiceUnavailable("apiserver proxy busy")
			})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("inconclusive probe error (markerless proxy 5xx) must not fence the node")
		}
	})

	t.Run("Unknown>30m + RBAC error -> skipped", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			testutil.Node("cp1", corev1.ConditionTrue, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn,
			func(context.Context, string) (bool, error) {
				return false, apierrors.NewForbidden(
					schema.GroupResource{Resource: "nodes"}, "w1", errors.New("proxy denied"))
			})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("RBAC error must not fence the node")
		}
	})

	t.Run("Unknown>30m + probe ok -> skipped", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		s := deadNodeSweeperFor(cs, dyn, healthyProbe)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node tainted though its kubelet answers healthz")
		}
	})
}

func TestDeadNodeSweeperFenceAgentsCR(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	dyn := deadNodeDynFake(fenceAgentsRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("fenceagentsremediation CR not accepted as fencing evidence")
	}
}

// medik8s NHC v0.6+ names remediation CRs
// "<nodeName>-<templateName>" under escalatingRemediations /
// multi-template setups, and may carry the target in
// remediation.medik8s.io/node-name. Both shapes are fencing
// evidence — a name-equality-only match misses the fencing proof.
func TestDeadNodeSweeperRemediationCRNameVariants(t *testing.T) {
	t.Run("template-suffixed CR name", func(t *testing.T) {
		cr := selfNodeRemediation("medik8s", "w1-snr-template")
		cr.SetOwnerReferences([]metav1.OwnerReference{{
			APIVersion: "remediation.medik8s.io/v1alpha1",
			Kind:       "NodeHealthCheck",
			Name:       "nhc-workers",
		}})
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(cr)
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("template-suffixed SelfNodeRemediation not accepted as fencing evidence")
		}
	})

	t.Run("node-name annotation on an unrelated name", func(t *testing.T) {
		cr := selfNodeRemediation("medik8s", "snr-7f9b2d")
		cr.SetAnnotations(map[string]string{
			"remediation.medik8s.io/node-name": "w1"})
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(cr)
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node-name annotation not accepted as fencing evidence")
		}
	})

	t.Run("CR present but drain still in flight is not fencing", func(t *testing.T) {
		// P1 regression: a SelfNodeRemediation is created when the
		// drain STARTS — only a Succeeded condition certifies the
		// fence. Existence alone must fall through to the probe
		// path (and its stateful-holder gate), not skip it.
		cr := selfNodeRemediation("medik8s", "w1")
		cr.Object["status"] = map[string]any{
			"conditions": []any{map[string]any{
				"type":   "Succeeded",
				"status": "False",
			}},
		}
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(cr)
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("unsucceeded remediation CR accepted as fencing evidence")
		}
	})

	t.Run("annotation naming a different node is not evidence", func(t *testing.T) {
		cr := selfNodeRemediation("medik8s", "snr-7f9b2d")
		cr.SetAnnotations(map[string]string{
			"remediation.medik8s.io/node-name": "w2"})
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(cr)
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node tainted by an annotation naming a different node")
		}
	})
}

func TestDeadNodeSweeperUntaintsRecoveredNode(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil, outOfServiceTaint))
	dyn := deadNodeDynFake()
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("recovered node still carries out-of-service taint")
	}
}

// staleNodeCacheReader stands in for a lagging informer cache: it
// answers List with the snapshot it was built with, never consulting
// the live clientset (same shape as the evictor's peStaleCacheReader).
type staleNodeCacheReader struct{ snapshot []runtime.Object }

func (r staleNodeCacheReader) List(_ context.Context, l client.ObjectList,
	_ ...client.ListOption) error {
	nl, ok := l.(*corev1.NodeList)
	if !ok {
		return fmt.Errorf("staleNodeCacheReader: unexpected list type %T", l)
	}
	nl.Items = nil
	for _, o := range r.snapshot {
		nl.Items = append(nl.Items, *o.(*corev1.Node).DeepCopy())
	}
	return nil
}

// THE REGRESSION for the recovery untaint: the cached census still
// reads the node Ready, but it flipped Ready→Unknown inside the
// informer's lag window. The fence must be live-confirmed — stripping
// it on the cache's word would let new pods schedule onto the dead
// node for a whole lag window.
func TestDeadNodeSweeperKeepsFenceWhenLiveNotReady(t *testing.T) {
	stale := testutil.Node("w1", corev1.ConditionTrue, nil, outOfServiceTaint)
	live := testutil.Node("w1", corev1.ConditionUnknown, nil, outOfServiceTaint)
	cs := fake.NewSimpleClientset(live)
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	s.nodeReader = staleNodeCacheReader{snapshot: []runtime.Object{stale}}

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("out-of-service fence stripped on stale-cache Ready evidence")
	}
}

// A failed live Get during the recovery confirm is fail-closed: the
// fence stays up this cycle (error metered, run still nil) — the next
// cycle retries.
func TestDeadNodeSweeperUntaintConfirmErrorKeepsFence(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil, outOfServiceTaint))
	// The recovery-confirm Get fails — but only the FIRST one, so the
	// test's own verification Get below still reads the node back.
	badGets := 0
	cs.PrependReactor("get", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			badGets++
			if badGets == 1 {
				return true, nil, errors.New("live get boom")
			}
			return false, nil, nil
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)

	if err := s.run(ctx); err != nil {
		t.Fatalf("one unconfirmable node must not fail the run: %v", err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("out-of-service fence stripped while the node was unverifiable")
	}
}

// A node that vanished between the cached census and the recovery
// confirm has nothing left to lift — skipped without error.
func TestDeadNodeSweeperUntaintConfirmNotFoundSkips(t *testing.T) {
	stale := testutil.Node("w1", corev1.ConditionTrue, nil, outOfServiceTaint)
	cs := fake.NewSimpleClientset()
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	s.nodeReader = staleNodeCacheReader{snapshot: []runtime.Object{stale}}

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("gone node must stay gone, got %v", err)
	}
}

func TestDeadNodeSweeperCapOnePerCycle(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		testutil.Node("w2", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		stuckTerminatingPod("db", "pg-1", "w2", 20*time.Minute))
	dyn := deadNodeDynFake(
		selfNodeRemediation("medik8s", "w1"),
		selfNodeRemediation("medik8s", "w2"))
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	tainted := 0
	for _, name := range []string{"w1", "w2"} {
		if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
			tainted++
		}
	}
	if tainted != deadNodeCap {
		t.Fatalf("expected exactly %d node tainted per cycle, got %d", deadNodeCap, tainted)
	}
	// Deterministic order: w1 sorts first, so it is the one tainted.
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("expected w1 (first sorted) to be the capped-out node")
	}
}

func TestDeadNodeSweeperVolumeAttachments(t *testing.T) {
	t.Run("listing is signal-only — node still tainted", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
			&storagev1.VolumeAttachment{
				ObjectMeta: metav1.ObjectMeta{Name: "va-w1"},
				Spec: storagev1.VolumeAttachmentSpec{
					NodeName: "w1",
					Attacher: "csi.test",
					Source:   storagev1.VolumeAttachmentSource{},
				},
			})
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("node not tainted")
		}
	})

	t.Run("list failure is non-fatal", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		cs.PrependReactor("list", "volumeattachments",
			func(ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("va list boom")
			})
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, nil)

		if err := s.run(ctx); err != nil {
			t.Fatalf("volumeattachment list failure must not fail the run: %v", err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("taint vetoed by a volumeattachment list failure")
		}
	})
}

// The VolumeAttachment census is fetched once per sweep: the
// stateful-holder check and the fence's forensics log must share it —
// previously the fence listed the whole cluster's attachments a second
// time right after the holder check had just done so.
func TestDeadNodeSweeperVolumeAttachmentListReused(t *testing.T) {
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		// Non-RWO holders: the split-brain gate passes so the fence —
		// and its forensics log — actually run.
		pvWithModes("pv-rox", corev1.ReadWriteMany),
		rwoVolumeAttachment("va-rox", "w1", "pv-rox"))
	var vaLists int32
	cs.PrependReactor("list", "volumeattachments",
		func(ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&vaLists, 1)
			return false, nil, nil // fall through to the tracker
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("stateless dead node not fenced")
	}
	if got := atomic.LoadInt32(&vaLists); got != 1 {
		t.Fatalf("volumeattachments listed %d times per sweep, want exactly 1", got)
	}
}

// A VolumeAttachment list failure hits both census consumers with the
// cached error, and each applies its own policy: the holder check
// fails closed (no fence) while the forensics log stays signal-only.
func TestDeadNodeSweeperVAListErrorFailsClosed(t *testing.T) {
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute))
	cs.PrependReactor("list", "volumeattachments",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("va list boom")
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatalf("holder list failure must not fail the run: %v", err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("node fenced while the holder check was unverifiable")
	}
}

func TestDeadNodeSweeperMissingNode(t *testing.T) {
	// Stuck pod references a node object the apiserver no longer has.
	// w1 is NotReady so the pod list still runs — an all-Ready cluster
	// exits before ever reading pods, leaving the gone-node skip
	// branch uncovered.
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "ghost", 20*time.Minute))
	dyn := deadNodeDynFake()
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(ctx); err != nil {
		t.Fatalf("missing node must be a skip, not a run failure: %v", err)
	}
}

// The cluster-wide pod list is the sweep's most expensive read — it
// is skipped entirely when every listed node is Ready (nothing could
// be fenced anyway), and happens exactly once a NotReady node exists.
func TestDeadNodeSweeperSkipsPodListWhenAllReady(t *testing.T) {
	podListCount := func(cs *fake.Clientset) func() int {
		var n int32
		cs.PrependReactor("list", "pods",
			func(ktesting.Action) (bool, runtime.Object, error) {
				atomic.AddInt32(&n, 1)
				return false, nil, nil // fall through to the tracker
			})
		return func() int { return int(atomic.LoadInt32(&n)) }
	}

	t.Run("all Ready -> pod list never runs", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionTrue, nil),
			testutil.Node("w2", corev1.ConditionTrue, nil),
			// Even a stuck pod changes nothing — the all-Ready gate
			// fires before it can be counted.
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		lists := podListCount(cs)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if lists() != 0 {
			t.Fatalf("pod list ran %d times on an all-Ready cluster", lists())
		}
	})

	t.Run("a NotReady node -> pod list runs once", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionTrue, nil),
			testutil.Node("w2", corev1.ConditionFalse, nil))
		lists := podListCount(cs)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if lists() != 1 {
			t.Fatalf("pod list ran %d times, want exactly 1", lists())
		}
	})
}

// ---------------------------------------------------------------------------
// run() failure tolerances — per-node errors are logged/metered, the
// sweep continues and still returns nil.
// ---------------------------------------------------------------------------

func TestDeadNodeSweeperNodeListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	if err := s.run(ctx); err == nil {
		t.Fatal("expected error when the node list fails")
	}
}

func TestDeadNodeSweeperPodListError(t *testing.T) {
	// The pod list is skipped when every node is Ready — a NotReady
	// node is required for the sweep to reach it at all.
	cs := fake.NewSimpleClientset(testutil.Node("w1", corev1.ConditionFalse, nil))
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	if err := s.run(ctx); err == nil {
		t.Fatal("expected error when the pod list fails")
	}
}

// A Ready node carrying the taint gets untainted; a patch failure on
// that untaint is metered and the sweep moves on (returns nil).
func TestDeadNodeSweeperRecoveryUntaintErrorTolerated(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil, outOfServiceTaint))
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("patch rejected")
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	if err := s.run(ctx); err != nil {
		t.Fatalf("untaint failure must not fail the run: %v", err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("taint removed despite the failed patch")
	}
}

// Pods that are not stuck (not Terminating, or Terminating with no
// node assignment) never enter the per-node suspect map.
func TestDeadNodeSweeperIgnoresNonStuckPods(t *testing.T) {
	running := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "db", Name: "pg-1"},
		Spec: corev1.PodSpec{NodeName: "w1"}}
	ts := metav1.NewTime(time.Now().Add(-20 * time.Minute))
	nodeless := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "db", Name: "pg-2",
		DeletionTimestamp: &ts, Finalizers: []string{"test/stuck"}},
	}
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil), running, nodeless)
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("node tainted without any stuck pod")
	}
}

// A NotReady node already carrying the out-of-service taint is the
// node controller's in-flight fencing — kept, and it does not consume
// the per-cycle cap.
func TestDeadNodeSweeperKeepsAlreadyFencedNode(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil, outOfServiceTaint),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("already-fenced node's taint was dropped")
	}
}

// A confirmed-dead node whose taint patch fails is metered+skipped —
// the cap is not consumed, the run still returns nil.
func TestDeadNodeSweeperTaintPatchErrorTolerated(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("patch rejected")
		})
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)
	if err := s.run(ctx); err != nil {
		t.Fatalf("taint failure must not fail the run: %v", err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("taint applied despite the rejected patch")
	}
}

// A missing medik8s CRD (NotFound/NoMatch on list) is "no evidence"
// and the scan continues to the next GVR — other errors are real.
func TestDeadNodeSweeperRemediationCRDMissing(t *testing.T) {
	dyn := deadNodeDynFake()
	dyn.PrependReactor("list", "selfnoderemediations",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(
				schema.GroupResource{
					Group:    selfNodeRemediationGVR.Group,
					Resource: selfNodeRemediationGVR.Resource,
				}, "")
		})
	s := deadNodeSweeperFor(fake.NewSimpleClientset(), dyn, nil)
	fenced, err := s.hasRemediationCR(ctx, testutil.Node("w1", corev1.ConditionFalse, nil), &remediationCache{}, nil)
	if err != nil || fenced {
		t.Fatalf("missing CRD must read as no-evidence, got fenced=%v err=%v", fenced, err)
	}
}

func TestDeadNodeSweeperDynamicListError(t *testing.T) {
	// A real failure reading remediation CRs -> fail closed, node
	// skipped, run itself still succeeds (per-node error).
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	dyn := deadNodeDynFake()
	dyn.PrependReactor("list", "selfnoderemediations",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("snr list boom")
		})
	s := deadNodeSweeperFor(cs, dyn,
		func(context.Context, string) (bool, error) { return false, nil })

	if err := s.run(ctx); err != nil {
		t.Fatalf("per-node fencing check failure must not fail the run: %v", err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("node tainted though the fencing check itself errored")
	}
}

// ---------------------------------------------------------------------------
// The branch-(b) stateful split-brain gate.
// ---------------------------------------------------------------------------

// stsOwnedTerminatingPod is a stuck pod owned by a StatefulSet.
func stsOwnedTerminatingPod(ns, name, nodeName string, age time.Duration) *corev1.Pod {
	p := stuckTerminatingPod(ns, name, nodeName, age)
	p.OwnerReferences = []metav1.OwnerReference{{
		Kind: "StatefulSet", Name: "pg", Controller: ptr.To(true)}}
	return p
}

// rwoVolumeAttachment is a PV-referenced attachment; pair it with
// rwoPV so the access modes resolve off the PV census.
func rwoVolumeAttachment(name, nodeName, pvName string) *storagev1.VolumeAttachment {
	return &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: nodeName,
			Attacher: "csi.test",
			Source: storagev1.VolumeAttachmentSource{
				PersistentVolumeName: ptr.To(pvName),
			},
		},
	}
}

func pvWithModes(name string, modes ...corev1.PersistentVolumeAccessMode) *corev1.PersistentVolume {
	return &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.PersistentVolumeSpec{AccessModes: modes},
	}
}

// deadProbe is the kubelet /healthz stub for branch (b): suspect nodes
// do not answer, while healthy Ready worker canaries ("w-canary"/"w-rec") do.
func deadProbe(_ context.Context, nodeName string) (bool, error) {
	return nodeName == "w-canary" || nodeName == "w-rec", nil
}

// A confirmed-dead branch-(b) node (no SNR CR) holding a StatefulSet
// pod is refused: no taint, the skip gauge fires, the fence counter
// stays silent.
func TestDeadNodeSweeperUnfencedStatefulSkipsSTS(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "true")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("stateful-holding node fenced without a SNR CR or the override")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "true")); got != 0 {
		t.Fatalf("fence counter(has_volumes=true) incremented on a skipped node: %v", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "false")); got != 0 {
		t.Fatalf("fence counter(has_volumes=false) incremented on a skipped node: %v", got)
	}
}

// An RWO PV-backed VolumeAttachment alone holds the gate even with a
// plain (ReplicaSet-shaped) pod population.
func TestDeadNodeSweeperUnfencedStatefulSkipsRWOAttachment(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		pvWithModes("pv-rwo", corev1.ReadWriteOnce),
		rwoVolumeAttachment("va-rwo", "w1", "pv-rwo"))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("RWO-attachment node fenced without a SNR CR or the override")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge = %v, want 1", got)
	}
}

// A branch-(b) node with only stateless holders (plain pod, ROX
// volume) fences as before and the without-SNR counter fires with
// has_volumes=false.
func TestDeadNodeSweeperStatelessBranchBFences(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		// ReadWriteMany does not hold the gate — multi-writer safe.
		pvWithModes("pv-rox", corev1.ReadWriteMany),
		rwoVolumeAttachment("va-rox", "w1", "pv-rox"))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("stateless dead node not fenced")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "false")); got != 1 {
		t.Fatalf("fence counter(has_volumes=false) = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 0 {
		t.Fatalf("skip gauge set on a fenced node: %v", got)
	}
}

// A generic ephemeral volume materializes an implicit <pod>-<volume>
// PVC with the same single-writer contract as a pre-provisioned claim.
// Resolving only vol.PersistentVolumeClaim would miss it and let the
// sweeper force-detach an RWO disk off a not-really-dead node.
func TestDeadNodeSweeperEphemeralRWOClaimHoldsGate(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "true")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")

	ephemeral := stuckTerminatingPod("db", "web-ephem", "w1", 20*time.Minute)
	ephemeral.Spec.Volumes = []corev1.Volume{{
		Name: "scratch",
		VolumeSource: corev1.VolumeSource{
			Ephemeral: &corev1.EphemeralVolumeSource{},
		},
	}}
	implicitPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "web-ephem-scratch"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-rwo"},
	}
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil), ephemeral,
		pvWithModes("pv-rwo", corev1.ReadWriteOnce), implicitPVC)
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("node holding an RWO ephemeral volume was fenced")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge = %v, want 1", got)
	}
}

// A terminal (Succeeded/Failed) StatefulSet pod with an RWO claim is
// NOT a holder: the kubelet has already released the disk, so a
// confirmed-dead node carrying only completed pods must fence rather
// than be vetoed forever by the split-brain gate (wave3.2/stateful-holders).
func TestDeadNodeSweeperTerminalPodsAreNotHolders(t *testing.T) {
	for _, phase := range []corev1.PodPhase{corev1.PodSucceeded, corev1.PodFailed} {
		t.Run(string(phase), func(t *testing.T) {
			testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
			testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "true")

			completed := stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute)
			completed.DeletionTimestamp = nil
			completed.Finalizers = nil
			completed.Status.Phase = phase
			completed.Spec.Volumes = []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: "data-pg-0"},
				},
			}}
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
				Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-rwo"},
			}
			// A non-terminal stuck pod makes the node a dead-node
			// candidate; the terminal pod alone would never enter
			// the census in the first place.
			cs := fake.NewSimpleClientset(
				unknownNode("w1", 45*time.Minute),
				testutil.Node("w-canary", corev1.ConditionTrue, nil), completed,
				stuckTerminatingPod("web", "web-stuck", "w1", 20*time.Minute),
				pvWithModes("pv-rwo", corev1.ReadWriteOnce), pvc)
			s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

			if err := s.run(ctx); err != nil {
				t.Fatal(err)
			}
			if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatal("dead node with only terminal pods not fenced")
			}
			if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 0 {
				t.Fatalf("skip gauge set for terminal pod holder: %v", got)
			}
		})
	}
}

// The DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL=true override fences
// through the gate — counted with has_volumes=true — and clears any
// stale skip flag from earlier cycles.
func TestDeadNodeSweeperOverrideForcesStatefulFence(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "true")
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "true")
	// A stale skip flag from a previous gate-off cycle.
	metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1").Set(1)

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		pvWithModes("pv-rwo", corev1.ReadWriteOnce),
		rwoVolumeAttachment("va-rwo", "w1", "pv-rwo"))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("override did not force the fence")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "true")); got != 1 {
		t.Fatalf("fence counter(has_volumes=true) = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 0 {
		t.Fatalf("stale skip gauge survived the fence: %v", got)
	}
}

// Branch (a) is untouched: a node with a medik8s SNR CR fences even
// while holding StatefulSet pods and RWO volumes — the fencer certified
// the death, so no split-brain window remains — and no without-SNR
// counter fires.
func TestDeadNodeSweeperViaSNRIgnoresStatefulGate(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "true")
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")

	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		pvWithModes("pv-rwo", corev1.ReadWriteOnce),
		rwoVolumeAttachment("va-rwo", "w1", "pv-rwo"))
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	probeCalled := false
	s := deadNodeSweeperFor(cs, dyn, func(context.Context, string) (bool, error) {
		probeCalled = true
		return false, nil
	})

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("SNR-backed node refused fencing by the stateful gate")
	}
	if probeCalled {
		t.Fatal("kubelet probe ran for an SNR-certified node")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "true")); got != 0 {
		t.Fatalf("without-SNR counter incremented on an SNR-backed fence: %v", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "false")); got != 0 {
		t.Fatalf("without-SNR counter incremented on an SNR-backed fence: %v", got)
	}
}

// A stateful-holder list failure fails closed: no taint, the run still
// succeeds (per-node error, same tolerance as the remediation list).
func TestDeadNodeSweeperHolderListErrorFailsClosed(t *testing.T) {
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute))
	cs.PrependReactor("list", "persistentvolumes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("pv list boom")
		})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	if err := s.run(ctx); err != nil {
		t.Fatalf("holder list failure must not fail the run: %v", err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("node fenced while the holder check was unverifiable")
	}
}

// The skip gauge is ledger-managed: a node Set(1)'d by the split-brain
// gate keeps its series while it stays skipped, and the recovery
// untaint (same path that removes the taint) deletes the stale series
// instead of leaving a resolved node flagged unfenced-dead forever.
func TestDeadNodeSweeperSkipGaugeClearedOnRecovery(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		pvWithModes("pv-rwo", corev1.ReadWriteOnce),
		rwoVolumeAttachment("va-rwo", "w1", "pv-rwo"))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	// Sweep 1: the node is branch-(b) dead holding a StatefulSet pod
	// + RWO volume — skipped, gauge armed.
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge = %v, want 1", got)
	}

	// Sweep 2: the node came back Ready while still carrying the
	// out-of-service taint.
	n := testutil.GetNode(t, cs, "w1")
	for i := range n.Status.Conditions {
		if n.Status.Conditions[i].Type == corev1.NodeReady {
			n.Status.Conditions[i].Status = corev1.ConditionTrue
		}
	}
	if _, err := cs.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("recovered node still carries out-of-service taint")
	}
	if got := ptestutil.CollectAndCount(metrics.DeadNodeUnfencedStatefulSkipped); got != 0 {
		t.Fatalf("skip gauge still exposes %d series after recovery, want 0", got)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 0 {
		t.Fatalf("skip gauge = %v after recovery, want 0 (series deleted)", got)
	}
}

// The without-SNR fence counter must not leak {node,has_volumes}
// series on node churn: the fence books its tuple into the
// carry-forward ledger, later sweeps keep the series while the node
// is still listed, and the sweep that first sees the node gone
// deletes it (same lifecycle as the DeadNodeUnfencedStatefulSkipped
// gauge sibling).
func TestDeadNodeSweeperFencedWithoutSNRSeriesPrunedOnNodeGone(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute))
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)

	// Sweep 1 — the branch-(b) fence Inc's the counter.
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "false")); got != 1 {
		t.Fatalf("fence counter(has_volumes=false) = %v, want 1", got)
	}

	// Sweep 2 — w1 still listed, nothing stuck anymore: the
	// early-exit prune must carry the series forward, not retire it.
	if err := cs.CoreV1().Pods("web").Delete(ctx, "web-abc", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "false")); got != 1 {
		t.Fatalf("fence counter series pruned while its node is still listed: %v", got)
	}

	// Sweep 3 — w1 left the cluster: the prune must delete the
	// series. CollectAndCount is the proof (WithLabelValues would
	// silently re-create the series at 0).
	if err := cs.CoreV1().Nodes().Delete(ctx, "w1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.CollectAndCount(metrics.DeadNodeFencedWithoutSNRTotal); got != 0 {
		t.Fatalf("fence counter series survived its node: %d series left", got)
	}
}

// volumeAttachmentRWO's access-mode resolution: RWOP counts as
// single-writer just like RWO (a not-really-dead node breaks it just
// as loudly), and every unresolvable shape fails CLOSED — a missing
// PV, empty modes, or no volume source must veto the fence rather
// than wave a single-writer volume through.
func TestVolumeAttachmentRWOFailsClosed(t *testing.T) {
	pvRef := func(name string) *storagev1.VolumeAttachment {
		return &storagev1.VolumeAttachment{
			Spec: storagev1.VolumeAttachmentSpec{
				Source: storagev1.VolumeAttachmentSource{
					PersistentVolumeName: ptr.To(name),
				},
			},
		}
	}
	inline := func(modes ...corev1.PersistentVolumeAccessMode) *storagev1.VolumeAttachment {
		return &storagev1.VolumeAttachment{
			Spec: storagev1.VolumeAttachmentSpec{
				Source: storagev1.VolumeAttachmentSource{
					InlineVolumeSpec: &corev1.PersistentVolumeSpec{
						AccessModes: modes,
					},
				},
			},
		}
	}
	census := map[string][]corev1.PersistentVolumeAccessMode{
		"pv-rwop":  {corev1.ReadWriteOncePod},
		"pv-rox":   {corev1.ReadWriteMany},
		"pv-empty": {},
	}
	for _, tc := range []struct {
		name string
		va   *storagev1.VolumeAttachment
		want bool
	}{
		{"pv-ref-rwop", pvRef("pv-rwop"), true},
		{"pv-ref-rox", pvRef("pv-rox"), false},
		{"pv-ref-missing-from-census", pvRef("pv-ghost"), true},
		{"pv-ref-empty-modes", pvRef("pv-empty"), true},
		{"inline-rwop", inline(corev1.ReadWriteOncePod), true},
		{"inline-rwo", inline(corev1.ReadWriteOnce), true},
		{"inline-rox", inline(corev1.ReadWriteMany), false},
		{"inline-empty-modes", inline(), true},
		{"no-source", &storagev1.VolumeAttachment{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := volumeAttachmentRWO(tc.va, census); got != tc.want {
				t.Fatalf("volumeAttachmentRWO = %v, want %v", got, tc.want)
			}
		})
	}
}

// Per-NotReady-node pod listing: Ready nodes (w1, w2) receive zero pod LISTs;
// only NotReady nodes (w3, w4) are queried with spec.nodeName=<n> and
// status.phase!=Succeeded,status.phase!=Failed.
func TestDeadNodeSweeperPodListScopedToNotReadyNodes(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w3", "false")
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil),
		testutil.Node("w2", corev1.ConditionTrue, nil),
		unknownNode("w3", 45*time.Minute),
		unknownNode("w4", 45*time.Minute),
		stuckTerminatingPod("web", "ready-stuck", "w1", 20*time.Minute),
		stuckTerminatingPod("web", "dead-stuck", "w3", 20*time.Minute),
	)
	testutil.EmulatePodNodeNameSelector(cs)

	var selectors []string
	cs.PrependReactor("list", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			selectors = append(selectors, a.(ktesting.ListAction).GetListRestrictions().Fields.String())
			return false, nil, nil
		})

	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w3"))
	s := deadNodeSweeperFor(cs, dyn, deadProbe)
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"spec.nodeName=w3,status.phase!=Failed,status.phase!=Succeeded",
		"spec.nodeName=w4,status.phase!=Failed,status.phase!=Succeeded",
	}
	if !slices.Equal(selectors, want) {
		t.Fatalf("pod list field selectors = %v, want %v", selectors, want)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("Ready node w1 was fenced")
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w3").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("NotReady node w3 was not fenced")
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w4").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("NotReady node w4 with no stuck pods was fenced")
	}
}

// Fail closed on multi-NotReady pod list error: if any NotReady node's pod
// list fails, s.run returns an error and does NOT prune statefulSkipEmitted.
func TestDeadNodeSweeperMultiNotReadyPodListErrorAborts(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		unknownNode("w2", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
	)
	testutil.EmulatePodNodeNameSelector(cs)

	var failW2 atomic.Bool
	cs.PrependReactor("list", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			if failW2.Load() {
				if fields := a.(ktesting.ListAction).GetListRestrictions().Fields; fields != nil {
					if nn, ok := fields.RequiresExactMatch("spec.nodeName"); ok && nn == "w2" {
						return true, nil, errors.New("w2 pod list failed")
					}
				}
			}
			return false, nil, nil
		})

	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
	// Sweep 1 succeeds and sets DeadNodeUnfencedStatefulSkipped{node="w1"}=1.
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge after sweep 1 = %v, want 1", got)
	}

	// Sweep 2 fails on w2: run must error and preserve w1's skip gauge series.
	failW2.Store(true)
	if err := s.run(ctx); err == nil {
		t.Fatal("expected error when w2 pod list failed")
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); got != 1 {
		t.Fatalf("skip gauge after aborted sweep = %v, want 1 (must not prune on partial error)", got)
	}
}

// stateful_holders.go's pod scan includes both spec.nodeName=<node> and
// status.phase!=Succeeded,status.phase!=Failed.
func TestDeadNodeSweeperStatefulHoldersFieldSelector(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", "false")
	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
	)
	var selectors []string
	cs.PrependReactor("list", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			selectors = append(selectors, a.(ktesting.ListAction).GetListRestrictions().Fields.String())
			return false, nil, nil
		})

	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	want := "spec.nodeName=w1,status.phase!=Failed,status.phase!=Succeeded"
	if len(selectors) != 1 || selectors[0] != want {
		t.Fatalf("pod list selectors = %v, want single-pass [%q]", selectors, want)
	}
	// Fallback path (direct nodeHasStatefulHolders call without precomputed signals)
	// must also use the same FieldSelector.
	if _, err := s.nodeHasStatefulHolders(ctx, "w1", &volumeAttachmentCache{}, &pvcCache{}, &pvCache{}); err != nil {
		t.Fatal(err)
	}
	if len(selectors) != 2 || selectors[1] != want {
		t.Fatalf("fallback pod list selectors = %v, want [%q, %q]", selectors, want, want)
	}
}

// Bound PVCs whose PV is absent from pvModes or has empty AccessModes
// must fail closed in nodeHasStatefulHolders (vetoing the fence, same
// contract as volumeAttachmentRWO), while an RWX-only PV permits fencing.
func TestDeadNodeSweeperBoundPVMissingOrEmptyModesFailsClosed(t *testing.T) {
	pvcPod := func(ns, name, nodeName, claimName string) *corev1.Pod {
		p := stuckTerminatingPod(ns, name, nodeName, 20*time.Minute)
		p.Spec.Volumes = []corev1.Volume{{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
					ClaimName: claimName,
				},
			},
		}}
		return p
	}
	boundPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "claim-x"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-x"},
	}

	for _, tc := range []struct {
		name       string
		pv         *corev1.PersistentVolume
		wantTaint  bool
		wantSkip   float64
		wantHasVol string
	}{
		{
			name:      "missing-pv",
			pv:        nil,
			wantTaint: false,
			wantSkip:  1,
		},
		{
			name: "empty-access-modes",
			pv: &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: "pv-x"},
				Spec:       corev1.PersistentVolumeSpec{AccessModes: nil},
			},
			wantTaint: false,
			wantSkip:  1,
		},
		{
			name: "rwx-only",
			pv: &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: "pv-x"},
				Spec: corev1.PersistentVolumeSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
				},
			},
			wantTaint:  true,
			wantSkip:   0,
			wantHasVol: "false",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w1")
			if tc.wantHasVol != "" {
				testutil.CleanupMetric(t, metrics.DeadNodeFencedWithoutSNRTotal, "w1", tc.wantHasVol)
			}
			objs := []runtime.Object{
				unknownNode("w1", 45*time.Minute),
				testutil.Node("w-canary", corev1.ConditionTrue, nil),
				pvcPod("apps", "worker-0", "w1", "claim-x"),
				boundPVC.DeepCopy(),
			}
			if tc.pv != nil {
				objs = append(objs, tc.pv)
			}
			cs := fake.NewSimpleClientset(objs...)
			s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
			if err := s.run(ctx); err != nil {
				t.Fatalf("s.run: %v", err)
			}
			gotTaint := kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService)
			if gotTaint != tc.wantTaint {
				t.Fatalf("HasTaint = %v, want %v", gotTaint, tc.wantTaint)
			}
			if gotSkip := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w1")); gotSkip != tc.wantSkip {
				t.Fatalf("DeadNodeUnfencedStatefulSkipped = %v, want %v", gotSkip, tc.wantSkip)
			}
		})
	}
}

// Once a blocking StatefulSet pod or RWO PVC holder is found on page 1,
// nodeHasStatefulHolders must stop ListEach pagination immediately
// instead of fetching remaining Continue pages.
func TestNodeHasStatefulHoldersEarlyPaginationStop(t *testing.T) {
	cs := fake.NewSimpleClientset()
	podListCalls := 0
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		podListCalls++
		if podListCalls > 1 {
			return true, nil, errors.New("page 2 should not have been requested after holder found on page 1")
		}
		return true, &corev1.PodList{
			ListMeta: metav1.ListMeta{Continue: "page-2"},
			Items: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "db", Name: "db-0",
					OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "db"}},
				},
				Spec:   corev1.PodSpec{NodeName: "w1"},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}},
		}, nil
	})
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
	holds, err := s.nodeHasStatefulHolders(ctx, "w1", &volumeAttachmentCache{}, &pvcCache{}, &pvCache{})
	if err != nil {
		t.Fatalf("nodeHasStatefulHolders err = %v", err)
	}
	if !holds {
		t.Fatal("expected holds=true")
	}
	if podListCalls != 1 {
		t.Fatalf("pod list calls = %d, want 1 (early pagination stop)", podListCalls)
	}
}

func TestRemediationCRSucceededPrecedenceAndTimedOut(t *testing.T) {
	// FenceAgentActionSucceeded=True before Succeeded=False must NOT report succeeded.
	partialFAR := testutil.Unstructured(fenceAgentsRemediationGVR.GroupVersion().WithKind("FenceAgentsRemediation"),
		"operators", "w1-far", map[string]any{
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "Processing", "status": "True"},
					map[string]any{"type": "FenceAgentActionSucceeded", "status": "True"},
					map[string]any{"type": "Succeeded", "status": "False"},
				},
			},
		})
	if remediationCRSucceeded(partialFAR) {
		t.Fatal("FenceAgentActionSucceeded=True before Succeeded=False must not read succeeded")
	}

	// FenceAgentActionSucceeded=True before Succeeded=True reads succeeded.
	doneFAR := testutil.Unstructured(fenceAgentsRemediationGVR.GroupVersion().WithKind("FenceAgentsRemediation"),
		"operators", "w1-far", map[string]any{
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "Processing", "status": "False"},
					map[string]any{"type": "FenceAgentActionSucceeded", "status": "True"},
					map[string]any{"type": "Succeeded", "status": "True"},
				},
			},
		})
	if !remediationCRSucceeded(doneFAR) {
		t.Fatal("FenceAgentActionSucceeded=True with Succeeded=True must read succeeded")
	}

	// nhc-timed-out with only FenceAgentActionSucceeded=True and no Succeeded condition
	// must not certify completion.
	timedOutFAR := testutil.Unstructured(fenceAgentsRemediationGVR.GroupVersion().WithKind("FenceAgentsRemediation"),
		"operators", "w1-far", map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					"remediation.medik8s.io/nhc-timed-out": "2026-11-30T00:00:00Z",
				},
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "FenceAgentActionSucceeded", "status": "True"},
				},
			},
		})
	if remediationCRSucceeded(timedOutFAR) {
		t.Fatal("nhc-timed-out FAR CR without Succeeded=True must not read succeeded")
	}
}

func TestDeadNodeSweeperDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses fence taint and recovery untaint", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"dead-node-sweeper": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		dead := unknownNode("w-dead", 45*time.Minute)
		recovered := testutil.Node("w-rec", corev1.ConditionTrue, nil, outOfServiceTaint)
		cs := fake.NewSimpleClientset(
			dead,
			recovered,
			stuckTerminatingPod("apps", "p-dead", "w-dead", 30*time.Minute),
		)
		var patches atomic.Int32
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		if err := s.run(heal.WithModule(ctx, "dead-node-sweeper")); err != nil {
			t.Fatalf("s.run: %v", err)
		}
		if patches.Load() != 0 {
			t.Fatalf("expected 0 node patches under dry-run, got %d", patches.Load())
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w-dead").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("w-dead was tainted despite dry-run")
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w-rec").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("w-rec was untainted despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled suppresses fence taint", func(t *testing.T) {
		dead := unknownNode("w-disabled", 45*time.Minute)
		dead.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		cs := fake.NewSimpleClientset(
			dead,
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPod("apps", "p-dead", "w-disabled", 30*time.Minute),
		)
		var patches atomic.Int32
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		if err := s.run(heal.WithModule(ctx, "dead-node-sweeper")); err != nil {
			t.Fatalf("s.run: %v", err)
		}
		if patches.Load() != 0 {
			t.Fatalf("expected 0 node patches with self-heal=disabled, got %d", patches.Load())
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w-disabled").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("w-disabled was tainted despite passiontech.dev/self-heal=disabled")
		}
	})
}

func TestDeadNodeSweeperFenceNodeLiveReadyAbortC2(t *testing.T) {
	// Node appears NotReady in the cached nodeReader snapshot, but live Get
	// sees Ready=True — fenceNode must abort without stamping out-of-service.
	cachedNode := testutil.Node("w1", corev1.ConditionFalse, nil)
	liveNode := testutil.Node("w1", corev1.ConditionTrue, nil)
	cs := fake.NewSimpleClientset(
		liveNode,
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
	)
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)
	s.nodeReader = &staticNodeReader{nodes: []corev1.Node{*cachedNode}}

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("fenceNode stamped out-of-service despite live NodeReady=True")
	}
}

type staticNodeReader struct {
	nodes []corev1.Node
}

func (r *staticNodeReader) List(_ context.Context, list client.ObjectList, _ ...client.ListOption) error {
	nl, ok := list.(*corev1.NodeList)
	if !ok {
		return fmt.Errorf("unexpected list type %T", list)
	}
	nl.Items = slices.Clone(r.nodes)
	return nil
}

func TestDeadNodeSweeperRemediationCRHardeningH30(t *testing.T) {
	t.Run("unannotated non-NHC prefix CR from deleted longer node does not match", func(t *testing.T) {
		cr := selfNodeRemediation("medik8s", "w1-gpu")
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(cr), nil)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("unannotated non-NHC prefix CR fenced shorter node")
		}
	})

	t.Run("stale Succeeded CR older than 90m is rejected", func(t *testing.T) {
		now := time.Now()
		cr := testutil.Unstructured(selfNodeRemediationGVR.GroupVersion().WithKind("SelfNodeRemediation"),
			"medik8s", "w1", map[string]any{
				"status": map[string]any{
					"conditions": []any{map[string]any{
						"type":               "Succeeded",
						"status":             "True",
						"lastTransitionTime": now.Add(-2 * time.Hour).UTC().Format(time.RFC3339),
					}},
				},
			})
		cs := fake.NewSimpleClientset(
			testutil.Node("w1", corev1.ConditionFalse, nil),
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(cr), nil)
		s.now = func() time.Time { return now }
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("stale >90m Succeeded CR must not fence node")
		}
	})

	t.Run("Succeeded CR predating current NotReady transition is rejected", func(t *testing.T) {
		now := time.Now()
		n := testutil.Node("w1", corev1.ConditionFalse, nil)
		n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(now.Add(-20 * time.Minute))
		cr := testutil.Unstructured(selfNodeRemediationGVR.GroupVersion().WithKind("SelfNodeRemediation"),
			"medik8s", "w1", map[string]any{
				"status": map[string]any{
					"conditions": []any{map[string]any{
						"type":               "Succeeded",
						"status":             "True",
						"lastTransitionTime": now.Add(-45 * time.Minute).UTC().Format(time.RFC3339),
					}},
				},
			})
		cs := fake.NewSimpleClientset(n, stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute))
		s := deadNodeSweeperFor(cs, deadNodeDynFake(cr), nil)
		s.now = func() time.Time { return now }
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("CR from prior outage before current NotReady window must not fence node")
		}
	})
}

func TestDeadNodeSweeperSkipGaugePreservedOnCapAndErrorM31(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DeadNodeUnfencedStatefulSkipped, "w2")

	// w2 is skipped on sweep 1 due to stateful holder, setting the skip gauge.
	// On sweep 2, w1 hits deadNodeCap=1 ahead of w2; w2's skip gauge must stay 1.
	cs := fake.NewSimpleClientset(
		unknownNode("w2", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stsOwnedTerminatingPod("db", "pg-0", "w2", 20*time.Minute),
	)
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w2")); got != 1 {
		t.Fatalf("sweep 1 skip gauge = %v, want 1", got)
	}

	// Add w1 (stateless, fenced first in sorted order, exhausting cap=1).
	if _, err := cs.CoreV1().Nodes().Create(ctx, unknownNode("w1", 45*time.Minute), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Pods("apps").Create(ctx, stuckTerminatingPod("apps", "p1", "w1", 20*time.Minute), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(metrics.DeadNodeUnfencedStatefulSkipped.WithLabelValues("w2")); got != 1 {
		t.Fatalf("sweep 2 skip gauge = %v after cap hit on w1, want 1", got)
	}
}

func TestDeadNodeSweeperAbortsFenceDuringPartitionFreeze(t *testing.T) {
	now := time.Now()
	pol := heal.NewPolicy()
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	workers := []corev1.Node{
		*testutil.Node("w1", corev1.ConditionTrue, nil),
		*testutil.Node("w2", corev1.ConditionTrue, nil),
		*testutil.Node("w3", corev1.ConditionTrue, nil),
		*testutil.Node("w4", corev1.ConditionTrue, nil),
	}
	pol.ObserveClusterNodes(workers, now)
	workers[0] = *testutil.Node("w1", corev1.ConditionFalse, nil)
	workers[1] = *testutil.Node("w2", corev1.ConditionFalse, nil)
	pol.ObserveClusterNodes(workers, now.Add(time.Minute))
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionFalse, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
	)
	dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
	s := deadNodeSweeperFor(cs, dyn, nil)

	if err := s.run(heal.WithPolicy(ctx, pol)); err != nil {
		t.Fatal(err)
	}
	got := testutil.GetNode(t, cs, "w1")
	if kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("deadnodesweeper.fenceNode must abort out-of-service taint while PartitionGuard is frozen")
	}

	// Early short-circuit check: when PartitionFrozen(), run() must skip expensive
	// cluster-wide Pod/CRD/VA/PVC/PV LISTs and kubelet probes completely.
	cs2 := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
	)
	podLists := 0
	cs2.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})
	probes := 0
	s2 := deadNodeSweeperFor(cs2, deadNodeDynFake(), func(_ context.Context, _ string) (bool, error) {
		probes++
		return false, nil
	})
	if err := s2.run(heal.WithPolicy(ctx, pol)); err != nil {
		t.Fatal(err)
	}
	if podLists != 0 || probes != 0 {
		t.Fatalf("PartitionFrozen must short-circuit before pod LISTs and probes: podLists=%d probes=%d", podLists, probes)
	}
}

func TestDeadNodeSweeperMaintenanceGatesOnlyHeuristicBranchB(t *testing.T) {
	now := time.Now()
	fresh := metav1.NewTime(now.Add(-5 * time.Minute))

	t.Run("active maintenance on target node defers branch (b) heuristic fence", func(t *testing.T) {
		n := unknownNode("w1", 45*time.Minute)
		n.Spec.Unschedulable = true
		n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: kube.UnschedulableTaintKey, TimeAdded: &fresh})
		cs := fake.NewSimpleClientset(
			n,
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		s.verdict = &maintenance.Verdict{}

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("heuristic branch (b) fenced node during active maintenance on w1")
		}
	})

	t.Run("active maintenance on unrelated node does not block branch (b) on w1", func(t *testing.T) {
		other := testutil.Node("w-canary", corev1.ConditionTrue, nil)
		other.Spec.Unschedulable = true
		other.Spec.Taints = append(other.Spec.Taints, corev1.Taint{Key: kube.UnschedulableTaintKey, TimeAdded: &fresh})
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			other,
			stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		s.verdict = &maintenance.Verdict{}

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("unrelated node maintenance must not block branch (b) fence of w1")
		}
	})

	t.Run("confirmed medik8s SNR CR in branch (a) still fences during active maintenance", func(t *testing.T) {
		n := testutil.Node("w1", corev1.ConditionFalse, nil)
		n.Spec.Unschedulable = true
		n.Spec.Taints = append(n.Spec.Taints, corev1.Taint{Key: kube.UnschedulableTaintKey, TimeAdded: &fresh})
		cs := fake.NewSimpleClientset(
			n,
			stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute),
		)
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, nil)
		s.verdict = &maintenance.Verdict{}

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("confirmed medik8s SNR CR must still fence even during active maintenance")
		}
	})

	t.Run("unverifiable maintenance verdict fails closed and increments error metric", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			unknownNode("w1", 45*time.Minute),
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPod("web", "web-abc", "w1", 20*time.Minute),
		)
		dyn := deadNodeDynFake()
		dyn.PrependReactor("list", "plans", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("plan list failed")
		})
		s := deadNodeSweeperFor(cs, dyn, deadProbe)
		s.queue = "dead-node-sweeper-maint-err"
		s.verdict = &maintenance.Verdict{}
		before := testutil.QueueErrorCount(t, s.queue)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("branch (b) fenced node despite unverifiable maintenance verdict")
		}
		if got := testutil.QueueErrorCount(t, s.queue) - before; got != 1 {
			t.Fatalf("error metric delta = %v, want 1", got)
		}
	})
}

func TestDeadNodeSweeperFleetFaultCorrelatorVetoesAndOrthogonalPassthrough(t *testing.T) {
	ctx := context.Background()
	deadProbe := func(_ context.Context, node string) (bool, error) {
		return node == "w-canary" || strings.HasPrefix(node, "w-ok"), nil
	}

	t.Run("SharedNetworkFault vetoes heuristic fencing", func(t *testing.T) {
		now := time.Now()
		w1 := unknownNode("w1", 45*time.Minute)
		w2 := testutil.Node("w2", corev1.ConditionTrue, nil)
		w2.Status.Conditions = append(w2.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.HostNetworkProblems),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(now),
		})
		w3 := testutil.Node("w3", corev1.ConditionTrue, nil)
		w3.Status.Conditions = append(w3.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.NebulaIsolated),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(now),
		})
		canary := testutil.Node("w-canary", corev1.ConditionTrue, nil)

		cs := fake.NewSimpleClientset(w1, w2, w3, canary, stuckTerminatingPod("web", "web-1", "w1", 20*time.Minute))
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("SharedNetworkFault must veto heuristic dead-node fencing")
		}
	})

	t.Run("ZoneFault vetoes dead node in faulted zone while orthogonal healthy-zone node still fences", func(t *testing.T) {
		// az-a has 2/2 degraded workers (ZoneFault); az-b has 5/6 healthy workers and 1 dead node w-dead-b.
		za1 := unknownNode("za-1", 45*time.Minute)
		za1.Labels = map[string]string{corev1.LabelTopologyZone: "az-a"}
		za2 := testutil.Node("za-2", corev1.ConditionFalse, nil)
		za2.Labels = map[string]string{corev1.LabelTopologyZone: "az-a"}

		zbDead := unknownNode("zb-dead", 45*time.Minute)
		zbDead.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		var objs []runtime.Object
		objs = append(objs, za1, za2, zbDead,
			stuckTerminatingPod("web", "web-a", "za-1", 20*time.Minute),
			stuckTerminatingPod("web", "web-b", "zb-dead", 20*time.Minute),
		)
		for i := range 5 {
			okNode := testutil.Node(fmt.Sprintf("w-ok-%d", i), corev1.ConditionTrue, nil)
			okNode.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
			objs = append(objs, okNode)
		}

		cs := fake.NewSimpleClientset(objs...)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), deadProbe)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "za-1").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("ZoneFault(az-a) must veto fencing za-1")
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "zb-dead").Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("healthy-zone dead node zb-dead must still be fenced")
		}
	})
}

func TestDeadNodeSweeperMultiNodeRecoveryPacer(t *testing.T) {
	t.Run("paces >=3 recovered out-of-service nodes in 10pct/5m alphabetical waves", func(t *testing.T) {
		now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
		var objs []runtime.Object
		// 20 workers total: 4 recovered Ready nodes with out-of-service taint (w-01..w-04) + 16 Ready healthy workers.
		// Ready schedulable = 16/20 = 80%, waveSize = ceil(20*0.10) = 2.
		for i := 1; i <= 4; i++ {
			objs = append(objs, testutil.Node(fmt.Sprintf("w-%02d", i), corev1.ConditionTrue, nil, outOfServiceTaint))
		}
		for i := 5; i <= 20; i++ {
			objs = append(objs, testutil.Node(fmt.Sprintf("w-%02d", i), corev1.ConditionTrue, nil))
		}
		cs := fake.NewSimpleClientset(objs...)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
		s.now = func() time.Time { return now }

		// Wave 1 (t=0): w-01, w-02 untainted; w-03, w-04 deferred.
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"w-01", "w-02"} {
			if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("expected %s untainted in wave 1", name)
			}
		}
		for _, name := range []string{"w-03", "w-04"} {
			if !kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("expected %s deferred in wave 1", name)
			}
		}

		// Wave 2 (t=5m): w-03, w-04 untainted.
		now = now.Add(5 * time.Minute)
		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"w-03", "w-04"} {
			if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("expected %s untainted in wave 2", name)
			}
		}
	})

	t.Run("emergency capacity override <50pct untaints all immediately", func(t *testing.T) {
		now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
		var objs []runtime.Object
		// 10 workers total: 6 recovered out-of-service nodes (40% Ready schedulable < 50%).
		for i := 1; i <= 6; i++ {
			objs = append(objs, testutil.Node(fmt.Sprintf("w-%02d", i), corev1.ConditionTrue, nil, outOfServiceTaint))
		}
		for i := 7; i <= 10; i++ {
			objs = append(objs, testutil.Node(fmt.Sprintf("w-%02d", i), corev1.ConditionTrue, nil))
		}
		cs := fake.NewSimpleClientset(objs...)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), nil)
		s.now = func() time.Time { return now }

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 6; i++ {
			name := fmt.Sprintf("w-%02d", i)
			if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("expected %s untainted immediately under <50%% emergency bypass", name)
			}
		}
	})
}
