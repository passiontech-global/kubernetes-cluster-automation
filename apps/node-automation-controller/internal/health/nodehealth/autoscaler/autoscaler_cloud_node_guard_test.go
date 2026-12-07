// autoscaler_cloud_node_guard_test.go — unit tests for P1-1 cloud node
// lifecycle detection and opt-in stranded CA taint reaping.
package autoscaler

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCloudNodeLifecycleDetections(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	// 1a. Stranded ToBeDeletedByClusterAutoscaler via unix epoch taint value (>30m).
	caUnixNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-ca-unix", UID: "u-ca-1"},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-1",
			Taints: []corev1.Taint{{
				Key:    cloudNodeCATaintToBeDeleted,
				Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
				Effect: corev1.TaintEffectNoSchedule,
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	// 1b. Stranded DeletionCandidateOfClusterAutoscaler via TimeAdded (>30m).
	caTimeAddedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-ca-ta", UID: "u-ca-2"},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-2",
			Taints: []corev1.Taint{{
				Key:       cloudNodeCATaintDeletionCand,
				Effect:    corev1.TaintEffectPreferNoSchedule,
				TimeAdded: new(metav1.NewTime(base.Add(-35 * time.Minute))),
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	// 1c. Fresh CA taint (<30m) must NOT fire.
	caYoungNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-ca-young", UID: "u-ca-3"},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-3",
			Taints: []corev1.Taint{{
				Key:    cloudNodeCATaintToBeDeleted,
				Value:  strconv.FormatInt(base.Add(-10*time.Minute).Unix(), 10),
				Effect: corev1.TaintEffectNoSchedule,
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}

	// 2a. Stuck uninitialized taint (>15m).
	uninitTaintNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-uninit-taint", UID: "u-uninit-1"},
		Spec: corev1.NodeSpec{
			ProviderID: "aws:///us-east-1a/i-4",
			Taints: []corev1.Taint{{
				Key:       cloudNodeUninitTaintKey,
				Value:     "true",
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: new(metav1.NewTime(base.Add(-20 * time.Minute))),
			}},
		},
	}
	// 2b. Missing spec.providerID (>15m) when sibling nodes carry providerID.
	missingPIDNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "node-no-pid",
			UID:               "u-uninit-2",
			CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute)),
		},
	}
	// Virtual node without providerID must be skipped.
	virtualNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "vk-node",
			UID:               "u-vk",
			Labels:            map[string]string{"liqo.io/type": "virtual-node"},
			CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Hour)),
		},
	}

	// 4. Zombie NotReady node (>6h, expired kube-node-lease, 0 Running pods, providerID != "").
	zombieNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-zombie", UID: "u-zombie"},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-zombie"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:               corev1.NodeReady,
				Status:             corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(base.Add(-7 * time.Hour)),
			}},
		},
	}
	zombieLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: cloudNodeLeaseNS, Name: "node-zombie"},
		Spec: coordinationv1.LeaseSpec{
			LeaseDurationSeconds: ptr.To(int32(40)),
			RenewTime:            new(metav1.NewMicroTime(base.Add(-7 * time.Hour))),
		},
	}
	// Non-zombie NotReady node with fresh lease must NOT trigger zombie_cloud_node.
	freshLeaseNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-fresh-lease", UID: "u-fresh"},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-fresh"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:               corev1.NodeReady,
				Status:             corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(base.Add(-7 * time.Hour)),
			}},
		},
	}
	freshLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: cloudNodeLeaseNS, Name: "node-fresh-lease"},
		Spec: coordinationv1.LeaseSpec{
			LeaseDurationSeconds: ptr.To(int32(40)),
			RenewTime:            new(metav1.NewMicroTime(base.Add(-10 * time.Second))),
		},
	}

	// 3. Dual cluster-autoscaler + karpenter Deployments without NodePool taint isolation.
	caDeploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-autoscaler"},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
	}
	karpDeploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "karpenter", Name: "karpenter", UID: "u-karp"},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
	}
	untaintedPool := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "default"},
	}}

	kinds := testutil.DynListKinds()
	kinds[nodeClaimGVRNodePool] = "NodePoolList"
	dyn := testutil.NewFakeDyn(kinds, untaintedPool)
	cs := fake.NewSimpleClientset(
		caUnixNode, caTimeAddedNode, caYoungNode,
		uninitTaintNode, missingPIDNode, virtualNode,
		zombieNode, zombieLease, freshLeaseNode, freshLease,
		caDeploy, karpDeploy,
	)

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
	if chk.staleCATaintReapEnabled {
		t.Fatal("expected NODE_AUTOMATION_STALE_CA_TAINT_REAP_ENABLED default false")
	}

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on cloud node lifecycle issues, got %+v", res)
	}

	for _, unexpected := range []string{"node-ca-young", "vk-node", "node-fresh-lease"} {
		if strings.Contains(res.Why, unexpected) {
			t.Fatalf("unexpected clean/exempt node %q in Why: %s", unexpected, res.Why)
		}
	}

	for _, want := range []struct{ node, reason string }{
		{"node-ca-unix", cloudNodeReasonStaleCATaint},
		{"node-ca-ta", cloudNodeReasonStaleCATaint},
		{"node-uninit-taint", cloudNodeReasonUninitialized},
		{"node-no-pid", cloudNodeReasonUninitialized},
		{"node-zombie", cloudNodeReasonZombie},
		{cloudNodeClusterConflictLabelVal, cloudNodeReasonDualAutoscaler},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cloud_node_lifecycle_issue", map[string]string{
			"node": want.node, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	// Zombie node must NEVER be deleted; CA taints must NOT be reaped when gate is false.
	if _, err := cs.CoreV1().Nodes().Get(t.Context(), "node-zombie", metav1.GetOptions{}); err != nil {
		t.Fatalf("zombie node must never be auto-deleted: %v", err)
	}
	gotCA, _ := cs.CoreV1().Nodes().Get(t.Context(), "node-ca-unix", metav1.GetOptions{})
	if !kube.HasTaint(gotCA.Spec.Taints, cloudNodeCATaintToBeDeleted) {
		t.Fatal("expected CA taint preserved when reap gate is false")
	}
	for _, act := range cs.Actions() {
		if act.GetResource().Resource == "nodes" && act.GetVerb() != "list" && act.GetVerb() != "get" {
			t.Fatalf("unexpected node mutation when reap disabled: %s", act.GetVerb())
		}
	}

	// Verify Warning Events.
	defaultEvents, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	karpEvents, _ := cs.EventsV1().Events("karpenter").List(t.Context(), metav1.ListOptions{})
	reasons := map[string]int{}
	for _, ev := range append(defaultEvents.Items, karpEvents.Items...) {
		reasons[ev.Reason]++
	}
	for _, wantReason := range []string{cloudNodeEventStaleCATaint, cloudNodeEventUninitialized, cloudNodeEventZombie, cloudNodeEventDualAutoscaler} {
		if reasons[wantReason] == 0 {
			t.Fatalf("expected Warning Event %q, got reasons=%+v", wantReason, reasons)
		}
	}

	// Now add taint isolation to the Karpenter NodePool -> dual_autoscaler_conflict clears.
	taintedPool := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "default"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"taints": []any{map[string]any{"key": "karpenter-only", "value": "true", "effect": "NoSchedule"}},
				},
			},
		},
	}}
	dyn2 := testutil.NewFakeDyn(kinds, taintedPool)
	p.Dyn = dyn2
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cloud_node_lifecycle_issue", map[string]string{
		"node": cloudNodeClusterConflictLabelVal, "reason": cloudNodeReasonDualAutoscaler,
	}); ok {
		t.Fatal("expected dual_autoscaler_conflict cleared when Karpenter NodePool defines taints")
	}
}

func TestCloudNodeFirstSeenLedgerFallbackForTimelessCATaint(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	timelessNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-ca-notime"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{
				Key:    cloudNodeCATaintToBeDeleted,
				Value:  "non-numeric",
				Effect: corev1.TaintEffectNoSchedule,
			}},
		},
	}
	cs := fake.NewSimpleClientset(timelessNode)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	// t=0 -> observed in FirstSeenLedger, PASS.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=0 expected PASS, got %+v", res)
	}
	// t=+31m -> persisted past 30m -> FAIL.
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL after 30m FirstSeenLedger persistence")
	}
}

func TestCloudNodeOptInStrandedCATaintReapGuardsAndCap(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_STALE_CA_TAINT_REAP_ENABLED", "true")
	base := time.Date(2026, 12, 3, 13, 0, 0, 0, time.UTC)

	t.Run("ready CA pod blocks reap of 45m taint", func(t *testing.T) {
		n1 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		caPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-autoscaler-0"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		cs := fake.NewSimpleClientset(n1, caPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		_ = probetest.Drive(t, t.Context(), p, chk)

		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		if !kube.HasTaint(got.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("expected CA taint preserved while Ready CA pod exists and taint <2h")
		}
	})

	t.Run("no Ready CA pod untaints capped at 1 node per sweep", func(t *testing.T) {
		n1 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		n2 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n2"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintDeletionCand,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectPreferNoSchedule,
				}},
			},
		}
		cs := fake.NewSimpleClientset(n1, n2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

		_ = probetest.Drive(t, t.Context(), p, chk)
		got1, _ := cs.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		got2, _ := cs.CoreV1().Nodes().Get(t.Context(), "n2", metav1.GetOptions{})
		if kube.HasTaint(got1.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("expected n1 CA taint untainted when no Ready CA pod exists")
		}
		if !kube.HasTaint(got2.Spec.Taints, cloudNodeCATaintDeletionCand) {
			t.Fatal("expected n2 CA taint preserved on sweep 1 due to 1-node/sweep cap")
		}

		// Next sweep untaints n2.
		probetest.FreezeNow(p, base.Add(time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		got2, _ = cs.CoreV1().Nodes().Get(t.Context(), "n2", metav1.GetOptions{})
		if kube.HasTaint(got2.Spec.Taints, cloudNodeCATaintDeletionCand) {
			t.Fatal("expected n2 CA taint untainted on sweep 2")
		}
	})

	t.Run("taint >2h with scheduled workload pod untaints even with Ready CA pod", func(t *testing.T) {
		n1 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-150*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		caPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-autoscaler-0"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		appPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0"},
			Spec:       corev1.PodSpec{NodeName: "n1"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(n1, caPod, appPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

		_ = probetest.Drive(t, t.Context(), p, chk)
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		if kube.HasTaint(got.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatalf("expected >2h CA taint with scheduled pod untainted, got taints=%+v", got.Spec.Taints)
		}
	})

	t.Run("dry-run suppresses live untaint without double-refunding budget", func(t *testing.T) {
		n1 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "n1",
				Annotations: map[string]string{kube.AnnoSelfHeal: "audit"},
			},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		cs := fake.NewSimpleClientset(n1)
		dyn := probetest.OpDyn()
		pol := heal.NewPolicy()
		pol.ConfigureBudget(2, time.Hour)
		// Consume 1 grant at base before dry-run untaint; double refund at the same
		// timestamp would wrongly erase this pre-existing grant.
		if ok, unv := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
			CS: cs, Dyn: dyn, Policy: pol, Key: "prior-heal", Now: base,
		}); !ok || unv {
			t.Fatalf("prior grant failed: (%v, %v)", ok, unv)
		}

		p := probetest.NewDeps(cs, dyn)
		p.Policy = pol
		probetest.FreezeNow(p, base)
		chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		_ = probetest.Drive(t, heal.WithPolicy(t.Context(), pol), p, chk)

		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		if !kube.HasTaint(got.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("expected dry-run annotation to suppress untaint")
		}
		raw, err := pol.MarshalState(base)
		if err != nil {
			t.Fatalf("MarshalState: %v", err)
		}
		var st heal.PersistedState
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatalf("Unmarshal state: %v", err)
		}
		if len(st.Budget) != 1 {
			t.Fatalf("expected exactly 1 grant remaining in budget (single refund on dry-run), got %d (%+v)", len(st.Budget), st.Budget)
		}
	})

	t.Run("H11 fresh cluster-autoscaler-status ConfigMap blocks 45m untaint; stale allows untaint", func(t *testing.T) {
		n1 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		freshCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: nodeClaimCASConfigMapNS, Name: nodeClaimCASConfigMapName},
			Data:       map[string]string{"status": "Cluster-autoscaler status at " + base.Add(-2*time.Minute).UTC().Format("2006-01-02 15:04:05 -0700 MST") + ":"},
		}
		csFresh := fake.NewSimpleClientset(n1, freshCM)
		pFresh := probetest.NewDeps(csFresh, probetest.OpDyn())
		probetest.FreezeNow(pFresh, base)
		_ = probetest.Drive(t, t.Context(), pFresh, NewAutoscalerNodeClaimGuard(pFresh).(*nodeClaimGuardCheck))
		gotFresh, _ := csFresh.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		if !kube.HasTaint(gotFresh.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("fresh cluster-autoscaler-status ConfigMap must block 45m untaint")
		}

		staleCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         nodeClaimCASConfigMapNS,
				Name:              nodeClaimCASConfigMapName,
				CreationTimestamp: metav1.NewTime(base.Add(-time.Hour)),
			},
			Data: map[string]string{"status": "Cluster-autoscaler status at " + base.Add(-time.Hour).UTC().Format("2006-01-02 15:04:05 -0700 MST") + ":"},
		}
		csStale := fake.NewSimpleClientset(n1.DeepCopy(), staleCM)
		pStale := probetest.NewDeps(csStale, probetest.OpDyn())
		probetest.FreezeNow(pStale, base)
		_ = probetest.Drive(t, t.Context(), pStale, NewAutoscalerNodeClaimGuard(pStale).(*nodeClaimGuardCheck))
		gotStale, _ := csStale.CoreV1().Nodes().Get(t.Context(), "n1", metav1.GetOptions{})
		if kube.HasTaint(gotStale.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("stale cluster-autoscaler-status ConfigMap on self-hosted cluster should allow 45m untaint")
		}
	})

	t.Run("H11 hosted control plane enforces conservative >=2h guard even without CA pod or status CM", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CLUSTER_TOPOLOGY_MODE", "k0smotron-child")
		n45 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n45"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-45*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		n150 := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n150"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{
					Key:    cloudNodeCATaintToBeDeleted,
					Value:  strconv.FormatInt(base.Add(-150*time.Minute).Unix(), 10),
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
		}
		appPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0"},
			Spec:       corev1.PodSpec{NodeName: "n150"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(n45, n150, appPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck))

		got45, _ := cs.CoreV1().Nodes().Get(t.Context(), "n45", metav1.GetOptions{})
		if !kube.HasTaint(got45.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("hosted CP must block <2h CA taint untaint when no CA pod exists")
		}
		got150, _ := cs.CoreV1().Nodes().Get(t.Context(), "n150", metav1.GetOptions{})
		if kube.HasTaint(got150.Spec.Taints, cloudNodeCATaintToBeDeleted) {
			t.Fatal("hosted CP should untaint >=2h CA taint with scheduled workload pod")
		}
	})
}
