package autoscaler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestAutoscalerNodeClaimGuardCleanNoOpWhenCRDsAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when CRDs absent, got %+v", res)
	}
}

func TestAutoscalerNodeClaimGuardDetectsAndGCsOrphan(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	orphanNC := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodeClaim",
		"metadata": map[string]any{
			"name":              "nc-orphan",
			"uid":               "nc-uid-1",
			"creationTimestamp": base.Add(-25 * time.Minute).Format(time.RFC3339),
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": base.Add(-25 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	backedNC := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodeClaim",
		"metadata": map[string]any{
			"name":              "nc-backed",
			"uid":               "nc-uid-2",
			"creationTimestamp": base.Add(-25 * time.Minute).Format(time.RFC3339),
		},
		"status": map[string]any{
			"nodeName": "live-node-1",
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": base.Add(-25 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	stuckMachine := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cluster.x-k8s.io/v1beta1",
		"kind":       "Machine",
		"metadata": map[string]any{
			"namespace":         "capi-system",
			"name":              "mach-1",
			"uid":               "m-uid-1",
			"deletionTimestamp": base.Add(-35 * time.Minute).Format(time.RFC3339),
		},
	}}
	casCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-autoscaler-status"},
		Data: map[string]string{
			"status": "ScaleDown:\n  Health: Unhealthy\n  FailedToScaleDown: pod cannot be moved\n",
		},
	}
	liveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-node-1"}}

	kinds := testutil.DynListKinds()
	kinds[k8smeta.GVRKarpenterNodeClaim] = "NodeClaimList"
	kinds[k8smeta.GVRCAPIMachine] = "MachineList"
	dyn := testutil.NewFakeDyn(kinds, orphanNC, backedNC, stuckMachine)
	cs := fake.NewSimpleClientset(liveNode, casCM)

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on stuck NodeClaim/Machine, got %+v", res)
	}

	// nc-orphan (no backing node) should have been UID-deleted; nc-backed must remain.
	remaining, err := dyn.Resource(k8smeta.GVRKarpenterNodeClaim).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list nodeclaims: %v", err)
	}
	if len(remaining.Items) != 1 || remaining.Items[0].GetName() != "nc-backed" {
		t.Fatalf("expected only nc-backed remaining after orphan GC, got %+v", remaining.Items)
	}

	// Advance +61m: cluster-autoscaler-status FailedToScaleDown now sustained >=1h.
	probetest.FreezeNow(p, base.Add(61*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected FAIL with FailedToScaleDown >=1h")
	}
	g := probetest.FindMetric(t, "node_automation_autoscaler_nodeclaim_stuck",
		map[string]string{"kind": "ConfigMap", "namespace": "kube-system", "name": "cluster-autoscaler-status", "reason": "failed_to_scale_down"})
	if g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected FailedToScaleDown gauge=1, got %v", g)
	}
}

func TestAutoscalerNodeClaimGuardDryRunSuppressesGC(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", "true")
	heal.ConfigureDryRun(false, map[string]bool{CheckNameAutoscalerNodeClaimGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	orphanNC := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodeClaim",
		"metadata": map[string]any{
			"name":              "nc-orphan",
			"uid":               "nc-uid-1",
			"creationTimestamp": base.Add(-25 * time.Minute).Format(time.RFC3339),
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": base.Add(-25 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}

	kinds := testutil.DynListKinds()
	kinds[schema.GroupVersionResource{Group: "karpenter.sh", Version: "v1", Resource: "nodeclaims"}] = "NodeClaimList"
	dyn := testutil.NewFakeDyn(kinds, orphanNC)
	cs := fake.NewSimpleClientset()

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on orphan NodeClaim")
	}
	remaining, err := dyn.Resource(k8smeta.GVRKarpenterNodeClaim).List(t.Context(), metav1.ListOptions{})
	if err != nil || len(remaining.Items) != 1 {
		t.Fatalf("dry-run must suppress NodeClaim GC, got %d (err=%v)", len(remaining.Items), err)
	}
}

func TestAutoscalerNodeClaimGuardNodePoolLimitSaturated(t *testing.T) {
	testutil.CleanupMetric(t, nodeClaimPoolSaturatedGauge, "general", "cpu")
	testutil.CleanupMetric(t, nodeClaimPoolSaturatedGauge, "general", "memory")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	np := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "general", "uid": "np-uid-1"},
		"spec": map[string]any{
			"limits": map[string]any{"cpu": "100", "memory": "256Gi"},
		},
		"status": map[string]any{
			"resources": map[string]any{"cpu": "96", "memory": "100Gi"},
		},
	}}
	unschedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pending-1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodScheduled,
				Status: corev1.ConditionFalse,
				Reason: corev1.PodReasonUnschedulable,
			}},
		},
	}

	kinds := testutil.DynListKinds()
	kinds[nodeClaimGVRNodePool] = "NodePoolList"
	dyn := testutil.NewFakeDyn(kinds, np)

	// Without an Unschedulable Pending pod, 96% utilization does not alert.
	csQuiet := fake.NewSimpleClientset()
	pQuiet := probetest.NewDeps(csQuiet, dyn)
	probetest.FreezeNow(pQuiet, base)
	if res := probetest.Drive(t, t.Context(), pQuiet, NewAutoscalerNodeClaimGuard(pQuiet).(*nodeClaimGuardCheck)); !res.Pass {
		t.Fatalf("expected Pass without Unschedulable Pending pods, got %+v", res)
	}

	// With Unschedulable Pending pod -> CPU saturation flagged (memory <95% stays quiet).
	cs := fake.NewSimpleClientset(unschedPod)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	res := probetest.Drive(t, t.Context(), p, NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck))
	if res.Pass || !strings.Contains(res.Why, "NodePool/general cpu limit") {
		t.Fatalf("expected NodePool CPU saturation failure, got %+v", res)
	}
	if g := probetest.FindMetric(t, "node_automation_karpenter_nodepool_limit_saturated",
		map[string]string{"nodepool": "general", "resource": "cpu"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected nodepool cpu saturation gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_karpenter_nodepool_limit_saturated",
		map[string]string{"nodepool": "general", "resource": "memory"}); g != nil {
		t.Fatalf("expected memory gauge absent (<95%%), got %v", g)
	}
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != nodeClaimPoolSaturatedEventReason {
		t.Fatalf("expected KarpenterNodePoolLimitSaturated event, got %+v (err=%v)", evs, err)
	}
}

func TestAutoscalerNodeClaimGuardConsolidationThrashAndAntiThrash(t *testing.T) {
	testutil.CleanupMetric(t, nodeClaimConsolidationThrashGauge, "apps", "web")
	testutil.CleanupMetric(t, nodeClaimConsolidationThrashGauge, "", "spot-pool")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	np := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "spot-pool", "uid": "np-spot-uid"},
	}}
	// Manual do-not-disrupt NodePool must never be cleared by anti-thrash removal.
	manualNP := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata": map[string]any{
			"name":        "manual-pool",
			"uid":         "np-manual-uid",
			"annotations": map[string]any{nodeClaimAnnoDoNotDisrupt: "true"},
		},
	}}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "dep-web-uid"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(3))},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-abc123", UID: "rs-web-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "dep-web-uid", Controller: ptr.To(true),
			}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-abc123-xyz", UID: "pod-web-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-abc123", UID: "rs-web-uid", Controller: ptr.To(true),
			}},
		},
	}

	objs := []runtime.Object{dep, rs, pod}
	for i := range 5 {
		objs = append(objs,
			&corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: fmt.Sprintf("pod-cons-%d", i), CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
				InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: pod.Name},
				Reason:         "Consolidated",
				LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
			},
			&corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "kube-system", Name: fmt.Sprintf("np-dis-%d", i), CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
				InvolvedObject: corev1.ObjectReference{Kind: "NodePool", Name: "spot-pool"},
				Reason:         "Disrupted",
				LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
			},
		)
	}

	kinds := testutil.DynListKinds()
	kinds[nodeClaimGVRNodePool] = "NodePoolList"

	// 1. Default (ANTITHRASH=false): detects thrash + emits gauges/events without patching.
	dynOff := testutil.NewFakeDyn(kinds, np.DeepCopy(), manualNP.DeepCopy())
	csOff := fake.NewSimpleClientset(objs...)
	pOff := probetest.NewDeps(csOff, dynOff)
	probetest.FreezeNow(pOff, base)
	resOff := probetest.Drive(t, t.Context(), pOff, NewAutoscalerNodeClaimGuard(pOff).(*nodeClaimGuardCheck))
	if resOff.Pass {
		t.Fatalf("expected FAIL on consolidation thrash")
	}
	if g := probetest.FindMetric(t, "node_automation_karpenter_consolidation_thrash",
		map[string]string{"namespace": "apps", "workload": "web"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Deployment thrash gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_karpenter_consolidation_thrash",
		map[string]string{"namespace": "", "workload": "spot-pool"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected NodePool thrash gauge=1, got %v", g)
	}
	if gotDep, _ := csOff.AppsV1().Deployments("apps").Get(t.Context(), "web", metav1.GetOptions{}); gotDep.Spec.Template.Annotations[nodeClaimAnnoDoNotDisrupt] != "" {
		t.Fatalf("expected no anti-thrash patch when env gate disabled")
	}

	// 2. Enabled (ANTITHRASH=true): stamps karpenter.sh/do-not-disrupt + 30m TTL, then auto-removes after 30m calm.
	t.Setenv("NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED", "true")
	dynOn := testutil.NewFakeDyn(kinds, np.DeepCopy(), manualNP.DeepCopy())
	csOn := fake.NewSimpleClientset(objs...)
	pOn := probetest.NewDeps(csOn, dynOn)
	probetest.FreezeNow(pOn, base)
	chk := NewAutoscalerNodeClaimGuard(pOn).(*nodeClaimGuardCheck)

	resOn := probetest.Drive(t, t.Context(), pOn, chk)
	if resOn.Pass {
		t.Fatalf("expected FAIL on consolidation thrash")
	}
	gotDep, err := csOn.AppsV1().Deployments("apps").Get(t.Context(), "web", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get dep: %v", err)
	}
	if gotDep.Spec.Template.Annotations[nodeClaimAnnoDoNotDisrupt] != "" || gotDep.Annotations[nodeClaimAnnoAntiThrashUntil] != "" {
		t.Fatalf("Deployment spec.template/metadata must NEVER be patched (avoid rolling restarts), got tmpl=%+v meta=%+v",
			gotDep.Spec.Template.Annotations, gotDep.Annotations)
	}
	gotPod, err := csOn.CoreV1().Pods("apps").Get(t.Context(), pod.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod: %v", err)
	}
	if gotPod.Annotations[nodeClaimAnnoDoNotDisrupt] != "true" || gotPod.Annotations[nodeClaimAnnoAntiThrashUntil] == "" {
		t.Fatalf("expected %s=true + TTL directly on Pod, got %+v", nodeClaimAnnoDoNotDisrupt, gotPod.Annotations)
	}

	gotNP, err := dynOn.Resource(nodeClaimGVRNodePool).Get(t.Context(), "spot-pool", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get spot-pool: %v", err)
	}
	if gotNP.GetAnnotations()[nodeClaimAnnoDoNotDisrupt] != "" || gotNP.GetAnnotations()[nodeClaimAnnoAntiThrashUntil] != "" {
		t.Fatalf("M11: NodePool metadata.annotations must NOT be stamped (Karpenter ignores it), got %+v", gotNP.GetAnnotations())
	}

	// Advance +35m: old events are >30m old (calm!), so anti-thrash annotations auto-remove from Pod.
	probetest.FreezeNow(pOn, base.Add(35*time.Minute))
	resCalm := probetest.Drive(t, t.Context(), pOn, chk)
	if !resCalm.Pass {
		t.Fatalf("expected Pass after 30m calm, got %+v", resCalm)
	}
	clearedPod, _ := csOn.CoreV1().Pods("apps").Get(t.Context(), pod.Name, metav1.GetOptions{})
	if clearedPod.Annotations[nodeClaimAnnoDoNotDisrupt] != "" || clearedPod.Annotations[nodeClaimAnnoAntiThrashUntil] != "" {
		t.Fatalf("expected Pod anti-thrash annotations removed after 30m calm, got %+v", clearedPod.Annotations)
	}
	keptManual, _ := dynOn.Resource(nodeClaimGVRNodePool).Get(t.Context(), "manual-pool", metav1.GetOptions{})
	if keptManual.GetAnnotations()[nodeClaimAnnoDoNotDisrupt] != "true" {
		t.Fatalf("manual do-not-disrupt annotation must NEVER be auto-removed, got %+v", keptManual.GetAnnotations())
	}
}

func TestAutoscalerNodeClaimGuardDeletedPodMatchingAndCarryAndFluxCleanup(t *testing.T) {
	testutil.CleanupMetric(t, nodeClaimConsolidationThrashGauge, "apps", "foo")
	testutil.CleanupMetric(t, nodeClaimConsolidationThrashGauge, "", "spot-pool")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("deleted StatefulSet pod foo-db-0 not misattributed to Deployment foo; RS-shaped pod matched", func(t *testing.T) {
		evSts := &corev1.Event{
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "foo-db-0"},
		}
		evDep := &corev1.Event{
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "foo-7b9c4d8f-abcde"},
		}
		depByKey := map[string]*appsv1.Deployment{
			"apps/foo": {ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "foo"}},
		}
		if ns, kind, wl := resolveKarpenterThrashTarget(evSts, nil, nil, depByKey, nil, nil); wl != "" {
			t.Fatalf("expected foo-db-0 NOT attributed to Deployment foo, got (%q,%q,%q)", ns, kind, wl)
		}
		if ns, kind, wl := resolveKarpenterThrashTarget(evDep, nil, nil, depByKey, nil, nil); ns != "apps" || kind != "Deployment" || wl != "foo" {
			t.Fatalf("expected RS-shaped deleted pod matched to apps/Deployment/foo, got (%q,%q,%q)", ns, kind, wl)
		}
	})

	t.Run("podErr and nodeErr carry held thrash series without dropping gauges", func(t *testing.T) {
		np := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "karpenter.sh/v1",
			"kind":       "NodePool",
			"metadata":   map[string]any{"name": "spot-pool", "uid": "np-uid"},
		}}
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "n1",
				Labels: map[string]string{nodeClaimLabelNodePool: "spot-pool"},
			},
		}
		var objs []runtime.Object
		objs = append(objs, node)
		for i := range 5 {
			objs = append(objs, &corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "kube-system", Name: fmt.Sprintf("ev-%d", i), CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute))},
				InvolvedObject: corev1.ObjectReference{Kind: "Node", Name: "n1"},
				Reason:         "Consolidated",
				LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
			})
		}
		kinds := testutil.DynListKinds()
		kinds[nodeClaimGVRNodePool] = "NodePoolList"
		dyn := testutil.NewFakeDyn(kinds, np)
		cs := fake.NewSimpleClientset(objs...)
		failPods, failNodes := false, false
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			if failPods {
				return true, nil, fmt.Errorf("transient pod list error")
			}
			return false, nil, nil
		})
		cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			if failNodes {
				return true, nil, fmt.Errorf("transient node list error")
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, dyn)
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		// Sweep 1: sets spot-pool thrash gauge=1.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("expected initial thrash failure")
		}
		// Sweep 2: podErr + nodeErr -> must carry thrash gauge without dropping.
		failPods, failNodes = true, true
		probetest.FreezeNow(p, base.Add(time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("expected carried thrash failure on podErr/nodeErr")
		}
		if g := probetest.FindMetric(t, "node_automation_karpenter_consolidation_thrash",
			map[string]string{"namespace": "", "workload": "spot-pool"}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected held thrash gauge carried across podErr/nodeErr, got %v", g)
		}
	})

	t.Run("Flux-labeled Deployment and NodePool still clear expired anti-thrash annotations", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED", "true")
		np := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "karpenter.sh/v1",
			"kind":       "NodePool",
			"metadata": map[string]any{
				"name":   "flux-pool",
				"uid":    "np-flux-uid",
				"labels": map[string]any{"kustomize.toolkit.fluxcd.io/name": "infra"},
				"annotations": map[string]any{
					nodeClaimAnnoDoNotDisrupt:    "true",
					nodeClaimAnnoAntiThrashUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
		}}
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "flux-web",
				UID:       "dep-flux-uid",
				Labels:    map[string]string{"kustomize.toolkit.fluxcd.io/name": "apps"},
				Annotations: map[string]string{
					nodeClaimAnnoAntiThrashUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(2)),
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Annotations: map[string]string{nodeClaimAnnoDoNotDisrupt: "true"},
					},
				},
			},
		}
		fluxPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "flux-web-rs-pod1",
				UID:       "pod-flux-uid",
				Labels:    map[string]string{"kustomize.toolkit.fluxcd.io/name": "apps"},
				Annotations: map[string]string{
					nodeClaimAnnoDoNotDisrupt:    "true",
					nodeClaimAnnoAntiThrashUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
		}
		kinds := testutil.DynListKinds()
		kinds[nodeClaimGVRNodePool] = "NodePoolList"
		dyn := testutil.NewFakeDyn(kinds, np)
		cs := fake.NewSimpleClientset(dep, fluxPod)
		p := probetest.NewDeps(cs, dyn)
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected Pass with no thrash events, got %+v", res)
		}
		gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "flux-web", metav1.GetOptions{})
		if gotDep.Annotations[nodeClaimAnnoAntiThrashUntil] != "" {
			t.Fatalf("expected legacy Deployment anti-thrash TTL annotation cleared, got meta=%+v", gotDep.Annotations)
		}
		if gotDep.Spec.Template.Annotations[nodeClaimAnnoDoNotDisrupt] != "true" {
			t.Fatalf("expected Deployment spec.template left untouched (no rolling restart), got tmpl=%+v", gotDep.Spec.Template.Annotations)
		}
		gotFluxPod, _ := cs.CoreV1().Pods("apps").Get(t.Context(), "flux-web-rs-pod1", metav1.GetOptions{})
		if gotFluxPod.Annotations[nodeClaimAnnoAntiThrashUntil] != "" ||
			gotFluxPod.Annotations[nodeClaimAnnoDoNotDisrupt] != "" {
			t.Fatalf("expected Flux-labeled Pod anti-thrash annotations cleared, got %+v", gotFluxPod.Annotations)
		}
		gotNP, _ := dyn.Resource(nodeClaimGVRNodePool).Get(t.Context(), "flux-pool", metav1.GetOptions{})
		if gotNP.GetAnnotations()[nodeClaimAnnoAntiThrashUntil] != "" ||
			gotNP.GetAnnotations()[nodeClaimAnnoDoNotDisrupt] != "" {
			t.Fatalf("expected Flux-labeled NodePool anti-thrash annotations cleared, got %+v", gotNP.GetAnnotations())
		}
	})
}

func TestAutoscalerNodeClaimGuardCooledDownOrphanDoesNotStarveLaterOrphans(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mkOrphan := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "karpenter.sh/v1",
			"kind":       "NodeClaim",
			"metadata": map[string]any{
				"name":              name,
				"uid":               "uid-" + name,
				"creationTimestamp": base.Add(-25 * time.Minute).Format(time.RFC3339),
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               "Ready",
						"status":             "False",
						"lastTransitionTime": base.Add(-25 * time.Minute).Format(time.RFC3339),
					},
				},
			},
		}}
	}

	ncA := mkOrphan("nc-a")
	ncB := mkOrphan("nc-b")
	kinds := testutil.DynListKinds()
	kinds[k8smeta.GVRKarpenterNodeClaim] = "NodeClaimList"
	dyn := testutil.NewFakeDyn(kinds, ncA, ncB)
	cs := fake.NewSimpleClientset()

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	// Put first sorted orphan (nc-a) in cooldown; nc-b must still be GC'd.
	chk.Heals.Stamp(probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "nc-a"), base.Add(-1*time.Minute))

	_ = probetest.Drive(t, t.Context(), p, chk)

	remaining, err := dyn.Resource(k8smeta.GVRKarpenterNodeClaim).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list nodeclaims: %v", err)
	}
	if len(remaining.Items) != 1 || remaining.Items[0].GetName() != "nc-a" {
		t.Fatalf("expected nc-b GC'd while cooled-down nc-a remained, got %+v", remaining.Items)
	}
}

func TestAutoscalerNodeClaimGuardM11TOCTOUAndBudgetIsolation(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_NODECLAIM_GC_ENABLED", "true")
	t.Setenv("NODE_AUTOMATION_KARPENTER_ANTITHRASH_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1) TOCTOU: cached NodeClaim was non-Ready, but live Get sees Ready=True -> must abort delete and refund grant.
	cachedNC := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodeClaim",
		"metadata": map[string]any{
			"name":              "nc-recovered",
			"uid":               "nc-uid-rec",
			"resourceVersion":   "10",
			"creationTimestamp": base.Add(-25 * time.Minute).Format(time.RFC3339),
		},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type": "Ready", "status": "False", "lastTransitionTime": base.Add(-25 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}
	liveNC := cachedNC.DeepCopy()
	_ = unstructured.SetNestedSlice(liveNC.Object, []any{map[string]any{
		"type": "Ready", "status": "True", "lastTransitionTime": base.Add(-1 * time.Minute).Format(time.RFC3339),
	}}, "status", "conditions")

	kinds := testutil.DynListKinds()
	kinds[k8smeta.GVRKarpenterNodeClaim] = "NodeClaimList"
	kinds[nodeClaimGVRNodePool] = "NodePoolList"
	dyn := testutil.NewFakeDyn(kinds, cachedNC)
	dyn.PrependReactor("get", "nodeclaims", func(act ktesting.Action) (bool, runtime.Object, error) {
		if ga, ok := act.(ktesting.GetAction); ok && ga.GetName() == "nc-recovered" {
			return true, liveNC.DeepCopy(), nil
		}
		return false, nil, nil
	})
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	p.Policy = heal.NewPolicy()
	p.Policy.ConfigureBudget(1, time.Hour)
	probetest.FreezeNow(p, base)

	_ = probetest.Drive(t, t.Context(), p, NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck))
	if list, _ := dyn.Resource(k8smeta.GVRKarpenterNodeClaim).List(t.Context(), metav1.ListOptions{}); len(list.Items) != 1 {
		t.Fatalf("M11: TOCTOU recovered NodeClaim must NOT be deleted, got %d", len(list.Items))
	}
	if ok, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after-toctou", Cooldown: time.Minute, Now: base}); !ok {
		t.Fatal("M11: aborted TOCTOU NodeClaim delete must refund fleet budget grant")
	}

	// 2) TTL cleanup on pods does not burn fleet budget and clears Deployment/<ns>/<name> breaker key.
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-rs", UID: "rs-1",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "dep-1", Controller: ptr.To(true)}},
		},
	}
	var podObjs []runtime.Object
	podObjs = append(podObjs, rs)
	for i := range 3 {
		podObjs = append(podObjs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: fmt.Sprintf("web-rs-%d", i), UID: types.UID("p-" + fmt.Sprint(i)),
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}},
				Annotations: map[string]string{
					nodeClaimAnnoDoNotDisrupt:    "true",
					nodeClaimAnnoAntiThrashUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
		})
	}
	cs2 := fake.NewSimpleClientset(podObjs...)
	p2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(kinds))
	p2.Policy = heal.NewPolicy()
	p2.Policy.ConfigureBudget(1, time.Hour)
	p2.Policy.ConfigureTargetBreaker(2, time.Hour)
	p2.Policy.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, "Deployment/apps/web", base.Add(-time.Minute))
	probetest.FreezeNow(p2, base)

	_ = probetest.Drive(t, t.Context(), p2, NewAutoscalerNodeClaimGuard(p2).(*nodeClaimGuardCheck))
	if ok, _ := p2.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "budget-intact", Cooldown: time.Minute, Now: base}); !ok {
		t.Fatal("M11: pod TTL cleanup must SkipBudget and leave fleet budget intact")
	}
	for i := range 2 {
		if ok, reason := p2.Policy.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, "Deployment/apps/web", base); !ok {
			t.Fatalf("M11: pod TTL cleanup must clear Deployment/apps/web TargetBreaker (attempt %d), got reason=%q", i+1, reason)
		}
	}
}
