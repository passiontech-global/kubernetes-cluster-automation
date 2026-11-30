package nodehealth

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestAutoscalerNodeClaimGuardCleanNoOpWhenCRDsAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := testProber(cs)
	chk := probetest.MustCheck[*nodeClaimGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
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
	kinds[kube.GVRKarpenterNodeClaim] = "NodeClaimList"
	kinds[kube.GVRCAPIMachine] = "MachineList"
	dyn := testutil.NewFakeDyn(kinds, orphanNC, backedNC, stuckMachine)
	cs := fake.NewSimpleClientset(liveNode, casCM)

	p := testProberDyn(cs, dyn)
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*nodeClaimGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on stuck NodeClaim/Machine, got %+v", res)
	}

	// nc-orphan (no backing node) should have been UID-deleted; nc-backed must remain.
	remaining, err := dyn.Resource(kube.GVRKarpenterNodeClaim).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list nodeclaims: %v", err)
	}
	if len(remaining.Items) != 1 || remaining.Items[0].GetName() != "nc-backed" {
		t.Fatalf("expected only nc-backed remaining after orphan GC, got %+v", remaining.Items)
	}

	// Advance +61m: cluster-autoscaler-status FailedToScaleDown now sustained >=1h.
	probetest.FreezeNow(p.Deps, base.Add(61*time.Minute))
	res2 := probetest.RunCheck(ctx, p.Deps, chk)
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

	p := testProberDyn(cs, dyn)
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*nodeClaimGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on orphan NodeClaim")
	}
	remaining, err := dyn.Resource(kube.GVRKarpenterNodeClaim).List(ctx, metav1.ListOptions{})
	if err != nil || len(remaining.Items) != 1 {
		t.Fatalf("dry-run must suppress NodeClaim GC, got %d (err=%v)", len(remaining.Items), err)
	}
}
