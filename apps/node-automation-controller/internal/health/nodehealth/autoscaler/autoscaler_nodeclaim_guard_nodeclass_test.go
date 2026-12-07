package autoscaler

import (
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func nodeClaimNodeClassListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRKarpenterNodeClaim] = "NodeClaimList"
	kinds[nodeClaimGVRNodePool] = "NodePoolList"
	for _, nc := range nodeClaimNodeClassTargets {
		kinds[nc.gvr] = nc.kind + "List"
	}
	return kinds
}

func makeNodeClassCondObj(apiVersion, kind, name string, conds ...map[string]any) *unstructured.Unstructured {
	raw := make([]any, 0, len(conds))
	for _, c := range conds {
		raw = append(raw, c)
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]any{
			"name": name,
			"uid":  kind + "-" + name,
		},
		"status": map[string]any{
			"conditions": raw,
		},
	}}
}

func TestAutoscalerNodeClaimGuardNodeClassAndDrift(t *testing.T) {
	nodeClaimNodeClassDriftGauge.Reset()
	t.Cleanup(nodeClaimNodeClassDriftGauge.Reset)
	now := time.Date(2026, 12, 1, 20, 0, 0, 0, time.UTC)

	ec2Bad := makeNodeClassCondObj("karpenter.k8s.aws/v1", "EC2NodeClass", "ec2-bad", map[string]any{
		"type":               "Ready",
		"status":             "False",
		"message":            "AMI selector matched 0 AMIs",
		"lastTransitionTime": now.Add(-15 * time.Minute).Format(time.RFC3339),
	})
	aksBad := makeNodeClassCondObj("karpenter.azure.com/v1beta1", "AKSNodeClass", "aks-bad", map[string]any{
		"type":               "Ready",
		"status":             "False",
		"message":            "subnet not found",
		"lastTransitionTime": now.Add(-15 * time.Minute).Format(time.RFC3339),
	})
	gceBad := makeNodeClassCondObj("karpenter.k8s.gcp/v1alpha1", "GCENodeClass", "gce-bad", map[string]any{
		"type":               "Ready",
		"status":             "False",
		"message":            "image family invalid",
		"lastTransitionTime": now.Add(-15 * time.Minute).Format(time.RFC3339),
	})
	ec2Young := makeNodeClassCondObj("karpenter.k8s.aws/v1", "EC2NodeClass", "ec2-young", map[string]any{
		"type":               "Ready",
		"status":             "False",
		"lastTransitionTime": now.Add(-3 * time.Minute).Format(time.RFC3339),
	})

	npBad := makeNodeClassCondObj("karpenter.sh/v1", "NodePool", "gpu-pool",
		map[string]any{
			"type":               "ValidationSucceeded",
			"status":             "False",
			"message":            "NodeClassRef not found",
			"lastTransitionTime": now.Add(-12 * time.Minute).Format(time.RFC3339),
		},
		map[string]any{
			"type":               "Ready",
			"status":             "False",
			"message":            "Validation failed",
			"lastTransitionTime": now.Add(-12 * time.Minute).Format(time.RFC3339),
		},
	)

	ncDriftedOld := makeNodeClassCondObj("karpenter.sh/v1", "NodeClaim", "nc-drifted-old",
		map[string]any{"type": "Ready", "status": "True", "lastTransitionTime": now.Add(-48 * time.Hour).Format(time.RFC3339)},
		map[string]any{"type": "Drifted", "status": "True", "lastTransitionTime": now.Add(-25 * time.Hour).Format(time.RFC3339)},
	)
	ncDriftedNew := makeNodeClassCondObj("karpenter.sh/v1", "NodeClaim", "nc-drifted-new",
		map[string]any{"type": "Ready", "status": "True", "lastTransitionTime": now.Add(-48 * time.Hour).Format(time.RFC3339)},
		map[string]any{"type": "Drifted", "status": "True", "lastTransitionTime": now.Add(-2 * time.Hour).Format(time.RFC3339)},
	)

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(nodeClaimNodeClassListKinds(), ec2Bad, aksBad, gceBad, ec2Young, npBad, ncDriftedOld, ncDriftedNew)
	var deletes, patches atomic.Int32
	dyn.PrependReactor("delete", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		deletes.Add(1)
		return false, nil, nil
	})
	dyn.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL, got %+v", res)
	}
	if deletes.Load() != 0 || patches.Load() != 0 {
		t.Fatalf("expected detect-only (0 deletes/patches), got deletes=%d patches=%d", deletes.Load(), patches.Load())
	}
	if strings.Contains(res.Why, "ec2-young") || strings.Contains(res.Why, "nc-drifted-new") {
		t.Fatalf("young NodeClass or <24h drifted NodeClaim should not trigger: %s", res.Why)
	}

	for _, want := range []struct{ kind, name, reason string }{
		{"EC2NodeClass", "ec2-bad", nodeClaimReasonNodeClassNotReady},
		{"AKSNodeClass", "aks-bad", nodeClaimReasonNodeClassNotReady},
		{"GCENodeClass", "gce-bad", nodeClaimReasonNodeClassNotReady},
		{"NodePool", "gpu-pool", nodeClaimReasonNodePoolValidation},
		{"NodePool", "gpu-pool", nodeClaimReasonNodePoolNotReady},
		{"NodeClaim", "nc-drifted-old", nodeClaimReasonNodeClaimDrifted},
	} {
		if g := probetest.FindMetric(t, "node_automation_karpenter_nodeclass_drift", map[string]string{
			"kind": want.kind, "name": want.name, "reason": want.reason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, g)
		}
	}

	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 {
		t.Fatalf("expected KarpenterNodeClassDegraded Warning Events, got %d (err=%v)", len(evs.Items), err)
	}

	// Recover all -> Pass + pruned gauges.
	for _, tSpec := range nodeClaimNodeClassTargets {
		_ = dyn.Resource(tSpec.gvr).Delete(t.Context(), strings.ToLower(tSpec.kind[:3])+"-bad", metav1.DeleteOptions{})
	}
	_ = dyn.Resource(nodeClaimGVRNodePool).Delete(t.Context(), "gpu-pool", metav1.DeleteOptions{})
	_ = dyn.Resource(k8smeta.GVRKarpenterNodeClaim).Delete(t.Context(), "nc-drifted-old", metav1.DeleteOptions{})

	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
	if g := probetest.FindMetric(t, "node_automation_karpenter_nodeclass_drift", map[string]string{
		"kind": "NodeClaim", "name": "nc-drifted-old", "reason": nodeClaimReasonNodeClaimDrifted,
	}); g != nil {
		t.Fatalf("expected pruned gauge after recovery, got %v", g)
	}
}

func TestAutoscalerNodeClaimGuardNodeClassCRDAbsentClean(t *testing.T) {
	nodeClaimNodeClassDriftGauge.Reset()
	t.Cleanup(nodeClaimNodeClassDriftGauge.Reset)

	dyn := testutil.NewFakeDyn(nodeClaimNodeClassListKinds())
	for _, nc := range nodeClaimNodeClassTargets {
		resName := nc.gvr.Resource
		grp := nc.gvr.Group
		dyn.PrependReactor("list", resName, func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: grp, Resource: resName}, "")
		})
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when NodeClass CRDs absent, got %+v", res)
	}
}
