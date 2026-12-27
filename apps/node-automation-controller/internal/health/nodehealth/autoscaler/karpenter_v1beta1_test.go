package autoscaler

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestKarpenterNodeClassSupportsV1Beta1PoolsWithoutHardcodingV1(t *testing.T) {
	nodeClaimNodeClassDriftGauge.Reset()
	t.Cleanup(nodeClaimNodeClassDriftGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	npV1Beta1 := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "karpenter.sh/v1beta1",
			"kind":       "NodePool",
			"metadata": map[string]any{
				"name": "legacy-pool",
				"uid":  "np-beta-1",
				"annotations": map[string]any{
					nodeClaimAnnoDoNotDisrupt:    "true",
					nodeClaimAnnoAntiThrashUntil: base.Add(-5 * time.Minute).Format(time.RFC3339),
				},
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               "Ready",
						"status":             "False",
						"message":            "v1beta1 pool unready",
						"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
					},
				},
			},
		},
	}

	if got := nodePoolGVRFor(npV1Beta1); got != nodeClaimGVRNodePoolV1Beta1 {
		t.Fatalf("nodePoolGVRFor(v1beta1) = %v, want %v", got, nodeClaimGVRNodePoolV1Beta1)
	}

	var patchedGVR schema.GroupVersionResource
	dyn := testutil.NewDynamicClientWithCRDs(npV1Beta1)
	dyn.PrependReactor("patch", "nodepools", func(a ktesting.Action) (bool, runtime.Object, error) {
		patchedGVR = a.GetResource()
		return false, nil, nil
	})
	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)

	reconcileAntiThrashRemovals(t.Context(), d, logr.Discard(), base,
		[]unstructured.Unstructured{*npV1Beta1}, nil, nil, nil, nil)
	if patchedGVR != nodeClaimGVRNodePoolV1Beta1 {
		t.Fatalf("anti-thrash removal patched GVR %v, want v1beta1 %v", patchedGVR, nodeClaimGVRNodePoolV1Beta1)
	}

	res := probetest.Drive(t, t.Context(), d, NewAutoscalerNodeClaimGuard(d))
	if res.Pass {
		t.Fatalf("expected FAIL for v1beta1 NodePool Ready=False, got %+v", res)
	}
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 {
		t.Fatalf("expected KarpenterNodeClassDegraded event, got %d (err=%v)", len(evs.Items), err)
	}
	if evs.Items[0].Regarding.APIVersion != "karpenter.sh/v1beta1" {
		t.Fatalf("event Regarding.APIVersion = %q, want karpenter.sh/v1beta1", evs.Items[0].Regarding.APIVersion)
	}
}
