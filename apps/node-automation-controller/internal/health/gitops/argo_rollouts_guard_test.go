package gitops

import (
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestArgoRolloutsGuardCleanNoOpWhenCRDAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := testProberDyn(cs, testutil.NewFakeDyn(map[schema.GroupVersionResource]string{}))
	chk := probetest.MustCheck[*argoRollGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when Rollout CRD absent, got %+v", res)
	}
}

func TestArgoRolloutsGuardDetectsStuckRolloutAndHealsOrphanHTTPRoute(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_ARGO_ROLLOUTS_HEAL_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	degradedRollout := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Rollout",
		"metadata": map[string]any{
			"namespace": "shop",
			"name":      "checkout",
			"uid":       "ro-1",
		},
		"status": map[string]any{
			"phase": "Degraded",
			"conditions": []any{
				map[string]any{
					"type":               "Progressing",
					"status":             "False",
					"lastTransitionTime": base.Add(-40 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	pausedRollout := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Rollout",
		"metadata": map[string]any{
			"namespace": "shop",
			"name":      "catalog",
			"uid":       "ro-2",
		},
		"spec": map[string]any{"paused": true},
		"status": map[string]any{
			"phase": "Paused",
			"pauseConditions": []any{
				map[string]any{"startTime": base.Add(-25 * time.Hour).Format(time.RFC3339)},
			},
		},
	}}
	orphanRoute := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata": map[string]any{
			"namespace": "shop",
			"name":      "payments-route",
			"uid":       "hr-1",
		},
		"spec": map[string]any{
			"rules": []any{
				map[string]any{
					"backendRefs": []any{
						map[string]any{"kind": "Service", "name": "payments-stable", "port": int64(80), "weight": int64(50)},
						map[string]any{"kind": "Service", "name": "payments-canary", "port": int64(80), "weight": int64(50)},
					},
				},
			},
		},
	}}

	stableES := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "shop",
			Name:      "payments-stable-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "payments-stable"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.10"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}

	cs := fake.NewSimpleClientset(stableES)
	dyn := probetest.OpDyn(degradedRollout, pausedRollout, orphanRoute)
	p := testProberDyn(cs, dyn)
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*argoRollGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on degraded/paused rollouts and orphan HTTPRoute, got %+v", res)
	}

	gDeg := probetest.FindMetric(t, "node_automation_argo_rollout_unhealthy",
		map[string]string{"namespace": "shop", "kind": "Rollout", "name": "checkout", "reason": argoRollReasonDegraded})
	if gDeg == nil || gDeg.GetGauge().GetValue() != 1 {
		t.Fatalf("expected degraded Rollout gauge=1, got %v", gDeg)
	}
	gPaused := probetest.FindMetric(t, "node_automation_argo_rollout_unhealthy",
		map[string]string{"namespace": "shop", "kind": "Rollout", "name": "catalog", "reason": argoRollReasonPausedStale})
	if gPaused == nil || gPaused.GetGauge().GetValue() != 1 {
		t.Fatalf("expected stale paused Rollout gauge=1, got %v", gPaused)
	}

	// Verify HTTPRoute weights were reset to 100/0.
	updated, err := dyn.Resource(kube.GVRHTTPRoute).Namespace("shop").Get(ctx, "payments-route", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get httproute: %v", err)
	}
	rules, _, _ := unstructured.NestedSlice(updated.Object, "spec", "rules")
	refs := rules[0].(map[string]any)["backendRefs"].([]any)
	w0 := argoRollBackendWeight(refs[0].(map[string]any))
	w1 := argoRollBackendWeight(refs[1].(map[string]any))
	if w0 != 100 || w1 != 0 {
		t.Fatalf("expected weights reset to 100/0, got %d/%d", w0, w1)
	}

	// Dry-run suppresses HTTPRoute patch.
	heal.ConfigureDryRun(false, map[string]bool{CheckNameArgoRolloutsGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
}
