package gitops

import (
	"net/http"
	"strings"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestArgoRolloutsGuardCleanNoOpWhenCRDAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(map[schema.GroupVersionResource]string{}))
	chk := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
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
			"ownerReferences": []any{
				map[string]any{
					"apiVersion": "argoproj.io/v1alpha1",
					"kind":       "Rollout",
					"name":       "payments-deleted",
					"uid":        "ro-deleted",
				},
			},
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
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)

	// Sweep 1 arms the 5m persistence window without patching on first sighting.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on degraded/paused rollouts and orphan HTTPRoute, got %+v", res1)
	}
	beforePatch, _ := dyn.Resource(k8smeta.GVRHTTPRoute).Namespace("shop").Get(t.Context(), "payments-route", metav1.GetOptions{})
	rules1, _, _ := unstructured.NestedSlice(beforePatch.Object, "spec", "rules")
	if w1 := argoRollBackendWeight(rules1[0].(map[string]any)["backendRefs"].([]any)[1].(map[string]any)); w1 != 50 {
		t.Fatalf("expected sweep 1 to hold off patching HTTPRoute before 5m persistence, got canary weight %d", w1)
	}

	probetest.FreezeNow(p, base.Add(argoRollOrphanRouteMinAge+time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on sweep 2, got %+v", res)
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
	updated, err := dyn.Resource(k8smeta.GVRHTTPRoute).Namespace("shop").Get(t.Context(), "payments-route", metav1.GetOptions{})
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

func TestArgoRolloutsGuardPreservesMultiStableWeightsAndRequiresProvenance(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_ARGO_ROLLOUTS_HEAL_ENABLED", "true")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("preserves_multiple_healthy_stable_backends", func(t *testing.T) {
		rt := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"namespace": "shop",
				"name":      "multi-stable-route",
				"uid":       "hr-multi",
				"ownerReferences": []any{
					map[string]any{
						"apiVersion": "argoproj.io/v1alpha1",
						"kind":       "Rollout",
						"name":       "payments-deleted",
						"uid":        "ro-deleted",
					},
				},
			},
			"spec": map[string]any{
				"rules": []any{
					map[string]any{
						"backendRefs": []any{
							map[string]any{"kind": "Service", "name": "stable-primary", "port": int64(80), "weight": int64(70)},
							map[string]any{"kind": "Service", "name": "stable-secondary", "port": int64(80), "weight": int64(20)},
							map[string]any{"kind": "Service", "name": "payments-canary", "port": int64(80), "weight": int64(10)},
						},
					},
					map[string]any{
						"backendRefs": []any{
							map[string]any{"kind": "Service", "name": "stable-primary", "port": int64(80), "weight": int64(0)},
							map[string]any{"kind": "Service", "name": "stable-secondary", "port": int64(80), "weight": int64(0)},
							map[string]any{"kind": "Service", "name": "payments-canary", "port": int64(80), "weight": int64(100)},
						},
					},
				},
			},
		}}
		es1 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "shop",
				Name:      "stable-primary-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "stable-primary"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.1"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		es2 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "shop",
				Name:      "stable-secondary-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "stable-secondary"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.2"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		// Seed a Rollout CRD object in another namespace so Rollout list succeeds.
		liveRollout := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "other", "name": "healthy", "uid": "ro-ok"},
		}}

		cs := fake.NewSimpleClientset(es1, es2)
		dyn := probetest.OpDyn(liveRollout, rt)
		p := probetest.NewDeps(cs, dyn)
		chkPArgoRollGuardCheck := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPArgoRollGuardCheck
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if !res1.Pass || res1.Infra != nil {
			t.Fatalf("sweep 1 expected Pass while arming 5m persistence window, got %+v", res1)
		}
		probetest.FreezeNow(p, base.Add(argoRollOrphanRouteMinAge+time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || res.Infra != nil {
			t.Fatalf("expected FAIL on orphaned canary route sweep 2, got %+v", res)
		}

		updated, err := dyn.Resource(k8smeta.GVRHTTPRoute).Namespace("shop").Get(t.Context(), "multi-stable-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get httproute: %v", err)
		}
		rules, _, _ := unstructured.NestedSlice(updated.Object, "spec", "rules")

		refs0 := rules[0].(map[string]any)["backendRefs"].([]any)
		if w0, w1, w2 := argoRollBackendWeight(refs0[0].(map[string]any)), argoRollBackendWeight(refs0[1].(map[string]any)), argoRollBackendWeight(refs0[2].(map[string]any)); w0 != 70 || w1 != 20 || w2 != 0 {
			t.Fatalf("rule 0 weights = %d/%d/%d, want 70/20/0 (must not zero 2nd healthy Service)", w0, w1, w2)
		}

		refs1 := rules[1].(map[string]any)["backendRefs"].([]any)
		if w0, w1, w2 := argoRollBackendWeight(refs1[0].(map[string]any)), argoRollBackendWeight(refs1[1].(map[string]any)), argoRollBackendWeight(refs1[2].(map[string]any)); w0 != 50 || w1 != 50 || w2 != 0 {
			t.Fatalf("rule 1 weights = %d/%d/%d, want 50/50/0 when all healthy stable Services were 0", w0, w1, w2)
		}
	})

	t.Run("skips_canary_without_rollout_provenance", func(t *testing.T) {
		nonArgoRoute := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"namespace": "shop",
				"name":      "flagger-route",
				"uid":       "hr-flagger",
				"labels":    map[string]any{"app.kubernetes.io/managed-by": "flagger"},
			},
			"spec": map[string]any{
				"rules": []any{
					map[string]any{
						"backendRefs": []any{
							map[string]any{"kind": "Service", "name": "app-primary", "port": int64(80), "weight": int64(90)},
							map[string]any{"kind": "Service", "name": "app-canary", "port": int64(80), "weight": int64(10)},
						},
					},
				},
			},
		}}
		es := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "shop",
				Name:      "app-primary-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "app-primary"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.10"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		liveRollout := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "other", "name": "healthy", "uid": "ro-ok"},
		}}

		cs := fake.NewSimpleClientset(es)
		dyn := probetest.OpDyn(liveRollout, nonArgoRoute)
		p := probetest.NewDeps(cs, dyn)
		chkPArgoRollGuardCheck := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPArgoRollGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected PASS for non-Argo *-canary HTTPRoute without Rollout provenance, got %+v", res)
		}
		got, err := dyn.Resource(k8smeta.GVRHTTPRoute).Namespace("shop").Get(t.Context(), "flagger-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get httproute: %v", err)
		}
		rules, _, _ := unstructured.NestedSlice(got.Object, "spec", "rules")
		refs := rules[0].(map[string]any)["backendRefs"].([]any)
		if w1 := argoRollBackendWeight(refs[1].(map[string]any)); w1 != 10 {
			t.Fatalf("non-Argo canary weight was modified to %d, want 10", w1)
		}
	})

	t.Run("argo_annotation_provenance_allows_cleanup", func(t *testing.T) {
		argoAnnotatedRoute := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"namespace":       "shop",
				"name":            "argo-anno-route",
				"uid":             "hr-anno",
				"resourceVersion": "42",
				"annotations":     map[string]any{"argo-rollouts.argoproj.io/managed": "true"},
			},
			"spec": map[string]any{
				"rules": []any{
					map[string]any{
						"backendRefs": []any{
							map[string]any{"kind": "Service", "name": "web-stable", "port": int64(80), "weight": int64(80)},
							map[string]any{"kind": "Service", "name": "web-canary", "port": int64(80), "weight": int64(20)},
						},
					},
				},
			},
		}}
		es := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "shop",
				Name:      "web-stable-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "web-stable"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.11"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		liveRollout := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "other", "name": "healthy", "uid": "ro-ok"},
		}}

		cs := fake.NewSimpleClientset(es)
		dyn := probetest.OpDyn(liveRollout, argoAnnotatedRoute)
		var patchBodies []string
		dyn.PrependReactor("patch", "httproutes", func(act ktesting.Action) (bool, runtime.Object, error) {
			pa := act.(ktesting.PatchAction)
			patchBodies = append(patchBodies, string(pa.GetPatch()))
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, dyn)
		chkPArgoRollGuardCheck := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPArgoRollGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(argoRollOrphanRouteMinAge+time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for Argo-annotated orphaned canary HTTPRoute")
		}
		if len(patchBodies) == 0 || !strings.Contains(patchBodies[0], `"resourceVersion"`) {
			t.Fatalf("expected HTTPRoute MergePatch to pin metadata.resourceVersion, got %v", patchBodies)
		}
		got, err := dyn.Resource(k8smeta.GVRHTTPRoute).Namespace("shop").Get(t.Context(), "argo-anno-route", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get httproute: %v", err)
		}
		rules, _, _ := unstructured.NestedSlice(got.Object, "spec", "rules")
		refs := rules[0].(map[string]any)["backendRefs"].([]any)
		if w0, w1 := argoRollBackendWeight(refs[0].(map[string]any)), argoRollBackendWeight(refs[1].(map[string]any)); w0 != 100 || w1 != 0 {
			t.Fatalf("expected weights 100/0 for Argo-annotated route, got %d/%d", w0, w1)
		}
	})

	t.Run("carries_active_httproute_gauge_on_403", func(t *testing.T) {
		route := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"namespace": "shop",
				"name":      "carry-route",
				"uid":       "hr-carry",
				"ownerReferences": []any{map[string]any{
					"apiVersion": "argoproj.io/v1alpha1",
					"kind":       "Rollout",
					"name":       "gone-ro",
					"uid":        "ro-gone",
				}},
			},
			"spec": map[string]any{
				"rules": []any{map[string]any{
					"backendRefs": []any{
						map[string]any{"kind": "Service", "name": "app-stable", "port": int64(80), "weight": int64(50)},
						map[string]any{"kind": "Service", "name": "app-canary", "port": int64(80), "weight": int64(50)},
					},
				}},
			},
		}}
		es := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "shop", Name: "app-stable-1",
				Labels: map[string]string{discoveryv1.LabelServiceName: "app-stable"},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.0.0.1"},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}},
		}
		liveRO := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "other", "name": "ok", "uid": "ro-ok"},
		}}
		cs := fake.NewSimpleClientset(es)
		dyn := probetest.OpDyn(liveRO, route)
		p := probetest.NewDeps(cs, dyn)
		chkPArgoRollGuardCheck := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPArgoRollGuardCheck
		if res1 := probetest.Drive(t, t.Context(), p, chk); !res1.Pass {
			t.Fatalf("sweep 1 expected Pass arming 5m window, got %+v", res1)
		}
		probetest.FreezeNow(p, base.Add(argoRollOrphanRouteMinAge+time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("expected FAIL on orphaned canary route sweep 2")
		}

		// Return 403 Forbidden on httproutes list -> active gauge must carry!
		dyn.PrependReactor("list", "httproutes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
				Status: metav1.StatusFailure,
				Code:   http.StatusForbidden,
				Reason: metav1.StatusReasonForbidden,
			}}
		})
		p.InvalidateUnstructuredGVR(t.Context(), k8smeta.GVRHTTPRoute)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if m := probetest.FindMetric(t, "node_automation_argo_rollout_unhealthy", map[string]string{
			"namespace": "shop", "kind": "HTTPRoute", "name": "carry-route", "reason": argoRollReasonOrphanCanaryWT,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected HTTPRoute gauge carried on 403, got %v", m)
		}
	})
}

func TestArgoRolloutsGuardConditionStatusAndPriority(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("aborting rollout ignores stale Progressing=True and respects Degraded=True", func(t *testing.T) {
		argoRollUnhealthyGauge.Reset()
		// Progressing=True is 2h old, Progressing=False doesn't exist, Degraded=True is 5m old ->
		// must NOT fast-trip on sweep 1!
		freshAbort := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "shop", "name": "abort-fresh", "uid": "ro-af"},
			"status": map[string]any{
				"phase": "Aborting",
				"abort": true,
				"conditions": []any{
					map[string]any{
						"type":               "Progressing",
						"status":             "True",
						"lastTransitionTime": base.Add(-2 * time.Hour).Format(time.RFC3339),
					},
					map[string]any{
						"type":               "Degraded",
						"status":             "True",
						"lastTransitionTime": base.Add(-5 * time.Minute).Format(time.RFC3339),
					},
				},
			},
		}}
		// Degraded=True is 40m old while Progressing=False is 5m old -> Degraded prioritized -> fires immediately!
		degradedFirst := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "shop", "name": "deg-prio", "uid": "ro-dp"},
			"status": map[string]any{
				"phase": "Degraded",
				"conditions": []any{
					map[string]any{
						"type":               "Progressing",
						"status":             "False",
						"lastTransitionTime": base.Add(-5 * time.Minute).Format(time.RFC3339),
					},
					map[string]any{
						"type":               "Degraded",
						"status":             "True",
						"lastTransitionTime": base.Add(-40 * time.Minute).Format(time.RFC3339),
					},
				},
			},
		}}

		cs := fake.NewSimpleClientset()
		dyn := probetest.OpDyn(freshAbort, degradedFirst)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected deg-prio to fail")
		}
		if m := probetest.FindMetric(t, "node_automation_argo_rollout_unhealthy", map[string]string{
			"namespace": "shop", "kind": "Rollout", "name": "abort-fresh", "reason": argoRollReasonAborting,
		}); m != nil {
			t.Fatalf("abort-fresh bypassed 30m grace using Progressing=True: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_argo_rollout_unhealthy", map[string]string{
			"namespace": "shop", "kind": "Rollout", "name": "deg-prio", "reason": argoRollReasonDegraded,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected deg-prio Degraded=True >=30m prioritized over Progressing=False, got %v", m)
		}
	})

	t.Run("paused fallback ignores Paused=False and Progressing=True and uses firstSeen", func(t *testing.T) {
		argoRollUnhealthyGauge.Reset()
		pausedRollout := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata":   map[string]any{"namespace": "shop", "name": "paused-fresh", "uid": "ro-pf"},
			"spec":       map[string]any{"paused": true},
			"status": map[string]any{
				"phase": "Paused",
				"conditions": []any{
					map[string]any{
						"type":               "Paused",
						"status":             "False",
						"lastTransitionTime": base.Add(-48 * time.Hour).Format(time.RFC3339),
					},
					map[string]any{
						"type":               "Progressing",
						"status":             "True",
						"lastTransitionTime": base.Add(-48 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		}}

		cs := fake.NewSimpleClientset()
		dyn := probetest.OpDyn(pausedRollout)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewArgoRolloutsGuard(p).(*argoRollGuardCheck)

		if res1 := probetest.Drive(t, t.Context(), p, chk); !res1.Pass {
			t.Fatalf("newly paused rollout with stale Paused=False/Progressing=True must arm firstSeen and Pass on sweep 1: %+v", res1)
		}
		probetest.FreezeNow(p, base.Add(argoRollPausedMinAge+time.Minute))
		if res2 := probetest.Drive(t, t.Context(), p, chk); res2.Pass {
			t.Fatal("expected paused rollout to FAIL after 24h firstSeen window")
		}
	})
}
