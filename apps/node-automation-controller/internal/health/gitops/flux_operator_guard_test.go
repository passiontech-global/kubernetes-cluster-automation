package gitops

import (
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeFluxOperatorObj(kind, ns, name, readyStatus, reason, msg string, transTime time.Time, suspended bool) *unstructured.Unstructured {
	cond := map[string]any{
		"type":    "Ready",
		"status":  readyStatus,
		"reason":  reason,
		"message": msg,
	}
	if !transTime.IsZero() {
		cond["lastTransitionTime"] = transTime.UTC().Format(time.RFC3339)
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fluxcd.controlplane.io/v1",
			"kind":       kind,
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"suspend": suspended,
			},
			"status": map[string]any{
				"conditions": []any{cond},
			},
		},
	}
}

func makeFluxKustWithMsg(ns, name, readyStatus, reason, msg string, transTime time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
			"kind":       "Kustomization",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"suspend": false,
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               "Ready",
						"status":             readyStatus,
						"reason":             reason,
						"message":            msg,
						"lastTransitionTime": transTime.UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
}

func makeFluxHRWithMsg(ns, name, readyStatus, reason, msg string, transTime time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"suspend": false,
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               "Ready",
						"status":             readyStatus,
						"reason":             reason,
						"message":            msg,
						"lastTransitionTime": transTime.UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
}

func fluxOpGaugeVal(t *testing.T, kind, ns, name, reason string) (float64, bool) {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_flux_operator_resource_unhealthy", map[string]string{
		"kind":      kind,
		"namespace": ns,
		"name":      name,
		"reason":    reason,
	})
	if m == nil {
		return 0, false
	}
	return m.GetGauge().GetValue(), true
}

func fluxRBACGaugeVal(t *testing.T, kind, ns, name, sa string) (float64, bool) {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_flux_impersonation_rbac_denied", map[string]string{
		"kind":      kind,
		"namespace": ns,
		"name":      name,
		"sa":        sa,
	})
	if m == nil {
		return 0, false
	}
	return m.GetGauge().GetValue(), true
}

func TestFluxOperatorResourcesReadinessAndSkipSuspend(t *testing.T) {
	metrics.FluxOperatorResourceUnhealthy.Reset()
	metrics.FluxImpersonationRBACDenied.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	fi := makeFluxOperatorObj("FluxInstance", "flux-system", "flux", "False", "ReconciliationFailed", "bootstrap sync error", now.Add(-20*time.Minute), false)
	rs := makeFluxOperatorObj("ResourceSet", "flux-system", "tenants", "False", "BuildFailed", "template error", now.Add(-25*time.Minute), false)
	rsip := makeFluxOperatorObj("ResourceSetInputProvider", "flux-system", "pr-inputs", "False", "FetchFailed", "github 500", now.Add(-16*time.Minute), false)
	rsSuspended := makeFluxOperatorObj("ResourceSet", "flux-system", "paused-set", "False", "BuildFailed", "suspended", now.Add(-1*time.Hour), true)
	rsYoung := makeFluxOperatorObj("ResourceSet", "flux-system", "young-set", "False", "BuildFailed", "transient", now.Add(-5*time.Minute), false)

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(fi, rs, rsip, rsSuspended, rsYoung)
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewFluxKustomizationHealthCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected FAIL for unhealthy Flux Operator resources")
	}
	for _, tc := range []struct{ kind, name, reason string }{
		{"FluxInstance", "flux", "ReconciliationFailed"},
		{"ResourceSet", "tenants", "BuildFailed"},
		{"ResourceSetInputProvider", "pr-inputs", "FetchFailed"},
	} {
		if v, ok := fluxOpGaugeVal(t, tc.kind, "flux-system", tc.name, tc.reason); !ok || v != 1 {
			t.Errorf("gauge {%s,flux-system,%s,%s} = (%v,%v), want (1,true)", tc.kind, tc.name, tc.reason, v, ok)
		}
	}
	if _, ok := fluxOpGaugeVal(t, "ResourceSet", "flux-system", "paused-set", "BuildFailed"); ok {
		t.Fatal("suspended ResourceSet should be skipped")
	}
	if _, ok := fluxOpGaugeVal(t, "ResourceSet", "flux-system", "young-set", "BuildFailed"); ok {
		t.Fatal("young (<15m) ResourceSet should not be flagged yet")
	}

	evs, err := cs.EventsV1().Events("flux-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) < 3 {
		t.Fatalf("expected >=3 Warning Events for Flux Operator resources, got %d", len(evs.Items))
	}

	// Recover all and verify stale series are pruned.
	d.Dyn = testutil.NewDynamicClient(
		makeFluxOperatorObj("FluxInstance", "flux-system", "flux", "True", "Ready", "ok", now, false),
		makeFluxOperatorObj("ResourceSet", "flux-system", "tenants", "True", "Ready", "ok", now, false),
		makeFluxOperatorObj("ResourceSetInputProvider", "flux-system", "pr-inputs", "True", "Ready", "ok", now, false),
	)
	res2 := chk.Run(t.Context())
	if !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	for _, tc := range []struct{ kind, name, reason string }{
		{"FluxInstance", "flux", "ReconciliationFailed"},
		{"ResourceSet", "tenants", "BuildFailed"},
		{"ResourceSetInputProvider", "pr-inputs", "FetchFailed"},
	} {
		if _, ok := fluxOpGaugeVal(t, tc.kind, "flux-system", tc.name, tc.reason); ok {
			t.Errorf("stale gauge {%s,flux-system,%s,%s} not pruned after recovery", tc.kind, tc.name, tc.reason)
		}
	}
}

func TestFluxOperatorResources403AndCRDAbsentGraceful(t *testing.T) {
	metrics.FluxOperatorResourceUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("403 forbidden is graceful", func(t *testing.T) {
		dyn := testutil.NewDynamicClient()
		dyn.PrependReactor("list", "fluxinstances", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRFluxInstance.GroupResource(), "", nil)
		})
		dyn.PrependReactor("list", "resourcesets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRFluxResourceSet.GroupResource(), "", nil)
		})
		dyn.PrependReactor("list", "resourcesetinputproviders", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRFluxResourceSetInputProvider.GroupResource(), "", nil)
		})
		d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		d.Now = func() time.Time { return now }
		chk := NewFluxKustomizationHealthCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected 403-graceful pass, got %+v", res)
		}
	})

	t.Run("CRDs absent is dormant pass", func(t *testing.T) {
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
			k8smeta.GVRFluxKustomization: "KustomizationList",
		})
		d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		d.Now = func() time.Time { return now }
		chk := NewFluxKustomizationHealthCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected CRD-absent pass, got %+v", res)
		}
	})
}

func TestFluxKustomizationRBAC403ExportsMetricAndSuppressesNudge(t *testing.T) {
	metrics.FluxImpersonationRBACDenied.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	const sa = "system:serviceaccount:flux-system:layer-apps-reconciler"
	msg := `kustomize build failed: services "api" is forbidden: User "` + sa + `" cannot patch resource "services" in API group "" in the namespace "apps"`
	// Even with ArtifactFailed (normally nudgeable) and >=15m, RBAC-403 MUST suppress requestedAt patch!
	kust := makeFluxKustWithMsg("flux-system", "apps-layer", "False", "ArtifactFailed", msg, now.Add(-20*time.Minute))

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(kust)
	patchCount := 0
	dyn.PrependReactor("patch", "kustomizations", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewFluxKustomizationHealthCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected FAIL for RBAC-403 Kustomization")
	}
	if patchCount != 0 {
		t.Fatalf("expected 0 reconcile.fluxcd.io/requestedAt patches while RBAC-403 persists, got %d", patchCount)
	}
	if v, ok := fluxRBACGaugeVal(t, "Kustomization", "flux-system", "apps-layer", sa); !ok || v != 1 {
		t.Fatalf("expected rbac_denied gauge=1, got (%v,%v)", v, ok)
	}
	evs, err := cs.EventsV1().Events("flux-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) == 0 {
		t.Fatal("expected Warning Event for Kustomization RBAC-403")
	}

	// Recovery prunes the gauge series.
	d.Dyn = testutil.NewDynamicClient(makeFluxKustWithMsg("flux-system", "apps-layer", "True", "ReconciliationSucceeded", "ok", now))
	res2 := chk.Run(t.Context())
	if !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	if _, ok := fluxRBACGaugeVal(t, "Kustomization", "flux-system", "apps-layer", sa); ok {
		t.Fatal("expected stale Kustomization RBAC-403 gauge to be pruned after recovery")
	}
}

func TestFluxHelmReleaseRBAC403ExportsMetricAndSuppressesNudge(t *testing.T) {
	metrics.FluxImpersonationRBACDenied.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	const sa = "system:serviceaccount:tenant-a:helm-reconciler"
	msg := `Helm upgrade failed: deployments.apps "web" is forbidden: User "` + sa + `" cannot update resource "deployments" in API group "apps"`
	// Even with UpgradeFailed (normally patched with requestedAt/forceAt/resetAt) and >=15m, RBAC-403 MUST suppress patch!
	hr := makeFluxHRWithMsg("tenant-a", "web-app", "False", "UpgradeFailed", msg, now.Add(-25*time.Minute))

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(hr)
	patchCount := 0
	dyn.PrependReactor("patch", "helmreleases", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewFluxHRRetriesCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected FAIL for RBAC-403 HelmRelease")
	}
	if patchCount != 0 {
		t.Fatalf("expected 0 reconcile patches on HelmRelease while RBAC-403 persists, got %d", patchCount)
	}
	if v, ok := fluxRBACGaugeVal(t, "HelmRelease", "tenant-a", "web-app", sa); !ok || v != 1 {
		t.Fatalf("expected HelmRelease rbac_denied gauge=1, got (%v,%v)", v, ok)
	}
	evs, err := cs.EventsV1().Events("tenant-a").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) == 0 {
		t.Fatal("expected Warning Event for HelmRelease RBAC-403")
	}

	// Recovery prunes the gauge series.
	d.Dyn = testutil.NewDynamicClient(makeFluxHRWithMsg("tenant-a", "web-app", "True", "ReconciliationSucceeded", "ok", now))
	res2 := chk.Run(t.Context())
	if !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	if _, ok := fluxRBACGaugeVal(t, "HelmRelease", "tenant-a", "web-app", sa); ok {
		t.Fatal("expected stale HelmRelease RBAC-403 gauge to be pruned after recovery")
	}
}

func TestFluxOperatorReconcileDisabledAnnotationAndRBACCarryOnListError(t *testing.T) {
	metrics.FluxOperatorResourceUnhealthy.Reset()
	metrics.FluxImpersonationRBACDenied.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("fluxcd.controlplane.io/reconcile=disabled skips Flux Operator resources", func(t *testing.T) {
		metrics.FluxOperatorResourceUnhealthy.Reset()
		fiDisabled := makeFluxOperatorObj("FluxInstance", "flux-system", "flux-paused", "False", "ReconciliationFailed", "paused", now.Add(-30*time.Minute), false)
		fiDisabled.SetAnnotations(map[string]string{"fluxcd.controlplane.io/reconcile": "disabled"})
		rsDisabled := makeFluxOperatorObj("ResourceSet", "flux-system", "rs-paused", "False", "BuildFailed", "paused", now.Add(-30*time.Minute), false)
		rsDisabled.SetAnnotations(map[string]string{"fluxcd.controlplane.io/reconcile": " Disabled "})
		rsipDisabled := makeFluxOperatorObj("ResourceSetInputProvider", "flux-system", "rsip-paused", "False", "FetchFailed", "paused", now.Add(-30*time.Minute), false)
		rsipDisabled.SetAnnotations(map[string]string{"fluxcd.controlplane.io/reconcile": "DISABLED"})

		dyn := testutil.NewDynamicClient(fiDisabled, rsDisabled, rsipDisabled)
		d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		d.Now = func() time.Time { return now }
		chk := NewFluxKustomizationHealthCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass {
			t.Fatalf("reconcile=disabled Flux Operator resources must be skipped, got %+v", res)
		}
		for _, tc := range []struct{ kind, name, reason string }{
			{"FluxInstance", "flux-paused", "ReconciliationFailed"},
			{"ResourceSet", "rs-paused", "BuildFailed"},
			{"ResourceSetInputProvider", "rsip-paused", "FetchFailed"},
		} {
			if _, ok := fluxOpGaugeVal(t, tc.kind, "flux-system", tc.name, tc.reason); ok {
				t.Fatalf("reconcile=disabled %s/%s must not emit gauge", tc.kind, tc.name)
			}
		}
	})

	t.Run("transient Kustomization list error carries kustRBACEmitted without flapping", func(t *testing.T) {
		metrics.FluxImpersonationRBACDenied.Reset()
		const sa = "system:serviceaccount:flux-system:kust-sa"
		msg := `is forbidden: User "` + sa + `" cannot patch resource "services"`
		kust := makeFluxKustWithMsg("flux-system", "apps-carry", "False", "ArtifactFailed", msg, now.Add(-20*time.Minute))

		d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient(kust))
		d.Now = func() time.Time { return now }
		chk := NewFluxKustomizationHealthCheck(d)
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("expected initial FAIL for Kustomization RBAC-403")
		}
		if v, ok := fluxRBACGaugeVal(t, "Kustomization", "flux-system", "apps-carry", sa); !ok || v != 1 {
			t.Fatalf("expected initial rbac_denied=1, got (%v,%v)", v, ok)
		}

		dynErr := testutil.NewDynamicClient()
		dynErr.PrependReactor("list", "kustomizations", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewServiceUnavailable("apiserver blip")
		})
		d.Dyn = dynErr
		res2 := chk.Run(t.Context())
		if res2.Infra == nil {
			t.Fatalf("expected Infra error on transient list error, got %+v", res2)
		}
		if v, ok := fluxRBACGaugeVal(t, "Kustomization", "flux-system", "apps-carry", sa); !ok || v != 1 {
			t.Fatalf("expected carried Kustomization rbac_denied=1 on transient list error, got (%v,%v)", v, ok)
		}
	})

	t.Run("transient HelmRelease list error carries hrRBACEmitted without flapping", func(t *testing.T) {
		metrics.FluxImpersonationRBACDenied.Reset()
		const sa = "system:serviceaccount:tenant-b:hr-sa"
		msg := `is forbidden: User "` + sa + `" cannot update resource "deployments"`
		hr := makeFluxHRWithMsg("tenant-b", "web-carry", "False", "UpgradeFailed", msg, now.Add(-20*time.Minute))

		d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient(hr))
		d.Now = func() time.Time { return now }
		chk := NewFluxHRRetriesCheck(d)
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("expected initial FAIL for HelmRelease RBAC-403")
		}
		if v, ok := fluxRBACGaugeVal(t, "HelmRelease", "tenant-b", "web-carry", sa); !ok || v != 1 {
			t.Fatalf("expected initial hr rbac_denied=1, got (%v,%v)", v, ok)
		}

		dynErr := testutil.NewDynamicClient()
		dynErr.PrependReactor("list", "helmreleases", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewServiceUnavailable("apiserver blip")
		})
		d.Dyn = dynErr
		res2 := chk.Run(t.Context())
		if res2.Infra == nil {
			t.Fatalf("expected Infra error on transient HR list error, got %+v", res2)
		}
		if v, ok := fluxRBACGaugeVal(t, "HelmRelease", "tenant-b", "web-carry", sa); !ok || v != 1 {
			t.Fatalf("expected carried HelmRelease rbac_denied=1 on transient list error, got (%v,%v)", v, ok)
		}
	})
}
