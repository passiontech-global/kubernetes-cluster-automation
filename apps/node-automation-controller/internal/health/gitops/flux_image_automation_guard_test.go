package gitops

import (
	"errors"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestFluxImageAutomationGuardCleanNoOpWhenCRDsAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(map[schema.GroupVersionResource]string{}))
	chk := NewFluxImageAutomationGuard(p).(*fluxImgGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when Flux image CRDs absent, got %+v", res)
	}
}

func TestFluxImageAutomationGuardDetects429NotReadyLoopAndSuspends(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_FLUX_IMAGE_AUTO_BREAK_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	repo429 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1beta2",
		"kind":       "ImageRepository",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "app-repo", "uid": "ir-1"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "ScanFailed",
					"message":            "GET registry: 429 Too Many Requests",
					"lastTransitionTime": base.Add(-2 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	repoWedged := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1beta2",
		"kind":       "ImageRepository",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "transient-repo", "uid": "ir-2"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "ScanFailed",
					"message":            "temporary EOF",
					"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	policyBad := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1beta2",
		"kind":       "ImagePolicy",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "app-policy", "uid": "ip-1"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "DependencyNotReady",
					"message":            "ImageRepository not ready",
					"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	auto := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1beta2",
		"kind":       "ImageUpdateAutomation",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "app-auto", "uid": "ia-1"},
		"status": map[string]any{
			"lastAutomationRunTime": base.Add(-40 * time.Minute).Format(time.RFC3339),
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "True",
					"lastTransitionTime": base.Add(-40 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}

	kinds := testutil.DynListKinds()
	// Exercise v1beta2 fallback when image.toolkit.fluxcd.io/v1 CRDs are absent.
	delete(kinds, k8smeta.GVRFluxImageRepositoryV1)
	delete(kinds, k8smeta.GVRFluxImagePolicyV1)
	delete(kinds, k8smeta.GVRFluxImageUpdateAutomationV1)
	kinds[k8smeta.GVRFluxImageRepositoryV1Beta2] = "ImageRepositoryList"
	kinds[k8smeta.GVRFluxImagePolicyV1Beta2] = "ImagePolicyList"
	kinds[k8smeta.GVRFluxImageUpdateAutomationV1Beta2] = "ImageUpdateAutomationList"
	dyn := testutil.NewFakeDyn(kinds, repo429, repoWedged, policyBad, auto)
	cs := fake.NewSimpleClientset()

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewFluxImageAutomationGuard(p).(*fluxImgGuardCheck)

	// Sweep 1..4 advance automation runs in 1h.
	for i := 1; i <= 4; i++ {
		if i > 1 {
			_ = unstructured.SetNestedField(auto.Object, base.Add(-time.Duration(40-i*5)*time.Minute).Format(time.RFC3339), "status", "lastAutomationRunTime")
			_, _ = dyn.Resource(k8smeta.GVRFluxImageUpdateAutomationV1Beta2).Namespace("flux-system").Update(t.Context(), auto, metav1.UpdateOptions{})
		}
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL on 429/not_ready")
		}
	}

	// Sweep 5: 5th run inside 1h triggers commit-revert loop + suspend!
	_ = unstructured.SetNestedField(auto.Object, base.Add(-5*time.Minute).Format(time.RFC3339), "status", "lastAutomationRunTime")
	_, _ = dyn.Resource(k8smeta.GVRFluxImageUpdateAutomationV1Beta2).Namespace("flux-system").Update(t.Context(), auto, metav1.UpdateOptions{})

	// Also mark transient-repo recovered (Ready=True) -> should be nudged!
	_ = unstructured.SetNestedSlice(repoWedged.Object, []any{
		map[string]any{
			"type":               "Ready",
			"status":             "True",
			"lastTransitionTime": base.Format(time.RFC3339),
		},
	}, "status", "conditions")
	_, _ = dyn.Resource(k8smeta.GVRFluxImageRepositoryV1Beta2).Namespace("flux-system").Update(t.Context(), repoWedged, metav1.UpdateOptions{})

	res5 := probetest.Drive(t, t.Context(), p, chk)
	if res5.Pass {
		t.Fatalf("expected FAIL on commit-revert loop")
	}

	gotAuto, err := dyn.Resource(k8smeta.GVRFluxImageUpdateAutomationV1Beta2).Namespace("flux-system").Get(t.Context(), "app-auto", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get auto: %v", err)
	}
	if !fluxImgIsSuspended(gotAuto) {
		t.Fatalf("expected ImageUpdateAutomation spec.suspend=true after 5 runs/1h")
	}
	if gotAuto.GetAnnotations()[kube.AnnoFluxImageAutoSuspendedBy] != CheckNameFluxImageAutomationGuard {
		t.Fatalf("missing suspended-by annotation: %v", gotAuto.GetAnnotations())
	}

	gotRepo, err := dyn.Resource(k8smeta.GVRFluxImageRepositoryV1Beta2).Namespace("flux-system").Get(t.Context(), "transient-repo", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get repo: %v", err)
	}
	if gotRepo.GetAnnotations()[kube.AnnoFluxRequestedAt] == "" {
		t.Fatalf("expected recovered ImageRepository to be nudged via %s", kube.AnnoFluxRequestedAt)
	}

	// Verify dry-run suppresses suspend.
	heal.ConfigureDryRun(false, map[string]bool{CheckNameFluxImageAutomationGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
}

func TestFluxImageAutomationGuardKeepsWedgedRepoUntilNudgeExecutes(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	repo := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1beta2",
		"kind":       "ImageRepository",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "flaky-repo", "uid": "ir-flaky"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "ScanFailed",
					"message":            "temporary EOF",
					"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	kinds := testutil.DynListKinds()
	// Exercise v1beta2 fallback when image.toolkit.fluxcd.io/v1 CRD is absent.
	delete(kinds, k8smeta.GVRFluxImageRepositoryV1)
	kinds[k8smeta.GVRFluxImageRepositoryV1Beta2] = "ImageRepositoryList"
	dyn := testutil.NewFakeDyn(kinds, repo)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewFluxImageAutomationGuard(p).(*fluxImgGuardCheck)

	// Sweep 1: wedged -> recorded in wedgedRepos.
	_ = probetest.Drive(t, t.Context(), p, chk)
	if !chk.wedgedRepos["flux-system/flaky-repo"] {
		t.Fatal("expected flaky-repo recorded in wedgedRepos")
	}

	// Recover repo under dry-run -> nudge suppressed, wedgedRepos MUST retain entry.
	_ = unstructured.SetNestedSlice(repo.Object, []any{
		map[string]any{
			"type":               "Ready",
			"status":             "True",
			"lastTransitionTime": base.Format(time.RFC3339),
		},
	}, "status", "conditions")
	_, _ = dyn.Resource(k8smeta.GVRFluxImageRepositoryV1Beta2).Namespace("flux-system").Update(t.Context(), repo, metav1.UpdateOptions{})

	heal.ConfigureDryRun(false, map[string]bool{CheckNameFluxImageAutomationGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	_ = probetest.Drive(t, t.Context(), p, chk)
	if !chk.wedgedRepos["flux-system/flaky-repo"] {
		t.Fatal("dry-run suppressed nudge must NOT delete wedgedRepos entry")
	}

	// Disable dry-run -> nudge executes and deletes wedgedRepos entry.
	heal.ConfigureDryRun(false, nil)
	_ = probetest.Drive(t, t.Context(), p, chk)
	if chk.wedgedRepos["flux-system/flaky-repo"] {
		t.Fatal("executed nudge must delete wedgedRepos entry")
	}
	got, _ := dyn.Resource(k8smeta.GVRFluxImageRepositoryV1Beta2).Namespace("flux-system").Get(t.Context(), "flaky-repo", metav1.GetOptions{})
	if got.GetAnnotations()[kube.AnnoFluxRequestedAt] == "" {
		t.Fatal("expected ImageRepository nudge annotation after dry-run cleared")
	}
}

func TestFluxImageAutomationGuard403CarriesGaugeAndPreservesState(t *testing.T) {
	fluxImgUnhealthyGauge.Reset()
	t.Cleanup(fluxImgUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	repo := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1",
		"kind":       "ImageRepository",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "stuck-repo", "uid": "ir-stuck"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "AuthenticationFailed",
					"message":            "bad creds",
					"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}}
	kinds := testutil.DynListKinds()
	dyn := testutil.NewFakeDyn(kinds, repo)
	var denyRepos atomic.Bool
	dyn.PrependReactor("list", "imagerepositories", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyRepos.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "image.toolkit.fluxcd.io", Resource: "imagerepositories"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	probetest.FreezeNow(p, base)
	chk := NewFluxImageAutomationGuard(p).(*fluxImgGuardCheck)

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected FAIL for stuck ImageRepository")
	}
	denyRepos.Store(true)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("sweep 2 expected carried FAIL on ImageRepository 403, got %+v", res2)
	}
	if !chk.wedgedRepos["flux-system/stuck-repo"] {
		t.Fatal("expected wedgedRepos preserved across ImageRepository 403")
	}
}
