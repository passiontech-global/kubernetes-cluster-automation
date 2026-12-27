package gitops

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func newAppSetDyn(objs ...runtime.Object) *probefw.Deps {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[argoApplicationSetGVR] = "ApplicationSetList"
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(kinds, objs...)
	return probetest.NewDeps(cs, dyn)
}

func makeAppSet(ns, name string, errorCond, automatedPrune, preserve bool) *unstructured.Unstructured {
	u := testutil.Unstructured(argoApplicationSetGVR.GroupVersion().WithKind("ApplicationSet"), ns, name, nil)
	spec := map[string]any{}
	if automatedPrune {
		spec["template"] = map[string]any{
			"spec": map[string]any{
				"syncPolicy": map[string]any{
					"automated": map[string]any{"prune": true},
				},
			},
		}
	}
	if preserve {
		spec["syncPolicy"] = map[string]any{"preserveResourcesOnDeletion": true}
	}
	u.Object["spec"] = spec
	if errorCond {
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{
			"type": "ErrorOccurred", "status": "True", "message": "generator exploded",
		}}, "status", "conditions")
	}
	return u
}

func makeChildApp(ns, setName, name string) *unstructured.Unstructured {
	u := testutil.Unstructured(k8smeta.GVRArgoCDApplication.GroupVersion().WithKind("Application"), ns, name, nil)
	u.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: "argoproj.io/v1alpha1", Kind: "ApplicationSet", Name: setName,
	}})
	return u
}

func TestGitOpsMassPruneApplicationSetAuditsAndDrop(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		argoAppSetUnhealthyGauge.DeleteLabelValues("argocd", "appset-err", "error_occurred")
		argoAppSetUnhealthyGauge.DeleteLabelValues("argocd", "appset-err", "missing_preserve_resources_on_deletion")
		gitopsMassPruneAlertGauge.DeleteLabelValues("ApplicationSet", "argocd", "appset-ok")
	})

	asErr := makeAppSet("argocd", "appset-err", true, true, false)
	asOK := makeAppSet("argocd", "appset-ok", false, true, true)
	var objs []runtime.Object
	objs = append(objs, asErr, asOK)
	for _, n := range []string{"a1", "a2", "a3", "a4", "a5", "a6"} {
		objs = append(objs, makeChildApp("argocd", "appset-ok", n))
	}

	p := newAppSetDyn(objs...)
	probetest.FreezeNow(p, now)
	chk := NewGitOpsMassPruneGuardCheck(p)

	// Sweep 1: warm-up ApplicationSet child count (6 apps), flags ErrorOccurred + missing preserve.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected appset-err failure on sweep 1")
	}
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "appset-err", "reason": "error_occurred",
	}); !ok || got != 1 {
		t.Fatalf("error_occurred gauge = (%v, %v), want (1, true)", got, ok)
	}
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "appset-err", "reason": "missing_preserve_resources_on_deletion",
	}); !ok || got != 1 {
		t.Fatalf("missing_preserve_resources_on_deletion gauge = (%v, %v), want (1, true)", got, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_mass_prune_alert", map[string]string{
		"kind": "ApplicationSet", "namespace": "argocd", "name": "appset-ok",
	}); ok {
		t.Fatal("warm-up sweep must not alert on ApplicationSet child count")
	}

	// Delete 4 of 6 child Applications (>40% drop from >=5 baseline) -> mass-prune alert fires.
	for _, n := range []string{"a3", "a4", "a5", "a6"} {
		_ = p.Dyn.Resource(k8smeta.GVRArgoCDApplication).Namespace("argocd").Delete(t.Context(), n, metav1.DeleteOptions{})
	}
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected ApplicationSet >40% drop failure on sweep 2")
	}
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_mass_prune_alert", map[string]string{
		"kind": "ApplicationSet", "namespace": "argocd", "name": "appset-ok",
	}); !ok || got != 1 {
		t.Fatalf("ApplicationSet mass-prune gauge = (%v, %v), want (1, true)", got, ok)
	}

	// Child Application list error inside scanApplicationSets: records InfraErr AND carries ApplicationSet gauge with Pass=false.
	failAppList := true
	forbidAppSetList := false
	dynFake := p.Dyn.(*dynamicfake.FakeDynamicClient)
	dynFake.PrependReactor("list", "applications", func(ktesting.Action) (bool, runtime.Object, error) {
		if failAppList {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})
	dynFake.PrependReactor("list", "applicationsets", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidAppSetList {
			return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
				Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden,
			}}
		}
		return false, nil, nil
	})

	probetest.FreezeNow(p, now.Add(10*time.Minute))
	resAppErr := probetest.Drive(t, t.Context(), p, chk)
	if resAppErr.Pass || resAppErr.Infra == nil {
		t.Fatalf("expected FAIL + non-nil Infra on child Application list error, got %+v", resAppErr)
	}
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_mass_prune_alert", map[string]string{
		"kind": "ApplicationSet", "namespace": "argocd", "name": "appset-ok",
	}); !ok || got != 1 {
		t.Fatalf("ApplicationSet mass-prune gauge dropped on child Application error: (%v, %v)", got, ok)
	}

	// 403 on ApplicationSet list: carries both appSetEmitted and emitted with Pass=false and nil Infra.
	failAppList = false
	forbidAppSetList = true
	probetest.FreezeNow(p, now.Add(15*time.Minute))
	resAppSet403 := probetest.Drive(t, t.Context(), p, chk)
	if resAppSet403.Pass || resAppSet403.Infra != nil {
		t.Fatalf("expected FAIL + nil Infra on 403 ApplicationSet list with live gauges, got %+v", resAppSet403)
	}
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "appset-err", "reason": "error_occurred",
	}); !ok || got != 1 {
		t.Fatalf("appSetEmitted dropped on 403 ApplicationSet list: (%v, %v)", got, ok)
	}
}

func TestApplicationSetRunawayMassCreationCarriedOnAppsListError(t *testing.T) {
	gitopsMassPruneAlertGauge.Reset()
	argoAppSetUnhealthyGauge.Reset()
	t.Cleanup(func() {
		gitopsMassPruneAlertGauge.Reset()
		argoAppSetUnhealthyGauge.Reset()
	})

	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	appSet := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "ApplicationSet",
		"metadata":   map[string]any{"namespace": "argocd", "name": "appset-surge", "uid": "as-s"},
		"spec": map[string]any{
			"syncPolicy": map[string]any{"preserveResourcesOnDeletion": true},
		},
	}}
	mkApp := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Application",
			"metadata": map[string]any{
				"namespace": "argocd", "name": name,
				"labels": map[string]any{"argocd.argoproj.io/application-set-name": "appset-surge"},
			},
		}}
	}
	objs := []runtime.Object{appSet}
	for i := range 5 {
		objs = append(objs, mkApp(fmt.Sprintf("app-%d", i)))
	}
	p := newAppSetDyn(objs...)
	probetest.FreezeNow(p, now)
	chk := NewGitOpsMassPruneGuardCheck(p)

	// Sweep 1: warm-up baseline = 5.
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Surge to 35 child Applications (>=3x and >=+25) -> runaway_mass_creation=1.
	for i := 5; i < 35; i++ {
		_, _ = p.Dyn.Resource(k8smeta.GVRArgoCDApplication).Namespace("argocd").Create(t.Context(), mkApp(fmt.Sprintf("app-%d", i)), metav1.CreateOptions{})
	}
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "appset-surge", "reason": appSetReasonRunawayMassCreate,
	}); !ok || got != 1 {
		t.Fatalf("expected runaway_mass_creation=1 on surge, got (%v, %v)", got, ok)
	}

	// Sweep 3: Application list errors -> runaway_mass_creation gauge MUST be carried!
	dynFake := p.Dyn.(*dynamicfake.FakeDynamicClient)
	dynFake.PrependReactor("list", "applications", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver timeout")
	})
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if got, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_applicationset_unhealthy", map[string]string{
		"namespace": "argocd", "name": "appset-surge", "reason": appSetReasonRunawayMassCreate,
	}); !ok || got != 1 {
		t.Fatalf("runaway_mass_creation gauge wiped on Application list error: (%v, %v)", got, ok)
	}
}
