package apiserver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	metafake "k8s.io/client-go/metadata/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type crdStoredVerTestHarness struct {
	*crdStoredVerCheck
	mc *probefw.ManagedCheck
}

func (h *crdStoredVerTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newCRDStoredVerTestHarness(d *probefw.Deps) *crdStoredVerTestHarness {
	c := &crdStoredVerCheck{
		Deps:            d,
		migrateEnabled:  envx.Gate("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", false),
		svmRetryEnabled: envx.Gate("NODE_AUTOMATION_SVM_RETRY_ENABLED", false),
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCRDStoredVersionsGuard,
		Gauge:         crdStoredVerDriftGauge,
		WhyPrefix:     "crd storedVersions drift: ",
		JoinSep:       ", ",
		EventCooldown: crdStoredVerEventCooldown,
		EventMaxSweep: 20,
		Run:           c.run,
	})
	return &crdStoredVerTestHarness{crdStoredVerCheck: c, mc: mc}
}

var crdStoredVerTestFooGVR = schema.GroupVersionResource{
	Group: "example.com", Version: "v1", Resource: "foos",
}

func crdStoredVerTestMakeCRD(name, group, plural, kind string, versions []any, stored []any, annos map[string]string) *unstructured.Unstructured {
	metaMap := map[string]any{"name": name}
	if len(annos) > 0 {
		a := make(map[string]any, len(annos))
		for k, v := range annos {
			a[k] = v
		}
		metaMap["annotations"] = a
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   metaMap,
		"spec": map[string]any{
			"group": group,
			"names": map[string]any{
				"plural": plural,
				"kind":   kind,
			},
			"scope":    "Namespaced",
			"versions": versions,
		},
		"status": map[string]any{
			"storedVersions": stored,
		},
	}}
}

func crdStoredVerTestMakeCR(ns, name string, annos map[string]string) *unstructured.Unstructured {
	metaMap := map[string]any{"namespace": ns, "name": name}
	if len(annos) > 0 {
		a := make(map[string]any, len(annos))
		for k, v := range annos {
			a[k] = v
		}
		metaMap["annotations"] = a
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "example.com/v1",
		"kind":       "Foo",
		"metadata":   metaMap,
	}}
}

func TestCRDStoredVersionsGuardDetection(t *testing.T) {
	t.Run("multi-version and unserved storedVersions detected without migrating when disabled", func(t *testing.T) {
		crdMulti := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			nil,
		)
		crdUnserved := crdStoredVerTestMakeCRD(
			"bars.example.com", "example.com", "bars", "Bar",
			[]any{
				map[string]any{"name": "v1beta1", "served": false, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1beta1"},
			nil,
		)
		crdHealthy := crdStoredVerTestMakeCRD(
			"ok.example.com", "example.com", "oks", "Ok",
			[]any{
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1"},
			nil,
		)
		cr1 := crdStoredVerTestMakeCR("app", "foo-1", nil)

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crdMulti, crdUnserved, crdHealthy, cr1)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chk := newCRDStoredVerTestHarness(p)

		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL when CRDs have storedVersions drift")
		}
		if !strings.Contains(res.Why, "foos.example.com(multi_stored_versions") ||
			!strings.Contains(res.Why, "bars.example.com(unserved_stored_version") {
			t.Fatalf("unexpected Why: %s", res.Why)
		}
		if m := probetest.FindMetric(t, "node_automation_crd_stored_versions_drift", map[string]string{
			"crd": "foos.example.com", "reason": crdStoredVerReasonMulti,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected multi_stored_versions gauge=1, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_crd_stored_versions_drift", map[string]string{
			"crd": "bars.example.com", "reason": crdStoredVerReasonUnserved,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected unserved_stored_version gauge=1, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_crd_stored_versions_drift", map[string]string{
			"crd": "ok.example.com", "reason": crdStoredVerReasonMulti,
		}); m != nil {
			t.Fatalf("healthy CRD must not be flagged: %v", m)
		}

		// Warning Events emitted in default namespace.
		evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 2 {
			t.Fatalf("expected 2 Warning events, got %d (err=%v)", len(evs.Items), err)
		}
		for _, ev := range evs.Items {
			if ev.Reason != crdStoredVerEventReason {
				t.Fatalf("event reason = %q, want %q", ev.Reason, crdStoredVerEventReason)
			}
		}

		// Migration must NOT have run (default false).
		gotCR, _ := dyn.Resource(crdStoredVerTestFooGVR).Namespace("app").Get(t.Context(), "foo-1", metav1.GetOptions{})
		if gotCR.GetAnnotations()[crdStoredVerAnnoMigratedVersion] != "" {
			t.Fatalf("CR should not be migrated when migration disabled, got %v", gotCR.GetAnnotations())
		}
	})
}

func TestCRDStoredVersionsGuardMigration(t *testing.T) {
	t.Run("opt-in annotation migrates CRs and patches CRD /status", func(t *testing.T) {
		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			map[string]string{crdStoredVerAnnoAutoMigrate: "true"},
		)
		cr1 := crdStoredVerTestMakeCR("ns1", "foo-1", nil)
		cr2 := crdStoredVerTestMakeCR("ns2", "foo-2", map[string]string{crdStoredVerAnnoMigratedVersion: "v1"})

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crd, cr1, cr2)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		chk := chkPCrdStoredVerCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("first sweep detects drift while migrating")
		}

		gotCR1, err := dyn.Resource(crdStoredVerTestFooGVR).Namespace("ns1").Get(t.Context(), "foo-1", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if gotCR1.GetAnnotations()[crdStoredVerAnnoMigratedVersion] != "v1" {
			t.Fatalf("foo-1 migrated annotation = %q, want v1", gotCR1.GetAnnotations()[crdStoredVerAnnoMigratedVersion])
		}

		gotCRD, err := dyn.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		svs, _, _ := unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
		if len(svs) != 1 || svs[0] != "v1" {
			t.Fatalf("CRD storedVersions = %v, want [v1]", svs)
		}

		// Next sweep re-lists invalidated CRD GVR and passes + prunes gauge.
		res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if !res2.Pass {
			t.Fatalf("expected PASS after CRD storedVersions converged, got %+v", res2)
		}
		if m := probetest.FindMetric(t, "node_automation_crd_stored_versions_drift", map[string]string{
			"crd": "foos.example.com", "reason": crdStoredVerReasonMulti,
		}); m != nil {
			t.Fatalf("stale drift gauge not pruned: %v", m)
		}
	})

	t.Run("cap truncation does NOT patch CRD /status until all CRs migrated", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")

		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": false, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			nil,
		)
		objs := []runtime.Object{crd}
		for i := 0; i < 51; i++ {
			objs = append(objs, crdStoredVerTestMakeCR("ns1", fmt.Sprintf("foo-%02d", i), nil))
		}

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, objs...)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		base := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		gotCRD, _ := dyn.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
		svs, _, _ := unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
		if len(svs) != 2 {
			t.Fatalf("cap-truncated sweep must NOT patch /status, got storedVersions=%v", svs)
		}
		// foo-50 should not be migrated yet (cap 50).
		got50, _ := dyn.Resource(crdStoredVerTestFooGVR).Namespace("ns1").Get(t.Context(), "foo-50", metav1.GetOptions{})
		if got50.GetAnnotations()[crdStoredVerAnnoMigratedVersion] != "" {
			t.Fatalf("expected foo-50 skipped due to 50-CR cap")
		}

		// After 30m cooldown, second sweep migrates foo-50 and patches /status.
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		got50, _ = dyn.Resource(crdStoredVerTestFooGVR).Namespace("ns1").Get(t.Context(), "foo-50", metav1.GetOptions{})
		if got50.GetAnnotations()[crdStoredVerAnnoMigratedVersion] != "v1" {
			t.Fatalf("expected foo-50 migrated on second sweep, got %v", got50.GetAnnotations())
		}
		gotCRD, _ = dyn.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
		svs, _, _ = unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
		if len(svs) != 1 || svs[0] != "v1" {
			t.Fatalf("expected CRD storedVersions=[v1] after all CRs migrated, got %v", svs)
		}
	})

	t.Run("partial CR patch error does NOT patch CRD /status", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")

		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			nil,
		)
		cr1 := crdStoredVerTestMakeCR("ns1", "foo-1", nil)
		cr2 := crdStoredVerTestMakeCR("ns1", "foo-2", nil)

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crd, cr1, cr2)
		dyn.PrependReactor("patch", "foos", func(a ktesting.Action) (bool, runtime.Object, error) {
			pa := a.(ktesting.PatchAction)
			if pa.GetName() == "foo-2" {
				return true, nil, errors.New("simulated conflict")
			}
			return false, nil, nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		gotCRD, _ := dyn.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
		svs, _, _ := unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
		if len(svs) != 2 {
			t.Fatalf("partial CR patch error must NOT patch CRD /status, got %v", svs)
		}
	})

	t.Run("explicit opt-out annotation false blocks migration even when env enabled", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")

		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			map[string]string{crdStoredVerAnnoAutoMigrate: "false"},
		)
		cr1 := crdStoredVerTestMakeCR("ns1", "foo-1", nil)

		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crd, cr1)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		gotCR1, _ := dyn.Resource(crdStoredVerTestFooGVR).Namespace("ns1").Get(t.Context(), "foo-1", metav1.GetOptions{})
		if gotCR1.GetAnnotations()[crdStoredVerAnnoMigratedVersion] != "" {
			t.Fatalf("opt-out CRD must not migrate CRs")
		}
	})
}

func TestCRDStoredVersionsGuard403GracefulSkipAndBudgetRefund(t *testing.T) {
	t.Run("403 on CRD list skips gracefully without Infra error", func(t *testing.T) {
		dyn := testutil.NewDynamicClientWithCRDs()
		dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("forbidden"))
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		chk := chkPCrdStoredVerCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected PASS with no Infra error on 403 CRD list, got %+v", res)
		}
	})

	t.Run("403 on CR list skips gracefully and refunds fleet budget", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			nil,
		)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crd)
		var crLists atomic.Int32
		dyn.PrependReactor("list", "foos", func(ktesting.Action) (bool, runtime.Object, error) {
			crLists.Add(1)
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "example.com", Resource: "foos"}, "", errors.New("forbidden"))
		})

		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		base := time.Date(2026, 11, 25, 11, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPCrdStoredVerCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass || res.Infra != nil {
			t.Fatalf("expected FAIL (drift detected) with nil Infra on 403 CR list, got %+v", res)
		}
		if crLists.Load() != 1 {
			t.Fatalf("expected 1 CR list attempt, got %d", crLists.Load())
		}
		// Fleet budget of 1 must have been refunded on 403 CR list.
		if ok, _ := chk.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "sibling-key", Cooldown: time.Minute, Now: base}); !ok {
			t.Fatal("expected fleet budget grant to be refunded on 403 CR list skip")
		}
	})

	t.Run("CR patch failure does NOT refund budget and terminating CR blocks premature /status prune", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		crd := crdStoredVerTestMakeCRD(
			"foos.example.com", "example.com", "foos", "Foo",
			[]any{
				map[string]any{"name": "v1alpha1", "served": true, "storage": false},
				map[string]any{"name": "v1", "served": true, "storage": true},
			},
			[]any{"v1alpha1", "v1"},
			nil,
		)
		crErr := crdStoredVerTestMakeCR("ns1", "foo-err", nil)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
		kinds[crdStoredVerTestFooGVR] = "FooList"
		dyn := testutil.NewFakeDyn(kinds, crd, crErr)
		dyn.PrependReactor("patch", "foos", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("webhook conversion error")
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		base := time.Date(2026, 11, 25, 11, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if ok, _ := chk.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "sibling-key", Cooldown: time.Minute, Now: base}); ok {
			t.Fatal("failed CR patch must spend fleet budget grant, not refund it")
		}

		// Terminating CR without migrated annotation must prevent /status prune.
		heal.ConfigureBudget(5, time.Hour)
		termCR := crdStoredVerTestMakeCR("ns1", "foo-term", nil)
		termTime := metav1.NewTime(base.Add(-time.Minute))
		termCR.SetDeletionTimestamp(&termTime)
		dyn2 := testutil.NewFakeDyn(kinds, crd.DeepCopy(), termCR)
		p2 := probetest.NewDeps(fake.NewSimpleClientset(), dyn2)
		probetest.FreezeNow(p2, base)
		chk2 := newCRDStoredVerTestHarness(p2)
		_ = probetest.Drive(t, t.Context(), chk2.Deps, chk2)
		gotCRD, _ := dyn2.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
		svs, _, _ := unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
		if len(svs) != 2 {
			t.Fatalf("terminating unmigrated CR must block /status storedVersions prune, got %v", svs)
		}
	})
}

func TestCRDStoredVersionsGuardNodeReaderAndConsistentCRList(t *testing.T) {
	t.Cleanup(crdStoredVerDriftGauge.Reset)
	t.Run("uses NodeReader when CRDInformerEnabled and does not pin dynamic CRD list", func(t *testing.T) {
		kube.SetCRDInformerEnabled(true)
		t.Cleanup(func() { kube.SetCRDInformerEnabled(false) })

		scheme := runtime.NewScheme()
		_ = apiextensionsv1.AddToScheme(scheme)
		typedCRD := &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: "foos.example.com"},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "example.com",
				Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: "foos", Kind: "Foo"},
				Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
					{Name: "v1alpha1", Served: true, Storage: false},
					{Name: "v1", Served: true, Storage: true},
				},
			},
			Status: apiextensionsv1.CustomResourceDefinitionStatus{
				StoredVersions: []string{"v1alpha1", "v1"},
			},
		}
		var reader client.Reader = ctrlfake.NewClientBuilder().WithScheme(scheme).WithObjects(typedCRD).Build()
		dyn := testutil.NewDynamicClientWithCRDs()
		var dynCRDLists atomic.Int32
		dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			dynCRDLists.Add(1)
			return false, nil, nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		p.NodeReader = reader
		chk := chkPCrdStoredVerCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass || !strings.Contains(res.Why, "foos.example.com(multi_stored_versions") {
			t.Fatalf("expected multi_stored_versions finding from NodeReader, got %+v", res)
		}
		if dynCRDLists.Load() != 0 {
			t.Fatalf("expected 0 dynamic CRD lists when NodeReader+CRDInformerEnabled succeeded, got %d", dynCRDLists.Load())
		}
	})

	t.Run("CR list before /status prune uses empty ResourceVersion (consistent read)", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")
		var crdRV, crdLimit, crRV string
		var gotCRList, gotStatusPatch bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
				crdRV = r.URL.Query().Get("resourceVersion")
				crdLimit = r.URL.Query().Get("limit")
				_, _ = w.Write([]byte(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinitionList","items":[{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"foos.example.com"},"spec":{"group":"example.com","names":{"plural":"foos","kind":"Foo"},"versions":[{"name":"v1alpha1","served":true,"storage":false},{"name":"v1","served":true,"storage":true}]},"status":{"storedVersions":["v1alpha1","v1"]}}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/apis/example.com/v1/foos":
				gotCRList = true
				crRV = r.URL.Query().Get("resourceVersion")
				_, _ = w.Write([]byte(`{"apiVersion":"example.com/v1","kind":"FooList","items":[]}`))
			case r.Method == http.MethodPatch && r.URL.Path == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/foos.example.com/status":
				gotStatusPatch = true
				_, _ = w.Write([]byte(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"foos.example.com"},"status":{"storedVersions":["v1"]}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		dyn, err := dynamic.NewForConfig(&rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		chkPCrdStoredVerCheck := newCRDStoredVerTestHarness(p)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		if !gotCRList || !gotStatusPatch {
			t.Fatalf("expected CR list (%v) and CRD status patch (%v)", gotCRList, gotStatusPatch)
		}
		if crdLimit != "25" {
			t.Fatalf("CRD list limit = %q, want \"25\" (paginated OpenAPI schema stripping fallback)", crdLimit)
		}
		if crdRV != "" {
			t.Fatalf("CRD list resourceVersion = %q, want empty when paginated with limit=25", crdRV)
		}
		if crRV != "" {
			t.Fatalf("CR list before /status prune resourceVersion = %q, want \"\" (quorum read)", crRV)
		}
	})
}

func TestCRDStoredVersionsGuardStatusNotFoundAndConflictRefund(t *testing.T) {
	t.Cleanup(crdStoredVerDriftGauge.Reset)
	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		err  error
	}{
		{
			name: "404 NotFound on /status patch when patchedCount==0",
			err:  apierrors.NewNotFound(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "foos.example.com"),
		},
		{
			name: "409 Conflict on /status patch when patchedCount==0",
			err:  apierrors.NewConflict(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "foos.example.com", errors.New("conflict")),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")
			heal.ConfigureBudget(1, time.Hour)
			heal.ConfigureTargetBreaker(1, time.Hour)
			t.Cleanup(func() {
				heal.ConfigureBudget(0, 0)
				heal.ConfigureTargetBreaker(0, 0)
			})

			crd := crdStoredVerTestMakeCRD(
				"foos.example.com", "example.com", "foos", "Foo",
				[]any{
					map[string]any{"name": "v1alpha1", "served": true, "storage": false},
					map[string]any{"name": "v1", "served": true, "storage": true},
				},
				[]any{"v1alpha1", "v1"},
				nil,
			)
			// Already migrated CR -> patchedCount == 0 before /status patch.
			cr := crdStoredVerTestMakeCR("ns1", "foo-1", map[string]string{
				crdStoredVerAnnoMigratedVersion: "v1",
			})
			kinds := maps.Clone(testutil.DynListKinds())
			kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
			kinds[crdStoredVerTestFooGVR] = "FooList"
			dyn := testutil.NewFakeDyn(kinds, crd, cr)

			var failStatus atomic.Bool
			failStatus.Store(true)
			dyn.PrependReactor("patch", "customresourcedefinitions", func(a ktesting.Action) (bool, runtime.Object, error) {
				pa, ok := a.(ktesting.PatchAction)
				if ok && pa.GetSubresource() == "status" && failStatus.Load() {
					return true, nil, tc.err
				}
				return false, nil, nil
			})

			cs := fake.NewSimpleClientset()
			p := probetest.NewDeps(cs, dyn)
			probetest.FreezeNow(p, base)
			chk := newCRDStoredVerTestHarness(p)

			beforeErrs := probetest.CounterSnapshot(t, p.Name)
			_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
			probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)

			if chk.migrateCooldown.CooledDown("foos.example.com", crdStoredVerMigrateCooldown, base) {
				t.Fatal("expected migrateCooldown NOT stamped when /status returned 404/409 with patchedCount==0")
			}
			if ok, _ := chk.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "sibling-key", Cooldown: time.Minute, Now: base}); !ok {
				t.Fatal("expected fleet budget grant refunded on 404/409 /status patch when patchedCount==0")
			}

			// Re-arm budget and clear error: TargetBreaker must have been refunded and cooldown absent,
			// so the next sweep immediately converges /status.
			failStatus.Store(false)
			heal.ConfigureBudget(1, time.Hour)
			probetest.FreezeNow(p, base.Add(time.Minute))
			_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
			gotCRD, err := dyn.Resource(testutil.CRDGVR).Get(t.Context(), "foos.example.com", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			svs, _, _ := unstructured.NestedStringSlice(gotCRD.Object, "status", "storedVersions")
			if len(svs) != 1 || svs[0] != "v1" {
				t.Fatalf("expected /status storedVersions=[v1] on immediate retry, got %v", svs)
			}
		})
	}
}

func TestCRDStoredVersionsGuardTerminatingCRDsAndDeadFinalizers(t *testing.T) {
	crdTerminatingWedgedGauge.Reset()
	t.Cleanup(crdTerminatingWedgedGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	makeTerminatingCRD := func(name, group, plural, kind string, delAge time.Duration) *unstructured.Unstructured {
		crd := crdStoredVerTestMakeCRD(
			name, group, plural, kind,
			[]any{map[string]any{"name": "v1", "served": true, "storage": true}},
			[]any{"v1"},
			nil,
		)
		crd.SetDeletionTimestamp(&metav1.Time{Time: base.Add(-delAge)})
		crd.SetFinalizers([]string{"customresourcecleanup.apiextensions.k8s.io"})
		crd.SetUID(types.UID("uid-" + name))
		return crd
	}

	// 1. Fresh terminating (<15m) must NOT be flagged.
	crdFresh := makeTerminatingCRD("fresh.example.com", "example.com", "freshes", "Fresh", 5*time.Minute)

	// 2. 6 stuck terminating CRDs (>=15m): only the first 5 (alphabetical) issue child PartialObjectMetadata lists.
	stuckCRDs := []*unstructured.Unstructured{
		makeTerminatingCRD("a-stuck.example.com", "example.com", "astucks", "AStuck", 20*time.Minute),
		makeTerminatingCRD("b-stuck.example.com", "example.com", "bstucks", "BStuck", 20*time.Minute),
		makeTerminatingCRD("c-stuck.example.com", "example.com", "cstucks", "CStuck", 20*time.Minute),
		makeTerminatingCRD("d-stuck.example.com", "example.com", "dstucks", "DStuck", 20*time.Minute),
		makeTerminatingCRD("e-stuck.example.com", "example.com", "estucks", "EStuck", 20*time.Minute),
		makeTerminatingCRD("f-stuck.example.com", "example.com", "fstucks", "FStuck", 20*time.Minute),
	}

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
	dynObjs := []runtime.Object{crdFresh}
	for _, c := range stuckCRDs {
		dynObjs = append(dynObjs, c)
	}
	dyn := testutil.NewFakeDyn(kinds, dynObjs...)

	// Serve child CR metadata via metafake to verify Limit=50 PartialObjectMetadata list and 5-CRD cap.
	metaScheme := runtime.NewScheme()
	_ = metav1.AddMetaToScheme(metaScheme)
	childA1 := &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "example.com/v1", Kind: "AStuck"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "a-1", Finalizers: []string{"finalizers.dead.io/a", "finalizers.dead.io/shared"}},
	}
	childA2 := &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "example.com/v1", Kind: "AStuck"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "a-2", Finalizers: []string{"finalizers.dead.io/shared"}},
	}
	metaClient := metafake.NewSimpleMetadataClient(metaScheme, childA1, childA2)
	var childListResources []string
	metaClient.PrependReactor("list", "*", func(act ktesting.Action) (bool, runtime.Object, error) {
		la := act.(ktesting.ListAction)
		childListResources = append(childListResources, la.GetResource().Resource)
		return false, nil, nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	p.Meta = metaClient
	probetest.FreezeNow(p, base)
	chk := newCRDStoredVerTestHarness(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL for terminating CRDs >=15m")
	}
	if strings.Contains(res.Why, "fresh.example.com") {
		t.Fatalf("fresh terminating CRD (<15m) must not be flagged: %s", res.Why)
	}
	if len(childListResources) != 5 {
		t.Fatalf("expected child CR PartialObjectMetadata list capped at 5 CRDs, got %d (%v)", len(childListResources), childListResources)
	}
	for _, r := range childListResources {
		if r == "fstucks" {
			t.Fatalf("6th CRD fstucks must not be listed this sweep: %v", childListResources)
		}
	}

	// Verify metrics for a-stuck unique child finalizers and f-stuck fallback to CRD finalizer.
	for _, want := range []map[string]string{
		{"crd": "a-stuck.example.com", "blocking_finalizer": "finalizers.dead.io/a"},
		{"crd": "a-stuck.example.com", "blocking_finalizer": "finalizers.dead.io/shared"},
		{"crd": "f-stuck.example.com", "blocking_finalizer": "customresourcecleanup.apiextensions.k8s.io"},
	} {
		if m := probetest.FindMetric(t, "node_automation_crd_terminating_wedged", want); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected crd_terminating_wedged=1 for %v, got %v", want, m)
		}
	}

	// Verify CRDTerminatingWedged Warning Event includes child count and finalizer names + 1h cooldown.
	evs, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	foundA := false
	for _, ev := range evs.Items {
		if ev.Reason == crdTermEventReason && strings.Contains(ev.Note, "a-stuck.example.com") {
			foundA = true
			if !strings.Contains(ev.Note, "blockingChildren=2") ||
				!strings.Contains(ev.Note, "finalizers.dead.io/a,finalizers.dead.io/shared") {
				t.Fatalf("unexpected CRDTerminatingWedged note: %s", ev.Note)
			}
		}
	}
	if !foundA {
		t.Fatalf("expected CRDTerminatingWedged event for a-stuck.example.com, got %+v", evs.Items)
	}

	// Strictly detect-only: zero patches/updates/deletes on dyn (never strip customresourcecleanup).
	for _, act := range dyn.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "update" || act.GetVerb() == "delete" {
			t.Fatalf("terminating CRD auditor must be strictly detect-only, saw %s on %s", act.GetVerb(), act.GetResource())
		}
	}

	// 2nd sweep at +5m (fresh CRD is now 10m < 15m): 1h cooldown must dedup all 6 Warning Events.
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	evs2, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if len(evs2.Items) != len(evs.Items) {
		t.Fatalf("expected 1h cooldown dedup on CRDTerminatingWedged events, before=%d after=%d", len(evs.Items), len(evs2.Items))
	}

	// 3rd sweep at +20m: fresh CRD crosses 15m (now 25m) -> emits 1 new event while the 6 remain deduped.
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	evs3, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if len(evs3.Items) != len(evs.Items)+1 {
		t.Fatalf("expected fresh CRD to emit once past 15m while 6 remain deduped, before=%d after=%d", len(evs.Items), len(evs3.Items))
	}
}
