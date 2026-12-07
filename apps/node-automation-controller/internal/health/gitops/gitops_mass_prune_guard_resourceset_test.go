package gitops

import (
	"fmt"
	"maps"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeResourceSet(ns, name string, count int, annos map[string]string) *unstructured.Unstructured {
	u := testutil.Unstructured(k8smeta.GVRFluxResourceSet.GroupVersion().WithKind("ResourceSet"), ns, name, nil)
	if len(annos) > 0 {
		u.SetAnnotations(annos)
	}
	entries := make([]any, count)
	for i := range count {
		entries[i] = map[string]any{"id": fmt.Sprintf("ns/ConfigMap/cm-%d", i), "v": "1"}
	}
	_ = unstructured.SetNestedSlice(u.Object, entries, "status", "inventory", "entries")
	return u
}

func newResourceSetDeps(objs ...runtime.Object) *probefw.Deps {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRFluxResourceSet] = "ResourceSetList"
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(kinds, objs...)
	return probetest.NewDeps(cs, dyn)
}

func TestGitOpsMassPruneResourceSetObserver(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	t.Run("fires alert+metric+event on >20% and >=15 drop without mutating ResourceSet", func(t *testing.T) {
		t.Cleanup(func() {
			resourceSetDropGauge.DeleteLabelValues("flux-system", "addons")
		})
		// Set AnnoMassPruneGuard=suspend explicitly to prove ResourceSet is strictly alert-only.
		rs := makeResourceSet("flux-system", "addons", 100, map[string]string{
			kube.AnnoMassPruneGuard: "suspend",
		})
		p := newResourceSetDeps(rs)
		probetest.FreezeNow(p, now)
		dynFake := p.Dyn.(*dynamicfake.FakeDynamicClient)
		mutated := false
		dynFake.PrependReactor("patch", "resourcesets", func(ktesting.Action) (bool, runtime.Object, error) {
			mutated = true
			return false, nil, nil
		})
		chk := NewGitOpsMassPruneGuardCheck(p).(*gitopsMassPruneGuardCheck)

		// Sweep 1: warm-up baseline (100 objects) -> Pass.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if !res1.Pass {
			t.Fatalf("sweep 1 warm-up should Pass, got %+v", res1)
		}

		// Sweep 2: drop to 75 (25% drop, 25 objects -> >20% AND >=15) -> Fail, gauge=1, Event emitted, zero mutation.
		rsDrop := makeResourceSet("flux-system", "addons", 75, map[string]string{
			kube.AnnoMassPruneGuard: "suspend",
		})
		if _, err := p.Dyn.Resource(k8smeta.GVRFluxResourceSet).Namespace("flux-system").Update(t.Context(), rsDrop, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("update resourceset: %v", err)
		}
		probetest.FreezeNow(p, now.Add(time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("sweep 2: expected FAIL on >20% & >=15 ResourceSet inventory drop")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_resourceset_inventory_drop", map[string]string{
			"namespace": "flux-system", "name": "addons",
		}); !ok || v != 1 {
			t.Fatalf("resourceset_inventory_drop = (%v, %v), want (1, true)", v, ok)
		}
		evs, _ := p.CS.EventsV1().Events("flux-system").List(t.Context(), metav1.ListOptions{})
		foundEv := false
		for _, ev := range evs.Items {
			if ev.Reason == gitopsMassPruneEventReason && ev.Regarding.Kind == "ResourceSet" && ev.Regarding.Name == "addons" {
				foundEv = true
			}
		}
		if !foundEv {
			t.Fatal("expected K8s Warning Event for ResourceSet inventory drop")
		}
		gotRS, err := p.Dyn.Resource(k8smeta.GVRFluxResourceSet).Namespace("flux-system").Get(t.Context(), "addons", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get resourceset: %v", err)
		}
		if susp, _, _ := unstructured.NestedBool(gotRS.Object, "spec", "suspend"); susp || mutated {
			t.Fatal("ResourceSet observer must NEVER suspend or mutate ResourceSet")
		}

		// Sweep 3: inventory recovers to 100 -> Pass and prune gauge series.
		if _, err := p.Dyn.Resource(k8smeta.GVRFluxResourceSet).Namespace("flux-system").Update(t.Context(), makeResourceSet("flux-system", "addons", 100, nil), metav1.UpdateOptions{}); err != nil {
			t.Fatalf("restore resourceset: %v", err)
		}
		probetest.FreezeNow(p, now.Add(2*time.Minute))
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if !res3.Pass {
			t.Fatalf("sweep 3 recovery should Pass, got %+v", res3)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_gitops_resourceset_inventory_drop", map[string]string{
			"namespace": "flux-system", "name": "addons",
		}); ok {
			t.Fatal("expected resourceset_inventory_drop gauge pruned on recovery")
		}
	})

	t.Run("ignores drops <=20% or <15 objects", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			prev int
			curr int
		}{
			{"exact 20% drop even with 20 objects", 100, 80},
			{"high percent 70% drop but only 14 objects (<15)", 20, 6},
			{"14 object drop from 40 (35%)", 40, 26},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rs := makeResourceSet("flux-system", "small-drop", tc.prev, nil)
				p := newResourceSetDeps(rs)
				probetest.FreezeNow(p, now)
				chk := NewGitOpsMassPruneGuardCheck(p).(*gitopsMassPruneGuardCheck)
				if res1 := probetest.Drive(t, t.Context(), p, chk); !res1.Pass {
					t.Fatalf("warm-up pass failed: %+v", res1)
				}
				_, _ = p.Dyn.Resource(k8smeta.GVRFluxResourceSet).Namespace("flux-system").Update(t.Context(), makeResourceSet("flux-system", "small-drop", tc.curr, nil), metav1.UpdateOptions{})
				probetest.FreezeNow(p, now.Add(time.Minute))
				res2 := probetest.Drive(t, t.Context(), p, chk)
				if !res2.Pass {
					t.Fatalf("%s must NOT fire, got %+v", tc.name, res2)
				}
			})
		}
	})

	t.Run("zero write actions on Dynamic client even on ResourceSet anomaly", func(t *testing.T) {
		t.Cleanup(func() {
			resourceSetDropGauge.DeleteLabelValues("flux-system", "no-write")
		})
		rs := makeResourceSet("flux-system", "no-write", 100, map[string]string{
			kube.AnnoMassPruneGuard: "suspend",
		})
		p := newResourceSetDeps(rs)
		dynFake := p.Dyn.(*dynamicfake.FakeDynamicClient)
		chk := NewGitOpsMassPruneGuardCheck(p).(*gitopsMassPruneGuardCheck)
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		_, _ = p.Dyn.Resource(k8smeta.GVRFluxResourceSet).Namespace("flux-system").Update(t.Context(), makeResourceSet("flux-system", "no-write", 50, map[string]string{kube.AnnoMassPruneGuard: "suspend"}), metav1.UpdateOptions{})

		// Inject reactor failing any patch/update/delete triggered by check.
		for _, verb := range []string{"patch", "update", "delete", "create"} {
			dynFake.PrependReactor(verb, "resourcesets", func(_ ktesting.Action) (bool, runtime.Object, error) {
				t.Fatalf("unexpected %s write against ResourceSet", verb)
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "resourcesets"}, "no-write", nil)
			})
		}
		probetest.FreezeNow(p, now.Add(time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected alert-only failure")
		}
	})
}
