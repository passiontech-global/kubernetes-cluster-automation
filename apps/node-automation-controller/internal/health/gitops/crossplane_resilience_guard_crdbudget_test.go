package gitops

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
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
)

func crossplaneCRDBudgetObj(name, group, kind, rv string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata": map[string]any{
			"name":            name,
			"resourceVersion": rv,
		},
		"spec": map[string]any{
			"group": group,
			"names": map[string]any{"kind": kind, "plural": name},
			"scope": "Cluster",
			"versions": []any{map[string]any{
				"name":    "v1beta1",
				"served":  true,
				"storage": true,
			}},
		},
	}}
}

func crossplaneTestHelmRelease(ns, name, chart string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
		},
		"spec": map[string]any{
			"suspend": false,
			"chart": map[string]any{
				"spec": map[string]any{"chart": chart},
			},
		},
	}}
}

func crossplaneHealthyProvider(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "pkg.crossplane.io/v1",
		"kind":       "Provider",
		"metadata": map[string]any{
			"name": name,
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Installed", "status": "True"},
				map[string]any{"type": "Healthy", "status": "True"},
			},
		},
	}}
}

func TestCrossplaneCRDBudgetOptInDefaultFalseAndNeverDeletesCRDs(t *testing.T) {
	crossplaneCRDBudgetExceededGauge.Reset()
	t.Cleanup(crossplaneCRDBudgetExceededGauge.Reset)

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	sizeTbl := kube.NewCRDSizeTable(100)
	crd1 := crossplaneCRDBudgetObj("buckets.s3.aws.upbound.io", "s3.aws.upbound.io", "Bucket", "1")
	sizeTbl.Record("buckets.s3.aws.upbound.io", "1", 130*1024*1024)
	hr := crossplaneTestHelmRelease("flux-system", "crossplane-aws-s3", "provider-aws-s3")
	prov := crossplaneHealthyProvider("provider-aws-s3")

	cs := fake.NewSimpleClientset()
	dyn := crossplaneNewDyn(nil, crd1, hr, prov)
	crdDeletes := 0
	dyn.PrependReactor("delete", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
		crdDeletes++
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	d.CRDSize = sizeTbl
	chk := NewCrossplaneResilienceGuardCheck(d).(*crossplaneResilienceGuardCheck)
	if chk.crdBudgetPauseEnabled {
		t.Fatal("crdBudgetPauseEnabled must default to false (opt-in)")
	}
	probetest.FreezeNow(chk.Deps, now)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL verdict when CRD OpenAPI byte budget exceeded, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_crd_budget_exceeded", map[string]string{
		"reason": "bytes",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected crd budget exceeded gauge=1 for bytes, got %v", m)
	}

	// Default false: HelmRelease and Provider must NOT be paused/suspended, and 0 CRD deletes.
	gotHR, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("flux-system").Get(t.Context(), "crossplane-aws-s3", metav1.GetOptions{})
	susp, _, _ := unstructured.NestedBool(gotHR.Object, "spec", "suspend")
	if susp {
		t.Fatal("opt-in default false must NOT suspend Crossplane HelmRelease")
	}
	gotProv, _ := dyn.Resource(crossplaneGVRProvider).Get(t.Context(), "provider-aws-s3", metav1.GetOptions{})
	if gotProv.GetAnnotations()[crossplanePausedAnno] == "true" {
		t.Fatal("opt-in default false must NOT pause Crossplane Provider")
	}
	if crdDeletes != 0 {
		t.Fatalf("must NEVER delete CRDs, got %d deletes", crdDeletes)
	}
}

func TestCrossplaneCRDBudgetPauseEnabledAndGuards(t *testing.T) {
	crossplaneCRDBudgetExceededGauge.Reset()
	t.Cleanup(crossplaneCRDBudgetExceededGauge.Reset)
	t.Setenv(crossplaneCRDBudgetPauseEnv, "true")

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	t.Run("pauses Crossplane HelmRelease and Provider when count >400 and escalates without deleting CRDs", func(t *testing.T) {
		crossplaneCRDBudgetExceededGauge.Reset()
		var mu sync.Mutex
		var escalations []heal.EscalationEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer r.Body.Close()
			var ev heal.EscalationEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
				mu.Lock()
				escalations = append(escalations, ev)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		objs := make([]runtime.Object, 0, 405)
		for i := range 401 {
			objs = append(objs, crossplaneCRDBudgetObj(
				fmt.Sprintf("r%d.aws.upbound.io", i), "aws.upbound.io", fmt.Sprintf("R%d", i), "1"))
		}
		hrXP := crossplaneTestHelmRelease("crossplane-system", "crossplane-aws-ec2", "provider-aws-ec2")
		hrUnrelated := crossplaneTestHelmRelease("apps", "ingress-nginx", "ingress-nginx")
		prov := crossplaneHealthyProvider("provider-aws-ec2")
		objs = append(objs, hrXP, hrUnrelated, prov)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		crdDeletes := 0
		dyn.PrependReactor("delete", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			crdDeletes++
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Cooldown: time.Millisecond})
		d.Policy = pol
		chk := NewCrossplaneResilienceGuardCheck(d).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(chk.Deps, now)

		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatalf("expected FAIL verdict when CRD count exceeds 400, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_crossplane_crd_budget_exceeded", map[string]string{
			"reason": "count",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected crd budget count gauge=1, got %v", m)
		}

		// Crossplane HelmRelease suspended + restore annotations.
		gotHR, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("crossplane-system").Get(t.Context(), "crossplane-aws-ec2", metav1.GetOptions{})
		susp, _, _ := unstructured.NestedBool(gotHR.Object, "spec", "suspend")
		if !susp || gotHR.GetAnnotations()[crossplaneCRDBudgetPrevSuspendAnno] != "false" {
			t.Fatalf("expected Crossplane HelmRelease suspended + restore anno, suspend=%v annos=%+v", susp, gotHR.GetAnnotations())
		}
		// Unrelated app HelmRelease untouched.
		gotUnrel, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("apps").Get(t.Context(), "ingress-nginx", metav1.GetOptions{})
		unrelSusp, _, _ := unstructured.NestedBool(gotUnrel.Object, "spec", "suspend")
		if unrelSusp {
			t.Fatal("unrelated non-Crossplane HelmRelease must NOT be suspended")
		}
		// Crossplane Provider paused + restore annotations.
		gotProv, _ := dyn.Resource(crossplaneGVRProvider).Get(t.Context(), "provider-aws-ec2", metav1.GetOptions{})
		if gotProv.GetAnnotations()[crossplanePausedAnno] != "true" || gotProv.GetAnnotations()[crossplaneCRDBudgetPauseAnno] == "" {
			t.Fatalf("expected Crossplane Provider paused + restore anno, annos=%+v", gotProv.GetAnnotations())
		}
		if crdDeletes != 0 {
			t.Fatalf("must NEVER delete CRDs, got %d deletes", crdDeletes)
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			nEsc := len(escalations)
			mu.Unlock()
			if nEsc >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(escalations) == 0 || escalations[0].GuardrailReason != "crossplane_crd_openapi_budget_exceeded" {
			t.Fatalf("expected holmesgpt escalation for CRD budget, got %+v", escalations)
		}
	})

	t.Run("respects dry-run and fails graceful on 403", func(t *testing.T) {
		crossplaneCRDBudgetExceededGauge.Reset()
		sizeTbl := kube.NewCRDSizeTable(10)
		crd := crossplaneCRDBudgetObj("widgets.upbound.io", "upbound.io", "Widget", "1")
		sizeTbl.Record("widgets.upbound.io", "1", 140*1024*1024)
		hr := crossplaneTestHelmRelease("crossplane-system", "crossplane-widgets", "provider-widgets")
		prov := crossplaneHealthyProvider("provider-widgets")

		// Dry-run suppresses patches.
		csDry := fake.NewSimpleClientset()
		dynDry := crossplaneNewDyn(nil, crd, hr, prov)
		dDry := probetest.NewDeps(csDry, dynDry)
		dDry.CRDSize = sizeTbl
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(false, map[string]bool{CheckNameCrossplaneResilienceGuard: true})
		dDry.Policy = polDry
		chkDry := NewCrossplaneResilienceGuardCheck(dDry).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(chkDry.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkDry.Deps, chkDry)
		gotHRDry, _ := dynDry.Resource(k8smeta.GVRHelmReleaseV2).Namespace("crossplane-system").Get(t.Context(), "crossplane-widgets", metav1.GetOptions{})
		suspDry, _, _ := unstructured.NestedBool(gotHRDry.Object, "spec", "suspend")
		if suspDry {
			t.Fatal("dry-run must block HelmRelease suspend")
		}

		// 403 RBAC fail-graceful: no Infra error, no panic.
		cs403 := fake.NewSimpleClientset()
		dyn403 := crossplaneNewDyn(nil, crd, hr, prov)
		dyn403.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "providers"}, "", errors.New("rbac denied"))
		})
		d403 := probetest.NewDeps(cs403, dyn403)
		d403.CRDSize = sizeTbl
		pol403 := heal.NewPolicy()
		pol403.ConfigureBudget(10, time.Hour)
		d403.Policy = pol403
		chk403 := NewCrossplaneResilienceGuardCheck(d403).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(chk403.Deps, now)
		res403 := probetest.Drive(t, t.Context(), chk403.Deps, chk403)
		if res403.Infra != nil {
			t.Fatalf("expected nil Infra on 403 RBAC failure, got %+v", res403)
		}
	})
}
