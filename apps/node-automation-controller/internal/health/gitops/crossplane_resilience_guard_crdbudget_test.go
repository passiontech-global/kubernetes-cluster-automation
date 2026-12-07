package gitops

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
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
	inner, chk := newCrossplaneResilienceGuardCheckForTest(d)
	if inner.crdBudgetPauseEnabled {
		t.Fatal("crdBudgetPauseEnabled must default to false (opt-in)")
	}
	probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

	res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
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
		hrXP.SetUID("uid-hr-aws-ec2")
		hrUnrelated := crossplaneTestHelmRelease("apps", "ingress-nginx", "ingress-nginx")
		hrProviderOther := crossplaneTestHelmRelease("kube-system", "csi-secrets-store-provider-aws", "secrets-store-csi-driver-provider-aws")
		prov := crossplaneHealthyProvider("provider-aws-ec2")
		prov.SetUID("uid-prov-aws-ec2")
		objs = append(objs, hrXP, hrUnrelated, hrProviderOther, prov)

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
		chk := NewCrossplaneResilienceGuardCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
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
		// Unrelated app HelmRelease and non-Crossplane *-provider-* HelmRelease untouched.
		gotUnrel, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("apps").Get(t.Context(), "ingress-nginx", metav1.GetOptions{})
		unrelSusp, _, _ := unstructured.NestedBool(gotUnrel.Object, "spec", "suspend")
		if unrelSusp {
			t.Fatal("unrelated non-Crossplane HelmRelease must NOT be suspended")
		}
		gotCSI, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("kube-system").Get(t.Context(), "csi-secrets-store-provider-aws", metav1.GetOptions{})
		csiSusp, _, _ := unstructured.NestedBool(gotCSI.Object, "spec", "suspend")
		if csiSusp {
			t.Fatal("non-Crossplane csi-secrets-store-provider-aws HelmRelease must NOT be falsely suspended")
		}
		// Crossplane Provider paused + restore annotations.
		gotProv, _ := dyn.Resource(crossplaneGVRProvider).Get(t.Context(), "provider-aws-ec2", metav1.GetOptions{})
		if gotProv.GetAnnotations()[crossplanePausedAnno] != "true" || gotProv.GetAnnotations()[crossplaneCRDBudgetPauseAnno] == "" {
			t.Fatalf("expected Crossplane Provider paused + restore anno, annos=%+v", gotProv.GetAnnotations())
		}
		// Emitted events must carry non-empty Name and Regarding (APIVersion, Kind, Namespace, Name, UID).
		hrEvents, err := cs.EventsV1().Events("crossplane-system").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list crossplane-system events: %v", err)
		}
		foundHREvent := false
		for _, ev := range hrEvents.Items {
			if ev.Reason != "CrossplaneHelmReleasePausedForCRDBudget" {
				continue
			}
			foundHREvent = true
			if ev.Name == "" || ev.Regarding.APIVersion == "" || ev.Regarding.Kind != "HelmRelease" ||
				ev.Regarding.Namespace != "crossplane-system" || ev.Regarding.Name != "crossplane-aws-ec2" || ev.Regarding.UID != "uid-hr-aws-ec2" {
				t.Fatalf("HelmRelease pause event missing Name or Regarding fields: %+v", ev)
			}
		}
		if !foundHREvent {
			t.Fatalf("expected CrossplaneHelmReleasePausedForCRDBudget event, got %+v", hrEvents.Items)
		}
		defEvents, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list default events: %v", err)
		}
		foundProvEvent := false
		for _, ev := range defEvents.Items {
			if ev.Reason != "CrossplaneProviderPausedForCRDBudget" {
				continue
			}
			foundProvEvent = true
			if ev.Name == "" || ev.Regarding.APIVersion == "" || ev.Regarding.Kind != "Provider" ||
				ev.Regarding.Name != "provider-aws-ec2" || ev.Regarding.UID != "uid-prov-aws-ec2" {
				t.Fatalf("Provider pause event missing Name or Regarding fields: %+v", ev)
			}
		}
		if !foundProvEvent {
			t.Fatalf("expected CrossplaneProviderPausedForCRDBudget event, got %+v", defEvents.Items)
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
		chkDry := NewCrossplaneResilienceGuardCheck(dDry)
		probetest.FreezeNow(chkDry.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkDry.(*probefw.ManagedCheck).Deps(), chkDry)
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
		chk403 := NewCrossplaneResilienceGuardCheck(d403)
		probetest.FreezeNow(chk403.(*probefw.ManagedCheck).Deps(), now)
		res403 := probetest.Drive(t, t.Context(), chk403.(*probefw.ManagedCheck).Deps(), chk403)
		if res403.Infra != nil {
			t.Fatalf("expected nil Infra on 403 RBAC failure, got %+v", res403)
		}
	})

	t.Run("unstripped CRD openAPIV3Schema fallback trips 128MiB budget when CRDSize is empty (Get and paginated safeListEach)", func(t *testing.T) {
		crossplaneCRDBudgetExceededGauge.Reset()
		// 1) Sparse miss (<=10 CRDs -> Dyn.Get unstripped fallback): 2 CRDs * 65MiB OpenAPI schema.
		bigDesc := strings.Repeat("x", 65*1024*1024)
		mkSchemaCRD := func(name string, desc string) *unstructured.Unstructured {
			return &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinition",
				"metadata":   map[string]any{"name": name, "resourceVersion": "1"},
				"spec": map[string]any{
					"group": "upbound.io",
					"names": map[string]any{"kind": name, "plural": name},
					"scope": "Cluster",
					"versions": []any{map[string]any{
						"name": "v1", "served": true, "storage": true,
						"schema": map[string]any{
							"openAPIV3Schema": map[string]any{
								"type":        "object",
								"description": desc,
							},
						},
					}},
				},
			}}
		}
		prov := crossplaneHealthyProvider("provider-aws-ec2")
		hr := crossplaneTestHelmRelease("crossplane-system", "crossplane-aws-ec2", "provider-aws-ec2")
		csSparse := fake.NewSimpleClientset()
		dynSparse := crossplaneNewDyn(nil,
			mkSchemaCRD("a.upbound.io", bigDesc),
			mkSchemaCRD("b.upbound.io", bigDesc),
			hr, prov,
		)
		dSparse := probetest.NewDeps(csSparse, dynSparse)
		dSparse.CRDSize = kube.NewCRDSizeTable(10) // completely empty -> forces Get fallback
		polSparse := heal.NewPolicy()
		polSparse.ConfigureBudget(5, time.Hour)
		dSparse.Policy = polSparse
		chkSparse := NewCrossplaneResilienceGuardCheck(dSparse)
		probetest.FreezeNow(chkSparse.(*probefw.ManagedCheck).Deps(), now)

		resSparse := probetest.Drive(t, t.Context(), chkSparse.(*probefw.ManagedCheck).Deps(), chkSparse)
		if resSparse.Pass {
			t.Fatalf("expected FAIL when unstripped openAPIV3Schema bytes >128MiB on Get fallback, got %+v", resSparse)
		}
		if m := probetest.FindMetric(t, "node_automation_crossplane_crd_budget_exceeded", map[string]string{
			"reason": "bytes",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected bytes budget exceeded metric=1 on Get fallback, got %v", m)
		}

		// 2) Bulk cold miss (>10 CRDs -> paginated safeListEach fallback): 12 CRDs * 11.5MiB schema.
		crossplaneCRDBudgetExceededGauge.Reset()
		medDesc := strings.Repeat("y", 11*1024*1024+512*1024)
		bulkObjs := make([]runtime.Object, 0, 14)
		for i := range 12 {
			bulkObjs = append(bulkObjs, mkSchemaCRD(fmt.Sprintf("bulk%02d.upbound.io", i), medDesc))
		}
		bulkObjs = append(bulkObjs,
			crossplaneTestHelmRelease("crossplane-system", "crossplane-bulk", "crossplane"),
			crossplaneHealthyProvider("provider-bulk"),
		)
		csBulk := fake.NewSimpleClientset()
		dynBulk := crossplaneNewDyn(nil, bulkObjs...)
		dBulk := probetest.NewDeps(csBulk, dynBulk)
		dBulk.CRDSize = kube.NewCRDSizeTable(100) // completely empty -> forces paginated safeListEach fallback
		polBulk := heal.NewPolicy()
		polBulk.ConfigureBudget(5, time.Hour)
		dBulk.Policy = polBulk
		chkBulk := NewCrossplaneResilienceGuardCheck(dBulk)
		probetest.FreezeNow(chkBulk.(*probefw.ManagedCheck).Deps(), now)

		resBulk := probetest.Drive(t, t.Context(), chkBulk.(*probefw.ManagedCheck).Deps(), chkBulk)
		if resBulk.Pass {
			t.Fatalf("expected FAIL when unstripped paginated CRDs exceed 128MiB, got %+v", resBulk)
		}
		gotHRBulk, _ := dynBulk.Resource(k8smeta.GVRHelmReleaseV2).Namespace("crossplane-system").Get(t.Context(), "crossplane-bulk", metav1.GetOptions{})
		suspBulk, _, _ := unstructured.NestedBool(gotHRBulk.Object, "spec", "suspend")
		if !suspBulk {
			t.Fatal("expected Crossplane HelmRelease suspended on paginated unstripped CRD budget breach")
		}
	})

	t.Run("short provider name aws does not match aws-load-balancer-controller and CRDSize records fetched RV", func(t *testing.T) {
		crossplaneCRDBudgetExceededGauge.Reset()

		// 1. Short provider names ("aws", "helm", "sql") must NOT suspend unrelated HelmReleases.
		hrALB := crossplaneTestHelmRelease("kube-system", "aws-load-balancer-controller", "aws-load-balancer-controller")
		hrHelm := crossplaneTestHelmRelease("monitoring", "kube-prometheus-stack", "helm-chart")
		hrSQL := crossplaneTestHelmRelease("db", "app-mysql", "mysql")
		hrExact := crossplaneTestHelmRelease("flux-system", "provider-aws-ec2", "provider-aws-ec2")
		provAWS := crossplaneHealthyProvider("aws")
		provHelm := crossplaneHealthyProvider("helm")
		provSQL := crossplaneHealthyProvider("sql")
		provEC2 := crossplaneHealthyProvider("provider-aws-ec2")

		// Sparse miss CRD with older RV "1" in list vs newer RV "2" on direct Get.
		crdListObj := crossplaneCRDBudgetObj("buckets.s3.aws.upbound.io", "s3.aws.upbound.io", "Bucket", "1")
		crdFullObj := crossplaneCRDBudgetObj("buckets.s3.aws.upbound.io", "s3.aws.upbound.io", "Bucket", "2")
		_ = unstructured.SetNestedMap(crdFullObj.Object, map[string]any{
			"group": "s3.aws.upbound.io",
			"names": map[string]any{"kind": "Bucket", "plural": "buckets"},
			"scope": "Cluster",
			"versions": []any{map[string]any{
				"name": "v1beta1", "served": true, "storage": true,
				"schema": map[string]any{
					"openAPIV3Schema": map[string]any{
						"type":        "object",
						"description": strings.Repeat("z", 130*1024*1024),
					},
				},
			}},
		}, "spec")

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, crdListObj, hrALB, hrHelm, hrSQL, hrExact, provAWS, provHelm, provSQL, provEC2)
		dyn.PrependReactor("get", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, crdFullObj.DeepCopy(), nil
		})
		sizeTbl := kube.NewCRDSizeTable(100)
		d := probetest.NewDeps(cs, dyn)
		d.CRDSize = sizeTbl
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		d.Policy = pol
		chk := NewCrossplaneResilienceGuardCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res.Pass {
			t.Fatalf("expected FAIL on 130MiB CRD, got %+v", res)
		}
		for _, tc := range []struct{ ns, name string }{
			{"kube-system", "aws-load-balancer-controller"},
			{"monitoring", "kube-prometheus-stack"},
			{"db", "app-mysql"},
		} {
			got, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace(tc.ns).Get(t.Context(), tc.name, metav1.GetOptions{})
			susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend")
			if susp {
				t.Fatalf("unrelated HelmRelease %s/%s was falsely suspended", tc.ns, tc.name)
			}
		}
		gotExact, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("flux-system").Get(t.Context(), "provider-aws-ec2", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotExact.Object, "spec", "suspend"); !susp {
			t.Fatal("exact-match provider-aws-ec2 HelmRelease should be suspended")
		}
		if _, ok := sizeTbl.Lookup("buckets.s3.aws.upbound.io", "2"); !ok {
			t.Fatal("expected CRDSizeTable to record fetched obj RV=2")
		}
		if _, ok := sizeTbl.Lookup("buckets.s3.aws.upbound.io", "1"); ok {
			t.Fatal("expected CRDSizeTable NOT to record stale list RV=1 when Get returned RV=2")
		}
	})

	t.Run("M13 records overlay annotations for paused Provider and HelmRelease within sweep", func(t *testing.T) {
		crossplaneCRDBudgetExceededGauge.Reset()
		objs := make([]runtime.Object, 0, 405)
		for i := range 401 {
			objs = append(objs, crossplaneCRDBudgetObj(
				fmt.Sprintf("r%d.aws.upbound.io", i), "aws.upbound.io", fmt.Sprintf("R%d", i), "1"))
		}
		hr := crossplaneTestHelmRelease("crossplane-system", "crossplane-aws-ec2", "provider-aws-ec2")
		hr.SetUID("uid-hr-overlay")
		prov := crossplaneHealthyProvider("provider-aws-ec2")
		prov.SetUID("uid-prov-overlay")
		objs = append(objs, hr, prov)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		chk := NewCrossplaneResilienceGuardCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		sctx := probetest.SweepCtx(t.Context(), d)
		_ = chk.Run(sctx)
		if got := kube.EffectiveAnno(sctx, prov, crossplanePausedAnno); got != "true" {
			t.Fatalf("EffectiveAnno(prov, %s) = %q, want true", crossplanePausedAnno, got)
		}
		if got := kube.EffectiveAnno(sctx, hr, crossplaneCRDBudgetPrevSuspendAnno); got != "false" {
			t.Fatalf("EffectiveAnno(hr, %s) = %q, want false", crossplaneCRDBudgetPrevSuspendAnno, got)
		}
		probetest.VerifySweep(sctx)
	})
}
