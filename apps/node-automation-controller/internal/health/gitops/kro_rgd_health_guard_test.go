package gitops

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func makeKRORGD(apiVersion, name, state, readyStatus, reason, msg string, transTime time.Time, schemaGroup, schemaAPIVer, schemaKind string) *unstructured.Unstructured {
	conds := []any{}
	if readyStatus != "" {
		c := map[string]any{
			"type":    "Ready",
			"status":  readyStatus,
			"reason":  reason,
			"message": msg,
		}
		if !transTime.IsZero() {
			c["lastTransitionTime"] = transTime.UTC().Format(time.RFC3339)
		}
		conds = append(conds, c)
	}
	schemaMap := map[string]any{}
	if schemaGroup != "" {
		schemaMap["group"] = schemaGroup
	}
	if schemaAPIVer != "" {
		schemaMap["apiVersion"] = schemaAPIVer
	}
	if schemaKind != "" {
		schemaMap["kind"] = schemaKind
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": apiVersion,
			"kind":       "ResourceGraphDefinition",
			"metadata": map[string]any{
				"name": name,
			},
			"spec": map[string]any{
				"schema": schemaMap,
			},
			"status": map[string]any{
				"state":      state,
				"conditions": conds,
			},
		},
	}
}

func makeKROCRDUnstruct(group, version, kind, plural string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1",
			"kind":       "CustomResourceDefinition",
			"metadata": map[string]any{
				"name": plural + "." + group,
			},
			"spec": map[string]any{
				"group": group,
				"names": map[string]any{
					"kind":   kind,
					"plural": plural,
				},
				"versions": []any{
					map[string]any{"name": version, "served": true},
				},
			},
		},
	}
}

func makeKROInstance(apiVersion, kind, ns, name, readyStatus, reason, msg string, transTime time.Time) *unstructured.Unstructured {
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
			"apiVersion": apiVersion,
			"kind":       kind,
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"status": map[string]any{
				"conditions": []any{cond},
			},
		},
	}
}

func kroGaugeVal(t *testing.T, kind, ns, name, reason string) (float64, bool) {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_kro_rgd_unhealthy", map[string]string{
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

func TestKRORGDHealthGuardDormantAnd403Graceful(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("CRD absent is dormant pass", func(t *testing.T) {
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{})
		d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		d.Now = func() time.Time { return now }
		chk := NewKRORGDHealthGuardCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected dormant pass when KRO CRD absent, got %+v", res)
		}
	})

	t.Run("403 forbidden is graceful pass", func(t *testing.T) {
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
			k8smeta.GVRKRORGDV1: "ResourceGraphDefinitionList",
		})
		dyn.PrependReactor("list", "resourcegraphdefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRKRORGDV1.GroupResource(), "", nil)
		})
		d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		d.Now = func() time.Time { return now }
		chk := NewKRORGDHealthGuardCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected 403-graceful pass, got %+v", res)
		}
	})
}

func TestKRORGDHealthGuardV1Alpha1FallbackAndSustainedWindow(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// Only v1alpha1 is served (v1 absent).
	rgdInactive := makeKRORGD("kro.run/v1alpha1", "rgd-inactive", "Inactive", "", "", "", time.Time{}, "platform.dev", "v1alpha1", "PlatformApp")
	rgdCEL := makeKRORGD("kro.run/v1alpha1", "rgd-cel-err", "Inactive", "False", "GraphError", "CEL expression evaluation cycle detected", now.Add(-12*time.Minute), "platform.dev", "v1alpha1", "BrokenApp")

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGD: "ResourceGraphDefinitionList",
	}, rgdInactive, rgdCEL)

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewKRORGDHealthGuardCheck(d)

	// Sweep #1: rgd-cel-err already >=10m via lastTransitionTime; rgd-inactive starts FirstSeenLedger.
	res1 := chk.Run(t.Context())
	if res1.Pass {
		t.Fatal("expected FAIL on sweep #1 for rgd-cel-err")
	}
	if v, ok := kroGaugeVal(t, "ResourceGraphDefinition", "-", "rgd-cel-err", kroReasonCELOrDAGError); !ok || v != 1 {
		t.Fatalf("expected rgd-cel-err gauge=1, got (%v,%v)", v, ok)
	}
	if _, ok := kroGaugeVal(t, "ResourceGraphDefinition", "-", "rgd-inactive", kroReasonRGDInactive); ok {
		t.Fatal("rgd-inactive should not fire before 10m FirstSeen window")
	}

	// Sweep #2: advance 11m — rgd-inactive now fires too.
	now = now.Add(11 * time.Minute)
	res2 := chk.Run(t.Context())
	if res2.Pass {
		t.Fatal("expected FAIL on sweep #2")
	}
	if v, ok := kroGaugeVal(t, "ResourceGraphDefinition", "-", "rgd-inactive", kroReasonRGDInactive); !ok || v != 1 {
		t.Fatalf("expected rgd-inactive gauge=1 after 11m, got (%v,%v)", v, ok)
	}

	evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) == 0 {
		t.Fatal("expected Warning Events for unhealthy RGDs")
	}
}

func TestKRORGDHealthGuardDynamicInstanceDiscoveryAndPromQL(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "controller_runtime_reconcile_errors_total"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"controller":"platformservice","namespace":"kro-system"},"value":[1700000000,"12"]}]}}`)
		case strings.Contains(q, "workqueue_depth"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"rgd-controller","namespace":"kro-system"},"value":[1700000000,"80"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	t.Cleanup(promSrv.Close)

	genGVR := schema.GroupVersionResource{
		Group:    "platform.passiontech.dev",
		Version:  "v1alpha1",
		Resource: "platformservices",
	}
	activeRGD := makeKRORGD("kro.run/v1", "rgd-platform-service", "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
		"platform.passiontech.dev", "v1alpha1", "PlatformService")
	genCRD := makeKROCRDUnstruct("platform.passiontech.dev", "v1alpha1", "PlatformService", "platformservices")
	stuckInst := makeKROInstance("platform.passiontech.dev/v1alpha1", "PlatformService", "apps", "payments-api",
		"False", "ReconcileFailed", "dependency timeout", now.Add(-20*time.Minute))
	freshInst := makeKROInstance("platform.passiontech.dev/v1alpha1", "PlatformService", "apps", "orders-api",
		"False", "ReconcileFailed", "still starting", now.Add(-5*time.Minute))

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
		genGVR:                              "PlatformServiceList",
	}, activeRGD, genCRD, stuckInst, freshInst)

	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.Prom = promq.Client{HTTP: promSrv.Client(), Timeout: 5 * time.Second}
	chk := NewKRORGDHealthGuardCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected FAIL for stuck KRO instance and PromQL errors")
	}
	if v, ok := kroGaugeVal(t, "PlatformService", "apps", "payments-api", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("expected payments-api instance_not_ready=1, got (%v,%v)", v, ok)
	}
	if _, ok := kroGaugeVal(t, "PlatformService", "apps", "orders-api", kroReasonInstNotReady); ok {
		t.Fatal("orders-api (<15m) should not be flagged yet")
	}
	if v, ok := kroGaugeVal(t, "KROController", "kro-system", "platformservice", kroReasonReconcileErrors); !ok || v != 1 {
		t.Fatalf("expected KROController reconcile_errors=1, got (%v,%v)", v, ok)
	}
	if v, ok := kroGaugeVal(t, "KROController", "kro-system", "rgd-controller", kroReasonWorkqueueDepth); !ok || v != 1 {
		t.Fatalf("expected KROController workqueue_backlog=1, got (%v,%v)", v, ok)
	}
}

func TestKROPromPodSelectorExcludesKroki(t *testing.T) {
	const wantSel = `pod=~"kro(-.*)?$"`
	for name, q := range map[string]string{
		"reconcile_errors": kroPromReconcileErrQuery,
		"workqueue_depth":  kroPromWorkqueueQuery,
	} {
		if !strings.Contains(q, wantSel) {
			t.Fatalf("%s query %q does not contain tightened selector %s", name, q, wantSel)
		}
	}
	re := regexp.MustCompile(`^(?:kro(-.*)?$)$`)
	for _, pod := range []string{"kro", "kro-controller-0", "kro-7c8d9f-abc"} {
		if !re.MatchString(pod) {
			t.Errorf("selector should match %q", pod)
		}
	}
	for _, pod := range []string{"kroki", "kroki-0", "kroki-mermaid-abc"} {
		if re.MatchString(pod) {
			t.Errorf("selector must NOT match %q", pod)
		}
	}
}

func TestKRORGDHealthGuardFailedInstanceListPreservesStateAndRetries(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	genGVR := schema.GroupVersionResource{Group: "platform.passiontech.dev", Version: "v1alpha1", Resource: "platformservices"}
	activeRGD := makeKRORGD("kro.run/v1", "rgd-ps", "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
		"platform.passiontech.dev", "v1alpha1", "PlatformService")
	genCRD := makeKROCRDUnstruct("platform.passiontech.dev", "v1alpha1", "PlatformService", "platformservices")
	stuckInst := makeKROInstance("platform.passiontech.dev/v1alpha1", "PlatformService", "apps", "pay",
		"False", "ReconcileFailed", "timeout", now.Add(-20*time.Minute))
	healthyInst := makeKROInstance("platform.passiontech.dev/v1alpha1", "PlatformService", "apps", "pay",
		"True", "Ready", "ok", now)

	listKinds := map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
		genGVR:                              "PlatformServiceList",
	}
	d := probetest.NewDeps(fake.NewSimpleClientset(),
		dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, activeRGD, genCRD, stuckInst))
	d.Now = func() time.Time { return now }
	chk := NewKRORGDHealthGuardCheck(d)

	// Sweep 1: emit finding and record heavyCadence.
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 1 must fail for stuck instance")
	}
	if v, ok := kroGaugeVal(t, "PlatformService", "apps", "pay", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 1 gauge=(%v,%v), want (1,true)", v, ok)
	}

	// Sweep 2 (after HeavyScanInterval): generated instance LIST fails -> must preserve
	// finding/gauge and NOT advance heavyCadence.
	now = now.Add(31 * time.Minute)
	dynErr := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, activeRGD, genCRD)
	dynErr.PrependReactor("list", "platformservices", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(apierrors.NewServiceUnavailable("transient"))
	})
	d.Dyn = dynErr
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatalf("failed instance LIST must preserve prior finding, got %+v", res)
	}
	if v, ok := kroGaugeVal(t, "PlatformService", "apps", "pay", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("preserved gauge=(%v,%v), want (1,true)", v, ok)
	}

	// Sweep 3 (only 1m later): because heavyCadence did not advance, it retries immediately
	// and clears the finding once observation succeeds.
	now = now.Add(time.Minute)
	d.Dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, activeRGD, genCRD, healthyInst)
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("immediate retry after incomplete scan must pass on recovery, got %+v", res)
	}
	if _, ok := kroGaugeVal(t, "PlatformService", "apps", "pay", kroReasonInstNotReady); ok {
		t.Fatal("stale instance gauge was not cleared after successful recovery observation")
	}
}

func TestKRORGDHealthGuardRotatingInstanceWindow(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	genGVR := schema.GroupVersionResource{Group: "platform.passiontech.dev", Version: "v1alpha1", Resource: "widgets"}
	activeRGD := makeKRORGD("kro.run/v1", "rgd-widgets", "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
		"platform.passiontech.dev", "v1alpha1", "Widget")
	genCRD := makeKROCRDUnstruct("platform.passiontech.dev", "v1alpha1", "Widget", "widgets")

	// 405 instances: inst-205 is Ready=False with NO lastTransitionTime so it relies on
	// instanceFirstSeen surviving across sweeps where it is outside the 200-item window.
	objs := []runtime.Object{activeRGD, genCRD}
	for i := range 405 {
		name := fmt.Sprintf("inst-%03d", i)
		status, reason, msg := "True", "Ready", "ok"
		if i == 205 {
			status, reason, msg = "False", "Pending", "waiting"
		}
		objs = append(objs, makeKROInstance("platform.passiontech.dev/v1alpha1", "Widget", "apps", name,
			status, reason, msg, time.Time{}))
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
		genGVR:                              "WidgetList",
	}, objs...)
	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	chk := NewKRORGDHealthGuardCheck(d)

	// Sweep 1: window [0..199]. inst-205 not yet seen.
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("sweep 1 must pass, got %+v", res)
	}
	// Sweep 2 (+31m): window [200..399]. inst-205 seen -> starts firstSeen.
	now = now.Add(31 * time.Minute)
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("sweep 2 must pass (arming firstSeen), got %+v", res)
	}
	// Sweep 3 (+31m): window [400..404, 0..194]. inst-205 outside window -> firstSeen kept!
	now = now.Add(31 * time.Minute)
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("sweep 3 must pass, got %+v", res)
	}
	// Sweep 4 (+31m): window [195..394]. inst-205 revisited 62m after firstSeen -> FAIL!
	now = now.Add(31 * time.Minute)
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 4 must detect inst-205 using preserved firstSeen across skipped window")
	}
	if v, ok := kroGaugeVal(t, "Widget", "apps", "inst-205", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("inst-205 gauge=(%v,%v), want (1,true)", v, ok)
	}
}

func TestKRORGDHealthGuardRotatingRGDWindow(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	listKinds := map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
	}
	var objs []runtime.Object
	for i := range 51 {
		kind := fmt.Sprintf("App%02d", i)
		plural := fmt.Sprintf("app%02ds", i)
		gvr := schema.GroupVersionResource{Group: "platform.passiontech.dev", Version: "v1alpha1", Resource: plural}
		listKinds[gvr] = kind + "List"
		objs = append(objs,
			makeKRORGD("kro.run/v1", fmt.Sprintf("rgd-%02d", i), "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
				"platform.passiontech.dev", "v1alpha1", kind),
			makeKROCRDUnstruct("platform.passiontech.dev", "v1alpha1", kind, plural),
		)
		if i == 49 || i == 50 {
			objs = append(objs, makeKROInstance("platform.passiontech.dev/v1alpha1", kind, "apps", fmt.Sprintf("stuck-%02d", i),
				"False", "Failed", "broken", now.Add(-20*time.Minute)))
		}
	}

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objs...)
	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	chk := NewKRORGDHealthGuardCheck(d)

	// Sweep 1: window [0..49] sees stuck-49, has not reached rgd-50 yet.
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 1 must fail on stuck-49")
	}
	if v, ok := kroGaugeVal(t, "App49", "apps", "stuck-49", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 1 stuck-49 gauge=(%v,%v), want (1,true)", v, ok)
	}
	if _, ok := kroGaugeVal(t, "App50", "apps", "stuck-50", kroReasonInstNotReady); ok {
		t.Fatal("sweep 1 should not have scanned rgd-50 yet")
	}

	// Sweep 2 (+31m): window [50, 0..48] discovers stuck-50 AND preserves stuck-49!
	now = now.Add(31 * time.Minute)
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 2 must fail")
	}
	if v, ok := kroGaugeVal(t, "App50", "apps", "stuck-50", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 2 stuck-50 gauge=(%v,%v), want (1,true)", v, ok)
	}
	if v, ok := kroGaugeVal(t, "App49", "apps", "stuck-49", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 2 must preserve stuck-49 outside current RGD window, got (%v,%v)", v, ok)
	}
}

func TestKRORGDHealthGuardUnconfiguredPromCarriesControllerTuples(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	rgd := makeKRORGD("kro.run/v1", "rgd-prom", "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
		"platform.passiontech.dev", "v1alpha1", "PlatformService")
	listKinds := map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, rgd)

	// Initially unconfigured with empty ledger -> Pass.
	d0 := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d0.Now = func() time.Time { return now }
	if res := NewKRORGDHealthGuardCheck(d0).Run(t.Context()); !res.Pass {
		t.Fatalf("initially unconfigured Prom must pass with empty ledger, got %+v", res)
	}

	// Emit KROController finding when Prom is configured.
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "controller_runtime_reconcile_errors_total") {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"controller":"ps","namespace":"kro-system"},"value":[1700000000,"9"]}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(promSrv.Close)

	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.Prom = promq.Client{HTTP: promSrv.Client(), Timeout: 5 * time.Second}
	chk := NewKRORGDHealthGuardCheck(d)
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 1 must fail on KROController reconcile_errors")
	}

	// Transition Prom to Unconfigured -> must carry prior KROController gauge.
	d.Cfg.HTTPContent.URL = ""
	d.Cfg.HTTPContent.URLExplicit = false
	d.Cfg.HTTPContent.AutoDetect = false
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatalf("Unconfigured Prom must carry prior KROController finding, got %+v", res)
	}
	if v, ok := kroGaugeVal(t, "KROController", "kro-system", "ps", kroReasonReconcileErrors); !ok || v != 1 {
		t.Fatalf("carried KROController gauge=(%v,%v), want (1,true)", v, ok)
	}
}

func TestKRORGDHealthGuardPreservesResolvedGVRWhenCRDDiscoveryFails(t *testing.T) {
	metrics.KRORGDUnhealthy.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	peopleGVR := schema.GroupVersionResource{Group: "example.io", Version: "v1", Resource: "people"}
	rgd := makeKRORGD("kro.run/v1", "rgd-person", "Active", "True", "Ready", "active", now.Add(-2*time.Hour),
		"example.io", "v1", "Person")
	crd := makeKROCRDUnstruct("example.io", "v1", "Person", "people")
	stuck := makeKROInstance("example.io/v1", "Person", "hr", "stuck-person", "False", "Error", "eval fail", now.Add(-30*time.Minute))

	listKinds := map[schema.GroupVersionResource]string{
		k8smeta.GVRKRORGDV1:                 "ResourceGraphDefinitionList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
		peopleGVR:                           "PersonList",
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, rgd, crd)
	if _, err := dyn.Resource(peopleGVR).Namespace("hr").Create(t.Context(), stuck, metav1.CreateOptions{}); err != nil {
		t.Fatalf("seed stuck person under people GVR: %v", err)
	}

	var failCRDs, failPeople atomic.Bool
	dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
		if failCRDs.Load() {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})
	dyn.PrependReactor("list", "people", func(ktesting.Action) (bool, runtime.Object, error) {
		if failPeople.Load() {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	chk := NewKRORGDHealthGuardCheck(d)

	// Sweep 1 resolves Person -> people and emits stuck-person.
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 1 must fail on stuck-person")
	}
	if v, ok := kroGaugeVal(t, "Person", "hr", "stuck-person", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 1 stuck-person gauge=(%v,%v), want (1,true)", v, ok)
	}

	// Sweep 2 (after cadence): AllCRDs AND people LIST fail. Last resolved GVR
	// ("people") must be preserved so stuck-person is retained and heavyCadence
	// retries on sweep 3.
	failCRDs.Store(true)
	failPeople.Store(true)
	d.Now = func() time.Time { return now.Add(probefw.HeavyScanInterval + time.Minute) }
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("sweep 2 must preserve stuck-person when AllCRDs and people LIST fail")
	}
	if v, ok := kroGaugeVal(t, "Person", "hr", "stuck-person", kroReasonInstNotReady); !ok || v != 1 {
		t.Fatalf("sweep 2 stuck-person gauge=(%v,%v), want (1,true)", v, ok)
	}

	// Sweep 3 (1m later, well inside HeavyScanInterval): must retry because sweep 2
	// was incomplete (!haveCRDs), clearing stuck-person once healthy again.
	failCRDs.Store(false)
	failPeople.Store(false)
	_ = dyn.Resource(peopleGVR).Namespace("hr").Delete(t.Context(), "stuck-person", metav1.DeleteOptions{})
	d.Now = func() time.Time { return now.Add(probefw.HeavyScanInterval + 2*time.Minute) }
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("sweep 3 must retry incomplete scan and pass after recovery, got %+v", res)
	}
	if v, ok := kroGaugeVal(t, "Person", "hr", "stuck-person", kroReasonInstNotReady); ok && v != 0 {
		t.Fatalf("sweep 3 stuck-person gauge=(%v,%v), want cleared", v, ok)
	}
}
