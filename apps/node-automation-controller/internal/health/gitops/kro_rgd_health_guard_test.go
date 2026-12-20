package gitops

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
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
