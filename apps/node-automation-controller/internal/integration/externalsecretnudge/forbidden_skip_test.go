package externalsecretnudge

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

func reconcileErrorsFor(t *testing.T, queue string) float64 {
	t.Helper()
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "node_automation_reconcile_errors_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetValue() == queue {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func TestSecretProbeForbiddenSkipsWithoutErrorMetric(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(corev1.Resource("secrets"), "", nil)
	})
	cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(corev1.Resource("secrets"), "app-secret", nil)
	})

	queue := "test-es-nudge-403"
	metrics.PredeclareQueue(queue)
	before := reconcileErrorsFor(t, queue)
	n := &externalSecretNudge{
		cs:    cs,
		queue: queue,
	}
	es := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "external-secrets.io/v1",
			"kind":       "ExternalSecret",
			"metadata":   map[string]any{"name": "app-secret", "namespace": "passiontech-prod"},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "Ready", "status": "True"},
				},
			},
		},
	}
	list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*es}}

	n.buildSecretIndex(t.Context(), map[string]bool{"passiontech-prod": true})
	if len(n.secretIndexOK) != 0 {
		t.Fatalf("expected forbidden namespace excluded from secretIndexOK, got %v", n.secretIndexOK)
	}
	n.auditEmptySecretKeys(t.Context(), list)
	n.deleteEmptySkeletonSecret(t.Context(), es, time.Now())

	after := reconcileErrorsFor(t, queue)
	if after != before {
		t.Fatalf("reconcile errors incremented on 403 Forbidden: before=%v after=%v", before, after)
	}
}

func TestForceSyncNudgeContinuesPastPerObject403(t *testing.T) {
	now := time.Now()
	css := cssObj("op", "True")
	esAlpha := esObj("alpha", "es-deny", "False", 30*time.Minute)
	esStoreRef(esAlpha, "ClusterSecretStore", "op")
	esBeta := esObj("beta", "es-allow", "False", 30*time.Minute)
	esStoreRef(esBeta, "ClusterSecretStore", "op")

	dyn := newDynFake(css, esAlpha, esBeta)
	dyn.PrependReactor("patch", "externalsecrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		pa := a.(k8stesting.PatchAction)
		if pa.GetNamespace() == "alpha" {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRExternalSecretV1.GroupResource(), pa.GetName(), nil)
		}
		return false, nil, nil
	})
	n := newNudge(dyn)
	n.now = func() time.Time { return now }
	if err := n.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	gotBeta, err := dyn.Resource(k8smeta.GVRExternalSecretV1).Namespace("beta").Get(t.Context(), "es-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotBeta.GetAnnotations()[esForceSyncAnno] == "" {
		t.Fatalf("expected beta/es-allow nudged despite 403 on alpha/es-deny, annos=%v", gotBeta.GetAnnotations())
	}
}
