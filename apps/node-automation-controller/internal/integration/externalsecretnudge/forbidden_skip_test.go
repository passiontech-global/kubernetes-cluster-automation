package externalsecretnudge

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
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
