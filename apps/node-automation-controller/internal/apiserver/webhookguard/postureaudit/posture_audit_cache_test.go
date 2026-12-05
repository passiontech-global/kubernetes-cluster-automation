package postureaudit

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
)

func TestSweepReusesSnapshotServicesWithoutRedundantGets(t *testing.T) {
	fail := admissionv1.Fail
	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "vwc-cache"},
		Webhooks: []admissionv1.ValidatingWebhook{
			{
				Name:          "present.example.com",
				FailurePolicy: &fail,
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "ns1", Name: "present-svc"},
				},
			},
			{
				Name:          "missing.example.com",
				FailurePolicy: &fail,
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "ns2", Name: "missing-svc"},
				},
			},
			{
				Name:          "err.example.com",
				FailurePolicy: &fail,
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "ns3", Name: "err-svc"},
				},
			},
		},
	}
	presentSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "present-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "web"}},
	}

	cs := fake.NewSimpleClientset(vwc, presentSvc)
	cs.PrependReactor("get", "services", func(a ktesting.Action) (bool, runtime.Object, error) {
		ga := a.(ktesting.GetAction)
		if ga.GetNamespace() == "ns3" && ga.GetName() == "err-svc" {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	snap := g.TakeSnapshot(t.Context())

	var sweepGets atomic.Int32
	cs.PrependReactor("get", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		sweepGets.Add(1)
		return true, nil, errors.New("should not re-get services after TakeSnapshot")
	})

	var s Sweeper
	err := s.Sweep(t.Context(), snap)
	if err == nil {
		t.Fatal("expected Sweep to report the ns3/err-svc error from snap.ServiceGetErrs")
	}
	if sweepGets.Load() != 0 {
		t.Fatalf("expected 0 Services.Get calls in Sweeper.Sweep after TakeSnapshot, got %d", sweepGets.Load())
	}
}
