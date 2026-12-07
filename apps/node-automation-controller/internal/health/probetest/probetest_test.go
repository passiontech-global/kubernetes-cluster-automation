package probetest

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestInstallEventValidationReactor(t *testing.T) {
	cs := fake.NewSimpleClientset()
	_ = NewDeps(cs, nil)

	t.Run("cluster-scoped regarding in non-default namespace returns 422 Invalid", func(t *testing.T) {
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{Name: "ev-cluster-bad", Namespace: "kube-system"},
			Regarding:  corev1.ObjectReference{Kind: "Node", Name: "w1"},
		}
		_, err := cs.EventsV1().Events("kube-system").Create(t.Context(), ev, metav1.CreateOptions{})
		if !apierrors.IsInvalid(err) {
			t.Fatalf("expected 422 Invalid, got %v", err)
		}
	})

	t.Run("cluster-scoped regarding in default namespace succeeds", func(t *testing.T) {
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{Name: "ev-cluster-ok", Namespace: metav1.NamespaceDefault},
			Regarding:  corev1.ObjectReference{Kind: "Node", Name: "w1"},
		}
		if _, err := cs.EventsV1().Events(metav1.NamespaceDefault).Create(t.Context(), ev, metav1.CreateOptions{}); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
	})

	t.Run("mismatched regarding namespace returns 422 Invalid", func(t *testing.T) {
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{Name: "ev-ns-bad", Namespace: "kube-system"},
			Regarding:  corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "p1"},
		}
		_, err := cs.EventsV1().Events("kube-system").Create(t.Context(), ev, metav1.CreateOptions{})
		if !apierrors.IsInvalid(err) {
			t.Fatalf("expected 422 Invalid, got %v", err)
		}
	})

	t.Run("matching regarding namespace succeeds", func(t *testing.T) {
		ev := &eventsv1.Event{
			ObjectMeta: metav1.ObjectMeta{Name: "ev-ns-ok", Namespace: "apps"},
			Regarding:  corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "p1"},
		}
		if _, err := cs.EventsV1().Events("apps").Create(t.Context(), ev, metav1.CreateOptions{}); err != nil {
			t.Fatalf("expected success, got %v", err)
		}
	})
}
