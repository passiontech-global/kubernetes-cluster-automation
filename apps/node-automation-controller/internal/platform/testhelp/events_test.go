package testhelp

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestEmulateEventsV1Validation(t *testing.T) {
	t.Parallel()
	cs := fake.NewSimpleClientset()
	EmulateEventsV1Validation(cs)
	now := metav1.NewMicroTime(time.Unix(1_700_000_000, 0).UTC())

	valid := func(ns, regNS string) *eventsv1.Event {
		return &eventsv1.Event{
			ObjectMeta:          metav1.ObjectMeta{Name: "ev-1", Namespace: ns},
			EventTime:           now,
			Reason:              "Test",
			Action:              "Test",
			Note:                "ok",
			Type:                corev1.EventTypeWarning,
			ReportingController: "node-automation-controller",
			ReportingInstance:   "test",
			Regarding:           corev1.ObjectReference{Kind: "Pod", Namespace: regNS, Name: "p1"},
		}
	}

	if _, err := cs.EventsV1().Events("apps").Create(t.Context(), valid("apps", ""), metav1.CreateOptions{}); !apierrors.IsInvalid(err) {
		t.Fatalf("empty regarding.namespace in non-default NS: err = %v, want Invalid (422)", err)
	}
	if _, err := cs.EventsV1().Events("apps").Create(t.Context(), valid("apps", "other"), metav1.CreateOptions{}); !apierrors.IsInvalid(err) {
		t.Fatalf("mismatched regarding.namespace: err = %v, want Invalid (422)", err)
	}
	badName := valid("default", "")
	badName.Name = strings.Repeat("a", 254)
	if _, err := cs.EventsV1().Events("default").Create(t.Context(), badName, metav1.CreateOptions{}); !apierrors.IsInvalid(err) {
		t.Fatalf("overlong event name: err = %v, want Invalid (422)", err)
	}
	if _, err := cs.EventsV1().Events("default").Create(t.Context(), valid("default", ""), metav1.CreateOptions{}); err != nil {
		t.Fatalf("cluster-scoped regarding in default NS: unexpected err = %v", err)
	}
	if _, err := cs.EventsV1().Events("apps").Create(t.Context(), valid("apps", "apps"), metav1.CreateOptions{}); err != nil {
		t.Fatalf("matching namespaced regarding: unexpected err = %v", err)
	}
}
