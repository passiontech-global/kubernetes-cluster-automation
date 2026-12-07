package probefw

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func TestReapTerminalPodsOnNode(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ctx := t.Context()

	termOK := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "done-1", UID: "u1"},
		Spec:       corev1.PodSpec{NodeName: "n1"},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	termFail := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "fail-1", UID: "u2"},
		Spec:       corev1.PodSpec{NodeName: "n1"},
		Status:     corev1.PodStatus{Phase: corev1.PodFailed},
	}
	termExtra := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "fail-2", UID: "u3"},
		Spec:       corev1.PodSpec{NodeName: "n1"},
		Status:     corev1.PodStatus{Phase: corev1.PodFailed},
	}
	running := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "live-1", UID: "u4"},
		Spec:       corev1.PodSpec{NodeName: "n1"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	otherNode := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "other", UID: "u5"},
		Spec:       corev1.PodSpec{NodeName: "n2"},
		Status:     corev1.PodStatus{Phase: corev1.PodFailed},
	}

	cs := fake.NewClientset(termOK, termFail, termExtra, running, otherNode)
	d := &Deps{Name: "test-reap", CS: cs}
	var heals state.CooldownSet

	reaped := d.ReapTerminalPodsOnNode(ctx, logr.Discard(), ReapTerminalPodsOpts{
		CheckName: "test-reap",
		Node:      "n1",
		Heals:     &heals,
		Cooldown:  10 * time.Minute,
		MaxReaps:  2,
		Now:       now,
	})
	if reaped != 2 {
		t.Fatalf("reaped = %d, want 2 (capped by MaxReaps)", reaped)
	}

	// Running pod and otherNode pod must still exist; 1 capped terminal pod remains.
	list, err := cs.CoreV1().Pods("ns").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 {
		t.Fatalf("remaining pods = %d, want 3 (1 capped + 1 running + 1 otherNode)", len(list.Items))
	}

	// Second call inside cooldown does nothing.
	reaped2 := d.ReapTerminalPodsOnNode(ctx, logr.Discard(), ReapTerminalPodsOpts{
		CheckName: "test-reap",
		Node:      "n1",
		Heals:     &heals,
		Cooldown:  10 * time.Minute,
		MaxReaps:  2,
		Now:       now.Add(2 * time.Minute),
	})
	if reaped2 != 0 {
		t.Fatalf("within cooldown reaped = %d, want 0", reaped2)
	}
}
