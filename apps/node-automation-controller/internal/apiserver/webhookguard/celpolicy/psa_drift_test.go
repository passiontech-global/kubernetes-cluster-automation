// psa_drift_test.go — unit tests for PSA label drift audit.
package celpolicy

import (
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPSALabelDriftAuditDetectsViolationsAndPrunes(t *testing.T) {
	t.Cleanup(func() { metrics.PSADriftViolations.Reset() })

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	nsBaseline := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "team-base",
			UID:    "uid-ns-base",
			Labels: map[string]string{psaEnforceLabel: psaLevelBaseline},
		},
	}
	nsRestricted := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "team-rest",
			UID:    "uid-ns-rest",
			Labels: map[string]string{psaEnforceLabel: psaLevelRestrict},
		},
	}
	nsPriv := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "team-priv",
			Labels: map[string]string{psaEnforceLabel: "privileged"},
		},
	}

	// Baseline violations: privileged pod + hostNetwork pod; compliant pod ignored.
	podPriv := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-base", Name: "priv-pod"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "app",
				Image:           "app:v1",
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podHostNet := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-base", Name: "hostnet-pod"},
		Spec: corev1.PodSpec{
			HostNetwork: true,
			Containers:  []corev1.Container{{Name: "app", Image: "app:v1"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podBaseOK := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-base", Name: "ok-pod"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Restricted violations: missing runAsNonRoot, and explicit runAsNonRoot=false override.
	podNoNonRoot := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-rest", Name: "no-nonroot"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podRestOK := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-rest", Name: "rest-ok"},
		Spec: corev1.PodSpec{
			SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true)},
			Containers:      []corev1.Container{{Name: "app", Image: "app:v1"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	// Terminal Succeeded pod must be ignored.
	podDone := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-rest", Name: "done"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}

	cs := fake.NewSimpleClientset(nsBaseline, nsRestricted, nsPriv, podPriv, podHostNet, podBaseOK, podNoNonRoot, podRestOK, podDone)
	testutil.EmulateEventsV1Validation(cs)
	s, g, _ := newTestSweeperAndGuard(t, cs)
	g.Dyn = nil
	g.Now = func() time.Time { return now }
	snap := g.TakeSnapshot(ctx)
	if err := s.Sweep(ctx, snap); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}

	if v := ptestutil.ToFloat64(metrics.PSADriftViolations.WithLabelValues("team-base", "baseline")); v != 2 {
		t.Fatalf("team-base violations = %v, want 2", v)
	}
	if v := ptestutil.ToFloat64(metrics.PSADriftViolations.WithLabelValues("team-rest", "restricted")); v != 1 {
		t.Fatalf("team-rest violations = %v, want 1", v)
	}
	if n := ptestutil.CollectAndCount(metrics.PSADriftViolations); n != 2 {
		t.Fatalf("expected 2 PSA gauge series, got %d", n)
	}

	evsBase, _ := cs.EventsV1().Events("team-base").List(ctx, metav1.ListOptions{})
	if len(evsBase.Items) != 1 || evsBase.Items[0].Reason != "PSALabelDriftDetected" {
		t.Fatalf("unexpected team-base events: %+v", evsBase.Items)
	}

	// Second sweep within 1h rate-limits Warning Event.
	now = now.Add(10 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	evsBase, _ = cs.EventsV1().Events("team-base").List(ctx, metav1.ListOptions{})
	if len(evsBase.Items) != 1 {
		t.Fatalf("expected PSALabelDriftDetected rate-limited to 1, got %d", len(evsBase.Items))
	}

	// Remediate violating pods -> gauges prune cleanly.
	_ = cs.CoreV1().Pods("team-base").Delete(ctx, "priv-pod", metav1.DeleteOptions{})
	_ = cs.CoreV1().Pods("team-base").Delete(ctx, "hostnet-pod", metav1.DeleteOptions{})
	_ = cs.CoreV1().Pods("team-rest").Delete(ctx, "no-nonroot", metav1.DeleteOptions{})

	now = now.Add(10 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 3: %v", err)
	}
	if n := ptestutil.CollectAndCount(metrics.PSADriftViolations); n != 0 {
		t.Fatalf("expected 0 PSA gauge series after remediation, got %d", n)
	}
}
