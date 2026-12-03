package guards_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestWorkloadIdentityProxyDormantWhenAbsent(t *testing.T) {
	e := fixture(t)
	probed := 0
	e.H.Cfg.Seams.Probe.ProbeHTTPStatus = func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		probed++
		return 0, errors.New("should not probe")
	}

	chk := wdepstest.Check[*guards.WorkloadIdentityProxyCheck](e.H, wdeps.CheckWorkloadIdentityProxy)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app-web-1"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}},
	})
	if probed != 0 {
		t.Fatalf("probed %d times without WI proxy pod, want 0", probed)
	}
	if e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("falsely latched WorkloadIdentityProxyDegraded when proxy pod absent")
	}
}

func TestWorkloadIdentityProxyEKSThreeFailuresAndRecovery(t *testing.T) {
	e := fixture(t)
	var seenTimeout time.Duration
	e.H.Cfg.Seams.Probe.ProbeHTTPStatus = func(_ context.Context, url, _ string, timeout time.Duration) (int, error) {
		seenTimeout = timeout
		if err := e.Probes[url]; err != nil {
			return 0, err
		}
		if s, ok := e.Status[url]; ok {
			return s, nil
		}
		return http.StatusUnauthorized, nil // 401 without token means proxy listener is healthy
	}

	pods := []corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "eks-pod-identity-agent-abcde"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}}
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}
	chk := wdepstest.Check[*guards.WorkloadIdentityProxyCheck](e.H, wdeps.CheckWorkloadIdentityProxy)

	// Healthy 401 -> no failure, no latch.
	chk.Run(context.Background(), ce)
	if seenTimeout != 2*time.Second {
		t.Fatalf("probe timeout = %v, want 2s", seenTimeout)
	}
	if e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("healthy 401 latched WorkloadIdentityProxyDegraded")
	}

	// Inject connection failure -> ticks 1 & 2 must NOT latch yet.
	e.Probes["http://169.254.170.23/"] = errors.New("dial tcp 169.254.170.23:80: i/o timeout")
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("latched before 3 consecutive failures")
	}

	// Tick 3 -> enters LatchWorkloadIdentityProxyDegraded.
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("expected LatchWorkloadIdentityProxyDegraded after 3 failures")
	}

	// Recovery -> exits cleanly.
	delete(e.Probes, "http://169.254.170.23/")
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("expected LatchWorkloadIdentityProxyDegraded to exit on recovery")
	}
}

func TestWorkloadIdentityProxyGKE5xxDegraded(t *testing.T) {
	e := fixture(t)
	e.Status["http://169.254.169.254/"] = http.StatusServiceUnavailable
	pods := []corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "gke-metadata-server-xyz12"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}}
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}
	chk := wdepstest.Check[*guards.WorkloadIdentityProxyCheck](e.H, wdeps.CheckWorkloadIdentityProxy)

	for i := 0; i < 3; i++ {
		chk.Run(context.Background(), ce)
	}
	if !e.H.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded) {
		t.Fatal("expected LatchWorkloadIdentityProxyDegraded after 3 HTTP 503 responses")
	}
}

func TestWorkloadIdentityProxyNamespacePhaseAndSingleDetectMetric(t *testing.T) {
	e := fixture(t)
	probed := 0
	e.H.Cfg.Seams.Probe.ProbeHTTPStatus = func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		probed++
		return http.StatusServiceUnavailable, nil
	}
	chk := wdepstest.Check[*guards.WorkloadIdentityProxyCheck](e.H, wdeps.CheckWorkloadIdentityProxy)

	// Non-kube-system and Pending kube-system pods must NOT trigger probes.
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "eks-pod-identity-agent-decoy"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "eks-pod-identity-agent-starting"},
				Status:     corev1.PodStatus{Phase: corev1.PodPending},
			},
		},
	})
	if probed != 0 {
		t.Fatalf("probed %d times on non-kube-system / Pending pods, want 0", probed)
	}

	// Real Running kube-system proxy failing 5 cycles -> Actions{detect} bumps only ONCE.
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "eks-pod-identity-agent-abcde"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}},
	}
	for i := 0; i < 5; i++ {
		chk.Run(context.Background(), ce)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckWorkloadIdentityProxy, "detect")); got != 1 {
		t.Fatalf("detect metric = %v, want 1 (only on state-enter transition)", got)
	}
}
