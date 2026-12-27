// hardening_test.go — focused unit tests for P1 #19 (JOB_SHUTDOWN_PROXY_REAP_ENABLED
// parsed once at Setup) and P2 #12 (live Pod GET confirm for poked pods so freshly
// Succeeded job pods cached as Running are never deleted).
package zombiesidecarreaper

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP1ProxyReapEnvParsedOnceAtSetup(t *testing.T) {
	t.Setenv("JOB_SHUTDOWN_PROXY_REAP_ENABLED", "false")
	mgr := testutil.NewStubManager()
	pod := zsrPod("jobs", "job-x-proxy-off", 10*time.Minute, 0)
	pod.Status.PodIP = "" // forces proxy fallback path
	cs := fake.NewSimpleClientset(pod)

	if err := Setup(shared.Deps{
		Name: "zombie-sidecar-reaper",
		Mgr:  mgr,
		CS:   cs,
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	// Flip env AFTER Setup — parsed-once config must stay disabled.
	t.Setenv("JOB_SHUTDOWN_PROXY_REAP_ENABLED", "true")

	// Verify via direct shutdownPod on a configured reaper with proxyFn spy.
	var proxyCalled atomic.Int32
	r := &zombieSidecarReaper{
		cs:                   cs,
		disableProxyShutdown: true,
		shutdownFn: func(context.Context, string, string) error {
			return errors.New("direct blocked")
		},
		proxyFn: func(context.Context, *corev1.Pod, string) error {
			proxyCalled.Add(1)
			return nil
		},
	}
	if err := r.shutdownPod(t.Context(), pod, kube.LinkerdProxyContainer); err == nil {
		t.Fatal("expected error when disableProxyShutdown=true")
	}
	if proxyCalled.Load() != 0 {
		t.Fatalf("proxyFn called %d times despite disableProxyShutdown=true", proxyCalled.Load())
	}

	// Running the Setup-registered periodic must also skip proxy shutdown (so the pod
	// falls through to delete since direct fails with no PodIP and proxy is disabled).
	p := mgr.Added[0].(*shared.Periodic)
	if err := p.Fn(t.Context()); err != nil {
		t.Fatalf("periodic run: %v", err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-proxy-off") {
		t.Fatal("expected pod to bypass disabled proxy shutdown and be reaped")
	}
}

func TestP2PokedPodLiveConfirmSkipsFreshlySucceededPod(t *testing.T) {
	now := time.Now()
	staleRunning := zsrPod("jobs", "job-x-succeeded", 10*time.Minute, 0)

	// Warm SharedCensus holds stale Running snapshot of the pod.
	cs := fake.NewSimpleClientset(staleRunning)
	census := kube.NewSharedCensus(5 * time.Minute)
	census.Now = func() time.Time { return now }
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatalf("warm census: %v", err)
	}

	// Meanwhile in the live apiserver the sidecar exited and the pod transitioned to Succeeded!
	liveSucceeded := staleRunning.DeepCopy()
	liveSucceeded.Status.Phase = corev1.PodSucceeded
	liveSucceeded.Status.ContainerStatuses[1].State = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, FinishedAt: metav1.NewTime(now)},
	}
	if _, err := cs.CoreV1().Pods("jobs").UpdateStatus(t.Context(), liveSucceeded, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	r := zsrReaper(cs, &zsrShutdownProbe{})
	r.census = census
	r.poked[zombieKey(staleRunning)] = true

	if err := r.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-succeeded") {
		t.Fatal("freshly Succeeded pod was deleted on stale WarmPods snapshot")
	}
	if len(r.poked) != 0 {
		t.Fatalf("poked ledger retained entry for freshly Succeeded pod: %v", r.poked)
	}
}
