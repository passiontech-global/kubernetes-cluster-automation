package zombiesidecarreaper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders (zsr-prefixed)
// ---------------------------------------------------------------------------

func zsrJobOwner() metav1.OwnerReference {
	return metav1.OwnerReference{Kind: "Job", Name: "job-x"}
}

// zsrPod builds a Running Job pod with one app container (terminated
// `termAgo` ago, exit `exitCode`) and one linkerd-proxy sidecar still
// Running. The batch.kubernetes.io/job-name label is part of the
// fixture contract: the reaper's census filters on it server-side and
// client-go v0.37's typed fake APPLIES label selectors (field
// selectors stay ignored), so an unlabeled fixture would vanish from
// every List.
func zsrPod(ns, name string, termAgo time.Duration, exitCode int32) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name, UID: types.UID("uid-" + name),
			OwnerReferences:   []metav1.OwnerReference{zsrJobOwner()},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)),
			Labels:            map[string]string{batchv1JobNameLabel: "job-x"},
		},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{
				{Name: "app"},
				{Name: "linkerd-proxy"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.0.0.9",
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name: "app",
					State: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{
							ExitCode:   exitCode,
							FinishedAt: metav1.NewTime(time.Now().Add(-termAgo)),
						},
					},
				},
				{
					Name: "linkerd-proxy",
					State: corev1.ContainerState{
						Running: &corev1.ContainerStateRunning{
							StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
						},
					},
				},
			},
		},
	}
	return p
}

type zsrShutdownProbe struct {
	calls []string
	err   error
}

func (s *zsrShutdownProbe) fn(_ context.Context, podIP, _ string) error {
	s.calls = append(s.calls, podIP)
	return s.err
}

func zsrReaper(cs *fake.Clientset, probe *zsrShutdownProbe) *zombieSidecarReaper {
	return &zombieSidecarReaper{cs: cs, now: time.Now,
		shutdownFn: probe.fn, poked: map[string]bool{}}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestZombieSidecarReaperMetaFollowupBounded(t *testing.T) {
	runCase := func(t *testing.T, count int) (csLists, csGets int32, shutdownCalls int) {
		t.Helper()
		objs := make([]runtime.Object, 0, count)
		metaObjs := make([]runtime.Object, 0, count)
		for i := range count {
			p := zsrPod("jobs", fmt.Sprintf("job-x-%d", i), 10*time.Minute, 0)
			p.Status.PodIP = fmt.Sprintf("10.0.1.%d", i+1)
			objs = append(objs, p)
			metaObjs = append(metaObjs, testhelp.MetaObj("v1", "Pod", p.ObjectMeta))
		}
		cs := fake.NewSimpleClientset(objs...)
		var lists, gets atomic.Int32
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			lists.Add(1)
			return false, nil, nil
		})
		cs.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			gets.Add(1)
			return false, nil, nil
		})
		probe := &zsrShutdownProbe{}
		r := zsrReaper(cs, probe)
		r.queue = "zsr-meta-bounded"
		r.meta = testhelp.NewMetaClient(metaObjs...)
		if err := r.run(t.Context()); err != nil {
			t.Fatalf("r.run: %v", err)
		}
		return lists.Load(), gets.Load(), len(probe.calls)
	}

	t.Run("at_or_below_cap_uses_bounded_gets_no_full_list", func(t *testing.T) {
		lists, gets, calls := runCase(t, 2)
		if lists != 0 || gets != 2 || calls != 2 {
			t.Fatalf("got lists=%d gets=%d shutdownCalls=%d, want lists=0 gets=2 shutdownCalls=2", lists, gets, calls)
		}
	})

	t.Run("above_cap_falls_back_to_single_list_with_live_shutdown_confirm", func(t *testing.T) {
		lists, gets, calls := runCase(t, 6)
		// 1 Pod LIST instead of N+1 metadata pre-gets, plus 1 live quorum
		// Pod.Get per shutdown attempt (H-4) before POST /shutdown.
		if lists != 1 || gets != 6 || calls != 6 {
			t.Fatalf("got lists=%d gets=%d shutdownCalls=%d, want lists=1 gets=6 shutdownCalls=6", lists, gets, calls)
		}
	})
}

// The two-step reap: cycle 1 POSTs /shutdown and keeps the pod;
// a pod still qualifying next cycle is deleted and counted.
func TestZombieSidecarGraceThenDelete(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")

	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0))
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(probe.calls) != 1 || probe.calls[0] != "10.0.0.9" {
		t.Fatalf("/shutdown calls = %v, want [10.0.0.9]", probe.calls)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod deleted on the graceful cycle — must survive one /shutdown")
	}

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod still alive after the graceful cycle — should be reaped")
	}
	if got := ptestutil.ToFloat64(
		metrics.ZombieSidecarPodsReapedTotal.WithLabelValues("jobs")); got != 1 {
		t.Fatalf("reaped counter = %v, want 1", got)
	}
	if len(probe.calls) != 1 {
		t.Fatal("/shutdown called again on the delete cycle — should go straight to reap")
	}
}

// A failed /shutdown call deletes immediately — graceful is
// unreachable so there is nothing to wait a cycle for.
func TestZombieSidecarShutdownFailureDeletesNow(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")

	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0))
	probe := &zsrShutdownProbe{err: errors.New("connection refused")}
	r := zsrReaper(cs, probe)

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod survived a failed /shutdown — should delete immediately")
	}
	if got := ptestutil.ToFloat64(
		metrics.ZombieSidecarPodsReapedTotal.WithLabelValues("jobs")); got != 1 {
		t.Fatalf("reaped counter = %v, want 1", got)
	}
}

// A pod honoring /shutdown exits within seconds — the next cycle sees
// no Running zombie and prunes the ledger instead of deleting.
func TestZombieSidecarHonoredShutdownNotReaped(t *testing.T) {
	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0))
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	// Simulate the sidecar exiting: pod leaves phase Running.
	p, err := cs.CoreV1().Pods("jobs").Get(ctx, "job-x-abcde", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.Status.Phase = corev1.PodSucceeded
	if _, err := cs.CoreV1().Pods("jobs").UpdateStatus(ctx, p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod deleted after honoring /shutdown")
	}
	if len(r.poked) != 0 {
		t.Fatal("poked ledger kept an entry for a pod that exited")
	}
}

// Qualification matrix — every clause must hold or the pod is left
// alone and /shutdown is never even attempted.
func TestZombieSidecarQualification(t *testing.T) {
	base := zsrPod("jobs", "z", 10*time.Minute, 0)

	notJob := zsrPod("jobs", "not-job", 10*time.Minute, 0)
	notJob.OwnerReferences = nil

	notRunning := zsrPod("jobs", "not-running", 10*time.Minute, 0)
	notRunning.Status.Phase = corev1.PodSucceeded

	freshTerm := zsrPod("jobs", "fresh-term", 2*time.Minute, 0)

	appAlive := zsrPod("jobs", "app-alive", 10*time.Minute, 0)
	appAlive.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}}

	sidecarDead := zsrPod("jobs", "sidecar-dead", 10*time.Minute, 0)
	sidecarDead.Status.ContainerStatuses[1].State = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{
			ExitCode: 0, FinishedAt: metav1.NewTime(time.Now().Add(-time.Hour))}}

	// Non-zero exit + restartPolicy Never is still a terminal app
	// exit — qualifies.
	failedApp := zsrPod("jobs", "failed-app", 10*time.Minute, 1)

	// Non-zero exit + OnFailure: the kubelet restarts the container —
	// the Terminated status is a blip, not a zombie.
	restartable := zsrPod("jobs", "restartable", 10*time.Minute, 1)
	restartable.Spec.RestartPolicy = corev1.RestartPolicyOnFailure

	// A second app container still Running means the job has not
	// actually finished — the pod is not a zombie.
	twoApps := zsrPod("jobs", "two-apps", 10*time.Minute, 0)
	twoApps.Spec.Containers = append(twoApps.Spec.Containers,
		corev1.Container{Name: "app2"})
	twoApps.Status.ContainerStatuses = append(twoApps.Status.ContainerStatuses,
		corev1.ContainerStatus{
			Name: "app2",
			State: corev1.ContainerState{
				Running: &corev1.ContainerStateRunning{
					StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}}})

	// Already terminating — a delete is in flight and the reaper
	// must not pile on.
	terminating := zsrPod("jobs", "terminating", 10*time.Minute, 0)
	termAt := metav1.NewTime(time.Now())
	terminating.DeletionTimestamp = &termAt

	cs := fake.NewSimpleClientset(
		base, notJob, notRunning, freshTerm, appAlive, sidecarDead,
		failedApp, restartable, twoApps, terminating)
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}

	// Only the qualifying pods got poked.
	wantPoked := map[string]bool{
		zombieKey(base):      true,
		zombieKey(failedApp): true,
	}
	for _, p := range []*corev1.Pod{base, notJob, notRunning, freshTerm,
		appAlive, sidecarDead, failedApp, restartable, twoApps, terminating} {
		_, poked := r.poked[zombieKey(p)]
		if wantPoked[zombieKey(p)] && !poked {
			t.Fatalf("pod %s qualifies but was not poked", p.Name)
		}
		if !wantPoked[zombieKey(p)] && poked {
			t.Fatalf("pod %s does NOT qualify but was poked", p.Name)
		}
	}
	if len(probe.calls) != 2 {
		t.Fatalf("/shutdown called %d times, want 2 (qualifying pods only)", len(probe.calls))
	}
}

// Native sidecars live in spec.initContainers (restartPolicy:Always)
// with status in initContainerStatuses — an istio/linkerd proxy
// there must count for liveness exactly like the injected regular
// container does.
func TestZombieSidecarNativeSidecarQualifies(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	native := zsrPod("jobs", "native-istio", 10*time.Minute, 0)
	native.Spec.Containers = []corev1.Container{{Name: "app"}}
	native.Spec.InitContainers = []corev1.Container{
		{Name: "istio-proxy", RestartPolicy: &always}}
	native.Status.ContainerStatuses = native.Status.ContainerStatuses[:1] // app only
	native.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "istio-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}},
	}}

	// A finished plain init container must not disqualify an
	// otherwise-good zombie (normal pods run init containers to
	// completion before the app starts).
	withInit := zsrPod("jobs", "init-done", 10*time.Minute, 0)
	withInit.Spec.InitContainers = []corev1.Container{{Name: "init-db"}}
	withInit.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "init-db",
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
			ExitCode: 0, FinishedAt: metav1.NewTime(time.Now().Add(-time.Hour))}},
	}}

	// A non-mesh always-restart init container still Running is not
	// the zombie shape this reaper owns — fail closed.
	other := zsrPod("jobs", "other-native", 10*time.Minute, 0)
	other.Spec.Containers = []corev1.Container{{Name: "app"}}
	other.Spec.InitContainers = []corev1.Container{
		{Name: "custom-agent", RestartPolicy: &always}}
	other.Status.ContainerStatuses = other.Status.ContainerStatuses[:1]
	other.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "custom-agent",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}},
	}}

	cs := fake.NewSimpleClientset(native, withInit, other)
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*corev1.Pod{native, withInit} {
		if !r.poked[zombieKey(p)] {
			t.Fatalf("pod %s (native sidecar) qualifies but was not poked", p.Name)
		}
	}
	if r.poked[zombieKey(other)] {
		t.Fatal("non-mesh always-restart init was poked — fail closed violated")
	}
	if len(probe.calls) != 2 {
		t.Fatalf("/shutdown called %d times, want 2", len(probe.calls))
	}
}

// The reap delete carries a UID precondition — the zombie we vetted
// is the object deleted, never a same-named replacement.
func TestZombieSidecarDeleteUIDPrecondition(t *testing.T) {
	pod := zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0)
	pod.Status.PodIP = "" // no admin endpoint → straight to delete
	cs := fake.NewSimpleClientset(pod)
	var gotUID *types.UID
	cs.PrependReactor("delete", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			opts := a.(ktesting.DeleteAction).GetDeleteOptions()
			if opts.Preconditions != nil {
				gotUID = opts.Preconditions.UID
			}
			return false, nil, nil // fall through to the tracker
		})
	r := zsrReaper(cs, &zsrShutdownProbe{})
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if gotUID == nil || *gotUID != pod.UID {
		t.Fatalf("delete missing the UID precondition: %v", gotUID)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("zombie pod not reaped")
	}
}

// The /shutdown URL must bracket IPv6 podIPs — fmt's %s:%d produces
// "http://::1:4191/", which is unparseable.
func TestZombieSidecarShutdownIPv6(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "[::1]:4191")
	if err != nil {
		t.Skipf("IPv6 loopback :4191 unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/shutdown" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
	srv.Listener = l
	srv.Start()
	defer srv.Close()

	if err := zombieSidecarShutdown(ctx, "::1", "linkerd-proxy"); err != nil {
		t.Fatalf("IPv6 /shutdown failed: %v", err)
	}
}

// A pod list failure is a real run error.
func TestZombieSidecarPodListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api down")
	})
	r := zsrReaper(cs, &zsrShutdownProbe{})
	if err := r.run(ctx); err == nil {
		t.Fatal("expected error when the pod list fails")
	}
}

// BUG-C1 — an exit-0 pod whose Job is NOT Complete yet must survive
// the forced-delete paths: deleting a still-Running pod makes the
// job-controller recreate it and re-run the Job.
func TestZombieSidecarJobNotCompleteKept(t *testing.T) {
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Namespace: "jobs", Name: "job-x"}} // Status.Succeeded = 0 — not complete
	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), job)
	probe := &zsrShutdownProbe{err: errors.New("connection refused")}
	r := zsrReaper(cs, probe)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("exit-0 pod deleted while its Job was still incomplete — would re-run the Job")
	}
}

// Same shape but the Job already counted the success — the forced
// delete is safe and fires.
func TestZombieSidecarJobCompleteReaped(t *testing.T) {
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
		Status:     batchv1.JobStatus{Succeeded: 1}}
	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), job)
	probe := &zsrShutdownProbe{err: errors.New("connection refused")}
	r := zsrReaper(cs, probe)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod kept although its Job already completed")
	}
}

// A non-zero app exit needs no Job gate — job-controller retries are
// the Job's own semantics.
func TestZombieSidecarNonZeroExitReaped(t *testing.T) {
	cs := fake.NewSimpleClientset(zsrPod("jobs", "job-x-abcde", 10*time.Minute, 1))
	probe := &zsrShutdownProbe{err: errors.New("connection refused")}
	r := zsrReaper(cs, probe)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("non-zero-exit pod kept — Job gate must not apply")
	}
}

// sidecar-shutdown-fallback — a failed direct pod-IP shutdown falls back to the
// apiserver pods/<name>:<port>/proxy subresource: the pod is poked
// (one graceful cycle) instead of deleted on the spot, and the next
// cycle still reaps it when it keeps qualifying.
func TestZombieSidecarProxyFallbackOnDirectFailure(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")

	pod := zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0)
	cs := fake.NewSimpleClientset(pod)
	probe := &zsrShutdownProbe{err: errors.New("dial tcp 10.0.0.9:4191: i/o timeout")}
	proxyCalls := 0
	r := &zombieSidecarReaper{cs: cs, now: time.Now,
		shutdownFn: probe.fn,
		proxyFn: func(_ context.Context, p *corev1.Pod, sidecar string) error {
			proxyCalls++
			if p.Name != "job-x-abcde" || p.Namespace != "jobs" ||
				sidecar != "linkerd-proxy" {
				t.Errorf("proxyFn args = %s/%s %q", p.Namespace, p.Name, sidecar)
			}
			return nil
		},
		poked: map[string]bool{}}

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy fallback calls = %d, want 1", proxyCalls)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod deleted on the graceful-proxy cycle — must survive one shutdown")
	}
	if !r.poked[zombieKey(pod)] {
		t.Fatal("pod not recorded in poked ledger after proxy shutdown")
	}

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod still alive after the graceful cycle — should be reaped")
	}
	if proxyCalls != 1 {
		t.Fatal("proxy shutdown retried on the delete cycle")
	}
}

// A pod with no podIP cannot take the direct admin call at all —
// the proxy fallback is the only graceful path and must run.
func TestZombieSidecarProxyFallbackNoPodIP(t *testing.T) {
	pod := zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0)
	pod.Status.PodIP = ""
	cs := fake.NewSimpleClientset(pod)
	probe := &zsrShutdownProbe{}
	proxyCalls := 0
	r := zsrReaper(cs, probe)
	r.proxyFn = func(_ context.Context, _ *corev1.Pod, _ string) error {
		proxyCalls++
		return nil
	}
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(probe.calls) != 0 {
		t.Fatalf("direct shutdown called %d times with no podIP", len(probe.calls))
	}
	if proxyCalls != 1 {
		t.Fatalf("proxy fallback calls = %d, want 1", proxyCalls)
	}
	if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
		t.Fatal("pod deleted on the graceful cycle")
	}
}

// BUG-C1: deleting a still-Running pod counts as a pod failure
// against the Job's backoffLimit — on a backoffLimit==0 Job that is an
// instant BackoffLimitExceeded, failing a Job whose app containers all
// exited 0. There is NO backoffLimit exemption: an all-exit-0 zombie
// stays put until the Job records Complete (JobComplete=True or
// status.succeeded >= spec.completions), at which point the delete
// costs the Job nothing.
func TestZombieSidecarBackoffLimitZeroReap(t *testing.T) {
	zero := int32(0)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
		Spec:       batchv1.JobSpec{BackoffLimit: &zero},
		// Status.Succeeded stays 0 — the zombie pod never let the
		// Job controller count the completion.
	}

	t.Run("graceful-then-still-kept", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")
		cs := fake.NewSimpleClientset(
			zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), job.DeepCopy())
		r := zsrReaper(cs, &zsrShutdownProbe{})
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
			t.Fatal("pod reaped on the graceful cycle")
		}
		// Cycle 2+: the shutdown attempt already ran, but deleting the
		// Running pod would count as its failure — vetoed forever
		// while the Job is incomplete.
		for i := 0; i < 3; i++ {
			if err := r.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
			t.Fatal("backoffLimit=0 zombie reaped while Job incomplete — instant BackoffLimitExceeded")
		}
	})

	t.Run("failed-shutdown-still-kept", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")
		cs := fake.NewSimpleClientset(
			zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), job.DeepCopy())
		r := zsrReaper(cs, &zsrShutdownProbe{err: errors.New("refused")})
		r.proxyFn = func(_ context.Context, _ *corev1.Pod, _ string) error {
			return errors.New("proxy refused")
		}
		// Both shutdown paths fail — the pod reaches the delete step
		// every cycle, but the Job gate vetoes it while incomplete.
		for i := 0; i < 3; i++ {
			if err := r.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
			t.Fatal("backoffLimit=0 zombie reaped while Job incomplete")
		}
	})

	t.Run("reaped-once-job-complete", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")
		cs := fake.NewSimpleClientset(
			zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), job.DeepCopy())
		r := zsrReaper(cs, &zsrShutdownProbe{})
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		// The Job controller records the completion (Succeeded=1 meets
		// the default single completion) — NOW the delete is free.
		j, err := cs.BatchV1().Jobs("jobs").Get(ctx, "job-x", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		j.Status.Succeeded = 1
		if _, err := cs.BatchV1().Jobs("jobs").UpdateStatus(ctx, j, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
			t.Fatal("backoffLimit=0 zombie kept after Job completion recorded")
		}
	})

	t.Run("nonzero-backofflimit-still-kept", func(t *testing.T) {
		three := int32(3)
		j := job.DeepCopy()
		j.Spec.BackoffLimit = &three
		cs := fake.NewSimpleClientset(
			zsrPod("jobs", "job-x-abcde", 10*time.Minute, 0), j)
		r := zsrReaper(cs, &zsrShutdownProbe{})
		for i := 0; i < 3; i++ {
			if err := r.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if !testutil.PodExists(t, cs, "jobs", "job-x-abcde") {
			t.Fatal("backoffLimit=3 zombie reaped — Job could respawn it")
		}
	})
}

// The proxy fallback must hit the real apiserver path
// POST /api/v1/namespaces/<ns>/pods/<name>:<port>/proxy/<path> —
// verified against a clientset pointed at httptest (the fake
// clientset's RESTClient is a typed nil).
func TestZombieSidecarProxyShutdownRequest(t *testing.T) {
	var gotMethod, gotPath string
	cs := testutil.ProbeClientset(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	r := &zombieSidecarReaper{cs: cs}
	p := zsrPod("jobs", "job-x-abcde", time.Minute, 0)
	if err := r.proxyShutdown(ctx, p, "linkerd-proxy"); err != nil {
		t.Fatalf("proxyShutdown: %v", err)
	}
	want := "/api/v1/namespaces/jobs/pods/job-x-abcde:4191/proxy/shutdown"
	if gotMethod != http.MethodPost || gotPath != want {
		t.Fatalf("proxy request = %s %s, want POST %s", gotMethod, gotPath, want)
	}
}

// BUG-C1 — the shutdown endpoint is selected per sidecar: istio gets
// :15000/quitquitquit, linkerd :4191/shutdown.
func TestZombieSidecarShutdownTargets(t *testing.T) {
	istio := zombieSidecarShutdownTargets["istio-proxy"]
	if istio.port != 15000 || istio.path != "/quitquitquit" {
		t.Fatalf("istio target = %+v, want :15000/quitquitquit", istio)
	}
	linkerd := zombieSidecarShutdownTargets["linkerd-proxy"]
	if linkerd.port != 4191 || linkerd.path != "/shutdown" {
		t.Fatalf("linkerd target = %+v, want :4191/shutdown", linkerd)
	}
	// An istio zombie pod gets poked through the istio endpoint.
	p := zsrPod("jobs", "istio-job-abcde", 10*time.Minute, 0)
	p.Spec.Containers[1] = corev1.Container{Name: "istio-proxy"}
	p.Status.ContainerStatuses[1] = corev1.ContainerStatus{
		Name: "istio-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour))}},
	}
	cs := fake.NewSimpleClientset(p)
	var gotSidecar string
	r := &zombieSidecarReaper{cs: cs, now: time.Now,
		shutdownFn: func(_ context.Context, _ string, sidecar string) error {
			gotSidecar = sidecar
			return nil
		}, poked: map[string]bool{}}
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if gotSidecar != "istio-proxy" {
		t.Fatalf("shutdown called with sidecar %q, want istio-proxy", gotSidecar)
	}
}

// The graceful-shutdown cap: only zombieShutdownCapPerCycle dials per
// cycle — the rest defer untouched (no poked stamp) and get
// their attempt on the next sweep, while the already-poked pods flow
// to the delete step without spending a dial.
func TestZombieSidecarShutdownCapPerCycle(t *testing.T) {
	var objs []runtime.Object
	for i := 0; i < zombieShutdownCapPerCycle+2; i++ {
		objs = append(objs, zsrPod("jobs",
			fmt.Sprintf("job-cap-%02d-abcde", i), 10*time.Minute, 0))
	}
	cs := fake.NewSimpleClientset(objs...)
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(probe.calls) != zombieShutdownCapPerCycle {
		t.Fatalf("shutdown calls = %d, want cap %d",
			len(probe.calls), zombieShutdownCapPerCycle)
	}
	// Every attempted pod was poked; the two deferred pods carry no
	// ledger stamp at all — their graceful cycle is intact.
	if len(r.poked) != zombieShutdownCapPerCycle {
		t.Fatalf("poked ledger = %d, want cap %d", len(r.poked), zombieShutdownCapPerCycle)
	}
	deferred := 0
	for _, p := range objs {
		name := p.(*corev1.Pod).Name
		poked := false
		for k := range r.poked {
			if strings.Contains(k, "/"+name+"/") {
				poked = true
				break
			}
		}
		if !poked {
			deferred++
		}
	}
	if deferred != 2 {
		t.Fatalf("deferred pods = %d, want 2", deferred)
	}

	// Next cycle: the poked pods go straight to the delete step (no
	// dial — the Job object is absent, so jobAllowsReap approves),
	// and only the two deferred pods spend the cap's dials.
	calls := len(probe.calls)
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(probe.calls) - calls; got != 2 {
		t.Fatalf("second-cycle shutdown calls = %d, want 2 (deferred only)", got)
	}
}

// ---------------------------------------------------------------------------
// jobAllowsReap — Job-object verdicts
// ---------------------------------------------------------------------------

// A pod whose parent Job object is GONE has no controller to
// recreate it — the reap is allowed without any completion evidence.
func TestJobAllowsReapJobObjectGone(t *testing.T) {
	cs := fake.NewSimpleClientset() // no Job object at all
	r := zsrReaper(cs, &zsrShutdownProbe{})
	p := zsrPod("jobs", "orphaned-xyz", 10*time.Minute, 0)
	if !r.jobAllowsReap(ctx, p) {
		t.Fatal("reap vetoed while the parent Job object no longer exists")
	}
}

// A Job lookup that fails with anything OTHER than NotFound is
// "cannot verify" — fail closed (keep the pod) and meter once.
func TestJobAllowsReapGetErrorFailsClosed(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("get", "jobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	r := zsrReaper(cs, &zsrShutdownProbe{})
	r.queue = "zombie-sidecar-reaper"
	p := zsrPod("jobs", "unverified-xyz", 10*time.Minute, 0)

	before := testutil.QueueErrorCount(t, "zombie-sidecar-reaper")
	if r.jobAllowsReap(ctx, p) {
		t.Fatal("reap allowed despite an unverifiable Job lookup — fail closed violated")
	}
	if got := testutil.QueueErrorCount(t, "zombie-sidecar-reaper") - before; got != 1 {
		t.Fatalf("job lookup failure not metered: error delta = %v, want 1", got)
	}
}

// A parallel Job (spec.completions > 1) whose status.succeeded has not
// yet reached spec.completions is neither complete nor single-completion:
// even with backoffLimit=0 its exit-0 pod is vetoed until all completions
// succeed (or JobComplete=True).
func TestJobAllowsReapParallelJobIncompleteVetoed(t *testing.T) {
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
		Spec: batchv1.JobSpec{
			Completions:  ptr.To(int32(3)),
			BackoffLimit: ptr.To(int32(0)),
		},
		Status: batchv1.JobStatus{Succeeded: 1},
	}
	cs := fake.NewSimpleClientset(job)
	r := zsrReaper(cs, &zsrShutdownProbe{})
	p := zsrPod("jobs", "parallel-0", 10*time.Minute, 0)
	if r.jobAllowsReap(ctx, p) {
		t.Fatal("incomplete parallel Job (1/3 succeeded) allowed reap prematurely")
	}

	job.Status.Succeeded = 3
	if _, err := cs.BatchV1().Jobs("jobs").UpdateStatus(ctx, job, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if !r.jobAllowsReap(ctx, p) {
		t.Fatal("completed parallel Job (3/3 succeeded) vetoed reap")
	}
}

// ---------------------------------------------------------------------------
// zombiePod — pure vetoes
// ---------------------------------------------------------------------------

// A non-zero app exit is only final under restartPolicy Never; under
// Always the kubelet restarts the container, so the pod is vetoed.
// An otherwise-qualifying zombie already carrying a DeletionTimestamp
// is vetoed too — a delete is in flight, don't pile on.
func TestZombiePodVetoes(t *testing.T) {
	r := zsrReaper(fake.NewSimpleClientset(), &zsrShutdownProbe{})
	now := time.Now()

	alwaysExit := zsrPod("jobs", "always-exit", 10*time.Minute, 1)
	alwaysExit.Spec.RestartPolicy = corev1.RestartPolicyAlways
	if got := r.zombiePod(alwaysExit, now); got != "" {
		t.Fatalf("non-zero exit + restartPolicy Always = sidecar %q, want \"\"", got)
	}

	terminating := zsrPod("jobs", "terminating-xyz", 10*time.Minute, 0)
	termAt := metav1.NewTime(now)
	terminating.DeletionTimestamp = &termAt
	if got := r.zombiePod(terminating, now); got != "" {
		t.Fatalf("terminating zombie = sidecar %q, want \"\"", got)
	}
}

// ---------------------------------------------------------------------------
// Unknown-sidecar endpoint fallback + zero-value lazy arm
// ---------------------------------------------------------------------------

// An unknown sidecar name falls back to the linkerd target — the
// proxy request still goes to :4191/shutdown, not some invented path.
func TestProxyShutdownUnknownSidecarFallsBackToLinkerd(t *testing.T) {
	var gotPath string
	cs := testutil.ProbeClientset(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	r := &zombieSidecarReaper{cs: cs}
	p := zsrPod("jobs", "odd-mesh-xyz", time.Minute, 0)
	if err := r.proxyShutdown(ctx, p, "envoy-wherever"); err != nil {
		t.Fatalf("proxyShutdown: %v", err)
	}
	want := "/api/v1/namespaces/jobs/pods/odd-mesh-xyz:4191/proxy/shutdown"
	if gotPath != want {
		t.Fatalf("unknown-sidecar proxy request = %s, want %s", gotPath, want)
	}
}

// A zero-value-ish reaper literal without the poked map and
// without shutdownFn runs one full cycle without a nil dereference:
// the lazy-arm in run() seeds the ledger, the unreachable shutdown
// paths fail, and the qualifying zombie is reaped on the spot.
func TestZombieSidecarZeroValueLiteralLazyArm(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")

	// Non-zero exit + no podIP: the direct admin call is skipped, the
	// proxy fallback degrades to "unreachable" on the fake clientset,
	// and the graceful path fails → immediate reap is allowed (exit 1).
	p := zsrPod("jobs", "lazy-xyz", 10*time.Minute, 1)
	p.Status.PodIP = ""
	cs := fake.NewSimpleClientset(p)
	r := &zombieSidecarReaper{cs: cs, now: time.Now} // no maps, no shutdownFn

	if err := r.run(ctx); err != nil {
		t.Fatalf("zero-value reaper run: %v", err)
	}
	if testutil.PodExists(t, cs, "jobs", "lazy-xyz") {
		t.Fatal("zombie survived the single lazy-armed cycle")
	}
	if got := ptestutil.ToFloat64(
		metrics.ZombieSidecarPodsReapedTotal.WithLabelValues("jobs")); got != 1 {
		t.Fatalf("reaped counter = %v, want 1", got)
	}
	if r.poked == nil {
		t.Fatal("lazy-arm did not seed the poked ledger")
	}
}

// K8s 1.29+ native sidecar support:
//   - Job pod with finished main container + still-running native sidecar
//     (initContainer with restartPolicy: Always) is poked on cycle 1 and reaped
//     after grace on cycle 2;
//   - Normal running Job pod (main container still Running + native sidecar
//     Running) is NOT poked or reaped;
//   - Regular non-Always initContainer still Running (even if named like a
//     mesh sidecar) is NOT misclassified as a native sidecar and NOT reaped.
func TestZombieSidecarNativeSidecarReapAndVetoes(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")
	always := corev1.ContainerRestartPolicyAlways

	nativeZombie := zsrPod("jobs", "native-zombie", 10*time.Minute, 0)
	nativeZombie.Spec.Containers = []corev1.Container{{Name: "app"}}
	nativeZombie.Spec.InitContainers = []corev1.Container{
		{Name: "linkerd-proxy", RestartPolicy: &always},
	}
	nativeZombie.Status.ContainerStatuses = nativeZombie.Status.ContainerStatuses[:1]
	nativeZombie.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "linkerd-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
		}},
	}}

	normalRunning := zsrPod("jobs", "normal-running", 10*time.Minute, 0)
	normalRunning.Spec.Containers = []corev1.Container{{Name: "app"}}
	normalRunning.Spec.InitContainers = []corev1.Container{
		{Name: "istio-proxy", RestartPolicy: &always},
	}
	normalRunning.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "app",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
		}},
	}}
	normalRunning.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "istio-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
		}},
	}}

	regularInit := zsrPod("jobs", "regular-init-running", 10*time.Minute, 0)
	regularInit.Spec.Containers = []corev1.Container{{Name: "app"}}
	regularInit.Spec.InitContainers = []corev1.Container{
		{Name: "istio-proxy"}, // nil RestartPolicy => regular initContainer, NOT native sidecar
	}
	regularInit.Status.ContainerStatuses = regularInit.Status.ContainerStatuses[:1]
	regularInit.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "istio-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
		}},
	}}

	cs := fake.NewSimpleClientset(nativeZombie, normalRunning, regularInit)
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)

	// Cycle 1: graceful shutdown sent to nativeZombie only; pod survives grace cycle.
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(probe.calls) != 1 {
		t.Fatalf("cycle 1 /shutdown calls = %d, want 1", len(probe.calls))
	}
	if !testutil.PodExists(t, cs, "jobs", "native-zombie") {
		t.Fatal("native sidecar pod deleted on graceful cycle")
	}

	// Cycle 2: nativeZombie still stuck -> reaped; normalRunning & regularInit untouched.
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "native-zombie") {
		t.Fatal("native sidecar zombie pod was not reaped after grace")
	}
	if !testutil.PodExists(t, cs, "jobs", "normal-running") {
		t.Fatal("normal running Job pod was falsely reaped")
	}
	if !testutil.PodExists(t, cs, "jobs", "regular-init-running") {
		t.Fatal("regular non-Always initContainer pod was misclassified and reaped")
	}
	if got := ptestutil.ToFloat64(metrics.ZombieSidecarPodsReapedTotal.WithLabelValues("jobs")); got != 1 {
		t.Fatalf("reaped counter = %v, want 1", got)
	}
}

func TestZombieSidecarEdgeGuards(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ZombieSidecarPodsReapedTotal, "jobs")
	always := corev1.ContainerRestartPolicyAlways

	// Empty ContainerStatuses (app never started) with running native sidecar -> NOT a zombie.
	neverStarted := zsrPod("jobs", "never-started", 10*time.Minute, 0)
	neverStarted.Spec.Containers = []corev1.Container{{Name: "app"}}
	neverStarted.Spec.InitContainers = []corev1.Container{
		{Name: "linkerd-proxy", RestartPolicy: &always},
	}
	neverStarted.Status.ContainerStatuses = nil
	neverStarted.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "linkerd-proxy",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
		}},
	}}

	// Zero FinishedAt on terminated app container -> fail closed, NOT reaped.
	zeroFinished := zsrPod("jobs", "zero-finished", 10*time.Minute, 0)
	zeroFinished.Status.ContainerStatuses[0].State.Terminated.FinishedAt = metav1.Time{}

	// Mixed: finished regular init + failed regular init (OnFailure) + running native sidecar -> NOT reaped.
	failedInit := zsrPod("jobs", "failed-init", 10*time.Minute, 0)
	failedInit.Spec.RestartPolicy = corev1.RestartPolicyOnFailure
	failedInit.Spec.Containers = []corev1.Container{{Name: "app"}}
	failedInit.Spec.InitContainers = []corev1.Container{
		{Name: "init-prep"},
		{Name: "linkerd-proxy", RestartPolicy: &always},
	}
	failedInit.Status.ContainerStatuses = failedInit.Status.ContainerStatuses[:1]
	failedInit.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name: "init-prep",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 1, FinishedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
			}},
		},
		{
			Name: "linkerd-proxy",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
				StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
			}},
		},
	}

	// Mixed: finished regular init + finished app + running native sidecar -> qualifies and reaps on cycle 2.
	mixedZombie := zsrPod("jobs", "mixed-native-zombie", 10*time.Minute, 0)
	mixedZombie.Spec.Containers = []corev1.Container{{Name: "app"}}
	mixedZombie.Spec.InitContainers = []corev1.Container{
		{Name: "init-prep"},
		{Name: "linkerd-proxy", RestartPolicy: &always},
	}
	mixedZombie.Status.ContainerStatuses = mixedZombie.Status.ContainerStatuses[:1]
	mixedZombie.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name: "init-prep",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 0, FinishedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
			}},
		},
		{
			Name: "linkerd-proxy",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
				StartedAt: metav1.NewTime(time.Now().Add(-time.Hour)),
			}},
		},
	}

	cs := fake.NewSimpleClientset(neverStarted, zeroFinished, failedInit, mixedZombie)
	probe := &zsrShutdownProbe{}
	r := zsrReaper(cs, probe)

	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(probe.calls) != 1 {
		t.Fatalf("cycle 1 /shutdown calls = %d, want 1 (mixed-native-zombie only)", len(probe.calls))
	}
	if err := r.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "jobs", "mixed-native-zombie") {
		t.Fatal("mixed regular-init + native-sidecar zombie was not reaped")
	}
	for _, keep := range []string{"never-started", "zero-finished", "failed-init"} {
		if !testutil.PodExists(t, cs, "jobs", keep) {
			t.Fatalf("pod %s was falsely reaped", keep)
		}
	}
}

func TestZombieSidecarHardeningH23H24M27M28(t *testing.T) {
	t.Run("dry-run/self-heal suppressed pod skips shutdown POST and cap (H23)", func(t *testing.T) {
		pDisabled := zsrPod("jobs", "aaa-disabled", 10*time.Minute, 0)
		pDisabled.Annotations = map[string]string{"passiontech.dev/self-heal": "disabled"}
		pDisabled.Status.PodIP = "10.0.0.10"
		pEnabled := zsrPod("jobs", "bbb-enabled", 10*time.Minute, 0)
		pEnabled.Status.PodIP = "10.0.0.11"
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
			Status:     batchv1.JobStatus{Succeeded: 1},
		}
		cs := fake.NewSimpleClientset(pDisabled, pEnabled, job)
		probe := &zsrShutdownProbe{}
		r := zsrReaper(cs, probe)
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(probe.calls) != 1 || probe.calls[0] != "10.0.0.11" {
			t.Fatalf("shutdown calls = %v, want only [10.0.0.11]", probe.calls)
		}
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, "jobs", "aaa-disabled") {
			t.Fatal("disabled zombie pod was unexpectedly deleted")
		}
		if testutil.PodExists(t, cs, "jobs", "bbb-enabled") {
			t.Fatal("enabled zombie pod was not reaped on cycle 2")
		}
	})

	t.Run("zombieSidecarHTTPClient blocks HTTP redirects (H24)", func(t *testing.T) {
		targetHits := 0
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits++
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()
		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redir.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, redir.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := zombieSidecarHTTPClient.Do(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("status = %d, want 302", resp.StatusCode)
		}
		if targetHits != 0 {
			t.Fatalf("redirect target was requested %d times, want 0", targetHits)
		}
	})

	t.Run("context.Canceled on job lookup does not increment error metric (M27)", func(t *testing.T) {
		const q = "zsr-m27-cancel"
		metrics.PredeclareQueue(q)
		errCount := func() float64 {
			fams, err := ctrlmetrics.Registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fams {
				if f.GetName() != "shell_operator_hook_run_errors_total" {
					continue
				}
				for _, m := range f.GetMetric() {
					for _, lp := range m.GetLabel() {
						if lp.GetName() == "queue" && lp.GetValue() == q {
							return m.GetCounter().GetValue()
						}
					}
				}
			}
			return 0
		}
		before := errCount()
		p := zsrPod("jobs", "z-cancel", 10*time.Minute, 0)
		cs := fake.NewSimpleClientset(p)
		cs.PrependReactor("get", "jobs", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, context.Canceled
		})
		r := &zombieSidecarReaper{cs: cs, queue: q, now: time.Now, poked: map[string]bool{}}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if r.jobAllowsReap(cctx, p) {
			t.Fatal("expected fail-closed false on canceled context")
		}
		if got := errCount(); got != before {
			t.Fatalf("errors metric changed from %v to %v on context.Canceled", before, got)
		}
	})

	t.Run("shared census sweep reads pods through ListPodsOrCensus (M28/R3b)", func(t *testing.T) {
		zombie := zsrPod("jobs", "census-zombie", 10*time.Minute, 0)
		nonJob := zsrPod("jobs", "non-job-pod", 10*time.Minute, 0)
		delete(nonJob.Labels, batchv1JobNameLabel)
		nonJob.OwnerReferences = nil
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
			Status:     batchv1.JobStatus{Succeeded: 1},
		}
		cs := fake.NewSimpleClientset(zombie, nonJob, job)
		probe := &zsrShutdownProbe{}
		census := kube.NewSharedCensus(time.Minute)
		r := &zombieSidecarReaper{
			cs: cs, census: census, now: time.Now,
			shutdownFn: probe.fn, poked: map[string]bool{},
		}
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(probe.calls) != 1 || probe.calls[0] != "10.0.0.9" {
			t.Fatalf("cycle 1 calls = %v, want [10.0.0.9]", probe.calls)
		}
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.PodExists(t, cs, "jobs", "census-zombie") {
			t.Fatal("census-backed zombie pod was not reaped")
		}
		if !testutil.PodExists(t, cs, "jobs", "non-job-pod") {
			t.Fatal("non-job pod was falsely reaped")
		}
	})

	t.Run("H4_skips_shutdown_when_live_quorum_pod_changed_IP_or_became_non_zombie", func(t *testing.T) {
		stale := zsrPod("jobs", "zombie-changed-ip", 10*time.Minute, 0)
		stale.Status.PodIP = "10.0.0.9"
		live := stale.DeepCopy()
		live.Status.PodIP = "10.0.0.42"
		cs := fake.NewSimpleClientset(live)
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, &corev1.PodList{Items: []corev1.Pod{*stale}}, nil
		})
		probe := &zsrShutdownProbe{}
		r := zsrReaper(cs, probe)
		if err := r.run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(probe.calls) != 0 {
			t.Fatalf("H4: shutdown sent to stale PodIP snapshot: calls=%v", probe.calls)
		}
	})

	t.Run("M16_work_queue_job_without_JobComplete_vetoes_reap", func(t *testing.T) {
		wqJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "jobs", Name: "job-x"},
			Spec:       batchv1.JobSpec{Parallelism: ptr.To(int32(3))}, // Completions == nil -> Work Queue Job
			Status:     batchv1.JobStatus{Succeeded: 1},
		}
		cs := fake.NewSimpleClientset(wqJob)
		r := zsrReaper(cs, &zsrShutdownProbe{})
		p := zsrPod("jobs", "wq-0", 10*time.Minute, 0)
		if r.jobAllowsReap(ctx, p) {
			t.Fatal("M16: Work Queue Job with Succeeded>=1 and no JobComplete condition must veto reap")
		}
		wqJob.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
		if _, err := cs.BatchV1().Jobs("jobs").UpdateStatus(ctx, wqJob, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if !r.jobAllowsReap(ctx, p) {
			t.Fatal("M16: Work Queue Job with JobComplete=True should allow reap")
		}
	})
}

// Package-wide test context shared by this package's _test files.
var ctx = context.Background()
