// image_pull_storm_test.go — coverage for the image-pull-storm
// check (image-pull-storm): first-seen persistence window, single-namespace
// vs registry-outage classification, healthy pass.
package lifecycle

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestImagePullStormSingleNamespace(t *testing.T) {
	pod := imagePullWaitingPod("team-a", "web-1", "ImagePullBackOff",
		"Back-off pulling image \"registry.example.com/app:v1\"", 15*time.Minute)
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
	base := time.Now()
	p.Now = func() time.Time { return base }

	// First sighting stamps the first-seen ledger — inside 10m.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("first sighting inside the window must pass: %+v", res)
	}
	base = base.Add(11 * time.Minute)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("pull backoff persisting past the window must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "workload_image_pull_backoff") {
		t.Fatalf("why missing workload detail: %q", res.Why)
	}
}

func TestImagePullStormMultiNamespaceIsOutage(t *testing.T) {
	p1 := imagePullWaitingPod("team-a", "web-1", "ImagePullBackOff", "not found", 15*time.Minute)
	p2 := imagePullWaitingPod("team-b", "api-1", "ErrImagePull", "manifest unknown", 20*time.Minute)
	cs := fake.NewSimpleClientset(p1, p2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
	base := time.Now()
	p.Now = func() time.Time { return base }

	probetest.Drive(t, t.Context(), p, chk)
	base = base.Add(11 * time.Minute)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("multi-namespace pull failures must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "cluster_registry_pull_outage") {
		t.Fatalf("why missing outage detail: %q", res.Why)
	}
	if m := probetest.FindMetric(t, "node_automation_registry_pull_outage", map[string]string{}); m == nil ||
		m.GetGauge().GetValue() != 1 {
		t.Fatalf("outage gauge absent/not 1")
	}
}

func TestImagePullStormRegistryMarkerIsOutage(t *testing.T) {
	// Single namespace but a rate-limit marker flips it to outage.
	pod := imagePullWaitingPod("team-a", "web-1", "ImagePullBackOff",
		"failed to pull: 429 Too Many Requests", 15*time.Minute)
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
	base := time.Now()
	p.Now = func() time.Time { return base }

	probetest.Drive(t, t.Context(), p, chk)
	base = base.Add(11 * time.Minute)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("registry-rate-limit message must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "cluster_registry_pull_outage") {
		t.Fatalf("why missing outage detail: %q", res.Why)
	}
}

// Marker precision: a healthy Harbor URL or a bare "429" inside an
// unrelated message must NOT flip the cluster outage — installing
// Harbor is not an outage and a lone number is not rate-limit
// evidence; the precise markers (toomanyrequests / "429 too many
// requests" / proxyconnect tcp) still are.
func TestImagePullStormMarkerPrecision(t *testing.T) {
	quietMessages := []string{
		`back-off pulling image "harbor.example.com/team/app:v1": not found`,
		`pull failed: unexpected 429-byte response body`,
	}
	for _, msg := range quietMessages {
		t.Run(msg, func(t *testing.T) {
			pod := imagePullWaitingPod("team-a", "web-1",
				"ImagePullBackOff", msg, 15*time.Minute)
			cs := fake.NewSimpleClientset(pod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
			base := time.Now()
			p.Now = func() time.Time { return base }
			probetest.Drive(t, t.Context(), p, chk)
			base = base.Add(11 * time.Minute)
			res := probetest.Drive(t, t.Context(), p, chk)
			if res.Pass {
				t.Fatalf("single-namespace pull failure must still fail: %+v", res)
			}
			if strings.Contains(res.Why, "cluster_registry_pull_outage") {
				t.Fatalf("quiet message %q flipped the cluster outage: %q", msg, res.Why)
			}
			if m := probetest.FindMetric(t, "node_automation_registry_pull_outage",
				map[string]string{}); m != nil && m.GetGauge().GetValue() == 1 {
				t.Fatalf("quiet message %q set the outage gauge", msg)
			}
			t.Cleanup(func() {
				registryPullOutageGauge.Set(0)
			})
		})
	}
	loudMessages := []string{
		"toomanyrequests: You have reached your pull rate limit",
		"Get \"https://proxy\": proxyconnect tcp: dial tcp: connection refused",
	}
	for _, msg := range loudMessages {
		t.Run(msg, func(t *testing.T) {
			pod := imagePullWaitingPod("team-a", "web-1",
				"ImagePullBackOff", msg, 15*time.Minute)
			cs := fake.NewSimpleClientset(pod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
			base := time.Now()
			p.Now = func() time.Time { return base }
			probetest.Drive(t, t.Context(), p, chk)
			base = base.Add(11 * time.Minute)
			res := probetest.Drive(t, t.Context(), p, chk)
			if !strings.Contains(res.Why, "cluster_registry_pull_outage") {
				t.Fatalf("outage marker %q missed: %q", msg, res.Why)
			}
			t.Cleanup(func() {
				registryPullOutageGauge.Set(0)
			})
		})
	}
}

func TestImagePullStormOldPodNewStormInsideWindow(t *testing.T) {
	// The failure the first-seen ledger fixes: an hours-old pod
	// whose container only JUST fell into ImagePullBackOff — pod
	// age used to satisfy the 10m floor instantly. The storm itself
	// must persist the window.
	pod := imagePullWaitingPod("team-a", "web-1", "ImagePullBackOff", "pulling", time.Hour)
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
	base := time.Now()
	p.Now = func() time.Time { return base }

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("old pod with a fresh pull failure must pass: %+v", res)
	}
	base = base.Add(11 * time.Minute)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("storm persisting past the window must fail: %+v", res)
	}
}

func TestImagePullStormRecoveredContainerReArms(t *testing.T) {
	// A container that leaves the pull-failure state drops its
	// ledger entry on Prune — the next storm starts a fresh window,
	// it does not inherit the old stamp.
	pod := imagePullWaitingPod("team-a", "web-1", "ImagePullBackOff", "pulling", time.Hour)
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)
	base := time.Now()
	p.Now = func() time.Time { return base }

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("first sighting must pass: %+v", res)
	}
	// Container recovers, then storms again — the re-armed window
	// must hold it quiet past the ORIGINAL first-seen.
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{}}
	if _, err := cs.CoreV1().Pods("team-a").UpdateStatus(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	base = base.Add(9 * time.Minute)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("recovered pod must pass: %+v", res)
	}
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "pulling"}}
	if _, err := cs.CoreV1().Pods("team-a").UpdateStatus(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	base = base.Add(2 * time.Minute)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("re-armed storm inside its own window must pass: %+v", res)
	}
}

func TestImagePullStormHealthyPasses(t *testing.T) {
	pod := probetest.PodWithPhase("team-a", "web-1", corev1.PodRunning, true, time.Hour)
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name:  "app",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}}
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewImagePullStormCheck(p)); !res.Pass {
		t.Fatalf("healthy pod must pass: %+v", res)
	}
}

// imagePullWaitingPod builds a Pending pod whose container waits in the given
// reason, created `age` ago.
func imagePullWaitingPod(ns, name, reason, message string, age time.Duration) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodPending, false, age)
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "app",
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
			Reason:  reason,
			Message: message,
		}},
	}}
	return pod
}

func TestImagePullStormFastRecovery(t *testing.T) {
	t.Cleanup(func() {
		imagePullBackoffPodsGauge.Reset()
		registryPullOutageGauge.Set(0)
	})
	base := time.Now()

	t.Run("recovers auth ImagePullBackOff on rotated secret and skips permanent/recent/unowned errors", func(t *testing.T) {
		heal.ConfigureBudget(10, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", "true")

		owner := func(name string) []metav1.OwnerReference {
			return []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: name, UID: types.UID("rs-" + name), Controller: ptr.To(true),
			}}
		}

		// 1. Auth 401 with rotated Secret -> deleted.
		podAuth := imagePullWaitingPod("apps", "auth-1", "ImagePullBackOff", "401 Unauthorized", 8*time.Minute)
		podAuth.UID = "u-auth"
		podAuth.OwnerReferences = owner("authapp-1111")
		podAuth.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}
		rotTime := metav1.NewTime(base.Add(-2 * time.Minute))
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "regcred",
				CreationTimestamp: metav1.NewTime(base.Add(-24 * time.Hour)),
				ManagedFields:     []metav1.ManagedFieldsEntry{{Time: &rotTime}},
			},
		}

		// 2. Permanent "manifest unknown" -> NEVER deleted even with rotated secret.
		podPerm := imagePullWaitingPod("apps", "perm-1", "ImagePullBackOff", "manifest unknown: 404 Not Found", 8*time.Minute)
		podPerm.UID = "u-perm"
		podPerm.OwnerReferences = owner("permapp-1111")
		podPerm.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}

		// 3. Transient 503 with cleared window (no recent Failed event >= 2m) -> deleted.
		podTransCleared := imagePullWaitingPod("apps", "trans-ok", "ImagePullBackOff", "503 Service Unavailable", 5*time.Minute)
		podTransCleared.UID = "u-tok"
		podTransCleared.OwnerReferences = owner("transapp-1111")

		// 4. Transient 503 still firing <6m ago (e.g. 4m ago, inside backoff) -> deferred.
		podTransActive := imagePullWaitingPod("apps", "trans-busy", "ImagePullBackOff", "503 Service Unavailable", 8*time.Minute)
		podTransActive.UID = "u-tbusy"
		podTransActive.OwnerReferences = owner("transbusy-1111")
		recentEv := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-busy"},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "trans-busy"},
			Reason:         "Failed",
			Message:        "Failed to pull image: 503 Service Unavailable",
			LastTimestamp:  metav1.NewTime(base.Add(-4 * time.Minute)),
		}

		// 5. Unowned standalone pod -> skipped.
		podSolo := imagePullWaitingPod("apps", "solo-1", "ImagePullBackOff", "503 Service Unavailable", 5*time.Minute)
		podSolo.UID = "u-solo"

		// 6. Registry port :5000 in Back-off pulling image message must NEVER match "500" -> kept.
		podPort5000 := imagePullWaitingPod("apps", "port5000-1", "ImagePullBackOff",
			`Back-off pulling image "registry.internal:5000/team/app:v1"`, 8*time.Minute)
		podPort5000.UID = "u-p5000"
		podPort5000.OwnerReferences = owner("p5000-1111")

		cs := fake.NewSimpleClientset(podAuth, sec, podPerm, podTransCleared, podTransActive, recentEv, podSolo, podPort5000)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Now = func() time.Time { return base }
		chk := NewImagePullStormCheck(p)
		_ = probetest.Drive(t, t.Context(), p, chk)

		for _, gone := range []string{"auth-1", "trans-ok"} {
			if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), gone, metav1.GetOptions{}); err == nil {
				t.Fatalf("expected pod %s to be deleted for fast recovery", gone)
			}
		}
		for _, kept := range []string{"perm-1", "trans-busy", "solo-1", "port5000-1"} {
			if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), kept, metav1.GetOptions{}); err != nil {
				t.Fatalf("pod %s must NOT be deleted: %v", kept, err)
			}
		}
	})

	t.Run("fails closed on AllEvents error and refunds grant without IncError on 403 Delete", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", "true")

		owner := []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs-1111", UID: "rs-1", Controller: ptr.To(true),
		}}
		podTrans := imagePullWaitingPod("apps", "trans-ev-err", "ImagePullBackOff", "503 Service Unavailable", 8*time.Minute)
		podTrans.UID = "u-everr"
		podTrans.OwnerReferences = owner

		// 1. AllEvents failure -> transient_cleared fails closed (pod kept).
		csEvErr := fake.NewSimpleClientset(podTrans)
		csEvErr.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		pEvErr := probetest.NewDeps(csEvErr, probetest.OpDyn())
		pEvErr.Now = func() time.Time { return base }
		_ = probetest.Drive(t, t.Context(), pEvErr, NewImagePullStormCheck(pEvErr))
		if _, err := csEvErr.CoreV1().Pods("apps").Get(t.Context(), "trans-ev-err", metav1.GetOptions{}); err != nil {
			t.Fatalf("AllEvents error must fail closed and keep pod: %v", err)
		}

		// 2. 403 Forbidden on pod Delete -> zero IncError, refunds budget grant, and
		// releases workload disruption slot so sibling del-ok still succeeds under budget=1.
		pod403 := imagePullWaitingPod("apps", "del-403", "ImagePullBackOff", "503 Service Unavailable", 8*time.Minute)
		pod403.UID = "u-403"
		pod403.OwnerReferences = owner
		podSiblingOK := imagePullWaitingPod("apps", "del-ok", "ImagePullBackOff", "503 Service Unavailable", 8*time.Minute)
		podSiblingOK.UID = "u-delok"
		podSiblingOK.OwnerReferences = owner
		cs403 := fake.NewSimpleClientset(pod403, podSiblingOK)
		cs403.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			da, ok := a.(ktesting.DeleteAction)
			if ok && da.GetName() == "del-403" {
				return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
					Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden,
				}}
			}
			return false, nil, nil
		})
		p403 := probetest.NewDeps(cs403, probetest.OpDyn())
		p403.Now = func() time.Time { return base }
		beforeErrs := probetest.CounterSnapshot(t, p403.Name)
		_ = probetest.Drive(t, t.Context(), p403, NewImagePullStormCheck(p403))
		probetest.AssertCounterDelta(t, p403.Name, beforeErrs, 0)
		if _, err := cs403.CoreV1().Pods("apps").Get(t.Context(), "del-ok", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected sibling pod del-ok deleted after 403 refund+disruption release, got err=%v", err)
		}
	})
}

func TestImagePullStormRateLimitDetectionAndOptInPause(t *testing.T) {
	t.Cleanup(func() {
		imagePullRateLimitGauge.Reset()
		imagePullBackoffPodsGauge.Reset()
		registryPullOutageGauge.Set(0)
	})

	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	depOptIn := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "api",
			UID:         "uid-dep-api",
			Annotations: map[string]string{annoImagePull429Pause: "true"},
		},
	}
	depNoOptIn := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker", UID: "uid-dep-worker"},
	}
	rsOptIn := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "api-rs",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "api", Controller: ptr.To(true)}},
		},
	}
	rsNoOptIn := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "worker-rs",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "worker", Controller: ptr.To(true)}},
		},
	}

	podAPI := imagePullWaitingPod("apps", "api-pod", "ImagePullBackOff",
		"toomanyrequests: You have reached your pull rate limit", 2*time.Minute)
	podAPI.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-rs", Controller: ptr.To(true)}}
	podWorker := imagePullWaitingPod("apps", "worker-pod", "ErrImagePull",
		"429 Too Many Requests", 2*time.Minute)
	podWorker.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "worker-rs", Controller: ptr.To(true)}}

	t.Setenv("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", "true")
	heal.ConfigureBudget(10, time.Hour)
	heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureFluxConflictLoop(0, 0)
	})

	cs := fake.NewSimpleClientset(depOptIn, depNoOptIn, rsOptIn, rsNoOptIn, podAPI, podWorker)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return base }
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)

	_ = probetest.Drive(t, t.Context(), p, chk)

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_image_pull_ratelimit",
		map[string]string{"namespace": "apps", "workload": "Deployment/api"}); !ok || v != 1 {
		t.Fatalf("expected ratelimit gauge=1 for Deployment/api, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_image_pull_ratelimit",
		map[string]string{"namespace": "apps", "workload": "Deployment/worker"}); !ok || v != 1 {
		t.Fatalf("expected ratelimit gauge=1 for Deployment/worker, got (%v, %v)", v, ok)
	}

	gotAPI, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if !gotAPI.Spec.Paused || gotAPI.Annotations[annoImagePull429PausedAt] == "" {
		t.Fatalf("expected opt-in Deployment/api paused with paused-at annotation, got paused=%v annos=%v",
			gotAPI.Spec.Paused, gotAPI.Annotations)
	}
	gotWorker, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotWorker.Spec.Paused {
		t.Fatal("non-opt-in Deployment/worker must NOT be paused")
	}

	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 ImageRegistryRateLimited events, got %d", len(evs.Items))
	}

	// Clear 429 on podAPI -> auto-unpause Deployment/api and prune ratelimit gauge.
	podAPI.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	if _, err := cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), podAPI, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	base = base.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), p, chk)

	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotAPI.Spec.Paused || gotAPI.Annotations[annoImagePull429PausedAt] != "" {
		t.Fatalf("expected Deployment/api auto-unpaused and annotation cleared, got paused=%v annos=%v",
			gotAPI.Spec.Paused, gotAPI.Annotations)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_image_pull_ratelimit",
		map[string]string{"namespace": "apps", "workload": "Deployment/api"}); ok {
		t.Fatal("expected ratelimit gauge pruned for Deployment/api after recovery")
	}

	// B28: FluxKind passed to PatchObject/FluxPatchGate must be lowercase "deployment".
	var gotFluxKind string
	heal.SetFluxConflictHook(func(sig heal.FluxConflictSignal) {
		gotFluxKind = sig.Kind
	})
	t.Cleanup(func() { heal.SetFluxConflictHook(nil) })

	heal.ConfigureFluxConflictLoop(1, 30*time.Minute)
	depFlux := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "flux-api",
			UID:       "uid-dep-flux",
			Annotations: map[string]string{
				annoImagePull429Pause: "true",
			},
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kustomize-controller"}},
		},
	}
	rsFlux := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "flux-api-rs",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "flux-api", Controller: ptr.To(true)}},
		},
	}
	podFlux := imagePullWaitingPod("apps", "flux-api-pod", "ImagePullBackOff",
		"toomanyrequests: You have reached your pull rate limit", 2*time.Minute)
	podFlux.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "flux-api-rs", Controller: ptr.To(true)}}
	csFlux := fake.NewSimpleClientset(depFlux, rsFlux, podFlux)
	pFlux := probetest.NewDeps(csFlux, probetest.OpDyn())
	pFlux.Now = func() time.Time { return base }
	chkFlux := NewImagePullStormCheck(pFlux).(*imagePullStormCheck)
	// Sweep 1 pauses depFlux (records FluxPatchGate sighting #1).
	_ = probetest.Drive(t, t.Context(), pFlux, chkFlux)
	// M9: inside imagePullRecoveryCooldown, reverting spec.paused=false must NOT thrash a re-pause.
	reverted, _ := csFlux.AppsV1().Deployments("apps").Get(t.Context(), "flux-api", metav1.GetOptions{})
	reverted.Spec.Paused = false
	_, _ = csFlux.AppsV1().Deployments("apps").Update(t.Context(), reverted, metav1.UpdateOptions{})
	pFlux.InvalidateDeployments(t.Context())
	base = base.Add(time.Minute)
	_ = probetest.Drive(t, t.Context(), pFlux, chkFlux)
	if stillUnpaused, _ := csFlux.AppsV1().Deployments("apps").Get(t.Context(), "flux-api", metav1.GetOptions{}); stillUnpaused.Spec.Paused {
		t.Fatal("M9: expected pause cooldown to suppress immediate re-pause inside 15m")
	}
	// Advance past 15m pause cooldown (still inside 30m Flux window) -> Sweep 3 hits FluxPatchGate with FluxKind="deployment".
	base = base.Add(imagePullRecoveryCooldown)
	_ = probetest.Drive(t, t.Context(), pFlux, chkFlux)
	if gotFluxKind != "deployment" {
		t.Fatalf("FluxKind = %q, want lowercase \"deployment\"", gotFluxKind)
	}
}

func TestImagePullStormM9RateLimitedPodNotDeletedAsTransient(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", "true")
	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	pod429 := imagePullWaitingPod("apps", "api-429-0", "ImagePullBackOff",
		"429 Too Many Requests", 20*time.Minute)
	pod429.UID = "u-429-pod"
	pod429.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-429-rs", Controller: ptr.To(true),
	}}
	cs := fake.NewSimpleClientset(pod429)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, now)
	chk := NewImagePullStormCheck(p).(*imagePullStormCheck)

	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, now.Add(15*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), pod429.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("M9: rate-limited 429 pod must NOT be deleted as transient: %v", err)
	}
}

func TestImagePullStormMultiNSRegistryAuthFreezeAndRecovery(t *testing.T) {
	t.Cleanup(func() {
		registryAuthFreezeGauge.Reset()
		imagePullBackoffPodsGauge.Reset()
		registryPullOutageGauge.Set(0)
	})

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	makeAuthPod := func(ns, name, ownerKind, ownerName, image, msg string) *corev1.Pod {
		p := imagePullWaitingPod(ns, name, "ImagePullBackOff", msg, 3*time.Minute)
		p.Spec.Containers = []corev1.Container{{Name: p.Status.ContainerStatuses[0].Name, Image: image}}
		if ownerKind != "" {
			p.OwnerReferences = []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: ownerKind, Name: ownerName, Controller: ptr.To(true),
			}}
		}
		return p
	}

	t.Run("single namespace 401/403 does not trigger cluster freeze", func(t *testing.T) {
		p1 := makeAuthPod("team-a", "api-1", "Deployment", "api", "registry.example.com/team/api:v1",
			"unexpected status from GET request: 401 Unauthorized")
		p2 := makeAuthPod("team-a", "worker-1", "Deployment", "worker", "registry.example.com/team/worker:v1",
			"unexpected status from GET request: 403 Forbidden")
		cs := fake.NewSimpleClientset(p1, p2)
		pol := heal.NewPolicy()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = pol
		probetest.FreezeNow(p, now)

		_ = probetest.Drive(t, t.Context(), p, NewImagePullStormCheck(p))
		if regs := pol.DegradedRegistries(now); len(regs) != 0 {
			t.Fatalf("single-namespace 401/403 must not freeze cluster, got %v", regs)
		}
	})

	t.Run("multi-namespace 401/403 on same registry activates freeze and clears on calm sweep", func(t *testing.T) {
		p1 := makeAuthPod("team-a", "api-1", "StatefulSet", "api", "registry.example.com/team/api:v1",
			"failed to authorize: 401 Unauthorized")
		p2 := makeAuthPod("team-b", "worker-1", "DaemonSet", "worker", "registry.example.com/team/worker:v2",
			"pull access denied: 403 Forbidden")
		cs := fake.NewSimpleClientset(p1, p2)
		pol := heal.NewPolicy()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = pol
		probetest.FreezeNow(p, now)
		chk := NewImagePullStormCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		if !pol.IsRegistryAuthDegraded("registry.example.com", now) {
			t.Fatal("expected registry.example.com degraded after >=2 workloads across >=2 namespaces hit 401/403")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_registry_auth_freeze",
			map[string]string{"registry": "registry.example.com"}); !ok || v != 1 {
			t.Fatalf("expected registry_auth_freeze gauge=1, got (%v, %v)", v, ok)
		}

		cachedSameReg := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-c", Name: "cached-svc"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "svc", Image: "registry.example.com/team/svc:v1"}},
			},
		}
		cachedOtherReg := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-c", Name: "other-svc"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "svc", Image: "ghcr.io/org/svc:v1"}},
			},
		}
		if !pol.RegistryFreezeBlocksPod(cachedSameReg, now) {
			t.Fatal("expected RegistryFreezeBlocksPod to block cached pod on degraded registry")
		}
		if pol.RegistryFreezeBlocksPod(cachedOtherReg, now) {
			t.Fatal("expected RegistryFreezeBlocksPod not to block pod on healthy registry")
		}

		// Recover pods -> calm sweep clears degraded registry and deletes gauge.
		for _, pair := range []struct{ ns, name string }{{"team-a", "api-1"}, {"team-b", "worker-1"}} {
			pod, _ := cs.CoreV1().Pods(pair.ns).Get(t.Context(), pair.name, metav1.GetOptions{})
			pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
			_, _ = cs.CoreV1().Pods(pair.ns).UpdateStatus(t.Context(), pod, metav1.UpdateOptions{})
		}
		now = now.Add(5 * time.Minute)
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if pol.IsRegistryAuthDegraded("registry.example.com", now) {
			t.Fatal("expected calm sweep to clear degraded registry freeze")
		}
		if pol.RegistryFreezeBlocksPod(cachedSameReg, now) {
			t.Fatal("expected cached pod unblocked after calm sweep")
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_registry_auth_freeze",
			map[string]string{"registry": "registry.example.com"}); ok {
			t.Fatal("expected registry_auth_freeze gauge series deleted after calm sweep")
		}
	})

	t.Run("disabled via NODE_AUTOMATION_REGISTRY_AUTH_FREEZE_ENABLED=false", func(t *testing.T) {
		t.Setenv(envRegistryAuthFreezeEnabled, "false")
		p1 := makeAuthPod("team-a", "api-1", "StatefulSet", "api", "registry.example.com/team/api:v1", "401 Unauthorized")
		p2 := makeAuthPod("team-b", "worker-1", "DaemonSet", "worker", "registry.example.com/team/worker:v2", "403 Forbidden")
		cs := fake.NewSimpleClientset(p1, p2)
		pol := heal.NewPolicy()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = pol
		probetest.FreezeNow(p, now)

		_ = probetest.Drive(t, t.Context(), p, NewImagePullStormCheck(p))
		if len(pol.DegradedRegistries(now)) != 0 {
			t.Fatal("disabled freeze gate must not mark registries degraded")
		}
	})
}
