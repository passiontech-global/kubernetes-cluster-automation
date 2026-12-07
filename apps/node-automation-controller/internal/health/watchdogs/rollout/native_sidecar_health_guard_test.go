// native_sidecar_health_guard_test.go — unit and race tests for
// native-sidecar-health-guard (startup_wedge, silent_oom_loop, termination_hang,
// workload label normalization, opt-in /resize + DeletePodHeal fallback,
// standalone/DB-quorum exclusions, dry-run, and gauge cleanup).
package rollout

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func nativeSidecarMakePod(ns, name, workloadRS, sidecar string, age time.Duration, now time.Time) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			InitContainers: []corev1.Container{
				{
					Name:          sidecar,
					Image:         "envoy:1.30",
					RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways),
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
						Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
					},
				},
			},
			Containers: []corev1.Container{
				{Name: "app", Image: "app:v1"},
			},
		},
		Status: corev1.PodStatus{
			Phase:     corev1.PodRunning,
			StartTime: ptr.To(metav1.NewTime(now.Add(-age))),
		},
	}
	if workloadRS != "" {
		p.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       workloadRS,
				UID:        types.UID("uid-rs-" + workloadRS),
				Controller: ptr.To(true),
			},
		}
	}
	return p
}

func nativeSidecarReadyNode(name string) *corev1.Node {
	n := probetest.ReadyWorkerNode(name, "", 0, false)
	n.Status.Allocatable = corev1.ResourceList{
		corev1.ResourceMemory: resource.MustParse("16Gi"),
	}
	return n
}

func TestNativeSidecarHealthyAndRegularInitIgnored(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	healthy := nativeSidecarMakePod("apps", "api-6f7b9c8d4-abc12", "api-6f7b9c8d4", "proxy", 30*time.Minute, now)
	healthy.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name:    "proxy",
			Started: ptr.To(true),
			Ready:   true,
			State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-30 * time.Minute))}},
		},
	}
	healthy.Status.ContainerStatuses = []corev1.ContainerStatus{
		{
			Name:    "app",
			Started: ptr.To(true),
			Ready:   true,
			State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-29 * time.Minute))}},
		},
	}

	// Regular initContainer (no restartPolicy: Always) stuck must NOT be flagged.
	regInit := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "worker-xyz",
			UID:               "uid-reg",
			CreationTimestamp: metav1.NewTime(now.Add(-45 * time.Minute)),
		},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "migrate", Image: "migrate:v1"}},
			Containers:     []corev1.Container{{Name: "app", Image: "app:v1"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "migrate", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
			},
		},
	}

	cs := fake.NewSimpleClientset(healthy, regInit)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNativeSidecarHealthGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected healthy Pass, got %+v", res)
	}
}

func TestNativeSidecarStartupWedgeAndPrecedingInitOrder(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Too young (5m < 10m) — should not flag yet.
	young := nativeSidecarMakePod("apps", "young-6f7b9c8d4-x1", "young-6f7b9c8d4", "sidecar", 5*time.Minute, now)
	young.Status.Phase = corev1.PodPending
	young.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name:    "sidecar",
			Started: ptr.To(false),
			Ready:   false,
			State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-5 * time.Minute))}},
		},
	}

	// Wedged >=10m blocking main container -> MUST flag with normalized workload "web".
	wedged := nativeSidecarMakePod("apps", "web-7d8f9a1b2-k9m2p", "web-7d8f9a1b2", "istio-proxy", 15*time.Minute, now)
	wedged.Status.Phase = corev1.PodPending
	wedged.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name:    "istio-proxy",
			Started: ptr.To(false),
			Ready:   false,
			State:   corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		},
	}

	// Earlier regular initContainer stuck; native sidecar only in PodInitializing -> do NOT blame sidecar.
	blockedEarlier := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "earlier-init-1",
			UID:               "uid-earlier",
			CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
		},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: "wait-db", Image: "busybox"},
				{Name: "mesh", Image: "envoy", RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways)},
			},
			Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
		},
		Status: corev1.PodStatus{
			Phase:     corev1.PodPending,
			StartTime: ptr.To(metav1.NewTime(now.Add(-20 * time.Minute))),
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "wait-db", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-20 * time.Minute))}}},
				{Name: "mesh", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}}},
			},
		},
	}

	cs := fake.NewSimpleClientset(young, wedged, blockedEarlier)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNativeSidecarHealthGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected startup_wedge failure, got %+v", res)
	}
	if !strings.Contains(res.Why, "apps/web[istio-proxy]") || !strings.Contains(res.Why, "startup_wedge") {
		t.Fatalf("unexpected Why: %s", res.Why)
	}
	if strings.Contains(res.Why, "web-7d8f9a1b2-k9m2p") {
		t.Fatalf("Why must not leak raw pod name: %s", res.Why)
	}
	m := probetest.FindMetric(t, "node_automation_native_sidecar_unhealthy", map[string]string{
		"namespace": "apps",
		"workload":  "web",
		"sidecar":   "istio-proxy",
		"reason":    "startup_wedge",
	})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected startup_wedge metric=1 for normalized workload 'web', got %v", m)
	}
	// Ensure no heal ran when opt-in env is false.
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), wedged.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("pod should not be deleted when heal disabled: %v", err)
	}
	// Warning event emitted.
	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != nativeSidecarEventReason {
		t.Fatalf("expected 1 Warning Event, got %+v (err=%v)", evs.Items, err)
	}

	// Recover pod and verify gauge series is deleted.
	wedged.Status.Phase = corev1.PodRunning
	wedged.Status.InitContainerStatuses[0] = corev1.ContainerStatus{
		Name: "istio-proxy", Started: ptr.To(true), Ready: true,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}
	wedged.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), wedged, metav1.UpdateOptions{})
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
	if m2 := probetest.FindMetric(t, "node_automation_native_sidecar_unhealthy", map[string]string{
		"namespace": "apps", "workload": "web", "sidecar": "istio-proxy", "reason": "startup_wedge",
	}); m2 != nil {
		t.Fatalf("expected recovered metric deleted, got %v", m2)
	}
}

func TestNativeSidecarSilentOOMLoopAndTerminationHang(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Pod created 15m ago with 2 OOMKills on sidecar while main stays Running+Ready.
	oomPod := nativeSidecarMakePod("apps", "orders-5c6d7e8f9-p1", "orders-5c6d7e8f9", "vault-agent", 15*time.Minute, now)
	oomPod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name:         "vault-agent",
			RestartCount: 2,
			Started:      ptr.To(true),
			Ready:        true,
			State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-2 * time.Minute))}},
			LastTerminationState: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{
					Reason:     "OOMKilled",
					ExitCode:   137,
					FinishedAt: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
			},
		},
	}
	oomPod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{
			Name:    "app",
			Started: ptr.To(true),
			Ready:   true,
			State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-14 * time.Minute))}},
		},
	}

	// Job pod whose main container terminated 3m ago, while sidecar stays Running.
	jobPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "batch",
			Name:              "nightly-etl-abcde",
			UID:               "uid-job-pod",
			CreationTimestamp: metav1.NewTime(now.Add(-10 * time.Minute)),
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: "batch/v1", Kind: "Job", Name: "nightly-etl", Controller: ptr.To(true)},
			},
		},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: "cloudsql-proxy", Image: "proxy:v1", RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways)},
			},
			Containers: []corev1.Container{{Name: "etl", Image: "etl:v1"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "cloudsql-proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-10 * time.Minute))}}},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "etl", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, FinishedAt: metav1.NewTime(now.Add(-3 * time.Minute))}}},
			},
		},
	}

	// Pod with DeletionTimestamp set 3m ago while sidecar stays Running.
	delPod := nativeSidecarMakePod("apps", "worker-1", "", "log-shipper", 20*time.Minute, now)
	delPod.Labels = map[string]string{"app.kubernetes.io/name": "worker"}
	delPod.DeletionTimestamp = ptr.To(metav1.NewTime(now.Add(-3 * time.Minute)))
	delPod.Finalizers = []string{"kubernetes"}
	delPod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "log-shipper", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-20 * time.Minute))}}},
	}

	cs := fake.NewSimpleClientset(oomPod, jobPod, delPod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNativeSidecarHealthGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failures, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_native_sidecar_unhealthy", map[string]string{
		"namespace": "apps", "workload": "orders", "sidecar": "vault-agent", "reason": "silent_oom_loop",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected silent_oom_loop metric=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_native_sidecar_unhealthy", map[string]string{
		"namespace": "batch", "workload": "nightly-etl", "sidecar": "cloudsql-proxy", "reason": "termination_hang",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected job termination_hang metric=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_native_sidecar_unhealthy", map[string]string{
		"namespace": "apps", "workload": "worker", "sidecar": "log-shipper", "reason": "termination_hang",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected DeletionTimestamp termination_hang metric=1, got %v", m)
	}

	// Clean up gauges after test.
	_ = cs.CoreV1().Pods("apps").Delete(t.Context(), oomPod.Name, metav1.DeleteOptions{})
	_ = cs.CoreV1().Pods("batch").Delete(t.Context(), jobPod.Name, metav1.DeleteOptions{})
	_ = cs.CoreV1().Pods("apps").Delete(t.Context(), delPod.Name, metav1.DeleteOptions{})
	_ = probetest.Drive(t, t.Context(), p, chk)
}

func TestNativeSidecarOptInHealResizeAndFallbackAndExclusions(t *testing.T) {
	t.Setenv(nativeSidecarHealEnv, "true")
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1) Pod eligible for /resize (+25%: 128Mi -> 160Mi).
	resizePod := nativeSidecarMakePod("apps", "billing-6f7b9c8d4-r1", "billing-6f7b9c8d4", "proxy", 15*time.Minute, now)
	resizePod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name: "proxy", RestartCount: 2, Started: ptr.To(true), Ready: true,
			State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", FinishedAt: metav1.NewTime(now.Add(-1 * time.Minute))}},
		},
	}
	resizePod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}

	// 2) Controller-owned wedged pod -> should be evicted via EvictPodHeal when >=1 Ready sibling exists.
	bouncePod := nativeSidecarMakePod("apps", "checkout-6f7b9c8d4-b1", "checkout-6f7b9c8d4", "proxy", 15*time.Minute, now)
	bouncePod.Status.Phase = corev1.PodPending
	bouncePod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(false), Ready: false, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}
	bounceSibling := nativeSidecarMakePod("apps", "checkout-6f7b9c8d4-b2", "checkout-6f7b9c8d4", "proxy", 30*time.Minute, now)
	bounceSibling.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	bounceSibling.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	bounceSibling.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}

	// 3) Standalone wedged pod -> NEVER deleted.
	standalonePod := nativeSidecarMakePod("apps", "standalone-1", "", "proxy", 15*time.Minute, now)
	standalonePod.Status.Phase = corev1.PodPending
	standalonePod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(false), Ready: false, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}

	// 4) DB quorum wedged pod -> NEVER deleted.
	dbPod := nativeSidecarMakePod("db", "pg-cluster-1", "pg-cluster", "backup-agent", 15*time.Minute, now)
	dbPod.OwnerReferences[0].Kind = "StatefulSet"
	dbPod.Labels = map[string]string{"app.kubernetes.io/name": "percona"}
	dbPod.Status.Phase = corev1.PodPending
	dbPod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "backup-agent", Started: ptr.To(false), Ready: false, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}

	// 5) Dry-run annotated pod -> resize suppressed, NOT deleted.
	dryPod := nativeSidecarMakePod("apps", "dry-6f7b9c8d4-d1", "dry-6f7b9c8d4", "proxy", 15*time.Minute, now)
	dryPod.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
	dryPod.Status.InitContainerStatuses = resizePod.Status.InitContainerStatuses
	dryPod.Status.ContainerStatuses = resizePod.Status.ContainerStatuses

	cs := fake.NewSimpleClientset(nativeSidecarReadyNode("worker-1"), resizePod, bouncePod, bounceSibling, standalonePod, dbPod, dryPod)
	var resizePatches [][]byte
	var evictedNames []string
	cs.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if pa.GetSubresource() == "resize" {
			resizePatches = append(resizePatches, pa.GetPatch())
			return true, nil, nil
		}
		return false, nil, nil
	})
	cs.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "eviction" {
			ca := action.(k8stesting.CreateAction)
			evictedNames = append(evictedNames, ca.GetObject().(metav1.Object).GetName())
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNativeSidecarHealthGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected check failure when unhealthy pods present")
	}

	// Verify /resize patch applied ONLY for resizePod (not dryPod) and targeted initContainers with 160Mi.
	if len(resizePatches) != 1 {
		t.Fatalf("expected 1 resize patch, got %d", len(resizePatches))
	}
	var parsed map[string]any
	if err := json.Unmarshal(resizePatches[0], &parsed); err != nil {
		t.Fatalf("unmarshal resize patch: %v", err)
	}
	specMap := parsed["spec"].(map[string]any)
	ics := specMap["initContainers"].([]any)
	ic0 := ics[0].(map[string]any)
	resMap := ic0["resources"].(map[string]any)["limits"].(map[string]any)
	if resMap["memory"] != "160Mi" {
		t.Fatalf("expected +25%% resize to 160Mi, got %v", resMap["memory"])
	}

	// Verify bouncePod was evicted, while standalonePod, dbPod, dryPod were neither deleted nor evicted.
	if len(evictedNames) != 1 || evictedNames[0] != bouncePod.Name {
		t.Fatalf("expected only %s evicted, got %v", bouncePod.Name, evictedNames)
	}
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), standalonePod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("standalonePod must NEVER be deleted: %v", err)
	}
	if _, err := cs.CoreV1().Pods("db").Get(t.Context(), dbPod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("DB quorum pod must NEVER be deleted: %v", err)
	}
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), dryPod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run pod must NEVER be deleted: %v", err)
	}

	// Test /resize unsupported (422) -> falls back to EvictPodHeal on controller-owned pod with Ready sibling.
	resizeSibling := nativeSidecarMakePod("apps", "billing-6f7b9c8d4-r2", "billing-6f7b9c8d4", "proxy", 30*time.Minute, now)
	resizeSibling.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	resizeSibling.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	resizeSibling.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	cs2 := fake.NewSimpleClientset(nativeSidecarReadyNode("worker-1"), resizePod, resizeSibling)
	var fallbackEvicted []string
	cs2.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if pa.GetSubresource() == "resize" {
			return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
				Status:  metav1.StatusFailure,
				Code:    http.StatusUnprocessableEntity,
				Reason:  metav1.StatusReasonInvalid,
				Message: "resize initContainers unsupported",
			}}
		}
		return false, nil, nil
	})
	cs2.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "eviction" {
			ca := action.(k8stesting.CreateAction)
			fallbackEvicted = append(fallbackEvicted, ca.GetObject().(metav1.Object).GetName())
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})
	p2 := probetest.NewDeps(cs2, probetest.OpDyn())
	chkP2 := NewNativeSidecarHealthGuardCheck(p2)
	probetest.FreezeNow(p2, now)
	_ = probetest.Drive(t, t.Context(), p2, chkP2)
	if len(fallbackEvicted) != 1 || fallbackEvicted[0] != resizePod.Name {
		t.Fatalf("expected fallback EvictPodHeal on %s when /resize returns 422, got %v", resizePod.Name, fallbackEvicted)
	}

	// Verify 2x cap helper directly.
	orig := resource.MustParse("128Mi")
	cur := resource.MustParse("220Mi")
	capped := probefw.ComputeResizedLimit(corev1.ResourceMemory, cur, orig, nativeSidecarOneMiB, nativeSidecarOneMiB, nativeSidecarMaxMultiplier)
	if capped.String() != "256Mi" {
		t.Fatalf("expected 2x cap at 256Mi, got %s", capped.String())
	}
	_ = schema.GroupVersionResource{}
	_ = probefw.Result{}
}

func TestNativeSidecarSystemNSAndSiblingAndDaemonSetScopeGuards(t *testing.T) {
	t.Setenv(nativeSidecarHealEnv, "true")
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1. Protected system namespace pods are NEVER resized or evicted even with Ready siblings.
	sysPod1 := nativeSidecarMakePod("kube-system", "cilium-envoy-1", "cilium-envoy", "proxy", 15*time.Minute, now)
	sysPod1.OwnerReferences[0].Kind = "DaemonSet"
	sysPod1.Spec.NodeName = "worker-1"
	sysPod1.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{
			Name: "proxy", RestartCount: 2, Started: ptr.To(true), Ready: true,
			State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", FinishedAt: metav1.NewTime(now.Add(-1 * time.Minute))}},
		},
	}
	sysPod1.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	sysPod2 := sysPod1.DeepCopy()
	sysPod2.Name = "cilium-envoy-2"
	sysPod2.UID = "uid-cilium-envoy-2"
	sysPod2.Spec.NodeName = "worker-2"
	sysPod2.Status.InitContainerStatuses[0].RestartCount = 0
	sysPod2.Status.InitContainerStatuses[0].LastTerminationState = corev1.ContainerState{}

	// 2. Sole-replica Deployment/ReplicaSet pod (0 Ready siblings) is NEVER evicted.
	solePod := nativeSidecarMakePod("apps", "sole-rs-1", "sole-rs", "proxy", 15*time.Minute, now)
	solePod.Status.Phase = corev1.PodPending
	solePod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(false), Ready: false, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
	}

	// 3. DaemonSet pod in non-system ns uses ScopeForPodOwner -> ScopeNode:
	// cordoning an unrelated node (worker-9) blocks Deployment eviction (ScopeAny)
	// while still allowing DaemonSet eviction on worker-1 (when >=1 Ready sibling exists).
	unrelatedCordoned := nativeSidecarReadyNode("worker-9")
	unrelatedCordoned.Spec.Unschedulable = true
	dsReady := nativeSidecarMakePod("apps", "ds-agent-ready", "ds-agent", "proxy", 30*time.Minute, now)
	dsReady.OwnerReferences[0].Kind = "DaemonSet"
	dsReady.Spec.NodeName = "worker-0"
	dsReady.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	dsReady.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	dsReady.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}
	dsBad := nativeSidecarMakePod("apps", "ds-agent-n1", "ds-agent", "proxy", 15*time.Minute, now)
	dsBad.OwnerReferences[0].Kind = "DaemonSet"
	dsBad.Spec.NodeName = "worker-1"
	dsBad.Status.Phase = corev1.PodPending
	dsBad.Status.InitContainerStatuses = solePod.Status.InitContainerStatuses

	depReady := nativeSidecarMakePod("apps", "web-rs-ready", "web-rs", "proxy", 30*time.Minute, now)
	depReady.Spec.NodeName = "worker-0"
	depReady.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	depReady.Status.InitContainerStatuses = dsReady.Status.InitContainerStatuses
	depReady.Status.ContainerStatuses = dsReady.Status.ContainerStatuses
	depBad := nativeSidecarMakePod("apps", "web-rs-bad", "web-rs", "proxy", 15*time.Minute, now)
	depBad.Spec.NodeName = "worker-1"
	depBad.Status.Phase = corev1.PodPending
	depBad.Status.InitContainerStatuses = solePod.Status.InitContainerStatuses

	cs := fake.NewSimpleClientset(nativeSidecarReadyNode("worker-0"), nativeSidecarReadyNode("worker-1"), unrelatedCordoned, sysPod1, sysPod2, solePod, dsReady, dsBad, depReady, depBad)
	var resized []string
	var evicted []string
	cs.PrependReactor("patch", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if pa.GetSubresource() == "resize" {
			resized = append(resized, pa.GetNamespace()+"/"+pa.GetName())
			return true, nil, nil
		}
		return false, nil, nil
	})
	cs.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "eviction" {
			ca := action.(k8stesting.CreateAction)
			mo := ca.GetObject().(metav1.Object)
			evicted = append(evicted, mo.GetNamespace()+"/"+mo.GetName())
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNativeSidecarHealthGuardCheck(p)
	probetest.FreezeNow(p, now)
	_ = probetest.Drive(t, t.Context(), p, chk)

	if len(resized) != 0 {
		t.Fatalf("protected system namespace pod must never be resized, got %v", resized)
	}
	if len(evicted) != 1 || evicted[0] != "apps/ds-agent-n1" {
		t.Fatalf("expected only DaemonSet pod apps/ds-agent-n1 evicted (ScopeNode ignores unrelated cordoned node, solePod/kube-system/Deployment excluded), got %v", evicted)
	}
}

func TestNativeSidecarHealthGuardSkipsProtectedAndHostedCPNamespaces(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	t.Setenv("NODE_AUTOMATION_NATIVE_SIDECAR_HEAL_ENABLED", "true")

	var objects []runtime.Object
	objects = append(objects, nativeSidecarReadyNode("worker-0"))
	for _, ns := range []string{"k0smotron", "capi-system", "kmc-nonprod"} {
		for _, suffix := range []string{"0", "1"} {
			p := nativeSidecarMakePod(ns, "cp-"+suffix, "cp-rs", "envoy", 15*time.Minute, now)
			p.Spec.NodeName = "worker-0"
			p.Status.Phase = corev1.PodPending
			p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: true}}
			p.Status.InitContainerStatuses = []corev1.ContainerStatus{{
				Name:    "envoy",
				Ready:   false,
				Started: ptr.To(true),
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137},
				},
			}}
			objects = append(objects, p)
		}
	}

	cs := fake.NewSimpleClientset(objects...)
	var touched []string
	cs.PrependReactor("patch", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		pa := a.(k8stesting.PatchAction)
		touched = append(touched, pa.GetNamespace()+"/"+pa.GetName())
		return true, nil, nil
	})
	cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			ca := a.(k8stesting.CreateAction)
			mo := ca.GetObject().(metav1.Object)
			touched = append(touched, mo.GetNamespace()+"/"+mo.GetName())
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewNativeSidecarHealthGuardCheck(p)
	_ = probetest.Drive(t, t.Context(), p, chk)
	if len(touched) != 0 {
		t.Fatalf("k0smotron/capi-system/kmc-* pods must never be restarted or resized, got %v", touched)
	}
}

func TestNativeSidecarH5ActiveResizePendingAndCapReachedCooldown(t *testing.T) {
	t.Run("ResizeActivePending skips bounce without evicting", func(t *testing.T) {
		t.Setenv(nativeSidecarHealEnv, "true")
		now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

		pod := nativeSidecarMakePod("apps", "web-6f7b9c8d4-p1", "web-6f7b9c8d4", "proxy", 15*time.Minute, now)
		pod.Status.Conditions = []corev1.PodCondition{{
			Type:   corev1.PodResizePending,
			Status: corev1.ConditionTrue,
			Reason: "Infeasible",
		}}
		pod.Status.InitContainerStatuses = []corev1.ContainerStatus{{
			Name: "proxy", RestartCount: 2, Started: ptr.To(true), Ready: true,
			State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", FinishedAt: metav1.NewTime(now.Add(-1 * time.Minute))}},
		}}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}
		sibling := nativeSidecarMakePod("apps", "web-6f7b9c8d4-p2", "web-6f7b9c8d4", "proxy", 30*time.Minute, now)
		sibling.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		sibling.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		sibling.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}

		cs := fake.NewSimpleClientset(nativeSidecarReadyNode("worker-1"), pod, sibling)
		var evicted []string
		cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted = append(evicted, a.(k8stesting.CreateAction).GetObject().(metav1.Object).GetName())
				return true, a.(k8stesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, NewNativeSidecarHealthGuardCheck(p))
		if len(evicted) != 0 {
			t.Fatalf("H5 expected 0 evictions on ResizeActivePending, got %v", evicted)
		}
	})

	t.Run("ResizeCapReached honors resize cooldown before eviction fallback", func(t *testing.T) {
		t.Setenv(nativeSidecarHealEnv, "true")
		now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

		pod := nativeSidecarMakePod("apps", "api-6f7b9c8d4-c1", "api-6f7b9c8d4", "proxy", 15*time.Minute, now)
		pod.Annotations = map[string]string{nativeSidecarAnnoOrigLimit: "128Mi"}
		pod.Spec.InitContainers[0].Resources.Limits[corev1.ResourceMemory] = resource.MustParse("256Mi")
		pod.Spec.InitContainers[0].Resources.Requests[corev1.ResourceMemory] = resource.MustParse("256Mi")
		pod.Status.InitContainerStatuses = []corev1.ContainerStatus{{
			Name: "proxy", RestartCount: 2, Started: ptr.To(true), Ready: true,
			State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", FinishedAt: metav1.NewTime(now.Add(-1 * time.Minute))}},
		}}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}
		sibling := nativeSidecarMakePod("apps", "api-6f7b9c8d4-c2", "api-6f7b9c8d4", "proxy", 30*time.Minute, now)
		sibling.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		sibling.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "proxy", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		sibling.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Started: ptr.To(true), Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}

		cs := fake.NewSimpleClientset(nativeSidecarReadyNode("worker-1"), pod, sibling)
		var evicted []string
		cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted = append(evicted, a.(k8stesting.CreateAction).GetObject().(metav1.Object).GetName())
				return true, a.(k8stesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNativeSidecarHealthGuardCheck(p).(*nativeSidecarHealthGuardCheck)

		// Active resize cooldown -> cap reached must skip fallback bounce.
		resizeKey := probefw.SelfHealKey(CheckNameNativeSidecarHealthGuard, "apps/api-6f7b9c8d4-c1/proxy")
		chk.Heals.Stamp(resizeKey, now.Add(-5*time.Minute))
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evicted) != 0 {
			t.Fatalf("H5 expected 0 evictions while resize cooldown active, got %v", evicted)
		}

		// After resize cooldown expires (still inside 30m OOM window) -> falls back to EvictPodHeal.
		probetest.FreezeNow(p, now.Add(nativeSidecarCooldown-4*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evicted) != 1 || evicted[0] != "api-6f7b9c8d4-c1" {
			t.Fatalf("H5 expected fallback eviction after cooldown expired, got %v", evicted)
		}
	})
}
