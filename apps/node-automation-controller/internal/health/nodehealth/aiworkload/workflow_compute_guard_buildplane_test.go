package aiworkload

import (
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestWorkflowComputeGuardBuildPlanePresenceGate(t *testing.T) {
	metrics.BuildPlaneDegraded.Reset()
	t.Cleanup(metrics.BuildPlaneDegraded.Reset)

	var promHits atomic.Int32
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer promSrv.Close()

	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	})
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()

	res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected PASS with no build-plane pods, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL calls when no Concourse pods exist, got %d", promHits.Load())
	}
}

func TestWorkflowComputeGuardBuildPlaneConcourseBuildkitNativeLink(t *testing.T) {
	metrics.BuildPlaneDegraded.Reset()
	t.Cleanup(metrics.BuildPlaneDegraded.Reset)

	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	var stalledVal atomic.Int32
	stalledVal.Store(2)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		var result []map[string]any
		if strings.Contains(q, `concourse_workers{state="stalled"} > 0`) &&
			strings.Contains(q, `concourse_workers_registered{state="stalled"} > 0`) &&
			stalledVal.Load() > 0 {
			result = []map[string]any{{
				"metric": map[string]string{"state": "stalled"},
				"value":  []any{1700000000, "2"},
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "vector", "result": result},
		})
		_, _ = w.Write(body)
	}))
	defer promSrv.Close()

	concoursePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "concourse", Name: "concourse-web-0", UID: types.UID("p-cc")},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	buildkitPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ci",
			Name:              "buildkitd-0",
			UID:               types.UID("p-bk"),
			CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "buildkitd",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"},
				},
			}},
		},
	}
	buildkitDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "buildkitd", UID: types.UID("d-bk")},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(3))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
	}
	nativelinkPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ci",
			Name:              "nativelink-worker-abc",
			UID:               types.UID("p-nl"),
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "nativelink"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "nativelink",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}},
		},
	}

	cs := fake.NewSimpleClientset(concoursePod, buildkitPod, buildkitDep, nativelinkPod)
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()
	probetest.FreezeNow(p, now)

	chk := NewWorkflowComputeGuardCheck(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without Infra error, got %+v", res)
	}

	wantSeries := [][2]string{
		{wfCompBPComponentConcourse, wfCompBPReasonWorkersStalled},
		{wfCompBPComponentBuildkitd, wfCompBPReasonOOMKilled},
		{wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall},
		{wfCompBPComponentNativeLink, wfCompBPReasonCrashLoop},
		{wfCompBPComponentNativeLink, wfCompBPReasonReadyShortfall},
	}
	for _, s := range wantSeries {
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(s[0], s[1])); got != 1 {
			t.Fatalf("BuildPlaneDegraded{%s,%s} = %v, want 1", s[0], s[1], got)
		}
	}

	// Strictly observe-only: zero delete/patch/update calls.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || act.GetVerb() == "patch" || act.GetVerb() == "update" {
			t.Fatalf("observe-only build-plane guard mutated resource: %+v", act)
		}
	}

	// Verify BuildPlaneDegraded Warning events emitted.
	ciEvs, err := cs.EventsV1().Events("ci").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list ci events: %v", err)
	}
	ccEvs, err := cs.EventsV1().Events("concourse").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list concourse events: %v", err)
	}
	if len(ciEvs.Items)+len(ccEvs.Items) < len(wantSeries) {
		t.Fatalf("expected >=%d BuildPlaneDegraded events, got %d", len(wantSeries), len(ciEvs.Items)+len(ccEvs.Items))
	}

	// Recovery clears all gauges cleanly.
	stalledVal.Store(0)
	buildkitDep.Status.ReadyReplicas = 3
	_, _ = cs.AppsV1().Deployments("ci").Update(t.Context(), buildkitDep, metav1.UpdateOptions{})
	buildkitPod.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
	}
	_, _ = cs.CoreV1().Pods("ci").Update(t.Context(), buildkitPod, metav1.UpdateOptions{})
	nativelinkPod.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
	}
	_, _ = cs.CoreV1().Pods("ci").Update(t.Context(), nativelinkPod, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(10*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	for _, s := range wantSeries {
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(s[0], s[1])); got != 0 {
			t.Fatalf("expected BuildPlaneDegraded{%s,%s} pruned (0), got %v", s[0], s[1], got)
		}
	}
}

func TestWorkflowComputeGuardBuildPlaneOOMRecencyAndStockConcourseMetric(t *testing.T) {
	metrics.BuildPlaneDegraded.Reset()
	t.Cleanup(metrics.BuildPlaneDegraded.Reset)

	now := time.Date(2026, 12, 20, 16, 30, 0, 0, time.UTC)

	var lastQuery atomic.Value
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		lastQuery.Store(q)
		var result []map[string]any
		if strings.Contains(q, `concourse_workers{state="stalled"} > 0`) {
			result = []map[string]any{{
				"metric": map[string]string{"state": "stalled"},
				"value":  []any{1700000000, "1"},
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "vector", "result": result},
		})
		_, _ = w.Write(body)
	}))
	defer promSrv.Close()

	concoursePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "concourse", Name: "concourse-web-0", UID: types.UID("p-cc-rec")},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Stale OOMKilled (2h ago) on recovered Ready buildkitd pod -> must NOT trigger oom_killed.
	staleBuildkitPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ci",
			Name:              "buildkitd-0",
			UID:               types.UID("p-bk-stale"),
			CreationTimestamp: metav1.NewTime(now.Add(-4 * time.Hour)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "buildkitd",
				Ready: true,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(now.Add(-2 * time.Hour)),
					},
				},
			}},
		},
	}

	// Recent OOMKilled (5m ago) on nativelink pod -> MUST trigger oom_killed.
	recentNativeLinkPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ci",
			Name:              "nativelink-worker-0",
			UID:               types.UID("p-nl-recent"),
			CreationTimestamp: metav1.NewTime(now.Add(-4 * time.Hour)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "nativelink"}}},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "nativelink",
				Ready: true,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(now.Add(-5 * time.Minute)),
					},
				},
			}},
		},
	}

	cs := fake.NewSimpleClientset(concoursePod, staleBuildkitPod, recentNativeLinkPod)
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for stock Concourse stalled workers + recent nativelink OOM, got %+v", res)
	}

	gotQ, _ := lastQuery.Load().(string)
	wantQ := `concourse_workers{state="stalled"} > 0 or concourse_workers_registered{state="stalled"} > 0`
	if gotQ != wantQ {
		t.Fatalf("Concourse PromQL = %q, want %q", gotQ, wantQ)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentConcourse, wfCompBPReasonWorkersStalled)); got != 1 {
		t.Fatalf("concourse workers_stalled = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonOOMKilled)); got != 0 {
		t.Fatalf("2h-old buildkitd OOMKilled must NOT trigger oom_killed, got %v", got)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentNativeLink, wfCompBPReasonOOMKilled)); got != 1 {
		t.Fatalf("5m-old nativelink OOMKilled MUST trigger oom_killed, got %v", got)
	}
}

func TestWorkflowComputeGuardBuildPlaneScopedReadinessAndDeploymentTemplate(t *testing.T) {
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)

	t.Run("healthy buildkitd Deployment does not suppress unready StatefulSet pod in same namespace", func(t *testing.T) {
		metrics.BuildPlaneDegraded.Reset()
		t.Cleanup(metrics.BuildPlaneDegraded.Reset)

		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci-a", Name: "buildkitd", UID: types.UID("d-bk-a")},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(1)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "buildkitd"}},
			},
			Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
		}
		depPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci-a", Name: "buildkitd-6789abc-xyz", UID: types.UID("p-bk-rs"),
				Labels:            map[string]string{"app": "buildkitd"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "buildkitd-6789abc", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		stsPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci-a", Name: "buildkitd-0", UID: types.UID("p-bk-sts"),
				Labels:            map[string]string{"app": "buildkitd"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				OwnerReferences:   []metav1.OwnerReference{{Kind: "StatefulSet", Name: "buildkitd", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(dep, depPod, stsPod)
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
		probetest.FreezeNow(p, now)
		if res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p)); res.Pass {
			t.Fatalf("expected FAIL for unready StatefulSet pod despite healthy Deployment, got %+v", res)
		}
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall)); got != 1 {
			t.Fatalf("buildkitd ready_shortfall = %v, want 1", got)
		}
	})

	t.Run("healthy nativelink Deployment in another namespace does not suppress unready standalone pod", func(t *testing.T) {
		metrics.BuildPlaneDegraded.Reset()
		t.Cleanup(metrics.BuildPlaneDegraded.Reset)

		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci-a", Name: "nativelink", UID: types.UID("d-nl-a")},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(1)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "nativelink"}},
			},
			Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
		}
		soloPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci-b", Name: "nativelink-solo", UID: types.UID("p-nl-b"),
				Labels:            map[string]string{"app": "nativelink"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "nativelink"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(dep, soloPod)
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
		probetest.FreezeNow(p, now)
		if res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p)); res.Pass {
			t.Fatalf("expected FAIL for unready pod in ci-b despite healthy Deployment in ci-a, got %+v", res)
		}
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentNativeLink, wfCompBPReasonReadyShortfall)); got != 1 {
			t.Fatalf("nativelink ready_shortfall = %v, want 1", got)
		}
	})

	t.Run("detects replica shortfall when Deployment matches only via pod template container", func(t *testing.T) {
		metrics.BuildPlaneDegraded.Reset()
		t.Cleanup(metrics.BuildPlaneDegraded.Reset)

		bkDep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "builders", UID: types.UID("d-builders")},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(3)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "builders"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "builders"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
				},
			},
			Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
		}
		bkPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "builders-6789abc-0", UID: types.UID("p-builders-0"),
				Labels:            map[string]string{"app": "builders"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "builders-6789abc", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		nlDep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "rbe-exec", UID: types.UID("d-rbe")},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(2)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "rbe-exec"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "rbe-exec"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "nativelink-worker"}}},
				},
			},
			Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
		}
		nlPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "rbe-exec-1234def-0", UID: types.UID("p-rbe-0"),
				Labels:            map[string]string{"app": "rbe-exec"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rbe-exec-1234def", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "nativelink-worker"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}

		cs := fake.NewSimpleClientset(bkDep, bkPod, nlDep, nlPod)
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
		probetest.FreezeNow(p, now)
		if res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p)); res.Pass {
			t.Fatalf("expected FAIL for Deployment replica shortfall matched via container name, got %+v", res)
		}
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall)); got != 1 {
			t.Fatalf("buildkitd ready_shortfall = %v, want 1", got)
		}
		if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentNativeLink, wfCompBPReasonReadyShortfall)); got != 1 {
			t.Fatalf("nativelink ready_shortfall = %v, want 1", got)
		}
	})
}

func TestWorkflowComputeGuardBuildPlaneCarryPropagatesToParentReport(t *testing.T) {
	metrics.BuildPlaneDegraded.Reset()
	t.Cleanup(metrics.BuildPlaneDegraded.Reset)

	now := time.Date(2026, 12, 20, 17, 30, 0, 0, time.UTC)

	var promMode atomic.Int32 // 0=stalled, 1=503, 2=empty
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if promMode.Load() == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var result []map[string]any
		if promMode.Load() == 0 {
			result = []map[string]any{{
				"metric": map[string]string{"state": "stalled"},
				"value":  []any{1700000000, "1"},
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "vector", "result": result},
		})
		_, _ = w.Write(body)
	}))
	defer promSrv.Close()

	concoursePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "concourse", Name: "concourse-web-0", UID: types.UID("p-cc-carry")},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	bkDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "buildkitd", UID: types.UID("d-bk-carry")},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
	}
	bkPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "buildkitd-0", UID: types.UID("p-bk-carry")},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}

	cs := fake.NewSimpleClientset(concoursePod, bkDep, bkPod)
	var pod403, dep403 atomic.Bool
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if pod403.Load() {
			return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		if dep403.Load() {
			return true, nil, apierrors.NewForbidden(appsv1.Resource("deployments"), "", errors.New("forbidden"))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()
	probetest.FreezeNow(p, now)
	chk := NewWorkflowComputeGuardCheck(p)

	// Sweep 1: emit concourse workers_stalled + buildkitd ready_shortfall.
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("sweep 1 expected FAIL, got %+v", res)
	}

	// Sweep 2: Pod list 403 -> carried findings must fail parent Result.
	pod403.Store(true)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass || res.Infra != nil {
		t.Fatalf("sweep 2 expected FAIL without Infra on Pod 403 carry, got %+v", res)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall)); got != 1 {
		t.Fatalf("sweep 2 buildkitd ready_shortfall = %v, want 1", got)
	}

	// Sweep 3: Deployment list 403 (with empty Prom) -> carried ready_shortfall must fail parent Result.
	pod403.Store(false)
	dep403.Store(true)
	promMode.Store(2)
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass || res.Infra != nil {
		t.Fatalf("sweep 3 expected FAIL without Infra on Deployment 403 carry, got %+v", res)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall)); got != 1 {
		t.Fatalf("sweep 3 buildkitd ready_shortfall = %v, want 1", got)
	}

	// Sweep 4: Deployment healthy, re-seed concourse workers_stalled then fail Prom -> must fail parent Result.
	dep403.Store(false)
	bkDep.Status.ReadyReplicas = 2
	_, _ = cs.AppsV1().Deployments("ci").Update(t.Context(), bkDep, metav1.UpdateOptions{})
	promMode.Store(0)
	probetest.FreezeNow(p, now.Add(15*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("sweep 4 expected FAIL for concourse workers_stalled, got %+v", res)
	}

	promMode.Store(1)
	probetest.FreezeNow(p, now.Add(20*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("sweep 5 expected FAIL on Prom outage carry, got %+v", res)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentConcourse, wfCompBPReasonWorkersStalled)); got != 1 {
		t.Fatalf("sweep 5 concourse workers_stalled = %v, want 1", got)
	}

	// Sweep 6: full recovery clears all gauges and passes.
	promMode.Store(2)
	probetest.FreezeNow(p, now.Add(25*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 6 expected PASS after recovery, got %+v", res)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentConcourse, wfCompBPReasonWorkersStalled)); got != 0 {
		t.Fatalf("sweep 6 concourse workers_stalled = %v, want 0", got)
	}
	if got := promtestutil.ToFloat64(metrics.BuildPlaneDegraded.WithLabelValues(wfCompBPComponentBuildkitd, wfCompBPReasonReadyShortfall)); got != 0 {
		t.Fatalf("sweep 6 buildkitd ready_shortfall = %v, want 0", got)
	}
}
