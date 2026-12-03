package aiworkload

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func wfCompMakeArgoWF(ns, name, phase string, finishedAt time.Time, hasTTL bool, finalizers ...string) *unstructured.Unstructured {
	spec := map[string]any{}
	if hasTTL {
		spec["ttlStrategy"] = map[string]any{"secondsAfterCompletion": int64(3600)}
	}
	meta := map[string]any{
		"namespace": ns,
		"name":      name,
		"uid":       "wf-" + ns + "-" + name,
	}
	if len(finalizers) > 0 {
		raw := make([]any, 0, len(finalizers))
		for _, fn := range finalizers {
			raw = append(raw, fn)
		}
		meta["finalizers"] = raw
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Workflow",
		"metadata":   meta,
		"spec":       spec,
		"status": map[string]any{
			"phase":      phase,
			"finishedAt": finishedAt.UTC().Format(time.RFC3339),
		},
	}}
}

func TestWorkflowComputeGuardPresenceGate(t *testing.T) {
	wfCompDegradedGauge.Reset()
	t.Cleanup(wfCompDegradedGauge.Reset)

	var coreCalls atomic.Int32
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "*", func(_ ktesting.Action) (bool, runtime.Object, error) {
		coreCalls.Add(1)
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	chk := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass=true when no compute CRs exist, got %+v", res)
	}
	if coreCalls.Load() != 0 {
		t.Fatalf("expected 0 core API calls under presence gate, got %d", coreCalls.Load())
	}
}

func TestWorkflowComputeGuardArgoBloatAndBoundedGC(t *testing.T) {
	now := time.Now()

	t.Run("detects namespace bloat >500, stuck archiving finalizer, and bounded UID-GC cap 10", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		t.Cleanup(wfCompDegradedGauge.Reset)

		objs := make([]runtime.Object, 0, 505)
		// 501 terminal workflows without ttlStrategy (13 aged >24h -> cap 10 deleted).
		for i := range 501 {
			fin := now.Add(-2 * time.Hour)
			if i < 13 {
				fin = now.Add(-30 * time.Hour)
			}
			objs = append(objs, wfCompMakeArgoWF("argo", fmt.Sprintf("wf-%03d", i), "Succeeded", fin, false))
		}
		// One terminating workflow stuck on archiving finalizer.
		arch := wfCompMakeArgoWF("argo", "wf-arch-stuck", "Succeeded", now.Add(-time.Hour), false, wfCompArgoArchiveFinalizer)
		_ = unstructured.SetNestedField(arch.Object, now.Add(-20*time.Minute).UTC().Format(time.RFC3339), "metadata", "deletionTimestamp")
		objs = append(objs, arch)

		// Dry-run suppresses GC.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameWorkflowComputeGuard: true})
		t.Setenv(wfCompGCEnv, "true")
		dynDry := testutil.NewFakeDyn(testutil.DynListKinds(), objs...)
		pDry := probetest.NewDeps(fake.NewSimpleClientset(), dynDry)
		probetest.FreezeNow(pDry, now)
		res := probetest.Drive(t, t.Context(), pDry, NewWorkflowComputeGuardCheck(pDry).(*wfCompGuardCheck))
		if res.Pass {
			t.Fatal("expected FAIL on Argo bloat + aged + archiving stuck")
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("Workflow", "argo", "namespace-bloat", wfCompReasonArgoBloat)); got != 1 {
			t.Fatalf("expected bloat gauge=1, got %v", got)
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("Workflow", "argo", "wf-arch-stuck", wfCompReasonArgoArchiveStuck)); got != 1 {
			t.Fatalf("expected archiving stuck gauge=1, got %v", got)
		}
		listDry, _ := dynDry.Resource(k8smeta.GVRArgoWorkflow).Namespace("argo").List(t.Context(), metav1.ListOptions{})
		if len(listDry.Items) != 502 {
			t.Fatalf("dry-run must preserve all 502 workflows, got %d", len(listDry.Items))
		}
		heal.ConfigureDryRun(false, nil)

		// Live GC deletes cap 10 oldest aged workflows, preserving archiving-finalizer workflows.
		dynLive := testutil.NewFakeDyn(testutil.DynListKinds(), objs...)
		pLive := probetest.NewDeps(fake.NewSimpleClientset(), dynLive)
		probetest.FreezeNow(pLive, now)
		_ = probetest.Drive(t, t.Context(), pLive, NewWorkflowComputeGuardCheck(pLive).(*wfCompGuardCheck))
		listLive, _ := dynLive.Resource(k8smeta.GVRArgoWorkflow).Namespace("argo").List(t.Context(), metav1.ListOptions{})
		if len(listLive.Items) != 492 {
			t.Fatalf("expected cap 10 workflows deleted (502 -> 492), got %d", len(listLive.Items))
		}
		if _, err := dynLive.Resource(k8smeta.GVRArgoWorkflow).Namespace("argo").Get(t.Context(), "wf-arch-stuck", metav1.GetOptions{}); err != nil {
			t.Fatalf("archiving-finalizer workflow must not be deleted: %v", err)
		}
	})
}

func TestWorkflowComputeGuardRaySparkFlink(t *testing.T) {
	now := time.Now()

	t.Run("RayService stalled blue-green transition >=20m", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		t.Cleanup(wfCompDegradedGauge.Reset)

		rs := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "ray.io/v1",
			"kind":       "RayService",
			"metadata":   map[string]any{"namespace": "ml", "name": "serve-llm", "uid": "ray-1"},
			"status": map[string]any{
				"serviceStatus":        "WaitForServeDeploymentReady",
				"pendingServiceStatus": map[string]any{"rayClusterName": "serve-llm-green"},
				"conditions": []any{
					map[string]any{
						"type":               "UpgradeInProgress",
						"status":             "True",
						"lastTransitionTime": now.Add(-25 * time.Minute).UTC().Format(time.RFC3339),
					},
				},
			},
		}}
		p := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewFakeDyn(testutil.DynListKinds(), rs))
		chkPWfCompGuardCheck := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, chkPWfCompGuardCheck)
		if res.Pass {
			t.Fatal("expected FAIL on RayService transition >=20m")
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("RayService", "ml", "serve-llm", wfCompReasonRayStuck)); got != 1 {
			t.Fatalf("expected %s=1, got %v", wfCompReasonRayStuck, got)
		}
	})

	t.Run("Spark orphan executor and Flink orphan TM + checkpoint failures + opt-in GC", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		t.Cleanup(wfCompDegradedGauge.Reset)
		t.Setenv(wfCompGCEnv, "true")

		sparkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "sparkoperator.k8s.io/v1beta2",
			"kind":       "SparkApplication",
			"metadata":   map[string]any{"namespace": "batch", "name": "etl-job", "uid": "sp-1"},
			"status": map[string]any{
				"sparkApplicationId": "spark-123",
				"terminationTime":    now.Add(-15 * time.Minute).UTC().Format(time.RFC3339),
				"applicationState":   map[string]any{"state": "FAILED"},
			},
		}}
		sparkExec := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "batch",
				Name:              "etl-job-exec-1",
				UID:               types.UID("uid-spark-exec-1"),
				Labels:            map[string]string{"sparkoperator.k8s.io/app-name": "etl-job", "spark-role": "executor"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		flinkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "flink.apache.org/v1beta1",
			"kind":       "FlinkDeployment",
			"metadata":   map[string]any{"namespace": "stream", "name": "clickstream", "uid": "fl-1"},
			"status": map[string]any{
				"jobManagerDeploymentStatus": "ERROR",
				"jobStatus":                  map[string]any{"state": "FAILED"},
				"error":                      "Checkpoint failed 5 consecutive times",
			},
		}}
		flinkTM := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "stream",
				Name:              "clickstream-taskmanager-1",
				UID:               types.UID("uid-flink-tm-1"),
				Labels:            map[string]string{"app": "clickstream", "component": "taskmanager"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"stream","job_name":"clickstream"},"value":[1700000000,"4"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		cs := fake.NewSimpleClientset(sparkExec, flinkTM)
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), sparkCR, flinkCR)
		p := probetest.NewDeps(cs, dyn)
		chkPWfCompGuardCheck := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)
		p.Cfg.HTTPContent.URL = ""
		cur := now
		p.Now = func() time.Time { return cur }
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		// Sweep 1 at t0: deletes Spark orphan immediately (terminationTime=-15m),
		// arms firstSeen for Flink orphan TM without substituting TM CreationTimestamp.
		res := probetest.Drive(t, t.Context(), p, chkPWfCompGuardCheck)
		if res.Pass {
			t.Fatal("expected FAIL on Spark orphan and Flink checkpoint failures")
		}
		if _, err := cs.CoreV1().Pods("batch").Get(t.Context(), "etl-job-exec-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected orphan Spark executor pod to be deleted, err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("stream").Get(t.Context(), "clickstream-taskmanager-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("Flink TM must not be deleted on sweep 1 before 10m firstSeen window, err=%v", err)
		}

		// Sweep 2 at t0+11m: Flink orphan firstSeen >=10m -> deletes TM pod.
		cur = now.Add(11 * time.Minute)
		res2 := probetest.Drive(t, t.Context(), p, chkPWfCompGuardCheck)
		if res2.Pass {
			t.Fatal("expected FAIL on Flink orphan TM and checkpoint failures")
		}
		if _, err := cs.CoreV1().Pods("stream").Get(t.Context(), "clickstream-taskmanager-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected orphan Flink TM pod to be deleted after 10m firstSeen window, err=%v", err)
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("FlinkDeployment", "stream", "clickstream", wfCompReasonFlinkCheckpoint)); got != 1 {
			t.Fatalf("expected %s=1, got %v", wfCompReasonFlinkCheckpoint, got)
		}
	})

	t.Run("H10 HA Flink, restarted Spark, and SUSPENDED upgrade keep live workers", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		t.Cleanup(wfCompDegradedGauge.Reset)
		t.Setenv(wfCompGCEnv, "true")

		cur := now
		// Spark with an old Failed driver AND a new Running driver + 25m-old executor.
		sparkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "sparkoperator.k8s.io/v1beta2",
			"kind":       "SparkApplication",
			"metadata":   map[string]any{"namespace": "batch", "name": "restarted-spark", "uid": "sp-ha"},
			"status":     map[string]any{"applicationState": map[string]any{"state": "RUNNING"}},
		}}
		sparkDrvLive := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "batch", Name: "restarted-spark-driver-2", UID: "sp-drv-live",
				Labels: map[string]string{"sparkoperator.k8s.io/app-name": "restarted-spark", "spark-role": "driver"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		sparkDrvOld := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "batch", Name: "restarted-spark-driver-1", UID: "sp-drv-old",
				Labels: map[string]string{"sparkoperator.k8s.io/app-name": "restarted-spark", "spark-role": "driver"},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodFailed,
				ContainerStatuses: []corev1.ContainerStatus{{
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(cur.Add(-20 * time.Minute))}},
				}},
			},
		}
		sparkExec := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "batch", Name: "restarted-spark-exec-1", UID: "sp-exec-live",
				CreationTimestamp: metav1.NewTime(cur.Add(-30 * time.Minute)),
				Labels:            map[string]string{"sparkoperator.k8s.io/app-name": "restarted-spark", "spark-role": "executor"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		// HA Flink with a live Running JM, an old Failed JM, and SUSPENDED savepoint upgrade.
		flinkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "flink.apache.org/v1beta1",
			"kind":       "FlinkDeployment",
			"metadata":   map[string]any{"namespace": "stream", "name": "ha-flink", "uid": "fl-ha"},
			"status": map[string]any{
				"jobManagerDeploymentStatus": "DEPLOYING",
				"jobStatus":                  map[string]any{"state": "SUSPENDED"},
			},
		}}
		flinkJMLive := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "stream", Name: "ha-flink-jm-2", UID: "fl-jm-live",
				Labels: map[string]string{"app": "ha-flink", "component": "jobmanager"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		flinkJMOld := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "stream", Name: "ha-flink-jm-1", UID: "fl-jm-old",
				Labels: map[string]string{"app": "ha-flink", "component": "jobmanager"},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodFailed,
				ContainerStatuses: []corev1.ContainerStatus{{
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(cur.Add(-20 * time.Minute))}},
				}},
			},
		}
		flinkTM := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "stream", Name: "ha-flink-tm-1", UID: "fl-tm-live",
				CreationTimestamp: metav1.NewTime(cur.Add(-30 * time.Minute)),
				Labels:            map[string]string{"app": "ha-flink", "component": "taskmanager"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(sparkDrvLive, sparkDrvOld, sparkExec, flinkJMLive, flinkJMOld, flinkTM)
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), sparkCR, flinkCR)
		p := probetest.NewDeps(cs, dyn)
		p.Now = func() time.Time { return cur }
		chk := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)

		for _, offset := range []time.Duration{0, 15 * time.Minute} {
			cur = now.Add(offset)
			res := probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass {
				t.Fatalf("expected Pass at +%s for HA Flink/restarted Spark/SUSPENDED upgrade, got %+v", offset, res)
			}
		}
		if _, err := cs.CoreV1().Pods("batch").Get(t.Context(), "restarted-spark-exec-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("live Spark executor must remain, err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("stream").Get(t.Context(), "ha-flink-tm-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("live Flink TM must remain, err=%v", err)
		}
	})

	t.Run("R5c caps Warning Events at 20 per sweep", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		t.Cleanup(wfCompDegradedGauge.Reset)

		objs := make([]runtime.Object, 0, 25)
		for i := range 25 {
			objs = append(objs, wfCompMakeArgoWF("argo", fmt.Sprintf("aged-%02d", i), "Succeeded", now.Add(-30*time.Hour), false))
		}
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), objs...)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck))
		if res.Pass {
			t.Fatal("expected FAIL on aged workflows")
		}
		evs, err := cs.EventsV1().Events("argo").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		if len(evs.Items) != wfCompMaxEventsSweep {
			t.Fatalf("expected event emission capped at %d, got %d", wfCompMaxEventsSweep, len(evs.Items))
		}
	})

	t.Run("preserves spark and flink-tm firstSeen timers across AllPods errors", func(t *testing.T) {
		wfCompDegradedGauge.Reset()
		cur := now

		sparkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "sparkoperator.k8s.io/v1beta2",
			"kind":       "SparkApplication",
			"metadata":   map[string]any{"namespace": "batch", "name": "etl-timer", "uid": "sp-t1"},
			"status":     map[string]any{"applicationState": map[string]any{"state": "FAILED"}},
		}}
		flinkCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "flink.apache.org/v1beta1",
			"kind":       "FlinkDeployment",
			"metadata":   map[string]any{"namespace": "stream", "name": "flink-timer", "uid": "fl-t1"},
			"status":     map[string]any{"jobManagerDeploymentStatus": "ERROR"},
		}}
		sparkExec := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "batch", Name: "etl-timer-exec-1",
				CreationTimestamp: metav1.NewTime(cur),
				Labels:            map[string]string{"sparkoperator.k8s.io/app-name": "etl-timer", "spark-role": "executor"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		flinkTM := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "stream", Name: "flink-timer-tm-1",
				CreationTimestamp: metav1.NewTime(cur),
				Labels:            map[string]string{"app": "flink-timer", "component": "taskmanager"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(sparkExec, flinkTM)
		var injectPodErr bool
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			if injectPodErr {
				return true, nil, apierrors.NewInternalError(errors.New("pod list transient error"))
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), sparkCR, flinkCR)
		p := probetest.NewDeps(cs, dyn)
		chkPWfCompGuardCheck := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)
		p.Cfg.HTTPContent.URL = ""
		p.Now = func() time.Time { return cur }
		chk := chkPWfCompGuardCheck
		// Sweep 1 at t0: stamps firstSeen for spark/batch/etl-timer & flink-tm/stream/flink-timer.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 1 expected Pass while seeding firstSeen, got %+v", res)
		}

		// Sweep 2 at t0+5m: AllPods fails while CRDs succeed (anyBlocked=false).
		cur = now.Add(5 * time.Minute)
		injectPodErr = true
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Infra == nil {
			t.Fatalf("sweep 2 expected Infra error when AllPods fails, got %+v", res2)
		}

		// Sweep 3 at t0+11m: AllPods recovers -> timers must NOT have been pruned on sweep 2.
		cur = now.Add(11 * time.Minute)
		injectPodErr = false
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if res3.Pass {
			t.Fatalf("sweep 3 expected FAIL immediately from preserved firstSeen timers, got %+v", res3)
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("SparkApplication", "batch", "etl-timer", wfCompReasonSparkOrphan)); got != 1 {
			t.Fatalf("expected spark orphan=1, got %v", got)
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("FlinkDeployment", "stream", "flink-timer", wfCompReasonFlinkOrphan)); got != 1 {
			t.Fatalf("expected flink orphan=1, got %v", got)
		}
	})

	t.Run("CarryPred isolates resolved Workflow from RayService 403", func(t *testing.T) {
		wfCompDegradedGauge.Reset()

		wfStuck := wfCompMakeArgoWF("argo", "stuck-archive", "Succeeded", now.Add(-30*time.Minute), true, wfCompArgoArchiveFinalizer)
		rayHealthy := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "ray.io/v1",
			"kind":       "RayService",
			"metadata":   map[string]any{"namespace": "ml", "name": "serve-ok", "uid": "ray-ok"},
			"status":     map[string]any{"serviceStatus": "Running"},
		}}
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), wfStuck, rayHealthy)
		var denyRay bool
		dyn.PrependReactor("list", "rayservices", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyRay {
				return true, nil, apierrors.NewForbidden(k8smeta.GVRRayService.GroupResource(), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		chkPWfCompGuardCheck := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)
		p.Cfg.HTTPContent.URL = ""
		p.Now = func() time.Time { return now }
		chk := chkPWfCompGuardCheck
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 1 expected FAIL for stuck Workflow")
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("Workflow", "argo", "stuck-archive", wfCompReasonArgoArchiveStuck)); got != 1 {
			t.Fatalf("sweep 1 expected workflow gauge=1, got %v", got)
		}

		// Sweep 2: Workflow recovers while RayService returns 403 -> Workflow gauge must clear.
		if err := dyn.Tracker().Delete(k8smeta.GVRArgoWorkflow, "argo", "stuck-archive"); err != nil {
			t.Fatalf("delete wf: %v", err)
		}
		denyRay = true
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if !res2.Pass {
			t.Fatalf("sweep 2 must PASS when Workflow recovers and RayService 403s, got %+v", res2)
		}
		if got := promtestutil.ToFloat64(wfCompDegradedGauge.WithLabelValues("Workflow", "argo", "stuck-archive", wfCompReasonArgoArchiveStuck)); got != 0 {
			t.Fatalf("expected resolved Workflow gauge cleared (0), got %v", got)
		}
	})
}
