package security

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestRuntimeSecurityDriftGuardTetragonPresenceGate(t *testing.T) {
	metrics.EBPFSecurityDegraded.Reset()
	t.Cleanup(metrics.EBPFSecurityDegraded.Reset)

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
	p := probetest.NewDeps(cs, secTestDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true

	chk := NewRuntimeSecurityDriftGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected PASS with no Tetragon/Falco workloads, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries when Tetragon/Falco absent, got %d", promHits.Load())
	}
}

func TestRuntimeSecurityDriftGuardTetragonDSOOMAndPromQL(t *testing.T) {
	metrics.EBPFSecurityDegraded.Reset()
	t.Cleanup(metrics.EBPFSecurityDegraded.Reset)

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	gotEsc := make(chan struct{}, 1)
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
			select {
			case gotEsc <- struct{}{}:
			default:
			}
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	var promHealthy atomic.Bool
	promHealthy.Store(true)
	var promReturnFindings atomic.Bool
	promReturnFindings.Store(true)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !promHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		q := r.FormValue("query")
		var result []map[string]any
		if promReturnFindings.Load() {
			switch {
			case strings.Contains(q, "tetragon_tracingpolicy_loaded"):
				result = []map[string]any{{"metric": map[string]string{"node": "worker-1", "policy": "block-exec"}, "value": []any{1700000000, "1"}}}
			case strings.Contains(q, "tetragon_ringbuf_perf_event_lost_total"):
				result = []map[string]any{{"metric": map[string]string{"node": "worker-2"}, "value": []any{1700000000, "42"}}}
			case strings.Contains(q, "tetragon_handler_errors_total"):
				result = []map[string]any{{"metric": map[string]string{"node": "worker-2"}, "value": []any{1700000000, "7"}}}
			case strings.Contains(q, "tetragon_policy_events_total"):
				result = []map[string]any{{"metric": map[string]string{"node": "worker-3", "policy": "sigkill-enforcer"}, "value": []any{1700000000, "25"}}}
			case strings.Contains(q, "falco_kernel_side_evt_drops_total"):
				result = []map[string]any{{"metric": map[string]string{"node": "worker-4"}, "value": []any{1700000000, "15"}}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result":     result,
			},
		})
		_, _ = w.Write(body)
	}))
	defer promSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatal(err)
	}
	defer pol.ShutdownEscalation(t.Context())

	tetDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "tetragon", UID: types.UID("ds-tet")},
		Status: appsv1.DaemonSetStatus{
			DesiredNumberScheduled: 4,
			NumberReady:            3,
			NumberUnavailable:      1,
		},
	}
	tetOOMPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "tetragon-abc", UID: types.UID("pod-tet-oom")},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "tetragon"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "tetragon",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"},
				},
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
				},
			}},
		},
	}
	falcoPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "falco-xyz", UID: types.UID("pod-falco")},
		Spec: corev1.PodSpec{
			NodeName:   "worker-4",
			Containers: []corev1.Container{{Name: "falco"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(tetDS, tetOOMPod, falcoPod)
	p := probetest.NewDeps(cs, secTestDyn())
	p.Policy = pol
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, now)

	chk := NewRuntimeSecurityDriftGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without Infra error, got %+v", res)
	}

	wantSeries := [][3]string{
		{ebpfEngineTetragon, "cluster", ebpfReasonDaemonSetUnavailable},
		{ebpfEngineTetragon, "worker-1", ebpfReasonPodOOMKilled},
		{ebpfEngineTetragon, "worker-1", ebpfReasonPodCrashLoop},
		{ebpfEngineTetragon, "worker-1", ebpfReasonPolicyLoadError},
		{ebpfEngineTetragon, "worker-2", ebpfReasonRingbufDrops},
		{ebpfEngineTetragon, "worker-2", ebpfReasonHandlerErrors},
		{ebpfEngineTetragon, "worker-3", ebpfReasonSigkillStorm},
		{ebpfEngineFalco, "worker-4", ebpfReasonFalcoKernelDrops},
	}
	for _, s := range wantSeries {
		if got := testutil.ToFloat64(metrics.EBPFSecurityDegraded.WithLabelValues(s[0], s[1], s[2])); got != 1 {
			t.Fatalf("EBPFSecurityDegraded{%s,%s,%s} = %v, want 1", s[0], s[1], s[2], got)
		}
	}

	// Verify Warning events emitted (kube-system for DS/Pod, default for cluster-scoped Node) and strictly observe-only.
	ksEvents, err := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list kube-system events: %v", err)
	}
	defEvents, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list default events: %v", err)
	}
	var ebpfEvts int
	for _, ev := range append(ksEvents.Items, defEvents.Items...) {
		if ev.Reason == ebpfSecurityEventReason {
			ebpfEvts++
		}
	}
	if ebpfEvts < len(wantSeries) {
		t.Fatalf("expected at least %d %s events, got %d", len(wantSeries), ebpfSecurityEventReason, ebpfEvts)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || act.GetVerb() == "patch" || act.GetVerb() == "update" {
			t.Fatalf("observe-only guard performed mutating verb %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}

	select {
	case <-gotEsc:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Escalate webhook calls for eBPF security degradation")
	}
	mu.Lock()
	escCount := len(evts)
	mu.Unlock()
	if escCount == 0 {
		t.Fatal("expected Escalate webhook calls for eBPF security degradation")
	}

	// Sweep 2: Prom fails with 503 -> Prom gauges must be carried forward, not pruned.
	promHealthy.Store(false)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if got := testutil.ToFloat64(metrics.EBPFSecurityDegraded.WithLabelValues(ebpfEngineTetragon, "worker-1", ebpfReasonPolicyLoadError)); got != 1 {
		t.Fatalf("expected policy_load_error gauge carried during Prom outage, got %v", got)
	}

	// Sweep 3: Everything recovers -> all gauges pruned and PASS.
	promHealthy.Store(true)
	promReturnFindings.Store(false)
	tetDS.Status.NumberReady = 4
	tetDS.Status.NumberUnavailable = 0
	_, _ = cs.AppsV1().DaemonSets("kube-system").Update(t.Context(), tetDS, metav1.UpdateOptions{})
	tetOOMPod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "tetragon", Ready: true}}
	_, _ = cs.CoreV1().Pods("kube-system").Update(t.Context(), tetOOMPod, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(10*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res3)
	}
	for _, s := range wantSeries {
		if got := testutil.ToFloat64(metrics.EBPFSecurityDegraded.WithLabelValues(s[0], s[1], s[2])); got != 0 {
			t.Fatalf("expected EBPFSecurityDegraded{%s,%s,%s} pruned (0) after recovery, got %v", s[0], s[1], s[2], got)
		}
	}
}

func TestRuntimeSecurityDriftGuardTetragonOOMRecencyWindow(t *testing.T) {
	metrics.EBPFSecurityDegraded.Reset()
	t.Cleanup(metrics.EBPFSecurityDegraded.Reset)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	staleOOMPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "tetragon-stale", UID: types.UID("pod-tet-stale")},
		Spec: corev1.PodSpec{
			NodeName:   "worker-stale",
			Containers: []corev1.Container{{Name: "tetragon"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "tetragon",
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

	recentOOMPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "tetragon-recent", UID: types.UID("pod-tet-recent")},
		Spec: corev1.PodSpec{
			NodeName:   "worker-recent",
			Containers: []corev1.Container{{Name: "tetragon"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "tetragon",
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

	cs := fake.NewSimpleClientset(staleOOMPod, recentOOMPod)
	p := probetest.NewDeps(cs, secTestDyn())
	probetest.FreezeNow(p, now)

	chk := NewRuntimeSecurityDriftGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for recent OOMKilled pod without Infra error, got %+v", res)
	}

	if got := testutil.ToFloat64(metrics.EBPFSecurityDegraded.WithLabelValues(ebpfEngineTetragon, "worker-stale", ebpfReasonPodOOMKilled)); got != 0 {
		t.Fatalf("2h-old OOMKilled termination must NOT trigger pod_oom_killed, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.EBPFSecurityDegraded.WithLabelValues(ebpfEngineTetragon, "worker-recent", ebpfReasonPodOOMKilled)); got != 1 {
		t.Fatalf("5m-old OOMKilled termination MUST trigger pod_oom_killed, got %v", got)
	}
}
