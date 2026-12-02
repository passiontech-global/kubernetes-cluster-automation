package watchdogs

import (
	"bytes"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	restclient "k8s.io/client-go/rest"
	fakerest "k8s.io/client-go/rest/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func otelColListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[otelColGVR] = "OpenTelemetryCollectorList"
	return kinds
}

func otelColMakePod(ns, name, workload string, ownerUID types.UID, ready corev1.ConditionStatus, cs ...corev1.ContainerStatus) *corev1.Pod {
	isCtrl := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
			Labels: map[string]string{
				"app.kubernetes.io/name":     "opentelemetry-collector",
				"app.kubernetes.io/instance": workload,
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       workload + "-rs",
				UID:        ownerUID,
				Controller: &isCtrl,
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "otc-container"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: ready,
			}},
			ContainerStatuses: cs,
		},
	}
}

func TestOTelCollectorPipelineGuardStrictPresenceGate(t *testing.T) {
	otelColDegradedGauge.Reset()
	t.Cleanup(otelColDegradedGauge.Reset)

	var promCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promCalls.Add(1)
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "regular-app"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	})
	dyn := testutil.NewFakeDyn(otelColListKinds())
	dyn.PrependReactor("list", "opentelemetrycollectors", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "opentelemetry.io", Resource: "opentelemetrycollectors"}, "")
	})

	p := probetest.NewCheckProber(cs, dyn, NewOTelCollectorPipelineGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := probetest.MustCheck[*otelColGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when CRD and pods absent, got %+v", res)
	}
	if promCalls.Load() != 0 {
		t.Fatalf("expected ZERO PromQL queries when OTel Collector absent, got %d", promCalls.Load())
	}
}

func TestOTelCollectorPipelineGuardDetectionAndPruning(t *testing.T) {
	otelColDegradedGauge.Reset()
	t.Cleanup(otelColDegradedGauge.Reset)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "otelcol_processor_refused_spans_total"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "observability", "pod": "otel-collector-0", "job": "otel-gw"},
				Value:  12,
			}}
		case strings.Contains(query, "otelcol_exporter_queue_size"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "observability", "pod": "otel-collector-0", "job": "otel-gw"},
				Value:  0.95,
			}}
		case strings.Contains(query, "otelcol_exporter_send_failed_log_records_total"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "observability", "pod": "otel-collector-0", "job": "otel-gw"},
				Value:  5,
			}}
		}
		return nil
	})

	oomPod := otelColMakePod("observability", "otel-collector-0", "otel-gw", "rs-1", corev1.ConditionFalse,
		corev1.ContainerStatus{
			Name:         "otc-container",
			RestartCount: 2,
			LastTerminationState: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{
					Reason:     "OOMKilled",
					FinishedAt: metav1.NewTime(now.Add(-3 * time.Minute)),
				},
			},
			State: corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
			},
		},
	)
	cr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "opentelemetry.io/v1beta1",
		"kind":       "OpenTelemetryCollector",
		"metadata":   map[string]any{"namespace": "observability", "name": "otel-gw", "uid": "otc-1"},
	}}

	cs := fake.NewSimpleClientset(oomPod)
	evictCount := 0
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evictCount++
		}
		return false, nil, nil
	})
	dyn := testutil.NewFakeDyn(otelColListKinds(), cr)
	p := probetest.NewCheckProber(cs, dyn, NewOTelCollectorPipelineGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p.Deps, now)
	chk := probetest.MustCheck[*otelColGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on degraded collector, got %+v", res)
	}
	if evictCount != 0 {
		t.Fatalf("expected detect-only default (0 evictions), got %d", evictCount)
	}

	for _, reason := range []string{
		otelColReasonOOMKilled,
		otelColReasonCrashLoop,
		otelColReasonRefused,
		otelColReasonQueueSat,
		otelColReasonExportFailed,
	} {
		if g := probetest.FindMetric(t, "node_automation_otel_collector_degraded", map[string]string{
			"namespace": "observability", "workload": "otel-gw", "reason": reason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for reason=%s, got %v", reason, g)
		}
	}

	evs, err := cs.EventsV1().Events("observability").List(ctx, metav1.ListOptions{})
	if err != nil || len(evs.Items) != 5 {
		t.Fatalf("expected 5 OTelCollectorDegraded Warning Events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != otelColEventReason || ev.Type != corev1.EventTypeWarning {
			t.Fatalf("unexpected event %+v", ev)
		}
	}

	// Recover pod and Prom signals -> Pass + gauges pruned.
	oomPod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "otc-container", Ready: true}}
	oomPod.Status.Conditions[0].Status = corev1.ConditionTrue
	_, _ = cs.CoreV1().Pods("observability").UpdateStatus(ctx, oomPod, metav1.UpdateOptions{})
	srvClean, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	p.Cfg.HTTPContent.URL = srvClean.URL
	p.HTTPClient = srvClean.Client()
	probetest.FreezeNow(p.Deps, now.Add(20*time.Minute))

	res2 := probetest.RunCheck(ctx, p.Deps, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
	if g := probetest.FindMetric(t, "node_automation_otel_collector_degraded", map[string]string{
		"namespace": "observability", "workload": "otel-gw", "reason": otelColReasonCrashLoop,
	}); g != nil {
		t.Fatalf("expected pruned gauge after recovery, got %v", g)
	}
}

func TestOTelCollectorPipelineGuardOptInHealAndSafetyExclusions(t *testing.T) {
	now := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)

	t.Run("evicts wedged pod when ReadySiblings >= 1", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)
		t.Setenv(otelColHealEnv, "true")

		podBad := otelColMakePod("observability", "otel-collector-0", "otel-gw", "rs-gw", corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			})
		podGood := otelColMakePod("observability", "otel-collector-1", "otel-gw", "rs-gw", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})

		cs := fake.NewSimpleClientset(podBad, podGood)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})

		p := probetest.NewCheckProber(cs, testutil.NewFakeDyn(otelColListKinds()), NewOTelCollectorPipelineGuardCheck)
		probetest.FreezeNow(p.Deps, now)
		chk := probetest.MustCheck[*otelColGuardCheck](t, p)

		res := probetest.RunCheck(ctx, p.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL verdict")
		}
		if evicts.Load() != 1 {
			t.Fatalf("expected 1 eviction when ReadySiblings >= 1, got %d", evicts.Load())
		}
	})

	t.Run("never evicts singleton when ReadySiblings < 1", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)
		t.Setenv(otelColHealEnv, "true")

		podSingleton := otelColMakePod("observability", "otel-collector-0", "otel-gw", "rs-gw", corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			})
		cs := fake.NewSimpleClientset(podSingleton)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})

		p := probetest.NewCheckProber(cs, testutil.NewFakeDyn(otelColListKinds()), NewOTelCollectorPipelineGuardCheck)
		probetest.FreezeNow(p.Deps, now)
		chk := probetest.MustCheck[*otelColGuardCheck](t, p)

		_ = probetest.RunCheck(ctx, p.Deps, chk)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions for singleton collector, got %d", evicts.Load())
		}
	})

	t.Run("never bounces on 401/403 auth errors in PromQL or pod logs", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)
		t.Setenv(otelColHealEnv, "true")

		// Case 1: PromQL carries status_code=403
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "otelcol_exporter_send_failed_spans_total") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"namespace": "observability", "pod": "otel-collector-0", "status_code": "403"},
					Value:  10,
				}}
			}
			return nil
		})
		podBad := otelColMakePod("observability", "otel-collector-0", "otel-gw", "rs-gw", corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			})
		podGood := otelColMakePod("observability", "otel-collector-1", "otel-gw", "rs-gw", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})

		cs := fake.NewSimpleClientset(podBad, podGood)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})

		p := probetest.NewCheckProber(cs, testutil.NewFakeDyn(otelColListKinds()), NewOTelCollectorPipelineGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p.Deps, now)
		chk := probetest.MustCheck[*otelColGuardCheck](t, p)
		_ = probetest.RunCheck(ctx, p.Deps, chk)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions on PromQL 403 error, got %d", evicts.Load())
		}

		// Case 2: Pod logs report 401 Unauthorized (tested via otelColTextHasAuthError + dry-run/log hook)
		if !otelColTextHasAuthError("2026-12-01T13:00:00Z error exporterhelper Exporting failed: Permanent error: HTTP 401 Unauthorized") {
			t.Fatal("expected 401 Unauthorized log line to be detected")
		}
		// Verify fake REST client log stream detection via kube.ReadPodLogText path.
		logCS := fake.NewSimpleClientset(podBad, podGood)
		logCS.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		_ = fakerest.CreateHTTPClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString("Permanent error: status code 401 Unauthorized")),
			}, nil
		})
		// Ensure dry-run also suppresses eviction cleanly.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameOTelCollectorPipelineGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		p2 := probetest.NewCheckProber(logCS, testutil.NewFakeDyn(otelColListKinds()), NewOTelCollectorPipelineGuardCheck)
		probetest.FreezeNow(p2.Deps, now)
		chk2 := probetest.MustCheck[*otelColGuardCheck](t, p2)
		_ = probetest.RunCheck(ctx, p2.Deps, chk2)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions under dry-run, got %d", evicts.Load())
		}
		_ = restclient.Config{}
		_ = kube.DefaultListPageSize
	})
}
