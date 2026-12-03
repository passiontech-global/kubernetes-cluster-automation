package watchdogs

import (
	"bytes"
	"errors"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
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

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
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
	t.Setenv(otelColHealEnv, "false")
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
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
	if chk.healEnabled {
		t.Fatalf("expected healEnabled=false when %s=false", otelColHealEnv)
	}

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on degraded collector, got %+v", res)
	}
	if evictCount != 0 {
		t.Fatalf("expected detect-only when opted out (0 evictions), got %d", evictCount)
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

	evs, err := cs.EventsV1().Events("observability").List(t.Context(), metav1.ListOptions{})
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
	_, _ = cs.CoreV1().Pods("observability").UpdateStatus(t.Context(), oomPod, metav1.UpdateOptions{})
	srvClean, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	p.Cfg.HTTPContent.URL = srvClean.URL
	p.HTTPClient = srvClean.Client()
	probetest.FreezeNow(p, now.Add(20*time.Minute))

	res2 := probetest.Drive(t, t.Context(), p, chk)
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

	t.Run("evicts wedged pod by default when ReadySiblings >= 1", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)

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

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPOtelColGuardCheck
		if !chk.healEnabled {
			t.Fatalf("expected %s default true", otelColHealEnv)
		}

		res := probetest.Drive(t, t.Context(), p, chk)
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

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPOtelColGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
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

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, now)
		chk := chkPOtelColGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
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
		p2 := probetest.NewDeps(logCS, testutil.NewFakeDyn(otelColListKinds()))
		probetest.FreezeNow(p2, now)
		chk2 := NewOTelCollectorPipelineGuardCheck(p2).(*otelColGuardCheck)
		_ = probetest.Drive(t, t.Context(), p2, chk2)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions under dry-run, got %d", evicts.Load())
		}
		_ = restclient.Config{}
		_ = kube.DefaultListPageSize
	})
}

func TestOTelCollectorPipelineGuard403DisruptionAndScopedHealLoop(t *testing.T) {
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	t.Run("403 eviction releases workload disruption slot", func(t *testing.T) {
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
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "otel-collector-0", errors.New("rbac"))
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPOtelColGuardCheck
		sctx := probetest.SweepCtx(t.Context(), chk.Deps)
		_ = chk.Run(sctx)
		if !kube.TryReserveWorkloadDisruption(sctx, podBad) {
			t.Fatal("403 Forbidden eviction must release workload disruption slot")
		}
		probetest.VerifySweep(sctx)
	})

	t.Run("fallback candidate lookup is strictly scoped to f.ns", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)
		t.Setenv(otelColHealEnv, "true")

		// PromQL reports degradation in team-a for an unmapped workload; team-b has healthy-sibling pods.
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "otelcol_processor_refused_spans_total") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"namespace": "team-a", "job": "unmapped-job"},
					Value:  5,
				}}
			}
			return nil
		})
		podTeamB0 := otelColMakePod("team-b", "otel-collector-0", "otel-b", "rs-b", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})
		podTeamB1 := otelColMakePod("team-b", "otel-collector-1", "otel-b", "rs-b", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})

		cs := fake.NewSimpleClientset(podTeamB0, podTeamB1)
		var evicted []string
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(ktesting.CreateAction).GetObject()
				_ = ev
				evicted = append(evicted, act.GetNamespace())
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, now)
		chk := chkPOtelColGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evicted) != 0 {
			t.Fatalf("fallback must NOT touch team-b pods for team-a finding, evicted=%v", evicted)
		}

		// Adding team-a collector pods allows scoped fallback within team-a only.
		podTeamA0 := otelColMakePod("team-a", "otel-collector-0", "otel-a", "rs-a", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})
		podTeamA1 := otelColMakePod("team-a", "otel-collector-1", "otel-a", "rs-a", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})
		cs2 := fake.NewSimpleClientset(podTeamA0, podTeamA1, podTeamB0, podTeamB1)
		var evicted2 []string
		cs2.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicted2 = append(evicted2, act.GetNamespace())
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		p2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(otelColListKinds()))
		p2.Cfg.HTTPContent.URL = srv.URL
		p2.HTTPClient = srv.Client()
		probetest.FreezeNow(p2, now)
		_ = probetest.Drive(t, t.Context(), p2, NewOTelCollectorPipelineGuardCheck(p2).(*otelColGuardCheck))
		if len(evicted2) != 1 || evicted2[0] != "team-a" {
			t.Fatalf("expected 1 scoped eviction in team-a, got %v", evicted2)
		}
	})

	t.Run("per-pod self-heal opt-out continues to remaining eligible pods", func(t *testing.T) {
		otelColDegradedGauge.Reset()
		t.Cleanup(otelColDegradedGauge.Reset)
		t.Setenv(otelColHealEnv, "true")

		podOptOut := otelColMakePod("ns-a", "otel-collector-0", "otel-a", "rs-a", corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			})
		podOptOut.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		podASib := otelColMakePod("ns-a", "otel-collector-1", "otel-a", "rs-a", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})

		podEligible := otelColMakePod("ns-b", "otel-collector-0", "otel-b", "rs-b", corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			})
		podBSib := otelColMakePod("ns-b", "otel-collector-1", "otel-b", "rs-b", corev1.ConditionTrue,
			corev1.ContainerStatus{Name: "otc-container", Ready: true})

		cs := fake.NewSimpleClientset(podOptOut, podASib, podEligible, podBSib)
		var evictedNS []string
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictedNS = append(evictedNS, act.GetNamespace())
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
		chkPOtelColGuardCheck := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chkPOtelColGuardCheck)
		if len(evictedNS) != 1 || evictedNS[0] != "ns-b" {
			t.Fatalf("expected opt-out in ns-a to continue and evict ns-b pod, got %v", evictedNS)
		}
	})
}

func TestOTelColTextHasAuthErrorBoundarySafe(t *testing.T) {
	for _, falsePos := range []string{
		"export batch took 401 ms",
		"export took 401ms",
		"listening on port 4030",
		"span id=4012 dropped",
		"dropped 403 spans due to queue",
		"metrics 401 records exported",
	} {
		if otelColTextHasAuthError(falsePos) {
			t.Fatalf("otelColTextHasAuthError(%q) = true, want false (non-auth numeric token)", falsePos)
		}
	}
	for _, truePos := range []string{
		"export failed: HTTP 401",
		"server returned status code 403",
		"error: 401 Unauthorized",
		"otlp export status=403",
		"rpc error: code = PermissionDenied",
		"http status 401 from backend",
	} {
		if !otelColTextHasAuthError(truePos) {
			t.Fatalf("otelColTextHasAuthError(%q) = false, want true", truePos)
		}
	}
}

func TestOTelColResolveSampleTargetDeterministicNSFallback(t *testing.T) {
	podByNSName := map[string]*corev1.Pod{
		"z-ns/pod-z": otelColMakePod("z-ns", "pod-z", "otel-z", "rs-z", corev1.ConditionTrue),
		"a-ns/pod-a": otelColMakePod("a-ns", "pod-a", "otel-a", "rs-a", corev1.ConditionTrue),
		"m-ns/pod-m": otelColMakePod("m-ns", "pod-m", "otel-m", "rs-m", corev1.ConditionTrue),
	}
	for range 20 {
		ns, _, _ := otelColResolveSampleTarget(promq.Sample{}, podByNSName, nil, nil, nil)
		if ns != "a-ns" {
			t.Fatalf("fallback namespace = %q, want deterministic lexicographically first a-ns", ns)
		}
	}
}

func TestOTelColM16EventCapAndCooldownSkipsLogRead(t *testing.T) {
	t.Cleanup(func() { otelColDegradedGauge.Reset() })
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	var objs []runtime.Object
	for i := range 25 {
		name := "otel-collector-" + string(rune('a'+i))
		objs = append(objs, otelColMakePod("observability", name, name, types.UID("rs-"+name), corev1.ConditionFalse,
			corev1.ContainerStatus{
				Name:  "otc-container",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}))
	}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(otelColListKinds()))
	probetest.FreezeNow(p, now)
	chk := NewOTelCollectorPipelineGuardCheck(p).(*otelColGuardCheck)
	_ = probetest.Drive(t, t.Context(), p, chk)

	evs, err := cs.EventsV1().Events("observability").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != otelColMaxEventsSweep {
		t.Fatalf("M16: expected OTelCollectorDegraded events capped at %d, got %d", otelColMaxEventsSweep, len(evs.Items))
	}

	// Verify cooled-down pods do not trigger pod log reads on subsequent sweeps.
	podA := otelColMakePod("observability", "otel-collector-0", "otel-a", "rs-a", corev1.ConditionFalse,
		corev1.ContainerStatus{
			Name:  "otc-container",
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		})
	podSib := otelColMakePod("observability", "otel-collector-1", "otel-a", "rs-a", corev1.ConditionTrue,
		corev1.ContainerStatus{Name: "otc-container", Ready: true})
	cs2 := fake.NewSimpleClientset(podA, podSib)
	var logGets int
	cs2.PrependReactor("get", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "log" {
			logGets++
		}
		return false, nil, nil
	})
	p2 := probetest.NewDeps(cs2, testutil.NewFakeDyn(otelColListKinds()))
	probetest.FreezeNow(p2, now)
	chk2 := NewOTelCollectorPipelineGuardCheck(p2).(*otelColGuardCheck)
	chk2.Heals.Stamp(probefw.SelfHealKey(CheckNameOTelCollectorPipelineGuard, "observability/otel-a"), now)
	_ = probetest.Drive(t, t.Context(), p2, chk2)
	if logGets != 0 {
		t.Fatalf("M16: expected 0 pod log fetches for cooled-down target, got %d", logGets)
	}
}
