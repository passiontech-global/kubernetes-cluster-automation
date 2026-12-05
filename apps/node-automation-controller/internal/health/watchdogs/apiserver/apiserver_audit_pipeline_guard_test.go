package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestAPIServerAuditPipelineGuardPromUnconfiguredCleanNoOp(t *testing.T) {
	apiserverAuditDegradedGauge.Reset()
	t.Cleanup(apiserverAuditDegradedGauge.Reset)

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{}
	chk := NewAPIServerAuditPipelineGuardCheck(p)
	probetest.FreezeNow(p, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op Pass when Prometheus unconfigured, got %+v", res)
	}
}

func TestAPIServerAuditPipelineGuardSignalsEventsEscalationAndCleanup(t *testing.T) {
	apiserverAuditDegradedGauge.Reset()
	t.Cleanup(apiserverAuditDegradedGauge.Reset)

	now := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	var escMu sync.Mutex
	var escalated []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
			escMu.Lock()
			escalated = append(escalated, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	var mode atomic.Int32 // 0 = all 4 failing, 1 = only slow + rotation (no escalate), 2 = clean
	srv := promVectorServer(t, func(query string) []map[string]any {
		cur := mode.Load()
		ts := float64(now.Unix())
		switch {
		case strings.Contains(query, "apiserver_audit_event_rejected_total"):
			if cur == 0 {
				return []map[string]any{{
					"metric": map[string]string{"node": "cp-1"},
					"value":  []any{ts, "0.5"},
				}}
			}
		case strings.Contains(query, "apiserver_audit_webhook_duration_seconds_bucket"):
			if cur <= 1 {
				return []map[string]any{{
					"metric": map[string]string{},
					"value":  []any{ts, "2.4"},
				}}
			}
		case strings.Contains(query, "node_host_agent_apiserver_audit_blocking_mode"):
			if cur == 0 {
				return []map[string]any{{
					"metric": map[string]string{"node": "cp-2"},
					"value":  []any{ts, "1"},
				}}
			}
		case strings.Contains(query, "node_host_agent_apiserver_audit_rotation_unbounded"):
			if cur <= 1 {
				return []map[string]any{{
					"metric": map[string]string{"node": "cp-1"},
					"value":  []any{ts, "1"},
				}}
			}
		}
		return nil
	})

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewAPIServerAuditPipelineGuardCheck(p)

	// Sweep 1: only slow + rotation -> fails + emits events, ZERO escalations.
	mode.Store(1)
	probetest.FreezeNow(p, now)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected FAIL on webhook_slow + rotation_unbounded")
	}
	for _, reason := range []string{apiserverAuditReasonWebhookSlow, apiserverAuditReasonRotationUnbounded} {
		if m := probetest.FindMetric(t, "node_automation_apiserver_audit_degraded", map[string]string{"reason": reason}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for reason=%s, got %v", reason, m)
		}
	}

	// Sweep 2: all 4 triggers -> emits all 4 gauges + Warning Events + escalates ONLY webhook_rejected and blocking_mode_risk.
	mode.Store(0)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected FAIL when all 4 audit pipeline reasons active")
	}
	pol.ShutdownEscalation(context.Background())

	for _, reason := range []string{
		apiserverAuditReasonWebhookRejected,
		apiserverAuditReasonWebhookSlow,
		apiserverAuditReasonBlockingModeRisk,
		apiserverAuditReasonRotationUnbounded,
	} {
		if m := probetest.FindMetric(t, "node_automation_apiserver_audit_degraded", map[string]string{"reason": reason}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for reason=%s, got %v", reason, m)
		}
	}

	evs, err := cs.EventsV1().Events(apiserverAuditEventNamespace).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 4 {
		t.Fatalf("expected 4 APIServerAuditPipelineDegraded events, got %d", len(evs.Items))
	}

	escMu.Lock()
	gotEsc := append([]heal.EscalationEvent(nil), escalated...)
	escMu.Unlock()
	if len(gotEsc) != 2 {
		t.Fatalf("expected exactly 2 escalations (webhook_rejected + blocking_mode_risk), got %+v", gotEsc)
	}
	escReasons := map[string]bool{}
	for _, ev := range gotEsc {
		escReasons[ev.GuardrailReason] = true
		if ev.SourceModule != CheckNameAPIServerAuditPipelineGuard || ev.Severity != "critical" {
			t.Fatalf("unexpected escalation metadata: %+v", ev)
		}
	}
	if !escReasons[apiserverAuditReasonWebhookRejected] || !escReasons[apiserverAuditReasonBlockingModeRisk] {
		t.Fatalf("unexpected escalation reasons: %+v", gotEsc)
	}

	// Sweep 3: all recovered -> Pass + all gauges deleted.
	mode.Store(2)
	probetest.FreezeNow(p, now.Add(40*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass || res3.Infra != nil {
		t.Fatalf("expected clean Pass after recovery, got %+v", res3)
	}
	for _, reason := range []string{
		apiserverAuditReasonWebhookRejected,
		apiserverAuditReasonWebhookSlow,
		apiserverAuditReasonBlockingModeRisk,
		apiserverAuditReasonRotationUnbounded,
	} {
		if m := probetest.FindMetric(t, "node_automation_apiserver_audit_degraded", map[string]string{"reason": reason}); m != nil {
			t.Fatalf("expected stale gauge deleted for reason=%s, got %v", reason, m)
		}
	}
}

type auditRTFunc func(*http.Request) (*http.Response, error)

func (f auditRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPIServerAuditPipelineGuardCarryForwardOnCircuitOpenAndPartialError(t *testing.T) {
	apiserverAuditDegradedGauge.Reset()
	t.Cleanup(apiserverAuditDegradedGauge.Reset)

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	var failRejectedQuery atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		if failRejectedQuery.Load() && strings.Contains(q, "apiserver_audit_event_rejected_total") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal error"))
			return
		}
		var res []map[string]any
		if strings.Contains(q, "apiserver_audit_event_rejected_total") {
			res = []map[string]any{{
				"metric": map[string]string{"node": "cp-1"},
				"value":  []any{float64(now.Unix()), "1"},
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "vector", "result": res},
		})
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewAPIServerAuditPipelineGuardCheck(p)

	probetest.FreezeNow(p, now)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected FAIL on initial webhook_rejected")
	}

	// Partial query failure carries webhook_rejected forward and sets InfraErr.
	failRejectedQuery.Store(true)
	probetest.FreezeNow(p, now.Add(time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra == nil {
		t.Fatalf("expected carried FAIL + InfraErr on partial query failure, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_apiserver_audit_degraded", map[string]string{"reason": apiserverAuditReasonWebhookRejected}); m == nil {
		t.Fatal("expected carried webhook_rejected gauge on partial query error")
	}

	// Open Prometheus circuit breaker -> carries gauge + sets InfraErr.
	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: auditRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctx := probetest.SweepCtx(t.Context(), p)
	for i := range 3 {
		_, _ = p.PromQuery(sctx, "up{k=\""+string(rune('a'+i))+"\"}")
	}
	resOpen := chk.Run(sctx)
	probetest.VerifySweep(sctx)
	if resOpen.Pass || resOpen.Infra == nil {
		t.Fatalf("expected carried FAIL + InfraErr when circuit open, got %+v", resOpen)
	}
	if m := probetest.FindMetric(t, "node_automation_apiserver_audit_degraded", map[string]string{"reason": apiserverAuditReasonWebhookRejected}); m == nil {
		t.Fatal("expected carried webhook_rejected gauge on circuit open")
	}
}
