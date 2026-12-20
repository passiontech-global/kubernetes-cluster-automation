package apiserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestAPFQuarantineBreakerCleanNoOpWithoutPrometheus(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = ""
	chk := NewAPFQuarantineBreakerCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op pass when Prometheus absent, got %+v", res)
	}
}

func TestAPFQuarantineBreakerExemptionsAndObservabilityEligibility(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_EXEMPT_NS", "custom-platform")
	t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "false")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "apiserver_request_total"):
			return []probetest.PromTestSample{
				// Core/exempt actors — must NEVER be flagged.
				{Labels: map[string]string{"user": "system:apiserver"}, Value: 120},
				{Labels: map[string]string{"user": "system:serviceaccount:kube-system:coredns"}, Value: 100},
				{Labels: map[string]string{"user": "system:serviceaccount:node-ops:node-automation-controller"}, Value: 80},
				{Labels: map[string]string{"user": "system:serviceaccount:flux-system:source-controller"}, Value: 75},
				{Labels: map[string]string{"user": "system:serviceaccount:cilium-system:cilium"}, Value: 90},
				{Labels: map[string]string{"user": "system:serviceaccount:linkerd-viz:metrics-api"}, Value: 85},
				{Labels: map[string]string{"user": "system:serviceaccount:cert-manager:cert-manager"}, Value: 60},
				{Labels: map[string]string{"user": "system:serviceaccount:custom-platform:custom-op"}, Value: 60},
				// Eligible observability/telemetry DaemonSet + regular workload — MUST be flagged.
				{Labels: map[string]string{"user": "system:serviceaccount:monitoring:otel-collector"}, Value: 35},
				{Labels: map[string]string{"user": "system:serviceaccount:observability:promtail"}, Value: 15},
				{Labels: map[string]string{"user": "system:serviceaccount:apps:chatty-app"}, Value: 30},
			}
		case strings.Contains(query, "apiserver_response_sizes_bytes"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"user": "system:serviceaccount:observability:promtail"}, Value: 8 * 1024 * 1024},
			}
		default:
			return nil
		}
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, base)

	chk := NewAPFQuarantineBreakerCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatalf("expected storm failure for eligible SAs, got pass")
	}

	for _, exempt := range [][2]string{
		{"kube-system", "coredns"},
		{"node-ops", "node-automation-controller"},
		{"flux-system", "source-controller"},
		{"cilium-system", "cilium"},
		{"linkerd-viz", "metrics-api"},
		{"cert-manager", "cert-manager"},
		{"custom-platform", "custom-op"},
	} {
		if m := probetest.FindMetric(t, "node_automation_apf_quarantine_storm", map[string]string{
			"namespace": exempt[0], "service_account": exempt[1],
		}); m != nil {
			t.Fatalf("exempt SA %s/%s unexpectedly flagged", exempt[0], exempt[1])
		}
	}

	for _, flagged := range [][2]string{
		{"monitoring", "otel-collector"},
		{"observability", "promtail"},
		{"apps", "chatty-app"},
	} {
		if got := testutil.ToFloat64(apfQuarantineStormGauge.WithLabelValues(flagged[0], flagged[1])); got != 1 {
			t.Fatalf("expected storm gauge=1 for %s/%s, got %v", flagged[0], flagged[1], got)
		}
	}

	// Heal disabled -> no PLC or FlowSchema created even on 2nd sweep.
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if _, err := cs.FlowcontrolV1().PriorityLevelConfigurations().Get(context.Background(), apfQuarantinePLCName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no PLC when heal disabled, got err=%v", err)
	}

	evs, err := cs.EventsV1().Events(metav1.NamespaceAll).List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 3 {
		t.Fatalf("expected 3 Warning events, got %d err=%v", len(evs.Items), err)
	}
}

func TestAPFQuarantineBreakerOptInHealAndCleanup(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "true")
	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	stormActive := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !stormActive {
			return nil
		}
		if strings.Contains(query, "apiserver_flowcontrol_rejected_requests_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "observability", "service_account": "metrics-scraper"}, Value: 2.5},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewAPFQuarantineBreakerCheck(d)

	// Sweep 1: streak=1 -> no quarantine yet.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatalf("expected failure on storm sweep 1")
	}
	fsName := quarantineFlowSchemaName("observability", "metrics-scraper")
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no FlowSchema after 1 sweep, got err=%v", err)
	}

	// Sweep 2: streak=2 -> creates PLC and FlowSchema with 30m TTL.
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatalf("expected failure on storm sweep 2")
	}
	plc, err := cs.FlowcontrolV1().PriorityLevelConfigurations().Get(context.Background(), apfQuarantinePLCName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected PLC created: %v", err)
	}
	if plc.Spec.Type != flowcontrolv1.PriorityLevelEnablementLimited ||
		plc.Spec.Limited == nil || *plc.Spec.Limited.NominalConcurrencyShares != 2 {
		t.Fatalf("unexpected PLC spec: %+v", plc.Spec)
	}
	fs, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected quarantine FlowSchema created: %v", err)
	}
	wantUntil := base.Add(5*time.Minute + apfQuarantineTTL).UTC().Format(time.RFC3339)
	if fs.Annotations[apfQuarantineUntilAnno] != wantUntil {
		t.Fatalf("TTL annotation = %q, want %q", fs.Annotations[apfQuarantineUntilAnno], wantUntil)
	}
	if got := testutil.ToFloat64(apfQuarantineActiveGauge.WithLabelValues("observability", "metrics-scraper")); got != 1 {
		t.Fatalf("expected active gauge=1, got %v", got)
	}

	// Sweep 3: Prometheus temporarily unreachable -> carry forward gauges with Infra error.
	d.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	probetest.FreezeNow(d, base.Add(8*time.Minute))
	resCarry := probetest.Drive(t, context.Background(), d, chk)
	if resCarry.Pass || resCarry.Infra == nil {
		t.Fatalf("expected carried failure with Infra error on Prom outage, got %+v", resCarry)
	}
	if m := probetest.FindMetric(t, "node_automation_apf_quarantine_active", map[string]string{
		"namespace": "observability", "service_account": "metrics-scraper",
	}); m == nil {
		t.Fatal("expected carried active gauge during Prom outage")
	}

	// Sweep 4: Storm recovers -> FlowSchema automatically deleted and gauges pruned.
	d.Cfg.HTTPContent.URL = srv.URL
	stormActive = false
	probetest.FreezeNow(d, base.Add(12*time.Minute))
	resClear := probetest.Drive(t, context.Background(), d, chk)
	if !resClear.Pass {
		t.Fatalf("expected pass after storm recovery, got %+v", resClear)
	}
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected quarantine FlowSchema deleted on recovery, got err=%v", err)
	}
	if m := probetest.FindMetric(t, "node_automation_apf_quarantine_active", map[string]string{
		"namespace": "observability", "service_account": "metrics-scraper",
	}); m != nil {
		t.Fatalf("expected active gauge pruned on recovery, got %v", m)
	}
}

func TestAPFQuarantineBreakerTTLExpiryAndDryRun(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "true")
	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "apiserver_request_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"user": "system:serviceaccount:apps:burst"}, Value: 40},
			}
		}
		return nil
	})

	fsName := quarantineFlowSchemaName("apps", "burst")
	expiredFS := desiredQuarantineFlowSchema("apps", "burst", base.Add(-40*time.Minute))
	expiredFS.UID = "fs-uid-1"

	cs := fake.NewSimpleClientset(expiredFS)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	// Dry-run mode prevents deleting expired FlowSchema or creating new objects.
	dryCtx := heal.WithForceDryRun(context.Background())
	probetest.FreezeNow(d, base)
	chk := NewAPFQuarantineBreakerCheck(d)
	_ = probetest.Drive(t, dryCtx, d, chk)
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run must not delete expired FlowSchema: %v", err)
	}

	// Non-dry-run deletes expired FlowSchema, resets streak, and does NOT recreate it in the same sweep (H8).
	probetest.FreezeNow(d, base.Add(time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected expired FlowSchema deleted and not recreated in same sweep, got err=%v", err)
	}
	sawDelete := false
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" && act.GetResource().Resource == "flowschemas" {
			sawDelete = true
			break
		}
	}
	if !sawDelete {
		t.Fatal("expected delete action for expired FlowSchema")
	}

	// Next sweep (+5m) is the unquarantined observation window (streak=1 < 2): still no FlowSchema.
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected >=1 unquarantined observation sweep before re-quarantine, got err=%v", err)
	}

	// Following sweep (+10m, streak=2 >= 2): persistent storm re-creates FlowSchema with fresh TTL.
	probetest.FreezeNow(d, base.Add(11*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	gotFS, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected re-quarantined FlowSchema after persistent storm, got err=%v", err)
	}
	wantRefreshedUntil := base.Add(11*time.Minute + apfQuarantineTTL).UTC().Format(time.RFC3339)
	if gotFS.Annotations[apfQuarantineUntilAnno] != wantRefreshedUntil {
		t.Fatalf("expected re-created FlowSchema TTL %q, got %q",
			wantRefreshedUntil, gotFS.Annotations[apfQuarantineUntilAnno])
	}

	// Ensure WarningEvent emitted has valid namespace and reason.
	evs, err := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Type != corev1.EventTypeWarning {
		t.Fatalf("expected Warning event, got %+v err=%v", evs.Items, err)
	}
}

func TestAPFQuarantineDryRunRefundsFleetGrantAndValidationAndPagination(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	t.Run("dry-run refunds fleet grant when PLC/FlowSchema creation is suppressed", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		base := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "apiserver_request_total") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"user": "system:serviceaccount:apps:burst"}, Value: 40},
				}
			}
			return nil
		})

		cs := fake.NewSimpleClientset()
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewAPFQuarantineBreakerCheck(d)

		dryCtx := heal.WithForceDryRun(context.Background())
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, dryCtx, d, chk)
		probetest.FreezeNow(d, base.Add(2*time.Minute))
		_ = probetest.Drive(t, dryCtx, d, chk)

		// Dry-run suppressed PLC creation; fleet budget grant of 1 MUST be refunded.
		proceed, _ := d.HealAllowed(context.Background(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: base.Add(2 * time.Minute)})
		if !proceed {
			t.Fatal("expected fleet budget grant refunded after dry-run suppression in apfQuarantineGate")
		}
	})

	t.Run("extractQuarantineActor rejects invalid slash/non-RFC1123 names", func(t *testing.T) {
		bad := []promq.Sample{
			{Metric: map[string]string{"user": "a/b/c"}},
			{Metric: map[string]string{"user": "system:serviceaccount:Bad_NS:ok-sa"}},
			{Metric: map[string]string{"namespace": "apps", "service_account": "bad/sa"}},
		}
		for _, s := range bad {
			if ns, sa, _, ok := extractQuarantineActor(s); ok {
				t.Fatalf("expected invalid actor %+v rejected, got ns=%q sa=%q", s.Metric, ns, sa)
			}
		}
		good := promq.Sample{Metric: map[string]string{"user": "apps/valid-sa.1"}}
		if ns, sa, _, ok := extractQuarantineActor(good); !ok || ns != "apps" || sa != "valid-sa.1" {
			t.Fatalf("expected valid actor accepted, got ok=%v ns=%q sa=%q", ok, ns, sa)
		}
	})

	t.Run("listQuarantineFlowSchemas paginates across Continue tokens", func(t *testing.T) {
		fs1 := desiredQuarantineFlowSchema("apps", "sa-one", time.Now())
		fs2 := desiredQuarantineFlowSchema("apps", "sa-two", time.Now())
		cs2 := fake.NewSimpleClientset()
		calls := 0
		cs2.PrependReactor("list", "flowschemas", func(action ktesting.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				return true, &flowcontrolv1.FlowSchemaList{
					ListMeta: metav1.ListMeta{Continue: "page-2"},
					Items:    []flowcontrolv1.FlowSchema{*fs1},
				}, nil
			}
			return true, &flowcontrolv1.FlowSchemaList{
				Items: []flowcontrolv1.FlowSchema{*fs2},
			}, nil
		})
		d := probetest.NewDeps(cs2, probetest.OpDyn())
		chk := &apfQuarantineBreakerCheck{Deps: d, cfg: apfQuarantineConfigFromEnv()}
		got, err := chk.listQuarantineFlowSchemas(context.Background())
		if err != nil {
			t.Fatalf("listQuarantineFlowSchemas error: %v", err)
		}
		if calls != 2 || len(got) != 2 {
			t.Fatalf("expected 2 paginated calls and 2 FlowSchemas, got calls=%d len=%d", calls, len(got))
		}
	})
}

func TestAPFQuarantineBreakerPromQueryErrorReportsInfraWithoutPriorAlert(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	var queries atomic.Int32
	errSent := make(chan struct{})
	var errOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		queries.Add(1)
		if strings.Contains(q, "apiserver_request_total") {
			w.WriteHeader(http.StatusInternalServerError)
			errOnce.Do(func() { close(errSent) })
			return
		}
		select {
		case <-errSent:
		case <-r.Context().Done():
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	t.Cleanup(srv.Close)

	d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewAPFQuarantineBreakerCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass || res.Infra == nil {
		t.Fatalf("expected Pass=false and Infra!=nil on PromQuery error with empty ledger, got %+v", res)
	}
	if queries.Load() != 3 {
		t.Fatalf("expected all 3 independent PromQL queries to finish without cross-cancel, got %d", queries.Load())
	}
}

func TestAPFQuarantineBreakerCircuitOpenPreservesInfraErr(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)

	var apiQueries atomic.Int32
	client := &http.Client{Transport: etcdRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			apiQueries.Add(1)
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}

	d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	d.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	d.Cfg.ObsBackendMode = promq.ObsBackendAuto
	d.HTTPClient = client

	sctx := probetest.SweepCtx(context.Background(), d)
	for i := range 3 {
		_, _ = d.PromQuery(sctx, "up{apf=\""+string(rune('a'+i))+"\"}")
	}
	beforeQueries := apiQueries.Load()

	chk := NewAPFQuarantineBreakerCheck(d)
	res := chk.Run(sctx)
	if res.Pass || res.Infra == nil || !strings.Contains(res.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected Pass=false with circuit-open Infra error, got %+v", res)
	}
	if apiQueries.Load() != beforeQueries {
		t.Fatalf("expected 0 extra PromQL queries when circuit is open, got %d", apiQueries.Load()-beforeQueries)
	}
}

func TestAPFQuarantineBreakerH8SelfFeedbackAndTTLObservationSweep(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
	})

	t.Run("PromQL and aggregateStats exclude selfheal-quarantine rejections", func(t *testing.T) {
		if !strings.Contains(apfQuarantineRejectedQuery, `priority_level!="selfheal-quarantine"`) ||
			!strings.Contains(apfQuarantineRejectedQuery, `flow_schema!~"selfheal-quarantine-.*"`) {
			t.Fatalf("apfQuarantineRejectedQuery must exclude selfheal-quarantine rejections: %s", apfQuarantineRejectedQuery)
		}

		chk := &apfQuarantineBreakerCheck{cfg: apfQuarantineConfigFromEnv()}
		rejSamples := []promq.Sample{
			// Quarantined SA's own rejections under selfheal-quarantine PLC/FlowSchema must be ignored.
			{Metric: map[string]string{
				"user":           "system:serviceaccount:apps:chatty",
				"priority_level": apfQuarantinePLCName,
				"flow_schema":    quarantineFlowSchemaName("apps", "chatty"),
			}, Value: 20},
			// FlowSchema prefix alone without priority_level label must also be ignored.
			{Metric: map[string]string{
				"user":        "system:serviceaccount:apps:chatty-fs",
				"flow_schema": apfQuarantineFSPrefix + "deadbeef",
			}, Value: 20},
			// Observe-only sample under selfheal-quarantine must also be ignored.
			{Metric: map[string]string{
				"priority_level": apfQuarantinePLCName,
				"flow_schema":    apfQuarantineFSPrefix + "observe",
			}, Value: 20},
			// Real rejection on non-quarantine PLC must still count.
			{Metric: map[string]string{
				"user":           "system:serviceaccount:apps:real-storm",
				"priority_level": "workload-low",
				"flow_schema":    "service-accounts",
			}, Value: 2.5},
		}
		stats := chk.aggregateStats(nil, nil, rejSamples)
		if len(stats) != 1 || stats[0].key() != "apps/real-storm" || stats[0].rejectedRate != 2.5 {
			t.Fatalf("unexpected aggregated stats: %+v", stats)
		}

		// Observe-only samples on lwSamples / respSamples carrying selfheal-quarantine
		// labels must also be excluded so custom recording rules never self-feed apf/ storms.
		lwSamples := []promq.Sample{
			{Metric: map[string]string{"priority_level": apfQuarantinePLCName, "flow_schema": apfQuarantineFSPrefix + "obs"}, Value: 100},
			{Metric: map[string]string{"flow_schema": apfQuarantineFSPrefix + "only"}, Value: 100},
		}
		respSamples := []promq.Sample{
			{Metric: map[string]string{"priority_level": apfQuarantinePLCName}, Value: 50 * 1024 * 1024},
		}
		if obsStats := chk.aggregateStats(lwSamples, respSamples, nil); len(obsStats) != 0 {
			t.Fatalf("H8: observe-only selfheal-quarantine samples leaked into aggregateStats: %+v", obsStats)
		}
	})

	t.Run("quarantine rejections do not block recovery or trigger TTL feedback loop", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "true")
		heal.ConfigureBudget(10, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		var lwRate atomic.Int64
		var selfRejRate atomic.Int64
		lwRate.Store(40)

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "apiserver_request_total"):
				if r := lwRate.Load(); r > 0 {
					return []probetest.PromTestSample{{
						Labels: map[string]string{
							"user":           "system:serviceaccount:apps:noisy",
							"priority_level": apfQuarantinePLCName,
							"flow_schema":    quarantineFlowSchemaName("apps", "noisy"),
						},
						Value: float64(r),
					}}
				}
			case strings.Contains(query, "apiserver_flowcontrol_rejected_requests_total"):
				if r := selfRejRate.Load(); r > 0 {
					return []probetest.PromTestSample{{
						Labels: map[string]string{
							"user":           "system:serviceaccount:apps:noisy",
							"priority_level": apfQuarantinePLCName,
							"flow_schema":    quarantineFlowSchemaName("apps", "noisy"),
						},
						Value: float64(r),
					}}
				}
			}
			return nil
		})

		cs := fake.NewSimpleClientset()
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewAPFQuarantineBreakerCheck(d)
		fsName := quarantineFlowSchemaName("apps", "noisy")

		// Sweep 1 & 2: LIST/WATCH storm creates quarantine FlowSchema.
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, context.Background(), d, chk)
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)
		if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected quarantine FlowSchema created: %v", err)
		}

		// Sweep 3: real LIST/WATCH storm drops to 0, but selfheal-quarantine rejections persist at 5/s.
		// Because selfheal-quarantine rejections are excluded, SA recovers and FlowSchema is deleted.
		lwRate.Store(0)
		selfRejRate.Store(5)
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("expected recovery pass despite selfheal-quarantine rejections, got %+v", res)
		}
		if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected FlowSchema deleted upon recovery, got err=%v", err)
		}
	})

	t.Run("reconcileQuarantine resets streak on TTL expiry and grants observation sweep", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "true")
		heal.ConfigureBudget(10, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		now := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
		expiredFS := desiredQuarantineFlowSchema("apps", "burst", now.Add(-40*time.Minute))
		expiredFS.UID = "uid-expired"
		cs := fake.NewSimpleClientset(expiredFS)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		chk := &apfQuarantineBreakerCheck{
			Deps: d,
			cfg:  apfQuarantineConfigFromEnv(),
		}
		key := "apps/burst"
		chk.streaks.Hit(key)
		chk.streaks.Hit(key)
		st := &apfSAStats{namespace: "apps", sa: "burst", listWatchRate: 40}

		active := chk.reconcileQuarantine(context.Background(), logr.Discard(), now, []*apfSAStats{st}, map[string]bool{key: true})
		if len(active) != 0 {
			t.Fatalf("expected expired FlowSchema not active in expiry sweep, got %+v", active)
		}
		if chk.streaks.Count(key) != 0 {
			t.Fatalf("expected streak reset to 0 on TTL expiry, got %d", chk.streaks.Count(key))
		}
		if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), expiredFS.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected expired FlowSchema deleted and not recreated in same sweep, got err=%v", err)
		}
	})
}
