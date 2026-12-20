// observability_pipeline_guard_wave20_test.go — unit tests for Wave 20
// observe-only observability guards in observability-pipeline-guard:
//   - W20-3: Alertmanager silent blackhole (PromQL + read-only /api/v2/silences)
//   - W20-11: Garage S3 distributed ring / quorum / partition guard (presence-gated)
//   - W20-12: Grafana Alloy & OBI telemetry pipeline guard (PromQL + AllPods)
package watchdogs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func amBlackholeSeries(t *testing.T, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_alertmanager_blackhole",
		map[string]string{"reason": reason})
}

func objectStoreSeries(t *testing.T, store, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_object_store_unhealthy",
		map[string]string{"store": store, "reason": reason})
}

func telemetryDegradedSeries(t *testing.T, component, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_telemetry_agent_degraded",
		map[string]string{"component": component, "reason": reason})
}

func TestWave20AlertmanagerBlackholePromQL(t *testing.T) {
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var mode atomic.Int32 // 0=degraded, 1=recovered, 2=minor-suppression

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "Watchdog") {
			return []probetest.PromTestSample{{Value: 1}}
		}
		switch mode.Load() {
		case 0:
			switch {
			case strings.Contains(query, "alertmanager_config_last_reload_successful"):
				return []probetest.PromTestSample{{Value: 0}}
			case strings.Contains(query, "alertmanager_cluster_failed_peers"):
				return []probetest.PromTestSample{{Value: 2}}
			case strings.Contains(query, `alertmanager_alerts{state="suppressed"}`):
				return []probetest.PromTestSample{{Value: 8}}
			case strings.Contains(query, `alertmanager_alerts{state="active"}`):
				return []probetest.PromTestSample{{Value: 2}}
			}
		case 2:
			switch {
			case strings.Contains(query, `alertmanager_alerts{state="suppressed"}`):
				return []probetest.PromTestSample{{Value: 1}}
			case strings.Contains(query, `alertmanager_alerts{state="active"}`):
				return []probetest.PromTestSample{{Value: 6}}
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	_, mc := newObsPipelineTestPair(p)

	// Sweep 1 (t=0): config reload + suppressed blackhole fire immediately;
	// cluster_failed_peers arms its 15m FirstSeenLedger window.
	res1 := probetest.Drive(t, t.Context(), p, mc)
	if res1.Pass {
		t.Fatalf("expected FAIL for AM config reload + suppressed blackhole, got %+v", res1)
	}
	if v, ok := amBlackholeSeries(t, w20AMReasonConfigReload); !ok || v != 1 {
		t.Fatalf("missing config_reload_failed gauge: v=%v ok=%v", v, ok)
	}
	if v, ok := amBlackholeSeries(t, w20AMReasonAlertsSuppressed); !ok || v != 1 {
		t.Fatalf("missing alerts_suppressed_blackhole gauge: v=%v ok=%v", v, ok)
	}
	if _, ok := amBlackholeSeries(t, w20AMReasonClusterFailedPeers); ok {
		t.Fatal("cluster_failed_peers must not fire before 15m window")
	}

	// Sweep 2 (t+16m): cluster_failed_peers now fires too.
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, mc)
	if res2.Pass {
		t.Fatalf("expected FAIL at t+16m, got %+v", res2)
	}
	if v, ok := amBlackholeSeries(t, w20AMReasonClusterFailedPeers); !ok || v != 1 {
		t.Fatalf("missing cluster_failed_peers gauge past 15m: v=%v ok=%v", v, ok)
	}

	evs, err := cs.EventsV1().Events(obsPipelineEventNS).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 3 {
		t.Fatalf("AlertmanagerBlackhole warning events = %d, want 3", len(evs.Items))
	}
	for _, ev := range evs.Items {
		if ev.Reason != w20EventReasonAMBlackhole {
			t.Fatalf("unexpected event reason %q, want %q", ev.Reason, w20EventReasonAMBlackhole)
		}
	}

	// Minor suppression (1 suppressed vs 6 active) -> healthy pass + stale series pruned.
	mode.Store(2)
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
		t.Fatalf("minor suppression must pass, got %+v", res)
	}
	for _, r := range []string{w20AMReasonConfigReload, w20AMReasonClusterFailedPeers, w20AMReasonAlertsSuppressed} {
		if _, ok := amBlackholeSeries(t, r); ok {
			t.Fatalf("stale AM blackhole series %q not pruned", r)
		}
	}
}

func TestWave20AlertmanagerSilencesReadOnlyAudit(t *testing.T) {
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	var bodyVal atomic.Value
	var nonGetCalls atomic.Int32

	amSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			nonGetCalls.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/api/v2/silences" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(bodyVal.Load().(string)))
	}))
	defer amSrv.Close()

	// Mix of benign (expired, <24h critical, narrow >24h) and offending (>24h critical + >24h wildcard).
	bodyVal.Store(`[
		{
			"id": "expired-broad",
			"startsAt": "2026-12-01T00:00:00Z",
			"endsAt": "2026-12-10T00:00:00Z",
			"status": {"state": "expired"},
			"matchers": [{"name": "severity", "value": "critical", "isRegex": false}]
		},
		{
			"id": "short-crit",
			"startsAt": "2026-12-20T09:00:00Z",
			"endsAt": "2026-12-20T15:00:00Z",
			"status": {"state": "active"},
			"matchers": [{"name": "severity", "value": "critical", "isRegex": false}]
		},
		{
			"id": "long-narrow",
			"startsAt": "2026-12-20T00:00:00Z",
			"endsAt": "2026-12-25T00:00:00Z",
			"status": {"state": "active"},
			"matchers": [{"name": "alertname", "value": "DevSandboxDiskFull", "isRegex": false}]
		},
		{
			"id": "long-targeted-crit",
			"startsAt": "2026-12-19T00:00:00Z",
			"endsAt": "2026-12-24T00:00:00Z",
			"status": {"state": "active"},
			"matchers": [
				{"name": "severity", "value": "critical", "isRegex": false},
				{"name": "alertname", "value": "DiskFull", "isRegex": false},
				{"name": "namespace", "value": "app", "isRegex": false}
			]
		},
		{
			"id": "long-crit",
			"startsAt": "2026-12-19T00:00:00Z",
			"endsAt": "2026-12-23T00:00:00Z",
			"status": {"state": "active"},
			"matchers": [{"name": "severity", "value": "critical", "isRegex": false}]
		},
		{
			"id": "long-wildcard",
			"startsAt": "2026-12-19T00:00:00Z",
			"endsAt": "2026-12-22T00:00:00Z",
			"status": {"state": "active"},
			"matchers": [{"name": "alertname", "value": ".*", "isRegex": true}]
		}
	]`)

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = "" // Prom unconfigured -> still audits AM silences if URL set!
	p.HTTPClient = amSrv.Client()
	probetest.FreezeNow(p, now)
	chk, mc := newObsPipelineTestPair(p)
	chk.w20.alertmanagerURL = amSrv.URL

	res := probetest.Drive(t, t.Context(), p, mc)
	if res.Pass {
		t.Fatalf("expected FAIL for >24h critical/wildcard silences, got %+v", res)
	}
	if !strings.Contains(res.Why, "long-crit") || !strings.Contains(res.Why, "long-wildcard") {
		t.Fatalf("Why = %q, want both offending silences named", res.Why)
	}
	if strings.Contains(res.Why, "short-crit") || strings.Contains(res.Why, "long-narrow") ||
		strings.Contains(res.Why, "expired-broad") || strings.Contains(res.Why, "long-targeted-crit") {
		t.Fatalf("Why = %q unexpectedly flagged benign/targeted silence", res.Why)
	}
	if v, ok := amBlackholeSeries(t, w20AMReasonBroadSilence); !ok || v != 1 {
		t.Fatalf("missing broad_critical_silence series: v=%v ok=%v", v, ok)
	}
	if nonGetCalls.Load() != 0 {
		t.Fatalf("read-only silence audit issued %d non-GET HTTP requests", nonGetCalls.Load())
	}

	// Recovery -> clean prune.
	bodyVal.Store(`[]`)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
		t.Fatalf("expected Pass after silences cleared, got %+v", res)
	}
	if _, ok := amBlackholeSeries(t, w20AMReasonBroadSilence); ok {
		t.Fatal("stale broad_critical_silence series not pruned")
	}
}

func TestWave20GarageHealthPresenceGated(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var garageMode atomic.Int32 // 0=absent, 1=degraded, 2=healthy
	var detailQueryCount atomic.Int32

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "Watchdog") {
			return []probetest.PromTestSample{{Value: 1}}
		}
		if strings.Contains(query, "garage_cluster_connected_nodes") ||
			strings.Contains(query, "garage_cluster_partitions_quorum") ||
			strings.Contains(query, "garage_api_s3_error_counter") {
			detailQueryCount.Add(1)
		}
		switch garageMode.Load() {
		case 0:
			return nil
		case 1:
			switch {
			case strings.Contains(query, "garage_cluster_healthy"):
				return []probetest.PromTestSample{{Value: 0}}
			case strings.Contains(query, "garage_cluster_connected_nodes"):
				return []probetest.PromTestSample{{Value: 2}}
			case strings.Contains(query, "garage_cluster_partitions_quorum"):
				return []probetest.PromTestSample{{Value: 180}}
			case strings.Contains(query, "garage_api_s3_error_counter"):
				return []probetest.PromTestSample{{Value: 45}}
			}
		case 2:
			if strings.Contains(query, "garage_cluster_healthy") {
				return []probetest.PromTestSample{{Value: 1}}
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	_, mc := newObsPipelineTestPair(p)

	// Mode 0: garage_cluster_healthy absent -> completely dormant, 0 detail queries.
	if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
		t.Fatalf("absent Garage must be dormant/Pass, got %+v", res)
	}
	if detailQueryCount.Load() != 0 {
		t.Fatalf("absent Garage issued %d detail queries, want 0", detailQueryCount.Load())
	}

	// Mode 1 (t=0): unhealthy + disconnected + no_quorum fire immediately; s3 error spike arms 10m window.
	garageMode.Store(1)
	if res := probetest.Drive(t, t.Context(), p, mc); res.Pass {
		t.Fatal("expected FAIL for unhealthy Garage cluster")
	}
	for _, r := range []string{w20GarageReasonUnhealthy, w20GarageReasonNodesMissing, w20GarageReasonNoQuorum} {
		if v, ok := objectStoreSeries(t, w20GarageStoreName, r); !ok || v != 1 {
			t.Fatalf("missing Garage series %q: v=%v ok=%v", r, v, ok)
		}
	}
	if _, ok := objectStoreSeries(t, w20GarageStoreName, w20GarageReasonS3ErrorSpike); ok {
		t.Fatal("s3_api_error_spike must not fire before 10m persistence")
	}

	// Mode 1 (t+11m): s3_api_error_spike now fires.
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, mc); res.Pass {
		t.Fatal("expected FAIL at t+11m for sustained Garage S3 error spike")
	}
	if v, ok := objectStoreSeries(t, w20GarageStoreName, w20GarageReasonS3ErrorSpike); !ok || v != 1 {
		t.Fatalf("missing sustained s3_api_error_spike series: v=%v ok=%v", v, ok)
	}

	// Mode 2: Garage healthy -> Pass + all stale series pruned.
	garageMode.Store(2)
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
		t.Fatalf("healthy Garage must pass, got %+v", res)
	}
	for _, r := range []string{w20GarageReasonUnhealthy, w20GarageReasonNodesMissing, w20GarageReasonNoQuorum, w20GarageReasonS3ErrorSpike} {
		if _, ok := objectStoreSeries(t, w20GarageStoreName, r); ok {
			t.Fatalf("stale Garage series %q not pruned", r)
		}
	}
}

func TestWave20AlloyAndOBITelemetryHealth(t *testing.T) {
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	var promBad atomic.Bool
	promBad.Store(true)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "Watchdog") {
			return []probetest.PromTestSample{{Value: 1}}
		}
		if !promBad.Load() {
			return nil
		}
		switch {
		case strings.Contains(query, "alloy_config_last_load_successful"):
			return []probetest.PromTestSample{{Value: 0}}
		case strings.Contains(query, "alloy_component_controller_running_components"):
			return []probetest.PromTestSample{{Value: 3}}
		case strings.Contains(query, "loki_write_dropped_entries_total"):
			return []probetest.PromTestSample{{Value: 120}}
		}
		return nil
	})

	alloyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "monitoring",
			Name:      "alloy-logs-abc",
			Labels:    map[string]string{"app.kubernetes.io/name": "alloy"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "alloy",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(now.Add(-4 * time.Minute)),
					},
				},
			}},
		},
	}
	obiPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "observability",
			Name:      "obi-agent-xyz",
			Labels:    map[string]string{"app.kubernetes.io/name": "obi"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "obi",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
				},
			}},
		},
	}

	cs := fake.NewSimpleClientset(alloyPod, obiPod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	_, mc := newObsPipelineTestPair(p)

	res := probetest.Drive(t, t.Context(), p, mc)
	if res.Pass {
		t.Fatalf("expected FAIL for degraded Alloy & OBI telemetry pipeline, got %+v", res)
	}
	wantSeries := [][2]string{
		{w20TelemetryCompAlloy, w20TelemetryReasonCfgLoad},
		{w20TelemetryCompAlloy, w20TelemetryReasonUnhealth},
		{w20TelemetryCompAlloy, w20TelemetryReasonLokiDrop},
		{w20TelemetryCompAlloy, w20TelemetryReasonOOM},
		{w20TelemetryCompOBI, w20TelemetryReasonCrash},
	}
	for _, ws := range wantSeries {
		if v, ok := telemetryDegradedSeries(t, ws[0], ws[1]); !ok || v != 1 {
			t.Fatalf("missing telemetry degraded series %v: v=%v ok=%v", ws, v, ok)
		}
	}

	// Strictly observe-only: zero pod deletes or evictions.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || (act.GetVerb() == "create" && act.GetSubresource() == "eviction") {
			t.Fatalf("observe-only telemetry guard mutated pod: %+v", act)
		}
	}

	// Recovery -> all stale series pruned cleanly.
	promBad.Store(false)
	p.CS = fake.NewSimpleClientset()
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
		t.Fatalf("expected Pass after Alloy/OBI recovery, got %+v", res)
	}
	for _, ws := range wantSeries {
		if _, ok := telemetryDegradedSeries(t, ws[0], ws[1]); ok {
			t.Fatalf("stale telemetry degraded series %v not pruned", ws)
		}
	}
}

func TestWave20ReviewFixesSilencesHAMaxGarageDiscoveryAndAlloyMatcher(t *testing.T) {
	t.Run("broadCriticalSilenceMatcherReason evaluates full AND-conjunction", func(t *testing.T) {
		mkMatcher := func(name, value string, isRegex bool) struct {
			Name    string `json:"name"`
			Value   string `json:"value"`
			IsRegex bool   `json:"isRegex"`
			IsEqual *bool  `json:"isEqual"`
		} {
			return struct {
				Name    string `json:"name"`
				Value   string `json:"value"`
				IsRegex bool   `json:"isRegex"`
				IsEqual *bool  `json:"isEqual"`
			}{Name: name, Value: value, IsRegex: isRegex}
		}

		// Targeted silences must NOT fire.
		benign := []struct {
			name     string
			matchers alertmanagerSilence
		}{
			{
				name: "targeted critical with alertname and namespace",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "critical", false),
					mkMatcher("alertname", "DiskFull", false),
					mkMatcher("namespace", "app", false),
				}},
			},
			{
				name: "targeted critical with alertname only",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "critical", false),
					mkMatcher("alertname", "DiskFull", false),
				}},
			},
			{
				name: "targeted critical narrowed to namespace",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "critical", false),
					mkMatcher("namespace", "dev", false),
				}},
			},
			{
				name: "wildcard alertname narrowed to namespace",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("alertname", ".*", true),
					mkMatcher("namespace", "sandbox", false),
				}},
			},
			{
				name: "warning severity with wildcard alertname",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "warning", false),
					mkMatcher("alertname", ".*", true),
				}},
			},
		}
		for _, tc := range benign {
			if got := broadCriticalSilenceMatcherReason(tc.matchers); got != "" {
				t.Errorf("%s: got reason %q, want empty", tc.name, got)
			}
		}

		// Broad silences MUST fire.
		broad := []struct {
			name     string
			matchers alertmanagerSilence
		}{
			{
				name: "bare severity=critical",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{mkMatcher("severity", "critical", false)}},
			},
			{
				name: "bare alertname=~.*",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{mkMatcher("alertname", ".*", true)}},
			},
			{
				name: "severity=critical with cluster-wide label",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "critical", false),
					mkMatcher("cluster", "prod", false),
				}},
			},
			{
				name: "severity=critical with wildcard alertname",
				matchers: alertmanagerSilence{Matchers: []struct {
					Name    string `json:"name"`
					Value   string `json:"value"`
					IsRegex bool   `json:"isRegex"`
					IsEqual *bool  `json:"isEqual"`
				}{
					mkMatcher("severity", "critical", false),
					mkMatcher("alertname", ".*", true),
				}},
			},
		}
		for _, tc := range broad {
			if got := broadCriticalSilenceMatcherReason(tc.matchers); got == "" {
				t.Errorf("%s: expected non-empty reason, got empty", tc.name)
			}
		}
	})

	t.Run("Alertmanager PromQL uses max() and HA replicas do not multiply counts", func(t *testing.T) {
		if !strings.HasPrefix(w20PromAMAlertsSuppressed, "max(") || !strings.HasPrefix(w20PromAMAlertsActive, "max(") {
			t.Fatalf("expected max() PromQL for AM alerts, got suppressed=%q active=%q",
				w20PromAMAlertsSuppressed, w20PromAMAlertsActive)
		}
		now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == w20PromAMAlertsSuppressed:
				// 3 HA replicas each reporting 2 suppressed (sum would be 6 >= 5, max is 2).
				return []probetest.PromTestSample{{Value: 2}, {Value: 2}, {Value: 2}}
			case query == w20PromAMAlertsActive:
				return []probetest.PromTestSample{{Value: 4}, {Value: 4}, {Value: 4}}
			}
			return nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, now)
		_, mc := newObsPipelineTestPair(p)

		if res := probetest.Drive(t, t.Context(), p, mc); !res.Pass {
			t.Fatalf("HA Alertmanager replicas must not multiply counts, got %+v", res)
		}
		if _, ok := amBlackholeSeries(t, w20AMReasonAlertsSuppressed); ok {
			t.Fatal("HA replicas falsely triggered alerts_suppressed_blackhole")
		}
	})

	t.Run("Garage PromQL supports unprefixed anchored and garage_ prefixed metrics with 5xx filter", func(t *testing.T) {
		for name, q := range map[string]struct {
			query string
			wants []string
		}{
			"healthy": {
				w20PromGarageHealthy,
				[]string{`cluster_healthy and on(instance) cluster_partitions_all`, `garage_cluster_healthy`},
			},
			"nodes": {
				w20PromGarageNodesMismatch,
				[]string{`cluster_connected_nodes < cluster_known_nodes`, `and on(instance) cluster_partitions_all`, `garage_cluster_connected_nodes < garage_cluster_known_nodes`},
			},
			"quorum": {
				w20PromGaragePartNoQuorum,
				[]string{`cluster_partitions_quorum < cluster_partitions_all`, `garage_cluster_partitions_quorum < garage_cluster_partitions_all`},
			},
			"s3_errors": {
				w20PromGarageS3ErrorSpike,
				[]string{`api_s3_error_counter{status_code=~"5.."}`, `and on(instance) cluster_partitions_all`, `garage_api_s3_error_counter{status_code=~"5.."}`},
			},
		} {
			for _, want := range q.wants {
				if !strings.Contains(q.query, want) {
					t.Errorf("garage query %s (%q) missing %q", name, q.query, want)
				}
			}
		}
	})

	t.Run("Alertmanager service discovery skips headless alertmanager-operated", func(t *testing.T) {
		headless := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "monitoring",
				Name:      "alertmanager-operated",
				Labels:    map[string]string{"app.kubernetes.io/name": "alertmanager"},
			},
			Spec: corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone},
		}
		routable := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "monitoring",
				Name:      "alertmanager-main",
				Labels:    map[string]string{"app.kubernetes.io/name": "alertmanager"},
			},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.10.20"},
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(headless, routable), probetest.OpDyn())
		chk, _ := newObsPipelineTestPair(p)
		got := chk.resolveAlertmanagerURL(t.Context())
		if got != "http://alertmanager-main.monitoring.svc:9093" {
			t.Fatalf("resolveAlertmanagerURL = %q, want routable alertmanager-main", got)
		}

		// When only headless alertmanager-operated exists, discovery returns empty.
		p2 := probetest.NewDeps(fake.NewSimpleClientset(headless), probetest.OpDyn())
		chk2, _ := newObsPipelineTestPair(p2)
		if got2 := chk2.resolveAlertmanagerURL(t.Context()); got2 != "" {
			t.Fatalf("headless-only resolveAlertmanagerURL = %q, want empty", got2)
		}

		// Routable vmalertmanager-* fallback is discovered.
		vmSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "victoria-metrics",
				Name:      "vmalertmanager-custom",
			},
			Spec: corev1.ServiceSpec{ClusterIP: "10.96.10.30"},
		}
		p3 := probetest.NewDeps(fake.NewSimpleClientset(headless, vmSvc), probetest.OpDyn())
		chk3, _ := newObsPipelineTestPair(p3)
		if got3 := chk3.resolveAlertmanagerURL(t.Context()); got3 != "http://vmalertmanager-custom.victoria-metrics.svc:9093" {
			t.Fatalf("vmalertmanager fallback resolveAlertmanagerURL = %q", got3)
		}
	})

	t.Run("Alloy pod matcher excludes alloydb-* pods", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			want string
		}{
			{"alloy", w20TelemetryCompAlloy},
			{"alloy-logs-abc", w20TelemetryCompAlloy},
			{"grafana-alloy-xyz", w20TelemetryCompAlloy},
			{"alloydb-0", ""},
			{"alloydb-proxy-abc", ""},
			{"obi", w20TelemetryCompOBI},
			{"obi-agent-0", w20TelemetryCompOBI},
		} {
			got := telemetryPodComponent(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: tc.name}})
			if got != tc.want {
				t.Errorf("telemetryPodComponent(%q) = %q, want %q", tc.name, got, tc.want)
			}
		}
	})
}
