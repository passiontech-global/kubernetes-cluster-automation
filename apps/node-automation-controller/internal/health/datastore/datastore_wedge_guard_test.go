package datastore

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestDatastoreWedgeGuardCleanNoOpWhenAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewDatastoreWedgeGuard(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when services/metrics absent, got %+v", res)
	}
}

func TestDatastoreWedgeGuardDetectsAndUnblocksESKafkaValkey(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", "true")

	var putBody atomic.Value
	var putCount atomic.Int32
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/_all/_settings" {
			b, _ := io.ReadAll(r.Body)
			putBody.Store(string(b))
			putCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"acknowledged":true}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"logs-2026":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
	}))
	t.Cleanup(esSrv.Close)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "kubelet_volume_stats_available_bytes"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"elasticsearch-data-0"},"value":[1700000000,"0.35"]}]}}`)
		case strings.Contains(q, "underreplicatedpartitions"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"kafka","cluster":"events"},"value":[1700000000,"4"]}]}}`)
		case strings.Contains(q, "slots_pfail"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"cache","cluster":"valkey-main"},"value":[1700000000,"2"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	t.Cleanup(promSrv.Close)

	kafkaPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kafka", Name: "events-kafka-0"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	valkeyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "valkey-main-0"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	esPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "logging",
			Name:      "elasticsearch-data-0",
			Labels:    map[string]string{"app": "elasticsearch"},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "elasticsearch-data-0"},
				},
			}},
		},
	}
	esSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.50",
			Selector:  map[string]string{"app": "elasticsearch"},
		},
	}

	cs := fake.NewSimpleClientset(kafkaPod, valkeyPod, esPod, esSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.HTTPClient = promSrv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)

	chk, st := newDatastoreWedgeGuardForTest(p)
	st.esEndpoints = []dsWedgeESEndpoint{{
		ns:      "logging",
		svcName: "elasticsearch-http",
		baseURL: esSrv.URL,
		svc:     esSvc,
	}}

	// Sweep 1: streak=1 -> detects ES & Valkey, no PUT yet; seeds Kafka URP.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || putCount.Load() != 0 {
		t.Fatalf("sweep 1 must detect without PUT on streak 1: res=%+v puts=%d", res1, putCount.Load())
	}

	// Sweep 2 at +16m: ES streak=2 -> triggers PUT /_all/_settings; Kafka URP >=15m fires.
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || putCount.Load() != 1 {
		t.Fatalf("sweep 2 expected ES unblock PUT=1, got puts=%d res=%+v", putCount.Load(), res2)
	}
	if got, _ := putBody.Load().(string); got != `{"index.blocks.read_only_allow_delete":null}` {
		t.Fatalf("unexpected ES unblock PUT body: %q", got)
	}

	gKafka := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "kafka", "namespace": "kafka", "target": "events", "reason": "under_replicated_partitions"})
	if gKafka == nil || gKafka.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Kafka URP gauge=1, got %v", gKafka)
	}
	gValkey := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "valkey", "namespace": "cache", "target": "valkey-main", "reason": "slot_pfail_fail"})
	if gValkey == nil || gValkey.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Valkey PFAIL gauge=1, got %v", gValkey)
	}

	// Dry-run suppresses PUT on sweep 3.
	heal.ConfigureDryRun(false, map[string]bool{CheckNameDatastoreWedgeGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	probetest.FreezeNow(p, base.Add(50*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if putCount.Load() != 1 {
		t.Fatalf("dry-run must suppress ES unblock PUT, got puts=%d", putCount.Load())
	}
}

func TestDatastoreWedgeGuardPromEndpointErrorCarriesLedger(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })

	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"logs-2026":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
	}))
	t.Cleanup(esSrv.Close)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "kubelet_volume_stats_available_bytes"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"elasticsearch-data-0"},"value":[1700000000,"0.35"]}]}}`)
		case strings.Contains(q, "underreplicatedpartitions"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"kafka","cluster":"events"},"value":[1700000000,"4"]}]}}`)
		case strings.Contains(q, "slots_pfail"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"cache","cluster":"valkey-main"},"value":[1700000000,"2"]}]}}`)
		case strings.Contains(q, "redis_rdb_last_bgsave_status"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"redis_rdb_last_bgsave_status","namespace":"cache","cluster":"valkey-main"},"value":[1700000000,"0"]}]}}`)
		case strings.Contains(q, "ClickHouseMetrics_ReadonlyReplica"):
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"ClickHouseMetrics_ReadonlyReplica","namespace":"analytics","cluster":"ch-main"},"value":[1700000000,"1"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	t.Cleanup(promSrv.Close)

	kafkaPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kafka", Name: "events-kafka-0"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	valkeyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "valkey-main-0"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	chPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "analytics",
			Name:      "ch-0",
			Labels:    map[string]string{"clickhouse.altinity.com/chi": "ch-main"},
		},
	}
	esPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "logging",
			Name:      "elasticsearch-data-0",
			Labels:    map[string]string{"app": "elasticsearch"},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "elasticsearch-data-0"},
				},
			}},
		},
	}
	esSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.50",
			Selector:  map[string]string{"app": "elasticsearch"},
		},
	}

	cs := fake.NewSimpleClientset(kafkaPod, valkeyPod, chPod, esPod, esSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.Cfg.HTTPContent.URLExplicit = true
	p.HTTPClient = promSrv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)

	chk, st := newDatastoreWedgeGuardForTest(p)
	st.esEndpoints = []dsWedgeESEndpoint{{
		ns:      "logging",
		svcName: "elasticsearch-http",
		baseURL: esSrv.URL,
		svc:     esSvc,
	}}

	// Sweep 1 + Sweep 2 establish all 5 gauges + kafkaFirstSeen + esStreaks.
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || st.kafkaFirstSeen.Len() != 1 || st.esStreaks["logging/elasticsearch-http"] != 2 {
		t.Fatalf("sweep 2 setup unexpected: res=%+v kafkaFirstSeen=%d esStreaks=%v", res2, st.kafkaFirstSeen.Len(), st.esStreaks)
	}

	wantLabels := []map[string]string{
		{"datastore": "elasticsearch", "namespace": "logging", "target": "elasticsearch-http", "reason": "read_only_allow_delete"},
		{"datastore": "kafka", "namespace": "kafka", "target": "events", "reason": "under_replicated_partitions"},
		{"datastore": "valkey", "namespace": "cache", "target": "valkey-main", "reason": "slot_pfail_fail"},
		{"datastore": "valkey", "namespace": "cache", "target": "valkey-main", "reason": "bgsave_misconf"},
		{"datastore": "clickhouse", "namespace": "analytics", "target": "ch-main", "reason": "readonly_replica"},
	}
	for _, lbl := range wantLabels {
		g := probetest.FindMetric(t, "node_automation_datastore_wedge", lbl)
		if g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 2 missing gauge=1 for %v, got %v", lbl, g)
		}
	}

	// Sweep 3: invalid URL simulates PromEndpoint error (sw.Err != nil && !sw.Unconfigured).
	p.Cfg.HTTPContent.URL = "http://[::1]:badport"
	probetest.FreezeNow(p, base.Add(21*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Infra == nil {
		t.Fatalf("expected res.Infra != nil on PromEndpoint error, got %+v", res3)
	}
	if st.kafkaFirstSeen.Len() != 1 {
		t.Fatalf("expected kafkaFirstSeen preserved on PromEndpoint error, got Len()=%d", st.kafkaFirstSeen.Len())
	}
	if st.esStreaks["logging/elasticsearch-http"] != 2 {
		t.Fatalf("expected esStreaks preserved=2 on PromEndpoint error, got %v", st.esStreaks)
	}
	if strings.Count(res3.Why, "valkey/cache/valkey-main/bgsave_misconf") != 1 {
		t.Fatalf("expected bgsave_misconf finding exactly once, got Why=%q", res3.Why)
	}
	for _, lbl := range wantLabels {
		g := probetest.FindMetric(t, "node_automation_datastore_wedge", lbl)
		if g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 3 must carry gauge=1 on PromEndpoint error for %v, got %v", lbl, g)
		}
	}
}

func TestDatastoreWedgeGuardESPVCCorrelationAndEmptyPVCNameSkip(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", "true")

	newServers := func(t *testing.T, promPayload string) (*httptest.Server, *httptest.Server, *atomic.Int32) {
		t.Helper()
		var puts atomic.Int32
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/_all/_settings" {
				puts.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprint(w, `{"acknowledged":true}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"logs-2026":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
		}))
		t.Cleanup(esSrv.Close)

		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "kubelet_volume_stats_available_bytes") {
				_, _ = fmt.Fprint(w, promPayload)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(promSrv.Close)
		return esSrv, promSrv, &puts
	}

	esSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.50",
			Selector:  map[string]string{"app": "es"},
		},
	}
	esPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "logging",
			Name:      "es-node-0",
			Labels:    map[string]string{"app": "es"},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "store",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "my-custom-store-0"},
				},
			}},
		},
	}

	t.Run("ignores_empty_pvc_name_and_unrelated_namespace_pvc", func(t *testing.T) {
		payload := `{"status":"success","data":{"resultType":"vector","result":[` +
			`{"metric":{"namespace":"logging","persistentvolumeclaim":""},"value":[1700000000,"0.90"]},` +
			`{"metric":{"namespace":"logging","persistentvolumeclaim":"app-data"},"value":[1700000000,"0.85"]},` +
			`{"metric":{"namespace":"logging","persistentvolumeclaim":"my-custom-store-0"},"value":[1700000000,"0.05"]}]}}`
		esSrv, promSrv, puts := newServers(t, payload)

		cs := fake.NewSimpleClientset(esSvc.DeepCopy(), esPod.DeepCopy())
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, st := newDatastoreWedgeGuardForTest(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

		for i := range 2 {
			res := probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass || puts.Load() != 0 {
				t.Fatalf("sweep %d must PASS without ES unblock when ES PVC is 5%% free: res=%+v puts=%d", i+1, res, puts.Load())
			}
		}
	})

	t.Run("correlates_custom_named_es_pvc_and_unblocks", func(t *testing.T) {
		payload := `{"status":"success","data":{"resultType":"vector","result":[` +
			`{"metric":{"namespace":"logging","persistentvolumeclaim":"my-custom-store-0"},"value":[1700000000,"0.35"]}]}}`
		esSrv, promSrv, puts := newServers(t, payload)

		cs := fake.NewSimpleClientset(esSvc.DeepCopy(), esPod.DeepCopy())
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, st := newDatastoreWedgeGuardForTest(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass || puts.Load() != 0 {
			t.Fatalf("sweep 1 expected detect without PUT, got res=%+v puts=%d", res1, puts.Load())
		}
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass || puts.Load() != 1 {
			t.Fatalf("sweep 2 expected ES unblock PUT=1, got res=%+v puts=%d", res2, puts.Load())
		}
	})

	t.Run("missing_pvc_sample_on_sibling_es_pod_fails_closed", func(t *testing.T) {
		esPod2 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "logging",
				Name:      "es-node-1",
				Labels:    map[string]string{"app": "es"},
			},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: "store",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "missing-sample-pvc-1"},
					},
				}},
			},
		}
		// Only my-custom-store-0 reports 0.35; missing-sample-pvc-1 has no Prometheus sample.
		payload := `{"status":"success","data":{"resultType":"vector","result":[` +
			`{"metric":{"namespace":"logging","persistentvolumeclaim":"my-custom-store-0"},"value":[1700000000,"0.35"]}]}}`
		esSrv, promSrv, puts := newServers(t, payload)

		cs := fake.NewSimpleClientset(esSvc.DeepCopy(), esPod.DeepCopy(), esPod2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, st := newDatastoreWedgeGuardForTest(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

		for i := range 2 {
			res := probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass || puts.Load() != 0 {
				t.Fatalf("sweep %d must fail closed without ES unblock when a matched pod PVC lacks a sample: res=%+v puts=%d", i+1, res, puts.Load())
			}
		}
	})

	t.Run("transient_es_probe_error_preserves_streak_and_fallback_client_bounded", func(t *testing.T) {
		var failES atomic.Bool
		var puts atomic.Int32
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				puts.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			if failES.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"logs":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
		}))
		t.Cleanup(esSrv.Close)

		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "kubelet_volume_stats_available_bytes") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"my-custom-store-0"},"value":[1700000000,"0.35"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(promSrv.Close)

		cs := fake.NewSimpleClientset(esSvc.DeepCopy(), esPod.DeepCopy())
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk, st := newDatastoreWedgeGuardForTest(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

		// Sweep 1: streak=1.
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := st.esStreaks["logging/elasticsearch-http"]; got != 1 {
			t.Fatalf("sweep 1 streak = %d, want 1", got)
		}

		// Sweep 2: transient 503 -> streak must stay 1 (neither reset to 0 nor incremented to 2).
		failES.Store(true)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := st.esStreaks["logging/elasticsearch-http"]; got != 1 || puts.Load() != 0 {
			t.Fatalf("transient error must keep streak=1 without unblock, got streak=%d puts=%d", got, puts.Load())
		}

		// Sweep 3: ES recovers -> streak advances to 2 and unblocks.
		failES.Store(false)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if puts.Load() != 1 {
			t.Fatalf("expected unblock PUT=1 after recovery, got %d", puts.Load())
		}

		// Fallback HTTP client must have a non-zero timeout (never http.DefaultClient).
		p.HTTPClient = nil
		if c := dsWedgeHTTPClientOrDefault(p); c == http.DefaultClient || c.Timeout <= 0 {
			t.Fatalf("expected timeout-bounded fallback http.Client, got %+v", c)
		}
	})
}

func TestDatastoreWedgeGuardPresenceGateKafkaAndValkey(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })

	var promHits atomic.Int32
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		promHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(promSrv.Close)

	appPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.25"}}},
	}
	cs := fake.NewSimpleClientset(appPod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.HTTPClient = promSrv.Client()
	chk := NewDatastoreWedgeGuard(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL HTTP requests when Kafka/Valkey/Redis/ClickHouse absent, got %d", promHits.Load())
	}
}

func TestDatastoreWedgeGuardESCarryAndPresenceErrors(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })

	var failES atomic.Bool
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failES.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"logs":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
	}))
	t.Cleanup(esSrv.Close)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.FormValue("query"), "kubelet_volume_stats_available_bytes") {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"elasticsearch-data-0"},"value":[1700000000,"0.35"]}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(promSrv.Close)

	esPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-data-0", Labels: map[string]string{"app": "elasticsearch"}},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "elasticsearch-data-0"}},
			}},
		},
	}
	esSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "elasticsearch"}, Ports: []corev1.ServicePort{{Port: 9200}}},
	}
	cs := fake.NewSimpleClientset(esPod, esSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.HTTPClient = promSrv.Client()
	chk, st := newDatastoreWedgeGuardForTest(p)
	st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

	// Sweep 1 emits ES gauge=1.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("sweep 1 expected FAIL on ES read-only block, got %+v", res1)
	}
	// Sweep 2 fails ES probe -> held gauge must be carried (=1) and InfraErr set.
	failES.Store(true)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Infra == nil {
		t.Fatalf("sweep 2 expected Infra error on ES probe 503, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "elasticsearch", "namespace": "logging", "target": "elasticsearch-http", "reason": "read_only_allow_delete"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected held ES gauge=1 across transient 503, got %v", m)
	}

	// Pod list error in checkKafkaAndValkey must propagate InfraErr rather than clean Pass.
	csErr := fake.NewSimpleClientset()
	csErr.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pods forbidden")
	})
	pErr := probetest.NewDeps(csErr, probetest.OpDyn())
	pErr.Cfg.HTTPContent.URL = ""
	resErr := probetest.Drive(t, t.Context(), pErr, NewDatastoreWedgeGuard(pErr))
	if resErr.Infra == nil {
		t.Fatalf("expected Infra error when AllPods fails, got %+v", resErr)
	}
}

func TestDSWedgeESPortAndSchemeIgnoresTransportPort(t *testing.T) {
	svc := &corev1.Service{
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{Name: "transport-tls", Port: 9300},
				{Name: "http", Port: 9200},
			},
		},
	}
	port, scheme := dsWedgeESPortAndScheme(svc)
	if port != 9200 || scheme != "http" {
		t.Fatalf("dsWedgeESPortAndScheme = (%d, %q), want (9200, \"http\")", port, scheme)
	}
	svcTLS := &corev1.Service{
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{Name: "transport-tls", Port: 9300},
				{Name: "https", Port: 9200},
			},
		},
	}
	port, scheme = dsWedgeESPortAndScheme(svcTLS)
	if port != 9200 || scheme != "https" {
		t.Fatalf("dsWedgeESPortAndScheme(https) = (%d, %q), want (9200, \"https\")", port, scheme)
	}
}
