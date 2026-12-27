package datastore

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestDatastoreWedgeGuard_PresenceGateRedisAndClickHouse(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	var queries []string
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		mu.Lock()
		queries = append(queries, q)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(promSrv.Close)

	t.Run("no Redis/Valkey and no ClickHouse issues zero new PromQL queries", func(t *testing.T) {
		mu.Lock()
		queries = nil
		mu.Unlock()

		appPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", Labels: map[string]string{"app": "web"}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.25"}}},
		}
		cs := fake.NewSimpleClientset(appPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewDatastoreWedgeGuard(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected clean Pass, got %+v", res)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, q := range queries {
			if strings.Contains(q, "bgsave") || strings.Contains(q, "ClickHouse") {
				t.Fatalf("unexpected presence-gated PromQL query when stacks absent: %q", q)
			}
		}
	})

	t.Run("only Redis/Valkey present queries Redis/Valkey only", func(t *testing.T) {
		mu.Lock()
		queries = nil
		mu.Unlock()

		redisSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "valkey-primary"},
		}
		cs := fake.NewSimpleClientset(redisSvc)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewDatastoreWedgeGuard(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		mu.Lock()
		defer mu.Unlock()
		sawRedis, sawCH := false, false
		for _, q := range queries {
			if strings.Contains(q, "bgsave") {
				sawRedis = true
			}
			if strings.Contains(q, "ClickHouse") {
				sawCH = true
			}
		}
		if !sawRedis || sawCH {
			t.Fatalf("expected sawRedis=true sawCH=false, got sawRedis=%v sawCH=%v queries=%v", sawRedis, sawCH, queries)
		}
	})

	t.Run("only ClickHouse present queries ClickHouse only", func(t *testing.T) {
		mu.Lock()
		queries = nil
		mu.Unlock()

		chPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "analytics", Name: "analytics-shard0-0", Labels: map[string]string{"clickhouse.altinity.com/chi": "main"}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "ch", Image: "clickhouse/clickhouse-server:24.8"}}},
		}
		cs := fake.NewSimpleClientset(chPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewDatastoreWedgeGuard(p)
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		mu.Lock()
		defer mu.Unlock()
		sawRedis, sawCH := false, false
		for _, q := range queries {
			if strings.Contains(q, "bgsave") {
				sawRedis = true
			}
			if strings.Contains(q, "ClickHouse") {
				sawCH = true
			}
		}
		if sawRedis || !sawCH {
			t.Fatalf("expected sawRedis=false sawCH=true, got sawRedis=%v sawCH=%v queries=%v", sawRedis, sawCH, queries)
		}
	})
}

func TestDatastoreWedgeGuard_RedisMisconfAndClickHouseDetection(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	var mode atomic.Int32 // 0=active, 1=recovered, 2=prom-error
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		if mode.Load() == 2 && (strings.Contains(q, "bgsave") || strings.Contains(q, "ClickHouse")) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if mode.Load() == 1 {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			return
		}
		switch {
		case q == dsWedgeRedisMisconfQuery:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
				`{"metric":{"__name__":"redis_rdb_last_bgsave_status","namespace":"cache","pod":"redis-master-0"},"value":[1700000000,"0"]},`+
				`{"metric":{"__name__":"valkey_aof_last_bgrewrite_status","namespace":"cache","service":"valkey-ok"},"value":[1700000000,"1"]}]}}`)
		case q == dsWedgeClickHouseQuery:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
				`{"metric":{"__name__":"ClickHouseMetrics_ReadonlyReplica","namespace":"analytics","chi":"events-ch"},"value":[1700000000,"3"]},`+
				`{"metric":{"namespace":"analytics","chi":"events-ch"},"value":[1700000000,"12.5"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	t.Cleanup(promSrv.Close)

	redisPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "redis-master-0"},
	}
	chSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "analytics", Name: "clickhouse-events"},
	}
	cs := fake.NewSimpleClientset(redisPod, chSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.HTTPClient = promSrv.Client()
	probetest.FreezeNow(p, base)
	chk := NewDatastoreWedgeGuard(p)

	// Sweep 1: detects bgsave_misconf, readonly_replica, rejected_inserts; ignores value=1 on valkey-ok.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("expected FAIL when Redis MISCONF and ClickHouse readonly/rejected_inserts active, got %+v", res1)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "valkey", "namespace": "cache", "target": "redis-master-0", "reason": "bgsave_misconf"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Redis bgsave_misconf gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "valkey", "namespace": "cache", "target": "valkey-ok", "reason": "bgsave_misconf"}); g != nil {
		t.Fatalf("unexpected gauge for healthy valkey-ok (value=1), got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "clickhouse", "namespace": "analytics", "target": "events-ch", "reason": "readonly_replica"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ClickHouse readonly_replica gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "clickhouse", "namespace": "analytics", "target": "events-ch", "reason": "rejected_inserts"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ClickHouse rejected_inserts gauge=1, got %v", g)
	}

	evsDefault, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	var redisEvs, chEvs int
	for _, ev := range evsDefault.Items {
		switch ev.Reason {
		case dsWedgeEventRedisMisconf:
			redisEvs++
		case dsWedgeEventClickHouseReadonly:
			chEvs++
		default:
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}
	if redisEvs != 1 {
		t.Fatalf("expected 1 %s event in default ns, got %d (%+v)", dsWedgeEventRedisMisconf, redisEvs, evsDefault.Items)
	}
	if chEvs != 2 {
		t.Fatalf("expected 2 ClickHouse Warning events (readonly_replica + rejected_inserts) in default ns, got %d", chEvs)
	}

	// Sweep 2 (+5m): PromQL error carries held tuples without dropping gauges; events deduped.
	mode.Store(2)
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	resErr := probetest.Drive(t, t.Context(), p, chk)
	if resErr.Pass {
		t.Fatalf("expected carried FAIL on PromQL error, got %+v", resErr)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "valkey", "namespace": "cache", "target": "redis-master-0", "reason": "bgsave_misconf"}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Redis gauge carried across PromQL error, got %v", g)
	}

	// Sweep 3 (+10m): recovered -> gauges pruned and check passes.
	mode.Store(1)
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	resRec := probetest.Drive(t, t.Context(), p, chk)
	if !resRec.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", resRec)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "valkey", "namespace": "cache", "target": "redis-master-0", "reason": "bgsave_misconf"}); g != nil {
		t.Fatalf("expected stale Redis gauge pruned, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
		map[string]string{"datastore": "clickhouse", "namespace": "analytics", "target": "events-ch", "reason": "readonly_replica"}); g != nil {
		t.Fatalf("expected stale ClickHouse readonly_replica gauge pruned, got %v", g)
	}
}

func TestDatastoreWedgeGuard_PartialListErrorCarryAndESDryRunPolicy(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })
	base := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case q == dsWedgeRedisMisconfQuery:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"redis_rdb_last_bgsave_status","namespace":"cache","pod":"redis-master-0"},"value":[1700000000,"0"]}]}}`)
		case q == dsWedgeClickHouseQuery:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"ClickHouseMetrics_ReadonlyReplica","namespace":"analytics","chi":"events-ch"},"value":[1700000000,"1"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	t.Cleanup(promSrv.Close)

	redisPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "redis-master-0"}}
	chSvc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "analytics", Name: "clickhouse-events"}}

	t.Run("partial Service list error preserves active ClickHouse gauge while Redis stays live", func(t *testing.T) {
		dsWedgeGauge.Reset()
		cs := fake.NewSimpleClientset(redisPod, chSvc)
		var svcFail atomic.Bool
		cs.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
			if svcFail.Load() {
				return true, nil, errors.New("services 403/500")
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		chk := NewDatastoreWedgeGuard(p)

		if res1 := probetest.Drive(t, t.Context(), p, chk); res1.Pass {
			t.Fatalf("sweep 1 expected FAIL, got %+v", res1)
		}

		svcFail.Store(true)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
			map[string]string{"datastore": "clickhouse", "namespace": "analytics", "target": "events-ch", "reason": "readonly_replica"}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("ClickHouse gauge wiped on partial Service list error: got %v", g)
		}
		if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
			map[string]string{"datastore": "valkey", "namespace": "cache", "target": "redis-master-0", "reason": "bgsave_misconf"}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("Redis gauge missing during partial Service list error: got %v", g)
		}
	})

	t.Run("partial Pod list error preserves active Redis gauge", func(t *testing.T) {
		dsWedgeGauge.Reset()
		cs := fake.NewSimpleClientset(redisPod, chSvc)
		var podFail atomic.Bool
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			if podFail.Load() {
				return true, nil, errors.New("pods 403/500")
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		chk := NewDatastoreWedgeGuard(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		podFail.Store(true)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if g := probetest.FindMetric(t, "node_automation_datastore_wedge",
			map[string]string{"datastore": "valkey", "namespace": "cache", "target": "redis-master-0", "reason": "bgsave_misconf"}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("Redis gauge wiped on partial Pod list error: got %v", g)
		}
	})

	t.Run("unblockESReadOnly honors c.Policy dry-run", func(t *testing.T) {
		dsWedgeGauge.Reset()
		var putCalls atomic.Int32
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				putCalls.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"logs":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
		}))
		t.Cleanup(esSrv.Close)

		esProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "kubelet_volume_stats_available_bytes") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"es-data-0"},"value":[1700000000,"0.35"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(esProm.Close)

		esPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-data-0", Labels: map[string]string{"app": "es"}},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "es-data-0"}},
			}}},
		}
		esSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-http"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "es"}, Ports: []corev1.ServicePort{{Port: 9200}}},
		}
		cs := fake.NewSimpleClientset(esPod, esSvc)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = esProm.URL
		p.HTTPClient = esProm.Client()
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		p.Policy = pol
		probetest.FreezeNow(p, base)
		chk, st := newDatastoreWedgeGuardForTest(p)
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "es-http", baseURL: esSrv.URL, svc: esSvc}}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if putCalls.Load() != 0 {
			t.Fatalf("expected 0 ES unblock PUT requests under c.Policy dry-run, got %d", putCalls.Load())
		}
	})
}

func TestDatastoreWedgeGuard_M14InfraOnOptionalQueryErrAndL5Dedup(t *testing.T) {
	dsWedgeGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("M14 optional query error records InfraErr for Kafka/Valkey/Redis/ClickHouse", func(t *testing.T) {
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "prom 500", http.StatusInternalServerError)
		}))
		defer promSrv.Close()

		cs := fake.NewSimpleClientset(
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "mq", Name: "kafka-0"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "redis-0"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "analytics", Name: "clickhouse-0"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		chk := NewDatastoreWedgeGuard(p)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected Infra error when optional PromQL queries fail, got %+v", res)
		}
	})

	t.Run("L5 deduplicates multi-pod samples sharing one cluster target", func(t *testing.T) {
		dsWedgeGauge.Reset()
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			q := r.FormValue("query")
			if strings.Contains(q, "redis_rdb_last_bgsave_status") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"redis_rdb_last_bgsave_status","namespace":"cache","cluster":"redis-main","pod":"redis-0"},"value":[1700000000,"0"]},{"metric":{"__name__":"redis_rdb_last_bgsave_status","namespace":"cache","cluster":"redis-main","pod":"redis-1"},"value":[1700000000,"0"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		defer promSrv.Close()

		cs := fake.NewSimpleClientset(
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "redis-0"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		probetest.FreezeNow(p, base)
		chk := NewDatastoreWedgeGuard(p)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL on redis bgsave_misconf")
		}
		if cnt := strings.Count(res.Why, "Redis/Valkey cache/redis-main bgsave_misconf"); cnt != 1 {
			t.Fatalf("expected deduplicated finding (count=1), got %d in %q", cnt, res.Why)
		}
	})

	t.Run("ES unblock PUT 401/403 skips without IncError, refunds grant, and stamps cooldown", func(t *testing.T) {
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			dsWedgeGauge.Reset()
			var putCalls atomic.Int32
			esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					putCalls.Add(1)
					w.WriteHeader(status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, `{"logs":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
			}))
			defer esSrv.Close()

			esProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				q := r.FormValue("query")
				if strings.Contains(q, "kubelet_volume_stats_available_bytes") {
					_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"es-data-0"},"value":[1700000000,"0.35"]}]}}`)
					return
				}
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}))
			defer esProm.Close()

			esPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-data-0", Labels: map[string]string{"app": "es"}},
				Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
					Name:         "data",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "es-data-0"}},
				}}},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}
			esSvc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-http"},
				Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "es"}, Ports: []corev1.ServicePort{{Port: 9200}}},
			}
			pol := heal.NewPolicy()
			pol.ConfigureBudget(1, time.Hour)
			p := probetest.NewDeps(fake.NewSimpleClientset(esPod, esSvc), probetest.OpDyn())
			p.Name = fmt.Sprintf("es-put-%d-test", status)
			p.Cfg.HTTPContent.URL = esProm.URL
			p.HTTPClient = esProm.Client()
			p.Policy = pol
			probetest.FreezeNow(p, base)
			chk, st := newDatastoreWedgeGuardForTest(p)
			st.esUnblockEnabled = true
			st.esStreaks["logging/es-http"] = dsWedgeESMinSweeps
			st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "es-http", baseURL: esSrv.URL, svc: esSvc}}

			beforeErr := testutil.QueueErrorCount(t, p.Name)
			_ = probetest.Drive(t, t.Context(), p, chk)
			if putCalls.Load() != 1 {
				t.Fatalf("status=%d: expected 1 PUT attempt, got %d", status, putCalls.Load())
			}
			if afterErr := testutil.QueueErrorCount(t, p.Name); afterErr != beforeErr {
				t.Fatalf("status=%d: expected 0 IncError on 401/403 PUT, got delta=%v", status, afterErr-beforeErr)
			}
			// Budget grant must have been refunded (1-slot budget still available).
			if ok, _ := p.HealAllowed(probetest.SweepCtx(t.Context(), p), logr.Discard(), heal.GateOpts{Key: "verify-refund", Now: base, Policy: pol}); !ok {
				t.Fatalf("status=%d: 401/403 PUT leaked fleet budget grant", status)
			}
			// Cooldown must be stamped so immediate second sweep does not re-issue PUT.
			_ = probetest.Drive(t, t.Context(), p, chk)
			if putCalls.Load() != 1 {
				t.Fatalf("status=%d: expected cooldown to suppress 2nd PUT, got %d calls", status, putCalls.Load())
			}
		}
	})
}
