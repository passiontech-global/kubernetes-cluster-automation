package datastore

import (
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
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestDatastoreWedgeGuardCleanNoOpWhenAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := testProber(cs)
	chk := probetest.MustCheck[*dsWedgeGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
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
	esSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.50"},
	}

	cs := fake.NewSimpleClientset(kafkaPod, esSvc)
	p := testProber(cs)
	p.Cfg.HTTPContent.URL = promSrv.URL
	p.HTTPClient = promSrv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p.Deps, base)

	chk := probetest.MustCheck[*dsWedgeGuardCheck](t, p)
	chk.esEndpoints = []dsWedgeESEndpoint{{
		ns:      "logging",
		svcName: "elasticsearch-http",
		baseURL: esSrv.URL,
		svc:     esSvc,
	}}

	// Sweep 1: streak=1 -> detects ES & Valkey, no PUT yet; seeds Kafka URP.
	res1 := probetest.RunCheck(ctx, p.Deps, chk)
	if res1.Pass || putCount.Load() != 0 {
		t.Fatalf("sweep 1 must detect without PUT on streak 1: res=%+v puts=%d", res1, putCount.Load())
	}

	// Sweep 2 at +16m: ES streak=2 -> triggers PUT /_all/_settings; Kafka URP >=15m fires.
	probetest.FreezeNow(p.Deps, base.Add(16*time.Minute))
	res2 := probetest.RunCheck(ctx, p.Deps, chk)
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
	probetest.FreezeNow(p.Deps, base.Add(50*time.Minute))
	_ = probetest.RunCheck(ctx, p.Deps, chk)
	if putCount.Load() != 1 {
		t.Fatalf("dry-run must suppress ES unblock PUT, got puts=%d", putCount.Load())
	}
}
