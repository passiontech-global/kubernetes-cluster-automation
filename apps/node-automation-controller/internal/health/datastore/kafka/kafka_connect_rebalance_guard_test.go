package kafka

import (
	"errors"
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
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func kafkaConnMakeConnector(ns, name, connState, connTrace string, readySince time.Time, tasks ...map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kafka.strimzi.io/v1beta2",
		"kind":       "KafkaConnector",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "kc-" + ns + "-" + name,
		},
		"spec": map[string]any{},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": readySince.UTC().Format(time.RFC3339),
				},
			},
			"connectorStatus": map[string]any{
				"connector": map[string]any{
					"state": connState,
					"trace": connTrace,
				},
				"tasks": func() []any {
					out := make([]any, 0, len(tasks))
					for _, tm := range tasks {
						out = append(out, tm)
					}
					return out
				}(),
			},
		},
	}}
}

func kafkaConnMakeRebalance(ns, name, condType, condStatus string, since time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kafka.strimzi.io/v1beta2",
		"kind":       "KafkaRebalance",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "kr-" + ns + "-" + name,
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{
					"type":               condType,
					"status":             condStatus,
					"lastTransitionTime": since.UTC().Format(time.RFC3339),
					"message":            "waiting approval",
				},
			},
		},
	}}
}

func TestKafkaConnectRebalanceGuardPresenceGate(t *testing.T) {
	kafkaConnDegradedGauge.Reset()
	t.Cleanup(kafkaConnDegradedGauge.Reset)

	var promHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	t.Cleanup(srv.Close)

	p := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewFakeDyn(testutil.DynListKinds()))
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass=true when no KafkaConnector/Rebalance or Connect pods exist, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL calls under presence gate, got %d", promHits.Load())
	}
}

func TestKafkaConnectTaskFailedExcludesPermanentErrorsAndPatchesOptIn(t *testing.T) {
	now := time.Now()

	t.Run("permanent config and auth exceptions are excluded from detection and restart", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()
		t.Cleanup(kafkaConnDegradedGauge.Reset)
		t.Setenv(kafkaConnRestartEnv, "true")

		cfgErr := kafkaConnMakeConnector("kafka", "bad-cfg", "FAILED",
			"org.apache.kafka.common.config.ConfigException: Missing required configuration",
			now.Add(-20*time.Minute))
		authErr := kafkaConnMakeConnector("kafka", "bad-auth", "RUNNING", "",
			now.Add(-20*time.Minute),
			map[string]any{"id": int64(0), "state": "FAILED", "trace": "org.apache.kafka.common.errors.AuthenticationException: bad token"})
		authzErr := kafkaConnMakeConnector("kafka", "bad-authz", "RUNNING", "",
			now.Add(-20*time.Minute),
			map[string]any{"id": int64(1), "state": "FAILED", "trace": "org.apache.kafka.common.errors.AuthorizationException: ACL denied"})

		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), cfgErr, authErr, authzErr)
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		probetest.FreezeNow(p, now)
		chk := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected Pass=true for permanent config/auth failures, got %+v", res)
		}
		gotObj, err := dyn.Resource(k8smeta.GVRStrimziKafkaConnector).Namespace("kafka").Get(t.Context(), "bad-auth", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := gotObj.GetAnnotations()[kafkaConnAnnoRestartTask]; ok {
			t.Fatal("must not stamp restart annotation on permanent AuthenticationException")
		}
	})

	t.Run("disabled via false vs default-on Strimzi restart-task annotation patch and dry-run", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()
		t.Cleanup(kafkaConnDegradedGauge.Reset)

		transient := kafkaConnMakeConnector("kafka", "orders-sink", "RUNNING", "",
			now.Add(-10*time.Minute),
			map[string]any{"id": int64(2), "state": "FAILED", "trace": "org.apache.kafka.connect.errors.RetriableException: socket timeout"})

		// Explicit opt-out: detects & FAILs without patching annotation.
		t.Setenv(kafkaConnRestartEnv, "false")
		dynDis := testutil.NewFakeDyn(testutil.DynListKinds(), transient.DeepCopy())
		pDis := probetest.NewDeps(fake.NewSimpleClientset(), dynDis)
		probetest.FreezeNow(pDis, now)
		chkDis := NewKafkaConnectRebalanceGuardCheck(pDis).(*kafkaConnGuardCheck)
		if chkDis.restartEnabled {
			t.Fatalf("expected restartEnabled=false when %s=false", kafkaConnRestartEnv)
		}
		if res := probetest.Drive(t, t.Context(), pDis, chkDis); res.Pass {
			t.Fatal("expected FAIL on transient task FAILED >=5m")
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "orders-sink", kafkaConnReasonTaskFailed)); got != 1 {
			t.Fatalf("expected %s=1, got %v", kafkaConnReasonTaskFailed, got)
		}
		gotDis, _ := dynDis.Resource(k8smeta.GVRStrimziKafkaConnector).Namespace("kafka").Get(t.Context(), "orders-sink", metav1.GetOptions{})
		if gotDis.GetAnnotations()[kafkaConnAnnoRestartTask] != "" {
			t.Fatal("expected no restart annotation patch when opted out via false")
		}

		// Dry-run blocks patch even when default-on.
		t.Setenv(kafkaConnRestartEnv, "")
		heal.ConfigureDryRun(false, map[string]bool{CheckNameKafkaConnectRebalanceGuard: true})
		dynDry := testutil.NewFakeDyn(testutil.DynListKinds(), transient.DeepCopy())
		pDry := probetest.NewDeps(fake.NewSimpleClientset(), dynDry)
		probetest.FreezeNow(pDry, now)
		_ = probetest.Drive(t, t.Context(), pDry, NewKafkaConnectRebalanceGuardCheck(pDry).(*kafkaConnGuardCheck))
		gotDry, _ := dynDry.Resource(k8smeta.GVRStrimziKafkaConnector).Namespace("kafka").Get(t.Context(), "orders-sink", metav1.GetOptions{})
		if gotDry.GetAnnotations()[kafkaConnAnnoRestartTask] != "" {
			t.Fatal("expected no restart annotation patch under dry-run")
		}
		heal.ConfigureDryRun(false, nil)

		// Default-on (unset): patches strimzi.io/restart-task="2".
		dynLive := testutil.NewFakeDyn(testutil.DynListKinds(), transient.DeepCopy())
		pLive := probetest.NewDeps(fake.NewSimpleClientset(), dynLive)
		probetest.FreezeNow(pLive, now)
		chkLive := NewKafkaConnectRebalanceGuardCheck(pLive).(*kafkaConnGuardCheck)
		if !chkLive.restartEnabled {
			t.Fatalf("expected %s default true", kafkaConnRestartEnv)
		}
		if res := probetest.Drive(t, t.Context(), pLive, chkLive); res.Pass {
			t.Fatal("expected FAIL on transient task FAILED >=5m")
		}
		gotLive, err := dynLive.Resource(k8smeta.GVRStrimziKafkaConnector).Namespace("kafka").Get(t.Context(), "orders-sink", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if gotLive.GetAnnotations()[kafkaConnAnnoRestartTask] != "2" {
			t.Fatalf("expected %s=2, got %v", kafkaConnAnnoRestartTask, gotLive.GetAnnotations())
		}
	})
}

func TestKafkaRebalanceStuckAndPromWorkloadFallback(t *testing.T) {
	now := time.Now()
	_ = probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())

	t.Run("KafkaRebalance PendingProposal <30m passes, >=30m fails", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()
		t.Cleanup(kafkaConnDegradedGauge.Reset)

		freshReb := kafkaConnMakeRebalance("kafka", "rebal-fresh", "PendingProposal", "True", now.Add(-15*time.Minute))
		staleReb := kafkaConnMakeRebalance("kafka", "rebal-stale", "Rebalancing", "True", now.Add(-35*time.Minute))

		p := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewFakeDyn(testutil.DynListKinds(), freshReb, staleReb))
		chkPKafkaConnGuardCheck := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPKafkaConnGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL for Rebalancing >=30m")
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "rebal-stale", kafkaConnReasonRebalanceStuck)); got != 1 {
			t.Fatalf("expected stale rebalance gauge=1, got %v", got)
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "rebal-fresh", kafkaConnReasonRebalanceStuck)); got != 0 {
			t.Fatalf("expected fresh rebalance (<30m) gauge=0, got %v", got)
		}
	})

	t.Run("Connect Pod + PromQL kafka_connect_connector_task_status >=5m fails without CRDs", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()
		t.Cleanup(kafkaConnDegradedGauge.Reset)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"kafka","connector":"payments-src","task":"0","state":"failed"},"value":[1700000000,"1"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		connectPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kafka",
				Name:      "my-connect-cluster-0",
				Labels:    map[string]string{"strimzi.io/kind": "KafkaConnect"},
			},
		}
		cur := now
		p := probetest.NewDeps(fake.NewSimpleClientset(connectPod), testutil.NewFakeDyn(testutil.DynListKinds()))
		chkPKafkaConnGuardCheck := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		p.Now = func() time.Time { return cur }
		chk := chkPKafkaConnGuardCheck
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 1 should record firstSeen without failing immediately, got %+v", res)
		}
		cur = now.Add(6 * time.Minute)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 2 >=5m should FAIL on prom_task_failed")
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "payments-src", kafkaConnReasonPromTaskFailed)); got != 1 {
			t.Fatalf("expected %s=1, got %v", kafkaConnReasonPromTaskFailed, got)
		}
	})

	t.Run("CarryPred isolates resolved KafkaConnector from KafkaRebalance 403", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()

		connFailed := kafkaConnMakeConnector("kafka", "iso-conn", "FAILED", "boom", now.Add(-10*time.Minute))
		rebHealthy := kafkaConnMakeRebalance("kafka", "iso-reb", "Ready", "True", now.Add(-10*time.Minute))
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), connFailed, rebHealthy)
		var denyReb bool
		dyn.PrependReactor("list", "kafkarebalances", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyReb {
				return true, nil, apierrors.NewForbidden(k8smeta.GVRStrimziKafkaRebalance.GroupResource(), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		chkPKafkaConnGuardCheck := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)
		p.Cfg.HTTPContent.URL = ""
		p.Now = func() time.Time { return now }
		chk := chkPKafkaConnGuardCheck
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 1 expected FAIL for failed KafkaConnector")
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "iso-conn", kafkaConnReasonConnectorFailed)); got != 1 {
			t.Fatalf("sweep 1 expected connector_failed=1, got %v", got)
		}

		// Sweep 2: KafkaConnector recovers while KafkaRebalance 403s -> connector gauge must clear.
		connOK := kafkaConnMakeConnector("kafka", "iso-conn", "RUNNING", "", now)
		if err := dyn.Tracker().Update(k8smeta.GVRStrimziKafkaConnector, connOK, "kafka"); err != nil {
			t.Fatalf("update connector: %v", err)
		}
		denyReb = true
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if !res2.Pass {
			t.Fatalf("sweep 2 expected PASS when KafkaConnector recovers and KafkaRebalance 403s, got %+v", res2)
		}
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "iso-conn", kafkaConnReasonConnectorFailed)); got != 0 {
			t.Fatalf("expected resolved KafkaConnector gauge cleared (0), got %v", got)
		}
	})

	t.Run("Prom failure carries held prom_task_failed gauge and preserves firstSeen", func(t *testing.T) {
		kafkaConnDegradedGauge.Reset()
		t.Cleanup(kafkaConnDegradedGauge.Reset)

		var failProm atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if failProm.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"kafka","connector":"payments-src","task":"0","state":"failed"},"value":[1700000000,"1"]}]}}`))
		}))
		t.Cleanup(srv.Close)

		connectPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kafka",
				Name:      "my-connect-cluster-0",
				Labels:    map[string]string{"strimzi.io/kind": "KafkaConnect"},
			},
		}
		cur := now
		p := probetest.NewDeps(fake.NewSimpleClientset(connectPod), testutil.NewFakeDyn(testutil.DynListKinds()))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		p.Now = func() time.Time { return cur }
		chk := NewKafkaConnectRebalanceGuardCheck(p).(*kafkaConnGuardCheck)

		// Sweep 1: records prom/payments-src in firstSeen.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 1 expected pass, got %+v", res)
		}
		// Sweep 2 (after +3m): Prom is temporarily down -> firstSeen must be preserved.
		failProm.Store(true)
		cur = now.Add(3 * time.Minute)
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 2 expected pass during transient Prom failure, got %+v", res)
		}
		// Sweep 3 (after +6m from sweep 1): Prom recovers -> fails immediately without resetting 5m window.
		failProm.Store(false)
		cur = now.Add(6 * time.Minute)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 3 expected FAIL immediately because prom/ firstSeen was preserved")
		}
		// Sweep 4: Prom fails again after gauge=1 was emitted -> gauge must remain held (=1).
		failProm.Store(true)
		cur = now.Add(8 * time.Minute)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := promtestutil.ToFloat64(kafkaConnDegradedGauge.WithLabelValues("kafka", "payments-src", kafkaConnReasonPromTaskFailed)); got != 1 {
			t.Fatalf("expected carried prom_task_failed gauge=1 during Prom failure, got %v", got)
		}
	})
}
