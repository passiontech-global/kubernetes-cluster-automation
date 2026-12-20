package apiserver

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestEtcdClusterHealthGuardCleanNoOpWithoutPromOrMetrics(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = ""
	chk := NewEtcdClusterHealthGuardCheck(d)

	// No Prometheus reachable -> clean no-op pass.
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass || res1.Infra != nil {
		t.Fatalf("expected clean no-op pass when Prom absent, got %+v", res1)
	}

	// Prometheus reachable, no etcd series (e.g. Kine cluster) -> clean pass.
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		return nil
	})
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	res2 := probetest.Drive(t, context.Background(), d, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected pass on empty etcd metrics, got %+v", res2)
	}
}

func TestEtcdClusterHealthGuardAllSignaturesAndRecovery(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	active := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !active {
			return nil
		}
		switch {
		case strings.Contains(query, "etcd_mvcc_db_total_size_in_bytes"):
			return []probetest.PromTestSample{
				// m1: 65% of 8GiB quota + <100MiB? No, 5.2GiB -> also test fragmentation below
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 5.2e9},
				// m2: 85% of 8GiB quota + 60% fragmented (total 6.8GiB, inUse 2.5GiB)
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 6.8e9},
				// m3: small DB (50MiB) with 80% fragmentation -> must NOT trigger frag (>100MiB gate)
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 50 * 1024 * 1024},
			}
		case strings.Contains(query, "etcd_mvcc_db_total_size_in_use_in_bytes"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 4.5e9},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 2.5e9},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 10 * 1024 * 1024},
			}
		case strings.Contains(query, "etcd_server_quota_backend_bytes"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 8e9},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 8e9},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 8e9},
			}
		case strings.Contains(query, "etcd_disk_wal_fsync_duration_seconds"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 0.145},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 0.015},
			}
		case strings.Contains(query, "etcd_server_leader_changes_seen_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 4},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 1},
			}
		case strings.Contains(query, "etcd_server_is_learner"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-3"}, Value: 1},
			}
		default:
			return nil
		}
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewEtcdClusterHealthGuardCheck(d)

	// Sweep 1: quota warn/crit, frag, wal fsync, leader churn fire immediately; learner needs >=15m.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected failure on etcd health issues")
	}

	wantIssues := [][3]string{
		{"main", "etcd-0", etcdReasonDBQuotaWarn},
		{"main", "etcd-0", etcdReasonWALFsyncSlow},
		{"main", "etcd-1", etcdReasonDBQuotaCrit},
		{"main", "etcd-1", etcdReasonDBFragHigh},
		{"main", "etcd-1", etcdReasonLeaderChurn},
	}
	for _, w := range wantIssues {
		if got := testutil.ToFloat64(etcdClusterIssueGauge.WithLabelValues(w[0], w[1], w[2])); got != 1 {
			t.Fatalf("expected gauge=1 for %v, got %v", w, got)
		}
	}
	if m := probetest.FindMetric(t, "node_automation_etcd_cluster_issue", map[string]string{
		"cluster": "main", "member": "etcd-2", "reason": etcdReasonDBFragHigh,
	}); m != nil {
		t.Fatal("etcd-2 under 100MiB must not trigger db_fragmentation_high")
	}
	if m := probetest.FindMetric(t, "node_automation_etcd_cluster_issue", map[string]string{
		"cluster": "main", "member": "etcd-3", "reason": etcdReasonLearnerStuck,
	}); m != nil {
		t.Fatal("learner must not trigger before 15m persistence")
	}

	// Sweep 2 at T+16m -> learner_stuck now fires.
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected failure at T+16m")
	}
	if got := testutil.ToFloat64(etcdClusterIssueGauge.WithLabelValues("main", "etcd-3", etcdReasonLearnerStuck)); got != 1 {
		t.Fatalf("expected learner_stuck gauge=1 after 16m, got %v", got)
	}

	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 6 {
		t.Fatalf("expected 6 EtcdClusterIssue Warning events, got %d err=%v", len(evs.Items), err)
	}

	// Sweep 3: Prometheus temporarily unavailable -> carry forward with Infra error.
	d.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	probetest.FreezeNow(d, base.Add(18*time.Minute))
	resCarry := probetest.Drive(t, context.Background(), d, chk)
	if resCarry.Pass || resCarry.Infra == nil {
		t.Fatalf("expected carried failure with Infra error on Prom outage, got %+v", resCarry)
	}

	// Sweep 4: Recovery -> pass + all gauges pruned.
	d.Cfg.HTTPContent.URL = srv.URL
	active = false
	probetest.FreezeNow(d, base.Add(22*time.Minute))
	resClear := probetest.Drive(t, context.Background(), d, chk)
	if !resClear.Pass {
		t.Fatalf("expected pass after recovery, got %+v", resClear)
	}
	if m := probetest.FindMetric(t, "node_automation_etcd_cluster_issue", map[string]string{
		"cluster": "main", "member": "etcd-1", "reason": etcdReasonDBQuotaCrit,
	}); m != nil {
		t.Fatal("expected gauge pruned on recovery")
	}
}

func TestEtcdClusterHealthGuardIgnoresNaNInfLearner(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "etcd_server_is_learner") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-nan"}, Value: math.NaN()},
				{Labels: map[string]string{"cluster": "main", "member": "etcd-inf"}, Value: math.Inf(1)},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewEtcdClusterHealthGuardCheck(d)

	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(20*time.Minute))
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("NaN/Inf learner samples must be ignored, got %+v", res)
	}
}

func TestEtcdClusterHealthGuardPromQueryErrorReportsInfraWithoutPriorAlert(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	var queries atomic.Int32
	errSent := make(chan struct{})
	var errOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		queries.Add(1)
		if strings.Contains(q, "etcd_mvcc_db_total_size_in_bytes") {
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
	chk := NewEtcdClusterHealthGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass || res.Infra == nil {
		t.Fatalf("expected Pass=false and Infra!=nil on PromQuery error with empty ledger, got %+v", res)
	}
	if queries.Load() != 7 {
		t.Fatalf("expected all 7 independent PromQL queries to finish without cross-cancel, got %d", queries.Load())
	}
}

type etcdRTFunc func(*http.Request) (*http.Response, error)

func (f etcdRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEtcdClusterHealthGuardB7LabelPrecedenceAndCircuitOpenInfra(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	// 1) B7: etcd_cluster takes precedence over external VMAgent cluster label.
	s := promq.Sample{
		Metric: map[string]string{
			"cluster":      "external-vmagent-cluster",
			"etcd_cluster": "prod-etcd",
			"member":       "etcd-0",
		},
	}
	cluster, member := extractEtcdIdentity(s)
	if cluster != "prod-etcd" || member != "etcd-0" {
		t.Fatalf("extractEtcdIdentity = (%q, %q), want (prod-etcd, etcd-0)", cluster, member)
	}

	// 2) Circuit open from PromEndpointCtx preserves InfraErr (B20), while unconfigured Prom skips cleanly.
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
		_, _ = d.PromQuery(sctx, "up{"+string(rune('a'+i))+"=\"1\"}")
	}
	beforeQueries := apiQueries.Load()

	chk := NewEtcdClusterHealthGuardCheck(d)
	res := chk.Run(sctx)
	if res.Pass || res.Infra == nil || !strings.Contains(res.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected Pass=false with circuit-open Infra error, got %+v", res)
	}
	if apiQueries.Load() != beforeQueries {
		t.Fatalf("expected 0 extra PromQL queries when circuit is open, got %d", apiQueries.Load()-beforeQueries)
	}
}

func TestEtcdClusterHealthGuardEscalatesCorruptAndLeaderLearner(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	base := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "etcd_server_has_alarm"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 1},
			}
		case strings.Contains(query, "etcd_server_leader_changes_seen_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-1"}, Value: 5},
			}
		case strings.Contains(query, "etcd_server_is_learner"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-2"}, Value: 1},
			}
		default:
			return nil
		}
	})

	cpNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cp-0",
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:    corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
				Status:  corev1.ConditionTrue,
				Reason:  "EtcdCorrupt",
				Message: "member CORRUPT alarm raised",
			}},
		},
	}

	cs := fake.NewSimpleClientset(cpNode)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewEtcdClusterHealthGuardCheck(d)
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	sevByReason := map[string]string{}
	for _, ev := range evts {
		sevByReason[ev.GuardrailReason] = ev.Severity
	}
	if sevByReason[etcdReasonCorrupt] != "critical" {
		t.Fatalf("expected corrupt severity=critical, got %+v", evts)
	}
	if sevByReason[etcdReasonLeaderChurn] != "error" || sevByReason[etcdReasonLearnerStuck] != "error" {
		t.Fatalf("expected leader_churn & learner_stuck severity=error, got %+v", evts)
	}
}

func TestEtcdClusterHealthGuardControlPlaneFreezeAndDegradedNoClear(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	base := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	hasLeaderZero := false
	upCount := 3.0
	promErr := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		if promErr {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var samples []probetest.PromTestSample
		switch {
		case strings.Contains(q, "etcd_server_has_leader") && hasLeaderZero:
			samples = []probetest.PromTestSample{
				{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 0},
			}
		case strings.Contains(q, "sum(up{"):
			samples = []probetest.PromTestSample{
				{Labels: map[string]string{}, Value: upCount},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result": func() []map[string]any {
					out := make([]map[string]any, 0, len(samples))
					for _, s := range samples {
						out = append(out, map[string]any{
							"metric": s.Labels,
							"value":  []any{float64(base.Unix()), fmt.Sprintf("%g", s.Value)},
						})
					}
					return out
				}(),
			},
		})
	}))
	defer srv.Close()

	makeCP := func(name string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   name,
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}

	cs := fake.NewSimpleClientset(makeCP("cp-0"), makeCP("cp-1"), makeCP("cp-2"))
	d := probetest.NewDeps(cs, probetest.OpDyn())
	pol := heal.NewPolicy()
	pgCfg := heal.DefaultPartitionGuardConfig()
	pgCfg.Now = func() time.Time { return d.Now() }
	pol.ConfigurePartitionGuard(pgCfg)
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewEtcdClusterHealthGuardCheck(d)

	// Healthy baseline -> not frozen.
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, context.Background(), d, chk); !res.Pass {
		t.Fatalf("healthy etcd must pass, got %+v", res)
	}
	if frozen, _ := pol.PartitionFrozen(); frozen {
		t.Fatal("healthy etcd must not freeze PartitionGuard")
	}

	// Leader loss (etcd_server_has_leader == 0) -> trips ControlPlaneFreezeGate immediately!
	hasLeaderZero = true
	probetest.FreezeNow(d, base.Add(time.Minute))
	resLeader := probetest.Drive(t, context.Background(), d, chk)
	if resLeader.Pass {
		t.Fatal("expected fail on etcd_server_has_leader == 0")
	}
	if frozen, reason := pol.PartitionFrozen(); !frozen || reason != etcdCPFreezeLeaderReason {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, %q)", frozen, reason, etcdCPFreezeLeaderReason)
	}

	// Prometheus degraded (500 on required query) must NOT call ClearControlPlane!
	hasLeaderZero = false
	promErr = true
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if frozen, reason := pol.PartitionFrozen(); !frozen || reason != etcdCPFreezeLeaderReason {
		t.Fatalf("degraded Prometheus must never clear CP freeze, got (%v, %q)", frozen, reason)
	}

	// Prometheus recovers & healthy -> 1st clean sweep stays frozen, 2nd clean sweep >=3m clears!
	promErr = false
	probetest.FreezeNow(d, base.Add(7*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("1st clean sweep must stay frozen (hysteresis)")
	}
	probetest.FreezeNow(d, base.Add(11*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if frozen, reason := pol.PartitionFrozen(); frozen {
		t.Fatalf("expected clear after 2 clean sweeps >=3m, still frozen (%q)", reason)
	}

	// Quorum loss: 1/3 etcd targets up (< quorum 2) -> trips etcd_quorum_lost!
	upCount = 1.0
	probetest.FreezeNow(d, base.Add(12*time.Minute))
	resQuorum := probetest.Drive(t, context.Background(), d, chk)
	if resQuorum.Pass {
		t.Fatal("expected fail on etcd quorum loss (1/3 up)")
	}
	if frozen, reason := pol.PartitionFrozen(); !frozen || reason != etcdCPFreezeQuorumReason {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, %q)", frozen, reason, etcdCPFreezeQuorumReason)
	}
}

func TestEtcdClusterHealthGuardNoHighWaterMarkOnScaleDown(t *testing.T) {
	etcdClusterIssueGauge.Reset()
	t.Cleanup(etcdClusterIssueGauge.Reset)

	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var upCount, targetCount float64 = 6, 6

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		var samples []probetest.PromTestSample
		switch {
		case strings.Contains(q, "sum(up{"):
			samples = []probetest.PromTestSample{{Value: upCount}}
		case strings.Contains(q, "count(up{"):
			samples = []probetest.PromTestSample{{Value: targetCount}}
		case strings.Contains(q, "etcd_mvcc_db_total_size_in_bytes"):
			samples = []probetest.PromTestSample{{Labels: map[string]string{"cluster": "main", "member": "etcd-0"}, Value: 1024}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result": func() []map[string]any {
					out := make([]map[string]any, 0, len(samples))
					for _, s := range samples {
						out = append(out, map[string]any{
							"metric": s.Labels,
							"value":  []any{float64(base.Unix()), fmt.Sprintf("%g", s.Value)},
						})
					}
					return out
				}(),
			},
		})
	}))
	defer srv.Close()

	// External/managed etcd (0 CP nodes in this cluster): starts at 6/6, then legitimately scales down to 3/3.
	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	pol := heal.NewPolicy()
	pgCfg := heal.DefaultPartitionGuardConfig()
	pgCfg.Now = func() time.Time { return d.Now() }
	pol.ConfigurePartitionGuard(pgCfg)
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewEtcdClusterHealthGuardCheck(d)

	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, context.Background(), d, chk); !res.Pass {
		t.Fatalf("6/6 healthy etcd should pass, got %+v", res)
	}

	// Scale down / child cluster deleted -> 3/3 targets up. Must NOT trip etcd_quorum_lost!
	upCount, targetCount = 3, 3
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	if res := probetest.Drive(t, context.Background(), d, chk); !res.Pass {
		t.Fatalf("3/3 healthy etcd after scale-down must pass (no monotonic maxSeenUpMembers trap), got %+v", res)
	}
	if frozen, _ := pol.PartitionFrozen(); frozen {
		t.Fatal("must NOT freeze PartitionGuard after legitimate etcd target scale-down")
	}

	// 2 of 3 down (1/3 up with count(up)=3) -> MUST still catch real quorum loss!
	upCount, targetCount = 1, 3
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	if res := probetest.Drive(t, context.Background(), d, chk); res.Pass {
		t.Fatal("expected fail on 1/3 etcd targets up")
	}
	if frozen, reason := pol.PartitionFrozen(); !frozen || reason != etcdCPFreezeQuorumReason {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, %q)", frozen, reason, etcdCPFreezeQuorumReason)
	}
}
