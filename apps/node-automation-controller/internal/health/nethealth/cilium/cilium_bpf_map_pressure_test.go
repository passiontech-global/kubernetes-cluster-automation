// cilium_bpf_map_pressure_test.go — coverage for the
// cilium-bpf-map-pressure check (cilium-bpf-map-pressure).
package cilium

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	actestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// ---------------------------------------------------------------------------
// cilium-bpf-map-pressure — cilium-bpf-map-pressure
// ---------------------------------------------------------------------------

func TestCiliumBPFMapPressureFailsAboveThreshold(t *testing.T) {
	srv, lastQuery := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		return []probetest.PromTestSample{{
			Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
			Value:  0.92,
		}}
	})
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL above threshold, got %+v", res)
	}
	if !strings.Contains(res.Why, "ct4_global") || !strings.Contains(res.Why, "w1") {
		t.Fatalf("why missing node/map diagnostics: %q", res.Why)
	}
	if !strings.Contains(*lastQuery, "cilium_bpf_map_pressure") ||
		!strings.Contains(*lastQuery, "0.85") {
		t.Fatalf("query = %q, want cilium_bpf_map_pressure > 0.85", *lastQuery)
	}
	if m := probetest.FindMetric(t, "node_automation_cilium_bpf_map_pressure",
		map[string]string{"node": "w1", "map_name": "ct4_global"}); m == nil ||
		m.GetGauge().GetValue() != 0.92 {
		t.Fatalf("gauge missing/wrong: %+v", m)
	}
}

func TestCiliumBPFMapPressureEmptyPasses(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	if res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p)); !res.Pass {
		t.Fatalf("empty result must pass: %+v", res)
	}
}

func TestCiliumBPFMapPressurePromDownInconclusive(t *testing.T) {
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn()) // httpURL is dead by default
	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	// A Prometheus outage is infra-inconclusive, never a clean pass:
	// the check must not claim health it could not verify.
	if res.Pass {
		t.Fatalf("prometheus outage must not pass, got %+v", res)
	}
	if res.Infra == nil {
		t.Fatalf("prometheus outage must report Infra, got %+v", res)
	}
}

func TestCiliumBPFMapPressurePresenceGateNonCiliumCluster(t *testing.T) {
	var promHits atomic.Int32
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		promHits.Add(1)
		return nil
	})
	// Non-Cilium cluster: kube-system has kube-proxy but no Cilium pods.
	nonCiliumPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-proxy-abc"},
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(nonCiliumPod), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass on non-Cilium cluster, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries on non-Cilium cluster, got %d", promHits.Load())
	}
}

func makeDenseFrontendServices(svcCount, portsPerSvc, extIPsPerSvc int, withNodePort bool, lbIngresses int) []runtime.Object {
	objs := make([]runtime.Object, 0, svcCount)
	ports := make([]corev1.ServicePort, portsPerSvc)
	for j := range portsPerSvc {
		np := int32(0)
		if withNodePort {
			np = int32(30000 + j)
		}
		ports[j] = corev1.ServicePort{
			Name:     fmt.Sprintf("p%d", j),
			Port:     int32(8000 + j),
			NodePort: np,
		}
	}
	extIPs := make([]string, extIPsPerSvc)
	for j := range extIPsPerSvc {
		extIPs[j] = fmt.Sprintf("198.51.100.%d", j+1)
	}
	ings := make([]corev1.LoadBalancerIngress, lbIngresses)
	for j := range lbIngresses {
		ings[j] = corev1.LoadBalancerIngress{IP: fmt.Sprintf("203.0.113.%d", j+1)}
	}
	for i := range svcCount {
		objs = append(objs, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      fmt.Sprintf("svc-%04d", i),
			},
			Spec: corev1.ServiceSpec{
				Type:        corev1.ServiceTypeLoadBalancer,
				ClusterIP:   fmt.Sprintf("10.96.%d.%d", i/250, i%250+1),
				ExternalIPs: extIPs,
				Ports:       ports,
			},
			Status: corev1.ServiceStatus{
				LoadBalancer: corev1.LoadBalancerStatus{Ingress: ings},
			},
		})
	}
	return objs
}

func TestCiliumBPFMapPressureServiceIDCeilingWarnAndCriticalEscalate(t *testing.T) {
	ciliumServiceIDPressureGauge.Set(0)
	t.Cleanup(func() { ciliumServiceIDPressureGauge.Set(0) })

	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })

	// 1. Healthy <75%: 100*100*(ClusterIP) = 10,000 frontends -> Pass, gauge ~ 10000/65535.
	pLow := probetest.NewDeps(fake.NewSimpleClientset(makeDenseFrontendServices(100, 100, 0, false, 0)...), probetest.OpDyn())
	pLow.Cfg.HTTPContent.URL = srv.URL
	pLow.HTTPClient = srv.Client()
	resLow := probetest.Drive(t, t.Context(), pLow, NewCiliumBPFMapPressureCheck(pLow))
	if !resLow.Pass {
		t.Fatalf("expected Pass below 75%% Service ID threshold, got %+v", resLow)
	}
	if got := testutil.ToFloat64(ciliumServiceIDPressureGauge); got <= 0.14 || got >= 0.16 {
		t.Fatalf("expected service_id_pressure ~0.1526, got %v", got)
	}

	// 2. Warn >=75% (49,150) & <90% (58,980): 100 svc * 100 ports * (1 ClusterIP + 3 ExternalIPs + 1 LB = 5) = 50,000 frontends -> FAIL, NO escalation.
	var warnMu sync.Mutex
	var warnEsc []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			warnMu.Lock()
			warnEsc = append(warnEsc, ev)
			warnMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	polWarn := heal.NewPolicy()
	if err := polWarn.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	csWarn := fake.NewSimpleClientset(makeDenseFrontendServices(100, 100, 3, false, 1)...)
	pWarn := probetest.NewDeps(csWarn, probetest.OpDyn())
	pWarn.Policy = polWarn
	pWarn.Cfg.HTTPContent.URL = srv.URL
	pWarn.HTTPClient = srv.Client()
	resWarn := probetest.Drive(t, t.Context(), pWarn, NewCiliumBPFMapPressureCheck(pWarn))
	polWarn.ShutdownEscalation(context.Background())
	if resWarn.Pass || !strings.Contains(resWarn.Why, "50000/65535") {
		t.Fatalf("expected FAIL mentioning 50000/65535 at warn threshold, got %+v", resWarn)
	}
	warnMu.Lock()
	if len(warnEsc) != 0 {
		warnMu.Unlock()
		t.Fatalf("warn threshold (<90%%) must NOT escalate, got %+v", warnEsc)
	}
	warnMu.Unlock()

	// 3. Critical >=90% (58,980): 100 svc * 100 ports * (1 ClusterIP + 3 ExternalIPs + 1 LB) + 100*100 NodePorts = 60,000 frontends -> FAIL + CRITICAL escalation!
	polCrit := heal.NewPolicy()
	if err := polCrit.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	csCrit := fake.NewSimpleClientset(makeDenseFrontendServices(100, 100, 3, true, 1)...)
	pCrit := probetest.NewDeps(csCrit, probetest.OpDyn())
	pCrit.Policy = polCrit
	pCrit.Cfg.HTTPContent.URL = srv.URL
	pCrit.HTTPClient = srv.Client()
	resCrit := probetest.Drive(t, t.Context(), pCrit, NewCiliumBPFMapPressureCheck(pCrit))
	polCrit.ShutdownEscalation(context.Background())
	if resCrit.Pass || !strings.Contains(resCrit.Why, "60000/65535") || !strings.Contains(resCrit.Why, "critical") {
		t.Fatalf("expected FAIL mentioning 60000/65535 critical, got %+v", resCrit)
	}
	warnMu.Lock()
	defer warnMu.Unlock()
	if len(warnEsc) != 1 || warnEsc[0].Severity != "critical" || warnEsc[0].GuardrailReason != "cilium_service_id_ceiling_critical" {
		t.Fatalf("expected 1 critical escalation, got %+v", warnEsc)
	}
}

func makeCiliumReadyWorkerNodes(count, readyCount int) []runtime.Object {
	objs := make([]runtime.Object, 0, count)
	for i := range count {
		condStatus := corev1.ConditionFalse
		if i < readyCount {
			condStatus = corev1.ConditionTrue
		}
		objs = append(objs, &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   fmt.Sprintf("w%d", i+1),
				Labels: map[string]string{"node-role.kubernetes.io/worker": ""},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: condStatus},
				},
			},
		})
	}
	return objs
}

func TestCiliumBPFMapPressureCTFlushDefaultDisabled(t *testing.T) {
	ciliumBPFMapPressureGauge.Reset()
	t.Cleanup(ciliumBPFMapPressureGauge.Reset)

	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		return []probetest.PromTestSample{{
			Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
			Value:  0.95,
		}}
	})
	objs := makeCiliumReadyWorkerNodes(5, 5)
	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewCiliumBPFMapPressureCheck(d)
	base := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
	for step := range 3 {
		probetest.FreezeNow(d, base.Add(time.Duration(step)*5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if got := n.Annotations[nodecond.AnnoCiliumCTFlushUntil]; got != "" {
		t.Fatalf("default opt-in disabled must not stamp AnnoCiliumCTFlushUntil, got %q", got)
	}
}

func TestCiliumBPFMapPressureCTFlushEnabledMaxOnePerSweepAndCooldown(t *testing.T) {
	t.Setenv(EnvCiliumCTFlushEnabled, "true")
	ciliumBPFMapPressureGauge.Reset()
	t.Cleanup(ciliumBPFMapPressureGauge.Reset)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_bpf_map_pressure") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "map_name": "ct4_global"}, Value: 0.96},
				{Labels: map[string]string{"node": "w2", "map_name": "ct4_global"}, Value: 0.92},
			}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	d.Policy = pol

	chk := NewCiliumBPFMapPressureCheck(d)
	base := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)

	// Sweep 1: 1st high CT observation (<2 consecutive sweeps) -> no stamp yet.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)
	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	n2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if n1.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" || n2.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
		t.Fatalf("sweep 1 must not stamp before 2 consecutive sweeps (w1=%q w2=%q)",
			n1.Annotations[nodecond.AnnoCiliumCTFlushUntil], n2.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}

	// Sweep 2 (T+5m): 2nd consecutive sweep -> stamps ONLY w1 (highest pressure), max 1/sweep.
	t2 := base.Add(5 * time.Minute)
	probetest.FreezeNow(d, t2)
	_ = probetest.Drive(t, t.Context(), d, chk)
	n1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	n2, _ = cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	wantW1 := t2.Add(ciliumCTFlushTTL).UTC().Format(time.RFC3339)
	if n1.Annotations[nodecond.AnnoCiliumCTFlushUntil] != wantW1 {
		t.Fatalf("w1 AnnoCiliumCTFlushUntil = %q, want %q", n1.Annotations[nodecond.AnnoCiliumCTFlushUntil], wantW1)
	}
	if n2.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
		t.Fatalf("sweep 2 must stamp max 1 node/sweep; w2 unexpectedly stamped %q", n2.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}

	// Sweep 3 (T+20m): w1's T+15m stamp expired and is GC'd by L3; w1 stays un-restamped
	// within 1h cooldown, so w2 gets its 1-node slot.
	t3 := base.Add(20 * time.Minute)
	probetest.FreezeNow(d, t3)
	_ = probetest.Drive(t, t.Context(), d, chk)
	n1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	n2, _ = cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	wantW2 := t3.Add(ciliumCTFlushTTL).UTC().Format(time.RFC3339)
	if _, has := n1.Annotations[nodecond.AnnoCiliumCTFlushUntil]; has {
		t.Fatalf("expected expired w1 stamp GC'd and held by cooldown, got %q", n1.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}
	if n2.Annotations[nodecond.AnnoCiliumCTFlushUntil] != wantW2 {
		t.Fatalf("w2 AnnoCiliumCTFlushUntil = %q, want %q", n2.Annotations[nodecond.AnnoCiliumCTFlushUntil], wantW2)
	}

	// Sweep 4 (T+35m): w2's T+30m stamp expired and is GC'd; both w1 and w2 stay held by 1h cooldown.
	probetest.FreezeNow(d, base.Add(35*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	n1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	n2, _ = cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if n1.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" || n2.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
		t.Fatalf("both nodes should have expired stamps GC'd and remain held by 1h cooldown (w1=%q w2=%q)", n1.Annotations[nodecond.AnnoCiliumCTFlushUntil], n2.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}

	// Sweep 5 (T+66m): w1 1h cooldown expired -> re-stamped once.
	t5 := base.Add(66 * time.Minute)
	probetest.FreezeNow(d, t5)
	_ = probetest.Drive(t, t.Context(), d, chk)
	n1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	wantW1After := t5.Add(ciliumCTFlushTTL).UTC().Format(time.RFC3339)
	if n1.Annotations[nodecond.AnnoCiliumCTFlushUntil] != wantW1After {
		t.Fatalf("w1 after 1h cooldown = %q, want %q", n1.Annotations[nodecond.AnnoCiliumCTFlushUntil], wantW1After)
	}
}

func TestCiliumBPFMapPressureCTFlushBlockedByFleetHealthPartitionDryRunAndMaintenance(t *testing.T) {
	t.Setenv(EnvCiliumCTFlushEnabled, "true")
	ciliumBPFMapPressureGauge.Reset()
	t.Cleanup(ciliumBPFMapPressureGauge.Reset)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_bpf_map_pressure") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
				Value:  0.94,
			}}
		}
		return nil
	})
	base := time.Date(2026, 12, 6, 7, 0, 0, 0, time.UTC)

	driveTwoSweeps := func(t *testing.T, cs *fake.Clientset, pol *heal.Policy) {
		t.Helper()
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		d.Policy = pol
		chk := NewCiliumBPFMapPressureCheck(d)
		for step := range 2 {
			probetest.FreezeNow(d, base.Add(time.Duration(step)*5*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if n.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
			t.Fatalf("expected CT flush annotation blocked, got %q", n.Annotations[nodecond.AnnoCiliumCTFlushUntil])
		}
	}

	// 1. Below 80% healthy fleet (3/5 Ready = 60%): blocked.
	t.Run("below_80pct_healthy", func(t *testing.T) {
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 3)...)
		driveTwoSweeps(t, cs, heal.NewPolicy())
	})

	// 2. PartitionGuard frozen (even with 5/5 Ready nodes in cs): blocked.
	t.Run("partition_guard_frozen", func(t *testing.T) {
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
		pol := heal.NewPolicy()
		pol.ConfigurePartitionGuard(heal.PartitionGuardConfig{
			Enabled:    true,
			TripRatio:  0.4,
			ClearRatio: 0.2,
			Window:     time.Minute,
			MinNodes:   3,
		})
		var baseline []corev1.Node
		for _, o := range makeCiliumReadyWorkerNodes(5, 5) {
			baseline = append(baseline, *o.(*corev1.Node))
		}
		var nrNodes []corev1.Node
		for _, o := range makeCiliumReadyWorkerNodes(5, 1) {
			nrNodes = append(nrNodes, *o.(*corev1.Node))
		}
		pol.ObserveClusterNodes(baseline, base.Add(-2*time.Minute))
		pol.ObserveClusterNodes(nrNodes, base)
		if frozen, _ := pol.PartitionFrozen(); !frozen {
			t.Fatal("precondition failed: partition guard not frozen")
		}
		driveTwoSweeps(t, cs, pol)
	})

	// 3. Dry-run enabled: blocked.
	t.Run("dry_run", func(t *testing.T) {
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		driveTwoSweeps(t, cs, pol)
	})

	// 4. d.Maintenance hold (kured node lock): blocked.
	t.Run("maintenance_hold", func(t *testing.T) {
		objs := append(makeCiliumReadyWorkerNodes(5, 5), &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{"weave.works/kured-node-lock": `{"nodeID":"w2"}`},
			},
		})
		cs := fake.NewSimpleClientset(objs...)
		driveTwoSweeps(t, cs, heal.NewPolicy())
	})

	// 5. Non-CT maps sharing "ct" substring (e.g. cilium_act / redirect): ignored for CT flush.
	t.Run("non_ct_map_ignored", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "map_name": "cilium_act"}, Value: 0.98},
				{Labels: map[string]string{"node": "w1", "map_name": "redirect_map"}, Value: 0.99},
			}
		})
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumBPFMapPressureCheck(d)
		for step := range 3 {
			probetest.FreezeNow(d, base.Add(time.Duration(step)*5*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if n.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
			t.Fatalf("non-CT maps cilium_act/redirect_map must not trigger CT flush, got %q", n.Annotations[nodecond.AnnoCiliumCTFlushUntil])
		}
	})
}

func TestCiliumBPFMapPressureGCExpiredCTFlushAnnotations(t *testing.T) {
	ciliumBPFMapPressureGauge.Reset()
	t.Cleanup(ciliumBPFMapPressureGauge.Reset)

	now := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })

	mkNode := func(name, stamp string) *corev1.Node {
		n := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Annotations: map[string]string{},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
		if stamp != "" {
			n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = stamp
		}
		return n
	}

	activeVal := now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	expiredVal := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)

	// 1. Expired and unparseable stamps are deleted; active future stamp is preserved (even with CT flush gate disabled and 0 Prom pressure).
	cs := fake.NewSimpleClientset(
		mkNode("w-expired", expiredVal),
		mkNode("w-active", activeVal),
		mkNode("w-invalid", "not-a-timestamp"),
		mkNode("w-clean", ""),
	)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, now)

	res := probetest.Drive(t, t.Context(), d, NewCiliumBPFMapPressureCheck(d))
	if !res.Pass {
		t.Fatalf("expected Pass with 0 Prom pressure, got %+v", res)
	}
	gotExpired, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-expired", metav1.GetOptions{})
	if _, has := gotExpired.Annotations[nodecond.AnnoCiliumCTFlushUntil]; has {
		t.Fatalf("expected expired AnnoCiliumCTFlushUntil deleted, got %q", gotExpired.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}
	gotInvalid, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-invalid", metav1.GetOptions{})
	if _, has := gotInvalid.Annotations[nodecond.AnnoCiliumCTFlushUntil]; has {
		t.Fatalf("expected invalid AnnoCiliumCTFlushUntil deleted, got %q", gotInvalid.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}
	gotActive, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-active", metav1.GetOptions{})
	if gotActive.Annotations[nodecond.AnnoCiliumCTFlushUntil] != activeVal {
		t.Fatalf("expected active future stamp preserved (%q), got %q", activeVal, gotActive.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}

	// 2. Dry-run Policy suppresses GC patch.
	csDry := fake.NewSimpleClientset(mkNode("w-expired", expiredVal))
	dDry := probetest.NewDeps(csDry, probetest.OpDyn())
	dDry.Cfg.HTTPContent.URL = srv.URL
	dDry.HTTPClient = srv.Client()
	polDry := heal.NewPolicy()
	polDry.ConfigureDryRun(true, nil)
	dDry.Policy = polDry
	probetest.FreezeNow(dDry, now)
	_ = probetest.Drive(t, t.Context(), dDry, NewCiliumBPFMapPressureCheck(dDry))
	gotDry, _ := csDry.CoreV1().Nodes().Get(t.Context(), "w-expired", metav1.GetOptions{})
	if gotDry.Annotations[nodecond.AnnoCiliumCTFlushUntil] != expiredVal {
		t.Fatalf("dry-run must suppress GC patch, got %q", gotDry.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}

	// 3. 403 Forbidden on Node patch fails gracefully without Infra error.
	cs403 := fake.NewSimpleClientset(mkNode("w-expired", expiredVal))
	cs403.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "w-expired", errors.New("forbidden"))
	})
	d403 := probetest.NewDeps(cs403, probetest.OpDyn())
	d403.Cfg.HTTPContent.URL = srv.URL
	d403.HTTPClient = srv.Client()
	probetest.FreezeNow(d403, now)
	res403 := probetest.Drive(t, t.Context(), d403, NewCiliumBPFMapPressureCheck(d403))
	if !res403.Pass || res403.Infra != nil {
		t.Fatalf("expected graceful Pass/Infra=nil on 403 GC patch, got %+v", res403)
	}
}

func TestCiliumBPFMapPressureCTFlushIncErrorOnUnverifiableAndPatchFailure(t *testing.T) {
	t.Setenv(EnvCiliumCTFlushEnabled, "true")
	ciliumBPFMapPressureGauge.Reset()
	t.Cleanup(ciliumBPFMapPressureGauge.Reset)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_bpf_map_pressure") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
				Value:  0.96,
			}}
		}
		return nil
	})
	base := time.Date(2026, 12, 6, 8, 30, 0, 0, time.UTC)

	t.Run("unverifiable maintenance gate increments queue error", func(t *testing.T) {
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Name = "cilium-unv-err-q"
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumBPFMapPressureCheck(d)

		// Sweep 1 arms consecutive CT pressure count (1 -> 2 on sweep 2).
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)

		// Break maintenance gate (nil Dyn -> maintenanceScope returns unverifiable error).
		d.Dyn = nil
		before := actestutil.QueueErrorCount(t, d.Name)
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if got := actestutil.QueueErrorCount(t, d.Name) - before; got != 1 {
			t.Fatalf("expected IncError delta=1 on unverifiable maintenance gate, got %v", got)
		}
	})

	t.Run("non-403/404/409 node patch error increments queue error", func(t *testing.T) {
		cs := fake.NewSimpleClientset(makeCiliumReadyWorkerNodes(5, 5)...)
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("etcd write failed"))
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Name = "cilium-patch-500-q"
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		d.Policy = pol
		chk := NewCiliumBPFMapPressureCheck(d)

		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)

		before := actestutil.QueueErrorCount(t, d.Name)
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if got := actestutil.QueueErrorCount(t, d.Name) - before; got != 1 {
			t.Fatalf("expected IncError delta=1 on 500 patch error, got %v", got)
		}
	})
}
