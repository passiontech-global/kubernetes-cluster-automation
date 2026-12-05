// cilium_bpf_map_pressure_test.go — coverage for the
// cilium-bpf-map-pressure check (cilium-bpf-map-pressure).
package cilium

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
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
