package coredns

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func makeExternalDNSPod(ns, name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       "extdns-uid-1",
			Labels:    map[string]string{"app.kubernetes.io/name": "external-dns"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "external-dns-rs",
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "external-dns"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestExternalDNSHealthGuardNeverBouncesAuthOrTXTConflict(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", "true")

	for _, tc := range []struct {
		name       string
		logLine    string
		wantReason string
	}{
		{"auth_401", "level=error msg=\"failed to sync: 401 Unauthorized\"", extDNSReasonAuthError},
		{"txt_conflict", "level=error msg=\"TXT record ownership conflict: already owned by other\"", extDNSReasonTXTConflict},
		{"rate_429", "level=error msg=\"429 Too Many Requests from cloudflare\"", extDNSReasonRateLimited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := makeExternalDNSPod("external-dns", "external-dns-1")
			cs := fake.NewSimpleClientset(pod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) {
				return tc.logLine, nil
			})

			res := probetest.Drive(t, t.Context(), p, chk)
			if res.Pass || res.Infra != nil {
				t.Fatalf("expected FAIL for %s, got %+v", tc.name, res)
			}
			g := probetest.FindMetric(t, "node_automation_externaldns_unhealthy",
				map[string]string{"namespace": "external-dns", "workload": "external-dns-rs", "reason": tc.wantReason})
			if g == nil || g.GetGauge().GetValue() != 1 {
				t.Fatalf("expected gauge reason=%s, got %v", tc.wantReason, g)
			}
			// Pod must NOT have been evicted.
			if got, err := cs.CoreV1().Pods("external-dns").Get(t.Context(), "external-dns-1", metav1.GetOptions{}); err != nil || got == nil {
				t.Fatalf("must NEVER bounce pod on %s (err=%v)", tc.name, err)
			}
		})
	}
}

func newExtDNSTestCheck(p *probefw.Deps, readLogFn func(context.Context, *corev1.Pod) (string, error)) probefw.Check {
	c := &extDNSGuardCheck{
		Deps:             p,
		healEnabled:      true,
		readLogFn:        readLogFn,
		prevRegistryErrs: map[string]float64{},
		prevSourceErrs:   map[string]float64{},
		logWatermarks:    map[string]time.Time{},
	}
	return probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameExternalDNSHealthGuard,
		Gauge:     extDNSUnhealthyGauge,
		WhyPrefix: "external-dns unhealthy: ",
		Run:       c.run,
	})
}

func TestExternalDNSHealthGuardBouncesTransportAndSyncWedge(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", "true")

	t.Run("transport_wedge_evicts", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod := makeExternalDNSPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		sweepTS := base
		chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) {
			return sweepTS.Format(time.RFC3339) + ` level=error msg="Get https://api.dns: dial tcp 1.2.3.4:443: i/o timeout"`, nil
		})

		// Sweep 1: streak=1 -> detects transport wedge but does not evict yet (B1 StreakLedger >= 2).
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatalf("expected FAIL on transport wedge sweep 1")
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
				t.Fatalf("must not evict on 1-sweep transport_wedge (StreakLedger requires >= 2)")
			}
		}

		// Sweep 2: fresh transport wedge line -> streak=2 triggers eviction.
		sweepTS = base.Add(2 * time.Minute)
		probetest.FreezeNow(p, sweepTS)
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatalf("expected FAIL on transport wedge sweep 2")
		}
		foundEvict := false
		for _, a := range cs.Actions() {
			if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
				foundEvict = true
			}
		}
		if !foundEvict {
			t.Fatalf("expected EvictPodV eviction action on 2nd consecutive transport wedge")
		}
	})

	t.Run("promql_sync_stale_evicts_and_dryrun_suppresses", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "last_sync_timestamp_seconds") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"external-dns","pod":"external-dns-1"},"value":[1700000000,"1200"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(srv.Close)

		heal.ConfigureDryRun(false, map[string]bool{CheckNameExternalDNSHealthGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		pod := makeExternalDNSPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewExternalDNSHealthGuard(p)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL on stale sync >15m")
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() == "create" && a.GetSubresource() == "eviction" {
				t.Fatalf("dry-run must suppress eviction")
			}
		}
	})
}

func TestExternalDNSHealthGuardMultiSeriesPromQLNoFalsePositive(t *testing.T) {
	var sweep int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "registry_errors_total") {
			v1 := "5"
			if sweep >= 3 {
				v1 = "6"
			}
			_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[`+
				`{"metric":{"namespace":"external-dns","pod":"external-dns-1","reason":"timeout"},"value":[1700000000,%q]},`+
				`{"metric":{"namespace":"external-dns","pod":"external-dns-1","reason":"nxdomain"},"value":[1700000000,"10"]}]}}`, v1)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(srv.Close)

	pod := makeExternalDNSPod("external-dns", "external-dns-1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewExternalDNSHealthGuard(p)

	sweep = 1
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 (seed) must PASS, got %+v", res)
	}
	sweep = 2
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 2 (steady multi-series 5 & 10) must PASS without false positive, got %+v", res)
	}
	sweep = 3
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatalf("sweep 3 (timeout series 5->6) must FAIL, got PASS")
	}
	g := probetest.FindMetric(t, "node_automation_externaldns_unhealthy",
		map[string]string{"namespace": "external-dns", "workload": "external-dns-rs", "reason": extDNSReasonRegistryErrors})
	if g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected registry_errors gauge=1, got %v", g)
	}
}

func TestExternalDNSHealthGuardLogClassificationBoundaries(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", "true")

	for _, benign := range []string{
		`level=info msg="Synced 403 records"`,
		`level=info msg="Applying 429 changes"`,
		`level=error msg="failed to apply 403 records"`,
		`level=error msg="connecting to upstream port=4403"`,
		`level=info msg="Using TXT owner id=cluster-prod"`,
	} {
		if cls, _ := extDNSClassifyLine(benign); cls != "" {
			t.Errorf("benign line %q falsely classified as %q", benign, cls)
		}
	}

	for _, tc := range []struct {
		line string
		want string
	}{
		{`level=error msg="GET https://api.cloudflare.com: status 403"`, extDNSReasonAuthError},
		{`level=error msg="HTTP/1.1 401 from provider"`, extDNSReasonAuthError},
		{`level=error msg="cloudflare api error 403"`, extDNSReasonAuthError},
		{`level=error msg="provider returned 429"`, extDNSReasonRateLimited},
		{`level=error msg="TXT owner mismatch for foo.example.com"`, extDNSReasonTXTConflict},
	} {
		if cls, _ := extDNSClassifyLine(tc.line); cls != tc.want {
			t.Errorf("line %q classified as %q, want %q", tc.line, cls, tc.want)
		}
	}

	// Benign "429 records" on same log stream as transport_wedge must still evict after streak >= 2!
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pod := makeExternalDNSPod("external-dns", "external-dns-1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	logTS := base
	chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) {
		return logTS.Format(time.RFC3339) + " level=info msg=\"Applying 429 changes\"\n" +
			logTS.Add(time.Second).Format(time.RFC3339) + " level=error msg=\"dial tcp 1.2.3.4:443: i/o timeout\"\n", nil
	})
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("expected FAIL on transport wedge sweep 1")
	}
	logTS = base.Add(2 * time.Minute)
	probetest.FreezeNow(p, logTS)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected FAIL on transport wedge sweep 2")
	}
	foundEvict := false
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
			foundEvict = true
		}
	}
	if !foundEvict {
		t.Fatalf("expected EvictPodV eviction on transport_wedge when benign 429 count is present")
	}
}

func TestExternalDNSHealthGuardSingletonAndStaleLogGating(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", "true")

	hasEvict := func(cs *fake.Clientset) bool {
		for _, a := range cs.Actions() {
			if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
				return true
			}
		}
		return false
	}
	makeReadyPod := func(ns, name string) *corev1.Pod {
		pod := makeExternalDNSPod(ns, name)
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		return pod
	}

	t.Run("ready_singleton_transport_wedge_blocked", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod := makeReadyPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		logTS := base
		chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) {
			return logTS.Format(time.RFC3339) + ` level=error msg="dial tcp 1.2.3.4:443: i/o timeout"`, nil
		})

		for i := range 2 {
			logTS = base.Add(time.Duration(i*2) * time.Minute)
			probetest.FreezeNow(p, logTS)
			if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
				t.Fatalf("sweep %d: expected FAIL", i+1)
			}
		}
		if hasEvict(cs) {
			t.Fatalf("Ready singleton with 0 siblings must NOT be evicted on transport_wedge")
		}
	})

	t.Run("ready_sibling_allows_bounce_on_streak2", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod1 := makeReadyPod("external-dns", "external-dns-1")
		pod2 := makeReadyPod("external-dns", "external-dns-2")
		pod2.UID = "extdns-uid-2"
		cs := fake.NewSimpleClientset(pod1, pod2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		logTS := base
		chk := newExtDNSTestCheck(p, func(_ context.Context, pod *corev1.Pod) (string, error) {
			if pod.Name == "external-dns-1" {
				return logTS.Format(time.RFC3339) + ` level=error msg="dial tcp 1.2.3.4:443: i/o timeout"`, nil
			}
			return "", nil
		})

		for i := range 2 {
			logTS = base.Add(time.Duration(i*2) * time.Minute)
			probetest.FreezeNow(p, logTS)
			_ = probetest.Drive(t, t.Context(), p, chk)
		}
		if !hasEvict(cs) {
			t.Fatalf("expected eviction when ReadySiblings >= 1 and streak >= 2")
		}
	})

	t.Run("ready_singleton_sync_stalled_evicts_only_after_30m", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "last_sync_timestamp_seconds") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"external-dns","pod":"external-dns-1"},"value":[1700000000,"1900"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(srv.Close)

		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod := makeReadyPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewExternalDNSHealthGuard(p)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatalf("expected FAIL on sync_stalled")
		}
		probetest.FreezeNow(p, base.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if hasEvict(cs) {
			t.Fatalf("Ready singleton must not be evicted before sync_stalled persists >= 30m")
		}

		probetest.FreezeNow(p, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if !hasEvict(cs) {
			t.Fatalf("Ready singleton must evict once sync_stalled persists >= 30m")
		}
	})

	t.Run("stale_log_timestamp_never_retriggers", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		staleTS := base.Add(-10 * time.Second).Format(time.RFC3339)
		pod := makeReadyPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) {
			return staleTS + ` level=error msg="dial tcp 1.2.3.4:443: i/o timeout"`, nil
		})

		probetest.FreezeNow(p, base)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatalf("sweep 1 expected FAIL to advance watermark")
		}
		// Sweep 2 sees the EXACT same old log line timestamped before previous scan -> ignored.
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("expected clean Pass on stale already-scanned log line, got %+v", res)
		}
	})

	t.Run("prom_error_carries_active_sync_stalled_gauge", func(t *testing.T) {
		extDNSUnhealthyGauge.Reset()
		t.Cleanup(extDNSUnhealthyGauge.Reset)

		var failProm atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if failProm.Load() {
				http.Error(w, "prom down", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "last_sync_timestamp_seconds") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"external-dns","pod":"external-dns-1"},"value":[1700000000,"1900"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(srv.Close)

		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod := makeReadyPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := newExtDNSTestCheck(p, func(context.Context, *corev1.Pod) (string, error) { return "", nil })
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		probetest.FreezeNow(p, base)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 1 expected sync_stalled FAIL")
		}
		if m := probetest.FindMetric(t, "node_automation_externaldns_unhealthy", map[string]string{
			"namespace": "external-dns", "workload": "external-dns-rs", "reason": extDNSReasonSyncStalled,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("sweep 1 expected sync_stalled gauge=1, got %v", m)
		}

		failProm.Store(true)
		probetest.FreezeNow(p, base.Add(2*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 2 expected carried sync_stalled failure on Prom error")
		}
		if m := probetest.FindMetric(t, "node_automation_externaldns_unhealthy", map[string]string{
			"namespace": "external-dns", "workload": "external-dns-rs", "reason": extDNSReasonSyncStalled,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("Prom outage must carry active sync_stalled gauge=1, got %v", m)
		}
	})
}
