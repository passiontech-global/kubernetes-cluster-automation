package nethealth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
			p := testProber(cs)
			chk := probetest.MustCheck[*extDNSGuardCheck](t, p)
			chk.readLogFn = func(context.Context, *corev1.Pod) (string, error) {
				return tc.logLine, nil
			}

			res := probetest.RunCheck(ctx, p.Deps, chk)
			if res.Pass || res.Infra != nil {
				t.Fatalf("expected FAIL for %s, got %+v", tc.name, res)
			}
			g := probetest.FindMetric(t, "node_automation_externaldns_unhealthy",
				map[string]string{"namespace": "external-dns", "workload": "external-dns-rs", "reason": tc.wantReason})
			if g == nil || g.GetGauge().GetValue() != 1 {
				t.Fatalf("expected gauge reason=%s, got %v", tc.wantReason, g)
			}
			// Pod must NOT have been evicted.
			if got, err := cs.CoreV1().Pods("external-dns").Get(ctx, "external-dns-1", metav1.GetOptions{}); err != nil || got == nil {
				t.Fatalf("must NEVER bounce pod on %s (err=%v)", tc.name, err)
			}
		})
	}
}

func TestExternalDNSHealthGuardBouncesTransportAndSyncWedge(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", "true")

	t.Run("transport_wedge_evicts", func(t *testing.T) {
		pod := makeExternalDNSPod("external-dns", "external-dns-1")
		cs := fake.NewSimpleClientset(pod)
		p := testProber(cs)
		chk := probetest.MustCheck[*extDNSGuardCheck](t, p)
		chk.readLogFn = func(context.Context, *corev1.Pod) (string, error) {
			return "level=error msg=\"Get https://api.dns: dial tcp 1.2.3.4:443: i/o timeout\"", nil
		}

		res := probetest.RunCheck(ctx, p.Deps, chk)
		if res.Pass {
			t.Fatalf("expected FAIL on transport wedge")
		}
		// EvictPodV issues an eviction action (or delete in fake clientset).
		foundEvict := false
		for _, a := range cs.Actions() {
			if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
				foundEvict = true
			}
		}
		if !foundEvict {
			t.Fatalf("expected EvictPodV eviction action on transport wedge")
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
		p := testProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p.Deps, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
		chk := probetest.MustCheck[*extDNSGuardCheck](t, p)

		res := probetest.RunCheck(ctx, p.Deps, chk)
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
	p := testProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := probetest.MustCheck[*extDNSGuardCheck](t, p)

	sweep = 1
	if res := probetest.RunCheck(ctx, p.Deps, chk); !res.Pass {
		t.Fatalf("sweep 1 (seed) must PASS, got %+v", res)
	}
	sweep = 2
	if res := probetest.RunCheck(ctx, p.Deps, chk); !res.Pass {
		t.Fatalf("sweep 2 (steady multi-series 5 & 10) must PASS without false positive, got %+v", res)
	}
	sweep = 3
	res3 := probetest.RunCheck(ctx, p.Deps, chk)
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

	// Benign "429 records" on same log stream as transport_wedge must still evict!
	pod := makeExternalDNSPod("external-dns", "external-dns-1")
	cs := fake.NewSimpleClientset(pod)
	p := testProber(cs)
	chk := probetest.MustCheck[*extDNSGuardCheck](t, p)
	chk.readLogFn = func(context.Context, *corev1.Pod) (string, error) {
		return "2026-12-01T10:00:00Z level=info msg=\"Applying 429 changes\"\n" +
			"2026-12-01T10:00:01Z level=error msg=\"dial tcp 1.2.3.4:443: i/o timeout\"\n", nil
	}
	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on transport wedge")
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
