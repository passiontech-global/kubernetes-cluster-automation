// coredns_conntrack_aaaa_audit_test.go — tests for P2-3 CoreDNS
// single-request-reopen / conntrack AAAA-race posture audit inside
// coredns-forward-saturation.
package coredns

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func conntrackAAAADeps(t *testing.T, insertFailedRate float64, objs ...runtime.Object) *probefw.Deps {
	t.Helper()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "conntrack_insert_failed") {
			if insertFailedRate > 0 {
				return []probetest.PromTestSample{{Value: insertFailedRate}}
			}
			return nil
		}
		return nil
	})
	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	return d
}

func makeDNSWorkloadDeploy(ns, name string, replicas int32, options []corev1.PodDNSConfigOption, policy corev1.DNSPolicy, terminating bool) *appsv1.Deployment {
	var dnsCfg *corev1.PodDNSConfig
	if len(options) > 0 {
		dnsCfg = &corev1.PodDNSConfig{Options: options}
	}
	var delTime *metav1.Time
	if terminating {
		now := metav1.Now()
		delTime = &now
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("dep-" + name),
			DeletionTimestamp: delTime,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					DNSPolicy: policy,
					DNSConfig: dnsCfg,
				},
			},
		},
	}
}

func makeDNSWorkloadSTS(ns, name string, replicas int32, hasReopen bool) *appsv1.StatefulSet {
	var dnsCfg *corev1.PodDNSConfig
	if hasReopen {
		dnsCfg = &corev1.PodDNSConfig{
			Options: []corev1.PodDNSConfigOption{{Name: "single-request-reopen"}},
		}
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("sts-" + name),
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(replicas),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{DNSConfig: dnsCfg},
			},
		},
	}
}

func TestCoreDNSConntrackAAAARaceAudit(t *testing.T) {
	t.Cleanup(coreDNSConntrackAAAARiskGauge.Reset)
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	t.Run("no-op without Prometheus and when insert_failed is zero", func(t *testing.T) {
		dep := makeDNSWorkloadDeploy("prod", "api", 4, nil, "", false)
		dNoProm := probetest.NewDeps(fake.NewSimpleClientset(dep), probetest.OpDyn())
		dNoProm.Cfg.HTTPContent.URL = ""
		res := probetest.Drive(t, t.Context(), dNoProm, NewCoreDNSForwardSaturationCheck(dNoProm))
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected clean Pass without Prometheus, got %+v", res)
		}

		dZero := conntrackAAAADeps(t, 0, dep)
		resZero := probetest.Drive(t, t.Context(), dZero, NewCoreDNSForwardSaturationCheck(dZero))
		if !resZero.Pass || resZero.Infra != nil {
			t.Fatalf("expected clean Pass when insert_failed==0, got %+v", resZero)
		}
	})

	t.Run("skipped when NodeLocalDNS DaemonSet or pod is present", func(t *testing.T) {
		dep := makeDNSWorkloadDeploy("prod", "api", 4, nil, "", false)
		nldDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "node-local-dns"},
		}
		dDS := conntrackAAAADeps(t, 2.5, dep, nldDS)
		if res := probetest.Drive(t, t.Context(), dDS, NewCoreDNSForwardSaturationCheck(dDS)); !res.Pass {
			t.Fatalf("expected Pass when NodeLocalDNS DaemonSet exists, got %+v", res)
		}

		nldPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "node-local-dns-abc12"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		dPod := conntrackAAAADeps(t, 2.5, dep, nldPod)
		if res := probetest.Drive(t, t.Context(), dPod, NewCoreDNSForwardSaturationCheck(dPod)); !res.Pass {
			t.Fatalf("expected Pass when NodeLocalDNS pod exists, got %+v", res)
		}
	})

	t.Run("flags >=3 replica workloads missing single-request-reopen, dedupes events, and prunes on recovery", func(t *testing.T) {
		depBad := makeDNSWorkloadDeploy("prod", "web-bad", 4, []corev1.PodDNSConfigOption{{Name: "ndots", Value: ptr.To("2")}}, "", false)
		depGood := makeDNSWorkloadDeploy("prod", "web-good", 4, []corev1.PodDNSConfigOption{{Name: "single-request-reopen"}}, "", false)
		depSmall := makeDNSWorkloadDeploy("prod", "web-small", 2, nil, "", false)
		depHostDNS := makeDNSWorkloadDeploy("prod", "web-hostdns", 5, nil, corev1.DNSDefault, false)
		depTerm := makeDNSWorkloadDeploy("prod", "web-term", 5, nil, "", true)
		stsBad := makeDNSWorkloadSTS("data", "worker-bad", 3, false)
		stsGood := makeDNSWorkloadSTS("data", "worker-good", 3, true)

		d := conntrackAAAADeps(t, 1.5, depBad, depGood, depSmall, depHostDNS, depTerm, stsBad, stsGood)
		d.Name = CheckNameCoreDNSForwardSaturation
		probetest.FreezeNow(d, base)
		chk := NewCoreDNSForwardSaturationCheck(d)

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || res.Infra != nil {
			t.Fatalf("expected FAIL on conntrack AAAA posture risks, got %+v", res)
		}
		for _, want := range []struct{ ns, kind, name string }{
			{"prod", "Deployment", "web-bad"},
			{"data", "StatefulSet", "worker-bad"},
		} {
			if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
				"namespace": want.ns, "kind": want.kind, "name": want.name,
			}); !ok || v != 1 {
				t.Fatalf("expected conntrack_aaaa_posture_risk=1 for %+v, got (%v, %v)", want, v, ok)
			}
		}
		for _, skip := range []string{"web-good", "web-small", "web-hostdns", "web-term"} {
			if _, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
				"namespace": "prod", "kind": "Deployment", "name": skip,
			}); ok {
				t.Fatalf("deployment %s should not be flagged", skip)
			}
		}

		// Verify DNSConntrackAAAARaceRisk Warning Events and 6h cooldown.
		evs, _ := d.CS.EventsV1().Events("").List(t.Context(), metav1.ListOptions{})
		raceEvents := 0
		for _, ev := range evs.Items {
			if ev.Reason == coreDNSConntrackEventReason {
				raceEvents++
			}
		}
		if raceEvents != 2 {
			t.Fatalf("expected 2 DNSConntrackAAAARaceRisk events, got %d", raceEvents)
		}
		// Strictly detect-only: zero Deployment/StatefulSet writes.
		for _, act := range d.CS.(*fake.Clientset).Actions() {
			if act.GetVerb() != "list" && act.GetVerb() != "get" && !(act.GetVerb() == "create" && act.GetResource().Resource == "events") {
				t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
			}
		}

		probetest.FreezeNow(d, base.Add(2*time.Hour))
		_ = probetest.Drive(t, t.Context(), d, chk)
		evs2, _ := d.CS.EventsV1().Events("").List(t.Context(), metav1.ListOptions{})
		raceEvents2 := 0
		for _, ev := range evs2.Items {
			if ev.Reason == coreDNSConntrackEventReason {
				raceEvents2++
			}
		}
		if raceEvents2 != 2 {
			t.Fatalf("expected 6h cooldown to dedupe events (still 2), got %d", raceEvents2)
		}

		// Remediate workloads -> gauges prune and check passes.
		depBad.Spec.Template.Spec.DNSConfig.Options = append(depBad.Spec.Template.Spec.DNSConfig.Options,
			corev1.PodDNSConfigOption{Name: "single-request-reopen"})
		stsBad.Spec.Template.Spec.DNSConfig = &corev1.PodDNSConfig{
			Options: []corev1.PodDNSConfigOption{{Name: "single-request-reopen"}},
		}
		_, _ = d.CS.AppsV1().Deployments("prod").Update(t.Context(), depBad, metav1.UpdateOptions{})
		_, _ = d.CS.AppsV1().StatefulSets("data").Update(t.Context(), stsBad, metav1.UpdateOptions{})

		probetest.FreezeNow(d, base.Add(3*time.Hour))
		resRec := probetest.Drive(t, t.Context(), d, chk)
		if !resRec.Pass || resRec.Infra != nil {
			t.Fatalf("expected Pass after single-request-reopen added, got %+v", resRec)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
			"namespace": "prod", "kind": "Deployment", "name": "web-bad",
		}); ok {
			t.Fatal("stale conntrack AAAA gauge not pruned on recovery")
		}
	})

	t.Run("PromQL error carries ledger and sets InfraErr", func(t *testing.T) {
		ch := &coreDNSForwardSaturationCheck{Deps: probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())}
		var summaryRep, aaaaRep probefw.SweepReport
		ch.conntrackAAAAEmitted.Begin()
		ch.conntrackAAAAEmitted.Set(coreDNSConntrackAAAARiskGauge, 1, "prod/Deployment/web", "prod", "Deployment", "web")
		ch.conntrackAAAAEmitted.Prune(coreDNSConntrackAAAARiskGauge.DeleteLabelValues)

		ch.auditConntrackAAAARace(t.Context(), logr.Discard(), base, &summaryRep, &aaaaRep, probefw.PromQueryResult{
			Err: errors.New("prom down"),
		})
		aaaaRep.Close(&ch.conntrackAAAAEmitted, coreDNSConntrackAAAARiskGauge.DeleteLabelValues)
		res := summaryRep.Verdict("coredns: ", ", ")
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected carried failure + Infra error, got %+v", res)
		}
	})

	t.Run("CircuitOpen preserves active conntrack AAAA posture risk series", func(t *testing.T) {
		depBad := makeDNSWorkloadDeploy("prod", "api-circuit", 4, nil, "", false)
		d := conntrackAAAADeps(t, 1.5, depBad)
		d.Name = CheckNameCoreDNSForwardSaturation
		probetest.FreezeNow(d, base)
		chk := NewCoreDNSForwardSaturationCheck(d)

		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass || res1.Infra != nil {
			t.Fatalf("sweep 1: expected FAIL without Infra, got %+v", res1)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
			"namespace": "prod", "kind": "Deployment", "name": "api-circuit",
		}); !ok || v != 1 {
			t.Fatalf("sweep 1: expected conntrack_aaaa_posture_risk=1, got (%v, %v)", v, ok)
		}

		// Trip the Prometheus circuit breaker so PromSweep returns sw.Skipped() (CircuitOpen=true).
		promq.InvalidateAutoDetectCache()
		t.Cleanup(promq.InvalidateAutoDetectCache)
		d.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
		d.Cfg.ObsBackendMode = promq.ObsBackendAuto
		d.HTTPClient = &http.Client{Transport: fwdSatRTFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/api/v1/query") {
				return nil, errors.New("dial tcp: connection refused")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("OK")),
				Header:     make(http.Header),
			}, nil
		})}
		sctx := probetest.SweepCtx(t.Context(), d)
		for i := range 3 {
			_, _ = d.PromQuery(sctx, "up{f=\""+string(rune('a'+i))+"\"}")
		}

		res2 := chk.Run(sctx)
		if res2.Pass || res2.Infra == nil || !strings.Contains(res2.Infra.Error(), "prometheus circuit open") {
			t.Fatalf("sweep 2 (CircuitOpen): expected carried FAIL with circuit-open InfraErr, got %+v", res2)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
			"namespace": "prod", "kind": "Deployment", "name": "api-circuit",
		}); !ok || v != 1 {
			t.Fatalf("sweep 2 (CircuitOpen): expected active conntrack_aaaa_posture_risk gauge preserved at 1, got (%v, %v)", v, ok)
		}
	})

	t.Run("single-kind 403 on Deployments carries Deployment series without dropping active gauge", func(t *testing.T) {
		coreDNSConntrackAAAARiskGauge.Reset()
		t.Cleanup(coreDNSConntrackAAAARiskGauge.Reset)

		depBad := makeDNSWorkloadDeploy("prod", "web-403", 3, nil, "", false)
		d := conntrackAAAADeps(t, 1.5, depBad)
		probetest.FreezeNow(d, base)
		chk := NewCoreDNSForwardSaturationCheck(d)
		if res1 := probetest.Drive(t, t.Context(), d, chk); res1.Pass {
			t.Fatal("sweep 1 expected FAIL")
		}

		// Return 403 only on deployments list (statefulsets still succeeds cleanly).
		d.CS.(*fake.Clientset).PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "", errors.New("forbidden"))
		})
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || res2.Infra != nil {
			t.Fatalf("sweep 2 expected carried fail without Infra error, got %+v", res2)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_conntrack_aaaa_posture_risk", map[string]string{
			"namespace": "prod", "kind": "Deployment", "name": "web-403",
		}); !ok || v != 1 {
			t.Fatalf("single-family 403 on deployments must preserve Deployment gauge=1, got (%v, %v)", v, ok)
		}
	})
}
