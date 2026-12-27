// coredns_corefile_audit_test.go — unit tests for P0-3 static Corefile
// posture audit (autopath @kubernetes and forward . /etc/resolv.conf without loop).
package coredns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func corefileCM(corefile string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: coreDNSConfigMapNS,
			Name:      coreDNSConfigMapName,
			UID:       types.UID("cm-coredns-uid"),
		},
		Data: map[string]string{coreDNSCorefileKey: corefile},
	}
}

func TestCoreDNSCorefileAuditFlagsAndRecovery(t *testing.T) {
	base := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)

	badCorefile := `
.:53 {
    errors
    health
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
    }
    autopath @kubernetes
    forward . /etc/resolv.conf {
        max_concurrent 1000
    }
    cache 30
    reload
}
`
	d := ndotsDeps(t, 0, nil, nil, corefileCM(badCorefile))
	probetest.FreezeNow(d, base)
	chk := NewCoreDNSForwardSaturationCheck(d)

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected Corefile posture FAIL without InfraErr, got %+v", res)
	}
	if !strings.Contains(res.Why, corefileReasonAutopath) ||
		!strings.Contains(res.Why, corefileReasonForwardNoLoop) ||
		!strings.Contains(res.Why, corefileReasonMissingServeStale) ||
		!strings.Contains(res.Why, corefileReasonUnboundedDenial) {
		t.Fatalf("expected all 4 corefile risk reasons in Why, got %s", res.Why)
	}
	wantReasons := []string{
		corefileReasonAutopath,
		corefileReasonForwardNoLoop,
		corefileReasonMissingServeStale,
		corefileReasonUnboundedDenial,
	}
	for _, reason := range wantReasons {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
			"namespace": "kube-system", "name": "coredns", "reason": reason,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %s, got (%v, %v)", reason, v, ok)
		}
	}

	events, err := d.CS.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != len(wantReasons) {
		t.Fatalf("expected %d CoreDNSCorefileRisk Warning events, got %d", len(wantReasons), len(events.Items))
	}
	for _, ev := range events.Items {
		if ev.Reason != coreDNSCorefileEventReason && ev.Reason != coreDNSNegativeCacheEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Zero mutations to ConfigMap.
	for _, act := range d.CS.(*fake.Clientset).Actions() {
		if act.GetResource().Resource == "configmaps" && act.GetVerb() != "get" && act.GetVerb() != "list" {
			t.Fatalf("unexpected mutating action on configmaps: %s", act.GetVerb())
		}
	}

	// Sweep 2 at +1h (inside 6h cooldown): still flags, no extra events.
	probetest.FreezeNow(d, base.Add(time.Hour))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass {
		t.Fatal("expected FAIL on sweep 2")
	}
	events, _ = d.CS.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if len(events.Items) != len(wantReasons) {
		t.Fatalf("expected 6h cooldown to dedup events, got %d", len(events.Items))
	}

	// Update Corefile to safe posture (commented autopath, loop present, serve_stale + bounded denial) -> PASS & gauges cleared.
	cleanCorefile := `
.:53 {
    errors
    health
    # autopath @kubernetes
    forward . /etc/resolv.conf {
        max_concurrent 1000
    }
    loop
    cache 30 {
        denial 5000 10
        serve_stale 1h immediate
    }
    reload
}
`
	if _, err := d.CS.CoreV1().ConfigMaps("kube-system").Update(t.Context(), corefileCM(cleanCorefile), metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update configmap: %v", err)
	}
	probetest.FreezeNow(d, base.Add(2*time.Hour))
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if !res3.Pass {
		t.Fatalf("expected PASS after fixing Corefile, got %+v", res3)
	}
	for _, reason := range wantReasons {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
			"namespace": "kube-system", "name": "coredns", "reason": reason,
		}); ok {
			t.Fatalf("expected gauge deleted for %s after recovery", reason)
		}
	}
}

func TestCoreDNSCorefileAudit403AndTransientError(t *testing.T) {
	base := time.Date(2026, 12, 3, 15, 30, 0, 0, time.UTC)

	// 403 Forbidden -> clean skip (Pass: true, Infra: nil).
	d403 := ndotsDeps(t, 0, nil, nil)
	d403.CS.(*fake.Clientset).PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "coredns", errors.New("forbidden"))
	})
	probetest.FreezeNow(d403, base)
	chk403 := NewCoreDNSForwardSaturationCheck(d403)
	if res := probetest.Drive(t, t.Context(), d403, chk403); !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean skip on 403 ConfigMap, got %+v", res)
	}

	// Non-403/404 error -> carries gauge forward with InfraErr.
	d := ndotsDeps(t, 0, nil, nil, corefileCM(".:53 {\n  autopath @kubernetes\n}\n"))
	probetest.FreezeNow(d, base)
	chk := NewCoreDNSForwardSaturationCheck(d)
	if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
		t.Fatal("expected initial FAIL")
	}
	d.CS.(*fake.Clientset).PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver timeout")
	})
	probetest.FreezeNow(d, base.Add(time.Minute))
	resErr := probetest.Drive(t, t.Context(), d, chk)
	if resErr.Pass || resErr.Infra == nil {
		t.Fatalf("expected carried FAIL with InfraErr on transient ConfigMap get error, got %+v", resErr)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
		"namespace": "kube-system", "name": "coredns", "reason": corefileReasonAutopath,
	}); !ok || v != 1 {
		t.Fatalf("expected carried gauge=1 on transient error, got (%v, %v)", v, ok)
	}
}

func TestAnalyzeCorefilePostureSingleLineAndOpeningBraceBlocks(t *testing.T) {
	tests := []struct {
		name     string
		corefile string
		want     []string
	}{
		{
			name:     "single-line block with forward and loop is safe",
			corefile: `.:53 { forward . /etc/resolv.conf; loop }`,
			want:     nil,
		},
		{
			name:     "opening-line loop with multiline forward is safe",
			corefile: ".:53 { loop\n  forward . /etc/resolv.conf {\n    max_concurrent 1000\n  }\n}",
			want:     nil,
		},
		{
			name:     "single-line block with nested forward block and trailing loop is safe",
			corefile: `.:53 { forward . /etc/resolv.conf { max_concurrent 1000 } loop }`,
			want:     nil,
		},
		{
			name:     "single-line block missing loop flags forward_resolv_conf_missing_loop",
			corefile: `.:53 { forward . /etc/resolv.conf }`,
			want:     []string{corefileReasonForwardNoLoop},
		},
		{
			name:     "single-line block with autopath @kubernetes flags autopath_kubernetes",
			corefile: `example.org:53 { autopath @kubernetes }`,
			want:     []string{corefileReasonAutopath},
		},
		{
			name:     "sub-block directive inside single-line server block not confused as server loop",
			corefile: `.:53 { forward . /etc/resolv.conf; health.:8080 { lameduck 5s } }`,
			want:     []string{corefileReasonForwardNoLoop},
		},
		{
			name:     "quoted braces and semicolons do not shift block depth",
			corefile: `.:53 { rewrite name regex "foo { bar; \"}\" }" baz; forward . /etc/resolv.conf; loop }`,
			want:     nil,
		},
		{
			name:     "unbalanced brace inside quotes does not hide missing loop",
			corefile: `.:53 { rewrite name regex "foo } bar" baz; forward . /etc/resolv.conf }`,
			want:     []string{corefileReasonForwardNoLoop},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			risks := analyzeCorefilePosture(tc.corefile)
			var got []string
			for _, r := range risks {
				got = append(got, r.reason)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("analyzeCorefilePosture(%q) = %v, want %v", tc.corefile, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("analyzeCorefilePosture(%q)[%d] = %q, want %q", tc.corefile, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestCoreDNSCorefile403CarriesActiveGauge(t *testing.T) {
	coreDNSConfigRiskGauge.Reset()
	t.Cleanup(coreDNSConfigRiskGauge.Reset)

	badCM := corefileCM(`.:53 {
    autopath @kubernetes
    forward . 1.1.1.1
}`)
	deny := false
	p := ndotsDeps(t, 0, nil, nil, badCM)
	p.CS.(*fake.Clientset).PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		if deny {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "coredns", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	chk := NewCoreDNSForwardSaturationCheck(p)
	probetest.FreezeNow(p, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected FAIL on corefile risk")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
		"namespace": coreDNSConfigMapNS, "name": coreDNSConfigMapName, "reason": corefileReasonAutopath,
	}); !ok {
		t.Fatal("sweep 1 expected autopath gauge=1")
	}

	deny = true
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("sweep 2 expected carried fail without Infra error, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
		"namespace": coreDNSConfigMapNS, "name": coreDNSConfigMapName, "reason": corefileReasonAutopath,
	}); !ok || v != 1 {
		t.Fatalf("403 ConfigMap get must carry active corefile gauge=1, got (%v, %v)", v, ok)
	}
}

func TestAnalyzeCorefileCacheServeStaleAndDenial(t *testing.T) {
	tests := []struct {
		name     string
		corefile string
		want     []string
	}{
		{
			name: "cache with serve_stale and bounded denial is safe",
			corefile: `.:53 {
    cache 30 {
        denial 5000 10
        serve_stale 1h immediate
    }
}`,
			want: nil,
		},
		{
			name: "cache with disable denial and serve_stale is safe",
			corefile: `.:53 {
    cache 30 {
        disable denial
        serve_stale
    }
}`,
			want: nil,
		},
		{
			name:     "bare cache 30 missing serve_stale and denial cap",
			corefile: `.:53 { cache 30 }`,
			want:     []string{corefileReasonMissingServeStale, corefileReasonUnboundedDenial},
		},
		{
			name:     "cache block missing denial cap",
			corefile: `.:53 { cache 30 { serve_stale 1h } }`,
			want:     []string{corefileReasonUnboundedDenial},
		},
		{
			name:     "cache block with excessive denial capacity",
			corefile: `.:53 { cache 30 { serve_stale; denial 50000 10 } }`,
			want:     []string{corefileReasonUnboundedDenial},
		},
		{
			name:     "cache block with excessive denial TTL",
			corefile: `.:53 { cache 30 { serve_stale; denial 5000 600 } }`,
			want:     []string{corefileReasonUnboundedDenial},
		},
		{
			name:     "cache block without outer TTL and without explicit denial TTL inherits 3600s risk",
			corefile: `.:53 { cache { serve_stale; denial 5000 } }`,
			want:     []string{corefileReasonUnboundedDenial},
		},
		{
			name:     "cache block missing serve_stale with bounded denial",
			corefile: `.:53 { cache 30 { denial 5000 10 } }`,
			want:     []string{corefileReasonMissingServeStale},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			risks := analyzeCorefilePosture(tc.corefile)
			var got []string
			for _, r := range risks {
				got = append(got, r.reason)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("analyzeCorefilePosture(%q) = %v, want %v", tc.corefile, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("analyzeCorefilePosture(%q)[%d] = %q, want %q", tc.corefile, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestCoreDNSPodMemoryHighOOMKilledAndCiliumDropCorrelation(t *testing.T) {
	coreDNSConfigRiskGauge.Reset()
	t.Cleanup(coreDNSConfigRiskGauge.Reset)

	base := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	safeCM := corefileCM(`.:53 {
    cache 30 {
        denial 5000 10
        serve_stale 1h immediate
    }
}`)
	podMemHigh := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "coredns-mem-1",
			UID:       "uid-mem-1",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "coredns",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{
						corev1.ResourceMemory: resource.MustParse("100Mi"),
					},
				},
			}},
		},
	}
	podOOM := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "coredns-oom-1",
			UID:       "uid-oom-1",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "coredns",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-5 * time.Minute)),
					},
				},
			}},
		},
	}

	ciliumDrops := 12.0
	corednsErrs := 4.0
	memUsageBytes := float64(90 * 1024 * 1024) // 90Mi / 100Mi = 90% >= 80%

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "container_memory_working_set_bytes"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "kube-system", "pod": "coredns-mem-1"},
				Value:  memUsageBytes,
			}}
		case strings.Contains(query, "cilium_drop_count_total"):
			return []probetest.PromTestSample{{Value: ciliumDrops}}
		case strings.Contains(query, "coredns_forward_healthcheck_failures_total"):
			return []probetest.PromTestSample{{Value: corednsErrs}}
		default:
			return nil
		}
	})

	cs := fake.NewSimpleClientset(safeCM, podMemHigh, podOOM)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, base)

	chk := NewCoreDNSForwardSaturationCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without InfraErr for memory/OOM/cilium-drop risks, got %+v", res)
	}
	for _, tc := range []struct {
		name   string
		reason string
	}{
		{"coredns-mem-1", corefileReasonMemoryHigh},
		{"coredns-oom-1", corefileReasonOOMKilled},
		{"coredns", corefileReasonCiliumDropCorrelation},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
			"namespace": "kube-system", "name": tc.name, "reason": tc.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %s/%s, got (%v, %v)", tc.name, tc.reason, v, ok)
		}
	}

	// Verify observe-only: zero mutating calls to ConfigMaps or Pods.
	for _, act := range cs.Actions() {
		resName := act.GetResource().Resource
		if (resName == "configmaps" || resName == "pods") && act.GetVerb() != "get" && act.GetVerb() != "list" {
			t.Fatalf("unexpected mutating action on %s: %s", resName, act.GetVerb())
		}
	}

	// Drops without CoreDNS error signals must NOT trigger correlation; memory <80% and OOM >30m ago clear cleanly.
	ciliumDrops = 10.0
	corednsErrs = 0.0
	memUsageBytes = float64(50 * 1024 * 1024)
	probetest.FreezeNow(d, base.Add(35*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after memory drops below 80%%, OOM ages past 30m, and CoreDNS error signal clears: %+v", res2)
	}
	_ = probefw.Result{}
}

func TestCoreDNSMemoryHighCarriedWhenPodListFails(t *testing.T) {
	t.Cleanup(coreDNSConfigRiskGauge.Reset)
	base := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	safeCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns", UID: "cm-carry"},
		Data: map[string]string{
			"Corefile": `.:53 {
    errors
    loop
    cache 30 {
        denial 9984 30
        serve_stale 60s immediate
    }
    forward . /etc/resolv.conf
}`,
		},
	}
	podMemHigh := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "coredns-mem-carry",
			UID:       "pod-mem-carry",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "coredns",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("100Mi")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "container_memory_working_set_bytes") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "kube-system", "pod": "coredns-mem-carry"},
				Value:  float64(90 * 1024 * 1024),
			}}
		}
		return nil
	})

	forbidPods := false
	cs := fake.NewSimpleClientset(safeCM, podMemHigh)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidPods {
			return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, base)

	chk := NewCoreDNSForwardSaturationCheck(d)
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if res1.Pass {
		t.Fatalf("sweep 1 expected FAIL on memory_high, got %+v", res1)
	}

	// Sweep 2: pod list returns 403 while PromQL succeeds -> memory_high must be carried!
	forbidPods = true
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass {
		t.Fatalf("sweep 2 expected FAIL with carried memory_high on pod list 403, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
		"namespace": "kube-system", "name": "coredns-mem-carry", "reason": corefileReasonMemoryHigh,
	}); !ok || v != 1 {
		t.Fatalf("expected carried memory_high gauge=1 on pod list 403, got (%v, %v)", v, ok)
	}
}

func TestCoreDNSLoopDetectedEscalates(t *testing.T) {
	coreDNSConfigRiskGauge.Reset()
	t.Cleanup(coreDNSConfigRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	loopPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "coredns-loop-1",
			UID:       "uid-loop-1",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "coredns",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						ExitCode:   1,
						Message:    "plugin/loop: Loop (127.0.0.1:53 -> :53) detected for zone \".\"",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
					},
				},
			}},
		},
	}

	var escalated atomic.Int32
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escalated.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(escSrv.Close)

	cs := fake.NewSimpleClientset(loopPod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, HTTPClient: escSrv.Client()}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })
	d.Policy = pol
	probetest.FreezeNow(d, base)

	chk := NewCoreDNSForwardSaturationCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on CoreDNSLoopDetected, got %+v", res)
	}
	pol.ShutdownEscalation(context.Background())
	if got := escalated.Load(); got != 1 {
		t.Fatalf("expected 1 heal.Escalate delivery for %s, got %d", corefileReasonLoopDetected, got)
	}
}
