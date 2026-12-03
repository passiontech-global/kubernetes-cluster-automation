// kube_proxy_sync_guard_test.go — unit and race tests for
// kube-proxy-sync-guard (kube-proxy-less cluster no-op, PromQL sync_stale /
// sync_slow / iptables_restore_failures / nftables_sync_failures signals,
// nftables >128-char comment audit kubernetes#139515, default-ON sustained >=2
// sweep DaemonSet pod bounce capped at 1/sweep, opt-out env, Ready-node &
// controller-owned guards, dry-run, maintenance mutex, and gauge cleanup).
package nethealth

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func kubeProxyTestPod(name, node, ip string, dsOwned bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      name,
			UID:       types.UID("uid-" + name),
			Labels:    map[string]string{"k8s-app": "kube-proxy"},
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: ip,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	if dsOwned {
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "DaemonSet",
			Name:       "kube-proxy",
			UID:        "uid-ds-kube-proxy",
			Controller: ptr.To(true),
		}}
	}
	return p
}

func TestKubeProxyLessClusterNoOp(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Even with a long Service name, a Cilium kube-proxy-less cluster (no
	// kube-proxy pods + empty PromQL) must cleanly no-op with Pass=true.
	longSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "very-long-application-namespace-name-exceeding-normal-bounds",
			Name:      "very-long-service-name-that-would-exceed-128-chars-when-combined-with-port",
		},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: "https-grpc-metrics-endpoint-port", Port: 443}},
		},
	}

	// 1) With PromTestServer returning empty samples:
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	cs := fake.NewSimpleClientset(longSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op Pass with empty PromQL and no kube-proxy pods, got %+v", res)
	}

	// 2) With unconfigured/unreachable Prom endpoint and no kube-proxy pods: still clean no-op!
	cs2 := fake.NewSimpleClientset(longSvc)
	p2 := probetest.NewDeps(cs2, probetest.OpDyn())
	chkP2 := NewKubeProxySyncGuardCheck(p2)
	probetest.FreezeNow(p2, now)
	res2 := probetest.Drive(t, t.Context(), p2, chkP2)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected clean no-op Pass when no kube-proxy pods exist, got %+v", res2)
	}
}

func TestKubeProxySignalsAndNFTCommentAuditAndCleanup(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	kp1 := kubeProxyTestPod("kube-proxy-w1", "worker-1", "10.244.1.2", true)
	kp2 := kubeProxyTestPod("kube-proxy-w2", "worker-2", "10.244.2.2", true)

	// Long Service exceeding 128 chars: <ns>/<svc>:<portname>
	longNS := "production-payments-checkout-service-namespace"
	longName := strings.Repeat("a", 70)
	longPort := "http-metrics-port"
	if len(longNS+"/"+longName+":"+longPort) <= 128 {
		t.Fatalf("test fixture comment must be >128 chars")
	}
	riskySvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: longNS, Name: longName, UID: "uid-risky-svc"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{Name: longPort, Port: 8080}},
		},
	}
	shortSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{Name: "http", Port: 80}},
		},
	}
	extNameLongSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: longNS, Name: strings.Repeat("b", 90)},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeExternalName,
			Ports: []corev1.ServicePort{{Name: longPort, Port: 80}},
		},
	}

	healthy := false
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if healthy {
			return nil
		}
		switch {
		case strings.Contains(query, "last_timestamp_seconds"):
			return []probetest.PromTestSample{{Labels: map[string]string{"pod": "kube-proxy-w1"}, Value: 450}}
		case strings.Contains(query, "duration_seconds"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"instance": "10.244.2.2:10249"}, Value: 45},
				{Labels: map[string]string{"node": "worker-3"}, Value: 12}, // <= 30s, must not flag
			}
		case strings.Contains(query, "iptables_restore_failures_total"):
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "worker-2"}, Value: 2}}
		case strings.Contains(query, "nftables_sync_failures_total"):
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "worker-1"}, Value: 1}}
		default:
			return nil
		}
	})

	t.Setenv(kubeProxyHealEnv, "false") // Test pure observation first
	cs := fake.NewSimpleClientset(kp1, kp2, riskySvc, shortSvc, extNameLongSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failures, got %+v", res)
	}

	// Verify sync degraded metrics.
	for _, tc := range []struct{ node, reason string }{
		{"worker-1", kubeProxyReasonSyncStale},
		{"worker-1", kubeProxyReasonNftablesSyncFailures},
		{"worker-2", kubeProxyReasonSyncSlow},
		{"worker-2", kubeProxyReasonIptablesRestoreFailures},
	} {
		m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
			"node": tc.node, "reason": tc.reason,
		})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected sync_degraded metric for %s/%s, got %v", tc.node, tc.reason, m)
		}
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-3", "reason": kubeProxyReasonSyncSlow,
	}); m != nil {
		t.Fatalf("12s sync duration must NOT flag sync_slow, got %v", m)
	}

	// Verify nft comment risk metric emitted ONLY for riskySvc.
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_nft_comment_risk", map[string]string{
		"namespace": longNS, "service": longName,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected nft_comment_risk metric=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_nft_comment_risk", map[string]string{
		"namespace": longNS, "service": extNameLongSvc.Name,
	}); m != nil {
		t.Fatalf("ExternalName Service must NOT flag nft_comment_risk, got %v", m)
	}

	// Heal disabled -> pods untouched.
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected kp1 untouched when heal disabled: %v", err)
	}

	// Recover everything and confirm gauges clean up.
	healthy = true
	_ = cs.CoreV1().Services(longNS).Delete(t.Context(), riskySvc.Name, metav1.DeleteOptions{})
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonSyncStale,
	}); m != nil {
		t.Fatalf("expected sync_degraded gauge deleted on recovery, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_nft_comment_risk", map[string]string{
		"namespace": longNS, "service": longName,
	}); m != nil {
		t.Fatalf("expected nft_comment_risk gauge deleted on recovery, got %v", m)
	}
}

func TestKubeProxyDefaultOnSustainedHealAndGuards(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	w1 := probetest.ReadyWorkerNode("worker-1", "", 0, false)
	w2 := probetest.ReadyWorkerNode("worker-2", "", 0, false)
	w3NotReady := probetest.ReadyWorkerNode("worker-3", "", 0, false)
	w3NotReady.Status.Conditions[0].Status = corev1.ConditionFalse

	kp1 := kubeProxyTestPod("kube-proxy-w1", "worker-1", "10.244.1.2", true)
	kp2 := kubeProxyTestPod("kube-proxy-w2", "worker-2", "10.244.2.2", true)
	kp3 := kubeProxyTestPod("kube-proxy-w3", "worker-3", "10.244.3.2", true)
	kp4Standalone := kubeProxyTestPod("kube-proxy-w4", "worker-4", "10.244.4.2", false)
	w4 := probetest.ReadyWorkerNode("worker-4", "", 0, false)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "last_timestamp_seconds") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "worker-1"}, Value: 400},
				{Labels: map[string]string{"node": "worker-2"}, Value: 400},
				{Labels: map[string]string{"node": "worker-3"}, Value: 400},
				{Labels: map[string]string{"node": "worker-4"}, Value: 400},
			}
		}
		return nil
	})

	// Ensure default-ON heal works without setting env var.
	cs := fake.NewSimpleClientset(w1, w2, w3NotReady, w4, kp1, kp2, kp3, kp4Standalone)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p, now)

	// Sweep 1: streak=1 (< 2), must NOT bounce any pod yet.
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("sweep 1 must not bounce pod before >=2 sweeps: %v", err)
	}

	// Sweep 2 (+5m): streak=2 -> bounces at most 1 pod (worker-1, sorted first).
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected kp1 bounced on sweep 2, err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp2.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected at most 1 pod bounced per sweep, kp2 should still exist: %v", err)
	}

	// Sweep 3 (+10m): kp1 is in 30m cooldown, so kp2 on worker-2 is bounced!
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp2.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected kp2 bounced on sweep 3, err=%v", err)
	}

	// Sweep 4 (+15m): kp3 is on NotReady node and kp4 is standalone (not DS-owned) -> neither deleted!
	probetest.FreezeNow(p, now.Add(15*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp3.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("NotReady node kube-proxy pod must NOT be bounced: %v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp4Standalone.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("standalone kube-proxy pod must NOT be bounced: %v", err)
	}

	// Dry-run guard test: pod carrying passiontech.dev/self-heal="audit" must not be deleted.
	kpDry := kubeProxyTestPod("kube-proxy-w5", "worker-5", "10.244.5.2", true)
	kpDry.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeAudit}
	w5 := probetest.ReadyWorkerNode("worker-5", "", 0, false)
	srvDry, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "last_timestamp_seconds") {
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "worker-5"}, Value: 400}}
		}
		return nil
	})
	csDry := fake.NewSimpleClientset(w5, kpDry)
	pDry := probetest.NewDeps(csDry, probetest.OpDyn())
	chkPDry := NewKubeProxySyncGuardCheck(pDry)
	pDry.Cfg.HTTPContent.URL = srvDry.URL + "/-/healthy"
	probetest.FreezeNow(pDry, now)
	_ = probetest.Drive(t, t.Context(), pDry, chkPDry)
	probetest.FreezeNow(pDry, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), pDry, chkPDry)
	if _, err := csDry.CoreV1().Pods("kube-system").Get(t.Context(), kpDry.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run pod must NOT be deleted: %v", err)
	}
}

func TestKubeProxySyncGuardStreaksPruneAndPodPreferAndSelfHealContinue(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("prunes syncStreaks for deleted nodes and prefers Running pod over terminating pod", func(t *testing.T) {
		term := kubeProxyTestPod("kube-proxy-term", "w1", "10.244.1.1", true)
		delAt := metav1.NewTime(now.Add(-time.Minute))
		term.DeletionTimestamp = &delAt
		running := kubeProxyTestPod("kube-proxy-run", "w1", "10.244.1.2", true)
		kpGone := kubeProxyTestPod("kube-proxy-gone", "w-gone", "10.244.2.2", true)

		w1 := probetest.ReadyWorkerNode("w1", "", 0, false)
		wGone := probetest.ReadyWorkerNode("w-gone", "", 0, false)

		staleNodes := []string{"w-gone"}
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "last_timestamp_seconds") {
				var out []probetest.PromTestSample
				for _, n := range staleNodes {
					out = append(out, probetest.PromTestSample{Labels: map[string]string{"node": n}, Value: 400})
				}
				return out
			}
			return nil
		})

		cs := fake.NewSimpleClientset(w1, wGone, term, running, kpGone)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
		chk := NewKubeProxySyncGuardCheck(p).(*kubeProxySyncGuardCheck)

		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if chk.syncStreaks.Count("w-gone") != 1 {
			t.Fatalf("expected w-gone streak=1, got %d", chk.syncStreaks.Count("w-gone"))
		}

		// Delete w-gone + its pod + clear stale metric -> syncStreaks must prune w-gone.
		staleNodes = nil
		_ = cs.CoreV1().Pods("kube-system").Delete(t.Context(), kpGone.Name, metav1.DeleteOptions{})
		_ = cs.CoreV1().Nodes().Delete(t.Context(), wGone.Name, metav1.DeleteOptions{})
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if chk.syncStreaks.Len() != 0 {
			t.Fatalf("expected syncStreaks pruned for deleted node w-gone, got len=%d", chk.syncStreaks.Len())
		}
	})

	t.Run("self-heal=disabled on one kube-proxy pod does not block bouncing next eligible node", func(t *testing.T) {
		kpOptOut := kubeProxyTestPod("kube-proxy-w1", "worker-1", "10.244.1.2", true)
		kpOptOut.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		kpEligible := kubeProxyTestPod("kube-proxy-w2", "worker-2", "10.244.2.2", true)

		w1 := probetest.ReadyWorkerNode("worker-1", "", 0, false)
		w2 := probetest.ReadyWorkerNode("worker-2", "", 0, false)

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "last_timestamp_seconds") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "worker-1"}, Value: 400},
					{Labels: map[string]string{"node": "worker-2"}, Value: 400},
				}
			}
			return nil
		})

		cs := fake.NewSimpleClientset(w1, w2, kpOptOut, kpEligible)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewKubeProxySyncGuardCheck(p)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kpOptOut.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("self-heal=disabled pod must stay untouched: %v", err)
		}
		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kpEligible.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected worker-2 kube-proxy pod bounced when worker-1 pod had self-heal=disabled, got err=%v", err)
		}
	})
}

func TestKubeProxyDualStackIdleIPv6NotStale(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	if !strings.Contains(kubeProxySyncStaleQuery, "max by (") {
		t.Fatalf("kubeProxySyncStaleQuery must aggregate across ip_family via max by (...), got %q", kubeProxySyncStaleQuery)
	}

	w1 := probetest.ReadyWorkerNode("w-ds-1", "", 0, false)
	w2 := probetest.ReadyWorkerNode("w-ds-2", "", 0, false)
	kp1 := kubeProxyTestPod("kube-proxy-ds1", "w-ds-1", "10.244.1.2", true)
	kp2 := kubeProxyTestPod("kube-proxy-ds2", "w-ds-2", "10.244.2.2", true)

	// w-ds-1 has active IPv4 (15s) and idle IPv6 (600s) -> must NOT flag sync_stale.
	// w-ds-2 has BOTH IPv4 (450s) and IPv6 (600s) stale -> MUST flag sync_stale and bounce.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "last_timestamp_seconds") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w-ds-1", "ip_family": "IPv4"}, Value: 15},
				{Labels: map[string]string{"node": "w-ds-1", "ip_family": "IPv6"}, Value: 600},
				{Labels: map[string]string{"node": "w-ds-2", "ip_family": "IPv4"}, Value: 450},
				{Labels: map[string]string{"node": "w-ds-2", "ip_family": "IPv6"}, Value: 600},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(w1, w2, kp1, kp2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	probetest.FreezeNow(p, now)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("expected w-ds-2 stale to fail, got Pass")
	}

	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected w-ds-2 stale to fail on sweep 2, got Pass")
	}

	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "w-ds-1", "reason": kubeProxyReasonSyncStale,
	}); m != nil {
		t.Fatalf("w-ds-1 with active IPv4 and idle IPv6 must NOT emit sync_stale, got %v", m)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("w-ds-1 kube-proxy pod must NOT be bounced when IPv4 is syncing: %v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp2.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("w-ds-2 kube-proxy pod with both families stale must be bounced, got err=%v", err)
	}
}

func TestKubeProxySyncGuardB5HistogramQueryAndCiliumNoOp(t *testing.T) {
	if !strings.Contains(kubeProxySyncDurationQuery, "histogram_quantile(0.99,") ||
		!strings.Contains(kubeProxySyncDurationQuery, "kubeproxy_sync_proxy_rules_duration_seconds_bucket[5m]") {
		t.Fatalf("kubeProxySyncDurationQuery must use histogram_quantile(0.99, ... _bucket[5m]), got %q", kubeProxySyncDurationQuery)
	}

	var promHits int
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		promHits++
		return nil
	})

	// Cilium kube-proxy-less cluster: 0 kube-proxy pods -> must issue 0 PromQL queries and return Pass=true.
	cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w-cilium", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass on kube-proxy-less cluster, got %+v", res)
	}
	if promHits != 0 {
		t.Fatalf("expected 0 PromQL queries when len(kubeProxyPods)==0, got %d", promHits)
	}
}

type netHealthRTFunc func(*http.Request) (*http.Response, error)

func (f netHealthRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestKubeProxySyncGuardPromUnconfiguredVsCircuitOpen(t *testing.T) {
	kubeProxySyncDegradedGauge.Reset()
	kubeProxyNFTCommentRiskGauge.Reset()
	t.Cleanup(func() {
		kubeProxySyncDegradedGauge.Reset()
		kubeProxyNFTCommentRiskGauge.Reset()
	})

	kp := kubeProxyTestPod("kube-proxy-a", "worker-1", "10.0.0.1", true)
	node := probetest.ReadyWorkerNode("worker-1", "", 0, false)

	// Unconfigured Prometheus -> clean skip without InfraErr.
	pUnconf := probetest.NewDeps(fake.NewSimpleClientset(node, kp), probetest.OpDyn())
	chkPUnconf := NewKubeProxySyncGuardCheck(pUnconf)
	pUnconf.Cfg.HTTPContent.URL = ""
	resUnconf := probetest.Drive(t, t.Context(), pUnconf, chkPUnconf)
	if !resUnconf.Pass || resUnconf.Infra != nil {
		t.Fatalf("expected clean Pass without InfraErr when Prometheus unconfigured, got %+v", resUnconf)
	}

	// Active degraded gauge followed by circuit-open -> carries gauge + sets InfraErr.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "kubeproxy_sync_proxy_rules_iptables_restore_failures_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"instance": "10.0.0.1:10249"},
				Value:  3,
			}}
		}
		return nil
	})
	p := probetest.NewDeps(fake.NewSimpleClientset(node, kp), probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected initial FAIL on iptables_restore_failures")
	}

	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: netHealthRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctx := probetest.SweepCtx(t.Context(), p)
	for i := range 3 {
		_, _ = p.PromQuery(sctx, "up{k=\""+string(rune('a'+i))+"\"}")
	}
	resOpen := chk.Run(sctx)
	probetest.VerifySweep(sctx)
	if resOpen.Pass || resOpen.Infra == nil || !strings.Contains(resOpen.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected carried FAIL with circuit-open InfraErr, got %+v", resOpen)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonIptablesRestoreFailures,
	}); m == nil {
		t.Fatal("expected carried kube_proxy_sync_degraded gauge on circuit-open")
	}
}

func TestKubeProxySyncGuardDeletePodHealOnNodeIgnoresOtherNodeCordon(t *testing.T) {
	kubeProxySyncDegradedGauge.Reset()
	kubeProxyNFTCommentRiskGauge.Reset()
	t.Cleanup(func() {
		kubeProxySyncDegradedGauge.Reset()
		kubeProxyNFTCommentRiskGauge.Reset()
	})

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	w1 := probetest.ReadyWorkerNode("worker-1", "", 0, false)
	cordonedOther := probetest.ReadyWorkerNode("worker-2", "", 0, true) // cordoned elsewhere
	kp1 := kubeProxyTestPod("kube-proxy-w1", "worker-1", "10.244.1.2", true)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "last_timestamp_seconds") {
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "worker-1"}, Value: 400}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(w1, cordonedOther, kp1)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKubeProxySyncGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	probetest.FreezeNow(p, now)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("cordon on worker-2 must NOT block DeletePodHealOnNode on worker-1, got err=%v", err)
	}
}
