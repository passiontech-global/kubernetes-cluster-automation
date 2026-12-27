// kube_proxy_sync_guard_test.go — unit and race tests for
// kube-proxy-sync-guard (kube-proxy-less cluster no-op, PromQL sync_stale /
// sync_slow / iptables_restore_failures / nftables_sync_failures signals,
// nftables >128-char comment audit kubernetes#139515, default-ON sustained >=2
// sweep DaemonSet pod bounce capped at 1/sweep, opt-out env, Ready-node &
// controller-owned guards, dry-run, maintenance mutex, and gauge cleanup).
package routing

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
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
		st := &kubeProxySyncGuardCheck{Deps: p, healEnabled: true}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNameKubeProxySyncGuard,
			WhyPrefix: "kube-proxy sync degraded: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if st.syncStreaks.Count("w-gone") != 1 {
			t.Fatalf("expected w-gone streak=1, got %d", st.syncStreaks.Count("w-gone"))
		}

		// Delete w-gone + its pod + clear stale metric -> syncStreaks must prune w-gone.
		staleNodes = nil
		_ = cs.CoreV1().Pods("kube-system").Delete(t.Context(), kpGone.Name, metav1.DeleteOptions{})
		_ = cs.CoreV1().Nodes().Delete(t.Context(), wGone.Name, metav1.DeleteOptions{})
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if st.syncStreaks.Len() != 0 {
			t.Fatalf("expected syncStreaks pruned for deleted node w-gone, got len=%d", st.syncStreaks.Len())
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

func TestKubeProxyNFTSegfaultSuppressesBounceAndRateLimitsLogs(t *testing.T) {
	kubeProxySyncDegradedGauge.Reset()
	kubeProxyNFTCommentRiskGauge.Reset()
	t.Cleanup(func() {
		kubeProxySyncDegradedGauge.Reset()
		kubeProxyNFTCommentRiskGauge.Reset()
	})

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	w1 := probetest.ReadyWorkerNode("worker-1", "", 0, false)
	w2 := probetest.ReadyWorkerNode("worker-2", "", 0, false)
	kp1 := kubeProxyTestPod("kube-proxy-w1", "worker-1", "10.244.1.2", true)
	kp2 := kubeProxyTestPod("kube-proxy-w2", "worker-2", "10.244.2.2", true)

	var nftFailActive atomic.Bool
	nftFailActive.Store(true)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "nftables_sync_failures_total"):
			if !nftFailActive.Load() {
				return nil
			}
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "worker-1"},
				Value:  2,
			}}
		case strings.Contains(query, "last_timestamp_seconds"):
			if !nftFailActive.Load() {
				return nil
			}
			// Both worker-1 (segfaulting) and worker-2 (merely wedged sync) show sync_stale.
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "worker-1"}, Value: 450},
				{Labels: map[string]string{"node": "worker-2"}, Value: 450},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(w1, w2, kp1, kp2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	var logCalls atomic.Int32
	st := &kubeProxySyncGuardCheck{
		Deps:        p,
		healEnabled: true,
		podLogFn: func(_ context.Context, pod *corev1.Pod) (string, error) {
			logCalls.Add(1)
			if pod.Name == kp1.Name {
				return "E1201 12:00:00.123 proxier.go:512] failed to run nft: signal: segmentation fault\n", nil
			}
			return "normal sync logs\n", nil
		},
	}
	rawChk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameKubeProxySyncGuard,
		WhyPrefix: "kube-proxy sync degraded: ",
		Run:       st.run,
	})

	// Sweep 1 at t=0: inspects kp1 log once, emits nft_segfault + Warning Event, does not bounce yet.
	probetest.FreezeNow(p, now)
	res1 := probetest.Drive(t, t.Context(), p, rawChk)
	if res1.Pass || !strings.Contains(res1.Why, "worker-1 (nft_segfault)") {
		t.Fatalf("expected FAIL mentioning worker-1 (nft_segfault), got %+v", res1)
	}
	if got := logCalls.Load(); got != 1 {
		t.Fatalf("expected 1 bounded pod log scan on sweep 1, got %d", got)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonNFTSegfault,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected nft_segfault metric=1 on worker-1, got %v", m)
	}
	evList, err := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var sawSegfaultEvent bool
	for i := range evList.Items {
		if evList.Items[i].Reason == kubeProxyEventNFTSegfault && evList.Items[i].Regarding.Name == kp1.Name {
			sawSegfaultEvent = true
		}
	}
	if !sawSegfaultEvent {
		t.Fatalf("expected Warning Event %s for %s, got %#v", kubeProxyEventNFTSegfault, kp1.Name, evList.Items)
	}

	// Sweep 2 at t=+2m (inside 5m log scan cooldown): must NOT re-read logs,
	// MUST continue emitting nft_segfault, MUST suppress bouncing kp1,
	// while still bouncing non-segfaulting wedged kp2 on worker-2!
	probetest.FreezeNow(p, now.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, rawChk)
	if res2.Pass {
		t.Fatalf("expected FAIL on sweep 2, got Pass")
	}
	if got := logCalls.Load(); got != 1 {
		t.Fatalf("expected log reader to remain rate-limited inside 5m (1 call), got %d", got)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonNFTSegfault,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected nft_segfault metric=1 carried across rate-limited sweep, got %v", m)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp1.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("segfaulting kube-proxy pod kp1 must NOT be bounced, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kp2.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("non-segfaulting wedged kube-proxy pod kp2 should be bounced, got err=%v", err)
	}

	// Sweep 3 at t=+6m (after 5m cooldown): scans again; after nft failures clear on sweep 4, gauge cleans up.
	probetest.FreezeNow(p, now.Add(6*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, rawChk)
	if got := logCalls.Load(); got != 2 {
		t.Fatalf("expected 2nd log scan after 5m rate-limit elapsed, got %d", got)
	}

	nftFailActive.Store(false)
	probetest.FreezeNow(p, now.Add(12*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, rawChk)
	if !res4.Pass {
		t.Fatalf("expected Pass after nftables_sync_failures and sync_stale clear, got %+v", res4)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonNFTSegfault,
	}); m != nil {
		t.Fatalf("expected nft_segfault metric deleted after recovery, got %v", m)
	}
}

func TestKubeProxySurfacesCNIDataplaneConflictNodeCondition(t *testing.T) {
	kubeProxySyncDegradedGauge.Reset()
	kubeProxyNFTCommentRiskGauge.Reset()
	t.Cleanup(func() {
		kubeProxySyncDegradedGauge.Reset()
		kubeProxyNFTCommentRiskGauge.Reset()
	})

	now := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	n := probetest.ReadyWorkerNode("worker-conflict", "", 0, false)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:    kubeProxyCNIConflictCond,
		Status:  corev1.ConditionTrue,
		Reason:  "KubeProxyAndCiliumBothActive",
		Message: "kube-proxy nftables chains active alongside Cilium BPF",
	})

	var promHits atomic.Int32
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		promHits.Add(1)
		return nil
	})

	// Even with 0 kube-proxy pods, CNIDataplaneConflict NodeCondition surfaces without PromQL calls.
	cs := fake.NewSimpleClientset(n)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	chk := NewKubeProxySyncGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || !strings.Contains(res.Why, "cni_dataplane_conflict") {
		t.Fatalf("expected FAIL mentioning cni_dataplane_conflict, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL calls when len(kubeProxyPods)==0, got %d", promHits.Load())
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-conflict", "reason": kubeProxyReasonCNIDataplaneConflict,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected cni_dataplane_conflict gauge=1, got %v", m)
	}
	evList, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var sawEv bool
	for i := range evList.Items {
		if evList.Items[i].Reason == kubeProxyEventCNIDataplaneConflict {
			sawEv = true
		}
	}
	if !sawEv {
		t.Fatalf("expected CNIDataplaneConflict warning event, got %#v", evList.Items)
	}
}

func TestKubeProxySyncGuardCarriesLedgersOnPromSweepErr(t *testing.T) {
	kubeProxySyncDegradedGauge.Reset()
	kubeProxySyncDurationWarnGauge.Reset()
	t.Cleanup(func() {
		kubeProxySyncDegradedGauge.Reset()
		kubeProxySyncDurationWarnGauge.Reset()
	})
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	n := probetest.ReadyWorkerNode("worker-1", "", 0, false)
	kp := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "kube-proxy-w1",
			Labels:    map[string]string{"k8s-app": "kube-proxy"},
		},
		Spec:   corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.10"},
	}
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		switch {
		case strings.Contains(q, "sync_proxy_rules_duration_seconds_bucket"):
			return []probetest.PromTestSample{{Labels: map[string]string{"pod": "kube-proxy-w1", "namespace": "kube-system"}, Value: 15.0}}
		case strings.Contains(q, "sync_proxy_rules_last_timestamp_seconds"):
			return []probetest.PromTestSample{{Labels: map[string]string{"pod": "kube-proxy-w1", "namespace": "kube-system"}, Value: 600}}
		default:
			return nil
		}
	})
	cs := fake.NewSimpleClientset(n, kp)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewKubeProxySyncGuardCheck(p)

	// Sweep 1: emit both sync_stale and sync_duration_warn.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("sweep 1 expected FAIL, got %+v", res1)
	}

	// Sweep 2: cancel context so PromSweep returns sw.Err != nil (without CircuitOpen).
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	probetest.FreezeNow(p, now.Add(time.Minute))
	// Use an HTTP client that returns a transport error on AutoDetect so sw.Err != nil cleanly
	// without causing AllNodes/AllPods to see canceled ctx.
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: kpTestRTFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("prom backend unreachable")
	})}
	_ = cctx
	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)

	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra == nil {
		t.Fatalf("sweep 2 expected carried FAIL + Infra error on sw.Err, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_degraded", map[string]string{
		"node": "worker-1", "reason": kubeProxyReasonSyncStale,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected sync_stale gauge carried on sw.Err, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_kube_proxy_sync_duration_warn", map[string]string{
		"node": "worker-1",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected sync_duration_warn gauge carried on sw.Err, got %v", m)
	}
}

type kpTestRTFunc func(*http.Request) (*http.Response, error)

func (f kpTestRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
