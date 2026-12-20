// cilium_ct_gc_guard_test.go — unit tests for Wave 19 (#1) Cilium BPF
// conntrack GC linear-scan stall detection, opt-in soft PreferNoSchedule taint,
// CT-flush suppression during live GC lock, and bpf-lb-sock pinning audit.
package cilium

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeReadyWorkerNodes(names ...string) []runtime.Object {
	out := make([]runtime.Object, 0, len(names))
	for _, name := range names {
		out = append(out, &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{
					Type:   corev1.NodeReady,
					Status: corev1.ConditionTrue,
				}},
			},
		})
	}
	return out
}

func TestCiliumCTGCStallObserveOnlyDefault(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1"},
				Value:  22.5,
			}}
		}
		return nil
	})
	objs := makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")
	objs = append(objs, &corev1.Event{
		ObjectMeta:    metav1.ObjectMeta{Namespace: "apps", Name: "ev-cni-1"},
		Reason:        "FailedCreatePodSandBox",
		Type:          corev1.EventTypeWarning,
		Message:       "failed to create pod sandbox: rpc error: CNI ADD timed out waiting for cilium",
		Source:        corev1.EventSource{Host: "w1"},
		LastTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
	})

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL on 22.5s CT GC stall, got %+v", res)
	}
	if !strings.Contains(res.Why, "cilium_ct_gc_p99=22.5s") || !strings.Contains(res.Why, "FailedCreatePodSandBox") {
		t.Fatalf("why missing CT GC diagnostics: %q", res.Why)
	}
	if got := testutil.ToFloat64(ciliumCTGCStallSecondsGauge.WithLabelValues("w1", "crit")); got != 22.5 {
		t.Fatalf("ct_gc_stall_seconds gauge = %v, want 22.5", got)
	}

	// Default false: node must NOT be tainted.
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("node w1 must not be tainted when %s defaults to false", EnvCiliumCTGCTaintEnabled)
	}
}

func TestCiliumCTGCStallOptInTaintAndRecovery(t *testing.T) {
	t.Setenv(EnvCiliumCTGCTaintEnabled, "true")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	stalling := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			if !stalling {
				return nil
			}
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1"},
				Value:  18.0,
			}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	chk := NewCiliumBPFMapPressureCheck(p)
	// Sweep 1: onset hysteresis requires >=2 consecutive sweeps -> NOT tainted yet.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL during crit CT GC stall, got %+v", res)
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("node w1 must not be tainted on sweep 1 (requires >=2 consecutive sweeps)")
	}

	// Sweep 2: sustained crit CT GC stall -> applies PreferNoSchedule taint.
	now = now.Add(5 * time.Minute)
	res1b := probetest.Drive(t, t.Context(), p, chk)
	if res1b.Pass {
		t.Fatalf("expected FAIL on sweep 2 during crit CT GC stall, got %+v", res1b)
	}
	n, err = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if !kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("expected %s PreferNoSchedule taint on w1 after 2 consecutive sweeps (1/5 workers <= 20%%)", ciliumCTGCStallTaintKey)
	}

	// Recovery sweep 1: untaint hysteresis requires >=2 clean sweeps -> taint still held.
	stalling = false
	now = now.Add(5 * time.Minute)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after CT GC recovery, got %+v", res2)
	}
	n2, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1 after recovery 1: %v", err)
	}
	if !kube.HasTaint(n2.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("expected %s taint retained after only 1 clean sweep (untaint hysteresis)", ciliumCTGCStallTaintKey)
	}

	// Recovery sweep 2: 2nd consecutive clean sweep -> taint automatically removed.
	now = now.Add(5 * time.Minute)
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected PASS on recovery sweep 2, got %+v", res3)
	}
	n3, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1 after recovery 2: %v", err)
	}
	if kube.HasTaint(n3.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("expected %s taint removed after 2 consecutive clean sweeps", ciliumCTGCStallTaintKey)
	}
}

func TestCiliumCTGCStallFleetCapVetoesTaint(t *testing.T) {
	t.Setenv(EnvCiliumCTGCTaintEnabled, "true")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			// 2 of 5 workers = 40% > 20% fleet cap -> must veto all taints.
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1"}, Value: 25.0},
				{Labels: map[string]string{"node": "w2"}, Value: 19.0},
			}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL when 2 workers stalling, got %+v", res)
	}
	for _, name := range []string{"w1", "w2"} {
		n, err := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		if kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
			t.Fatalf("node %s must NOT be tainted when >20%% of fleet is stalling", name)
		}
	}
}

func TestCiliumCTGCStallBlocksAutoCTFlush(t *testing.T) {
	t.Setenv(EnvCiliumCTFlushEnabled, "true")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1"},
				Value:  12.0,
			}}
		}
		if strings.Contains(query, "cilium_bpf_map_pressure") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "map_name": "ct4_global"},
				Value:  0.95,
			}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	chk := NewCiliumBPFMapPressureCheck(p)
	_ = probetest.Drive(t, t.Context(), p, chk)
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), p, chk)

	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if n.Annotations[nodecond.AnnoCiliumCTFlushUntil] != "" {
		t.Fatalf("must NEVER authorize CT flush during active CT GC stall; got %q", n.Annotations[nodecond.AnnoCiliumCTFlushUntil])
	}
}

func TestCiliumSockLBPinningPostureAudit(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-config", UID: "cm-uid"},
		Data: map[string]string{
			"bpf-lb-sock": "true",
		},
	}
	cnpgSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db",
			Name:      "pg-main-rw",
			Labels:    map[string]string{"cnpg.io/cluster": "pg-main"},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.10.5",
			Ports:     []corev1.ServicePort{{Name: "postgres", Port: 5432}},
		},
	}
	cs := fake.NewSimpleClientset(cm, cnpgSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL when bpf-lb-sock=true without terminate-pod-connections on CNPG cluster, got %+v", res)
	}
	if !strings.Contains(res.Why, "bpf-lb-sock-terminate-pod-connections") {
		t.Fatalf("why missing socklb pinning detail: %q", res.Why)
	}
	if got := testutil.ToFloat64(ciliumSockLBPinningRiskGauge); got != 1 {
		t.Fatalf("cilium_socklb_pinning_risk = %v, want 1", got)
	}

	// Fix ConfigMap: enable bpf-lb-sock-terminate-pod-connections=true -> clean Pass.
	cmFixed := cm.DeepCopy()
	cmFixed.Data["bpf-lb-sock-terminate-pod-connections"] = "true"
	if _, err := cs.CoreV1().ConfigMaps("kube-system").Update(t.Context(), cmFixed, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update cilium-config: %v", err)
	}
	resFixed := probetest.Drive(t, t.Context(), p, NewCiliumBPFMapPressureCheck(p))
	if !resFixed.Pass {
		t.Fatalf("expected PASS with bpf-lb-sock-terminate-pod-connections=true, got %+v", resFixed)
	}
	if got := testutil.ToFloat64(ciliumSockLBPinningRiskGauge); got != 0 {
		t.Fatalf("cilium_socklb_pinning_risk = %v, want 0", got)
	}
}

func TestCiliumCTGCFleetCapCountsAlreadyTaintedWarnNodes(t *testing.T) {
	t.Setenv(EnvCiliumCTGCTaintEnabled, "true")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			// w1 is already tainted and dipped to 8s (warn, !taintEligible);
			// w2 is >15s (crit, taintEligible). Total affected = 2/5 = 40% > 20% cap -> MUST veto w2 taint!
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1"}, Value: 8.0},
				{Labels: map[string]string{"node": "w2"}, Value: 22.0},
			}
		}
		return nil
	})
	objs := makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")
	objs[0].(*corev1.Node).Spec.Taints = []corev1.Taint{{
		Key:    ciliumCTGCStallTaintKey,
		Value:  ciliumCTGCStallTaintVal,
		Effect: corev1.TaintEffectPreferNoSchedule,
	}}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	chk := NewCiliumBPFMapPressureCheck(p)
	_ = probetest.Drive(t, t.Context(), p, chk)
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), p, chk)

	n2, err := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w2: %v", err)
	}
	if kube.HasTaint(n2.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("node w2 must NOT be tainted when already-tainted w1 + w2 exceeds 20%% fleet cap")
	}
}

func TestCiliumCTGCNonTimeoutCiliumEventNotCountedAsCNITimeout(t *testing.T) {
	t.Setenv(EnvCiliumCTGCTaintEnabled, "true")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_datapath_conntrack_gc_duration_seconds_bucket") {
			// Warn band (8s): only becomes taintEligible if correlated with actual CNI timeout events.
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1"},
				Value:  8.0,
			}}
		}
		return nil
	})
	objs := makeReadyWorkerNodes("w1", "w2", "w3", "w4", "w5")
	objs = append(objs, &corev1.Event{
		ObjectMeta:    metav1.ObjectMeta{Namespace: "apps", Name: "ev-ipam-1"},
		Reason:        "FailedCreatePodSandBox",
		Type:          corev1.EventTypeWarning,
		Message:       "plugin type=\"cilium-cni\" failed (add): unable to allocate IP from pool",
		Source:        corev1.EventSource{Host: "w1"},
		LastTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
	})
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	chk := NewCiliumBPFMapPressureCheck(p)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if strings.Contains(res1.Why, "FailedCreatePodSandBox") {
		t.Fatalf("non-timeout cilium IPAM event must not match CNI timeout detector: %q", res1.Why)
	}
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), p, chk)

	n1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w1: %v", err)
	}
	if kube.HasTaint(n1.Spec.Taints, ciliumCTGCStallTaintKey) {
		t.Fatalf("warn-level CT GC stall with non-timeout cilium IPAM error must NOT taint w1")
	}
}
