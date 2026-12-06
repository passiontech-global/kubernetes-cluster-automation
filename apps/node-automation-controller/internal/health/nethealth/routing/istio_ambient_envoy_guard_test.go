package routing

import (
	"math"
	"net/http"
	"net/http/httptest"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func istioAmbientTestPod(ns, name, node string, labels map[string]string, ready bool, restartAt *time.Time) *corev1.Pod {
	condStatus := corev1.ConditionTrue
	if !ready {
		condStatus = corev1.ConditionFalse
	}
	cs := corev1.ContainerStatus{
		Name:    "app",
		Ready:   ready,
		Started: ptr.To(true),
	}
	if restartAt != nil {
		cs.RestartCount = 1
		cs.LastTerminationState = corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				FinishedAt: metav1.NewTime(*restartAt),
			},
		}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
			Labels:    labels,
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
			ContainerStatuses: []corev1.ContainerStatus{cs},
		},
	}
}

func istioAmbientCNIPod(name, node string, createdAt time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "istio-system",
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(createdAt),
			Labels:            map[string]string{"k8s-app": "istio-cni-node"},
			OwnerReferences: []metav1.OwnerReference{{
				Kind: "DaemonSet", Name: "istio-cni-node", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestIstioAmbientEnvoyGuardPresenceGate(t *testing.T) {
	t.Cleanup(func() { istioAmbientIssueGauge.Reset() })

	var promCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		promCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}
	pod := istioAmbientTestPod("apps", "web-0", "w1", nil, false, nil)
	cs := fake.NewSimpleClientset(ns, pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/health"
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=true on absent Istio/Envoy stack, got %+v", res)
	}
	if promCalls.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries when Istio/Envoy absent, got %d", promCalls.Load())
	}
	if len(cs.Actions()) > 2 {
		t.Fatalf("expected read-only list actions only, got %v", cs.Actions())
	}
}

func TestIstioAmbientProbeDropAutoHealCapCooldownAndRecovery(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		istioAmbientIssueGauge.Reset()
		heal.ConfigureTargetBreaker(0, 0)
	})
	heal.ConfigureTargetBreaker(0, 0)

	recentRestart := base.Add(-3 * time.Minute)
	nsAmb := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "shop",
			Labels: map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient},
		},
	}
	nsPlain := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "plain"}}

	cni1 := istioAmbientCNIPod("istio-cni-node-1", "node-1", base.Add(-2*time.Minute))
	cni2 := istioAmbientCNIPod("istio-cni-node-2", "node-2", base.Add(-2*time.Minute))
	cni3 := istioAmbientCNIPod("istio-cni-node-3", "node-3", base.Add(-2*time.Minute))

	// node-1: 2 affected ambient pods (unready + unready after recent restart).
	p1a := istioAmbientTestPod("shop", "api-1", "node-1", nil, false, nil)
	p1b := istioAmbientTestPod("shop", "api-2", "node-1", nil, false, &recentRestart)
	// node-2: 2 affected ambient pods (label enrollment in plain ns).
	p2a := istioAmbientTestPod("plain", "pay-1", "node-2", map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient}, false, nil)
	p2b := istioAmbientTestPod("plain", "pay-2", "node-2", map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient}, false, nil)
	// node-3: only 1 affected ambient pod + 1 opted-out pod -> must NOT trigger.
	p3a := istioAmbientTestPod("shop", "ok-1", "node-3", nil, false, nil)
	p3optOut := istioAmbientTestPod("shop", "optout-1", "node-3", map[string]string{istioAmbientLabelDataplaneMode: "none"}, false, nil)

	cs := fake.NewSimpleClientset(nsAmb, nsPlain, cni1, cni2, cni3, p1a, p1b, p2a, p2b, p3a, p3optOut)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	// Sweep 1 (t=0): inside 5m sustainment -> Pass, zero pod deletes.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass on initial sighting, got %+v", res)
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected cni1 untouched on sweep 1, got %v", err)
	}

	// Sweep 2 (t=+6m): sustained >=5m -> Fail, emits gauge+event, bounces node-1 ONLY (cap=1/sweep).
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected Fail after >=5m sustained ambient probe drops")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "istio-cni-node", "namespace": "istio-system", "target": "node-1", "reason": istioAmbientReasonProbeDrop,
	}); !ok || v != 1 {
		t.Fatalf("expected gauge=1 for node-1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "istio-cni-node", "namespace": "istio-system", "target": "node-3", "reason": istioAmbientReasonProbeDrop,
	}); ok {
		t.Fatal("node-3 with <2 affected enrolled pods must not emit gauge")
	}

	evs, err := cs.EventsV1().Events("istio-system").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 || evs.Items[0].Reason != istioAmbientEventProbeDrop {
		t.Fatalf("expected 2 %s events, got %d err=%v", istioAmbientEventProbeDrop, len(evs.Items), err)
	}

	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected istio-cni-node-1 bounced, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-2", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected istio-cni-node-2 deferred by cap=1/sweep, got err=%v", err)
	}

	// Recreate cni1 within 30m cooldown -> cooldown protects node-1, cap allows node-2 bounce.
	cni1New := istioAmbientCNIPod("istio-cni-node-1-new", "node-1", base.Add(11*time.Minute))
	_, _ = cs.CoreV1().Pods("istio-system").Create(t.Context(), cni1New, metav1.CreateOptions{})
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1-new", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected node-1 protected by 30m cooldown, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected istio-cni-node-2 bounced on sweep 3, got err=%v", err)
	}

	// Recover all pods -> Pass + pruned gauge.
	for _, name := range []string{"api-1", "api-2"} {
		pod, _ := cs.CoreV1().Pods("shop").Get(t.Context(), name, metav1.GetOptions{})
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: true, Started: ptr.To(true)}}
		_, _ = cs.CoreV1().Pods("shop").UpdateStatus(t.Context(), pod, metav1.UpdateOptions{})
	}
	for _, name := range []string{"pay-1", "pay-2"} {
		pod, _ := cs.CoreV1().Pods("plain").Get(t.Context(), name, metav1.GetOptions{})
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: true, Started: ptr.To(true)}}
		_, _ = cs.CoreV1().Pods("plain").UpdateStatus(t.Context(), pod, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(p, base.Add(18*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "istio-cni-node", "namespace": "istio-system", "target": "node-1", "reason": istioAmbientReasonProbeDrop,
	}); ok {
		t.Fatal("expected gauge pruned after recovery")
	}
}

func TestIstioAmbientDryRunMaintenanceAndTargetBreaker(t *testing.T) {
	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		istioAmbientIssueGauge.Reset()
		heal.ConfigureTargetBreaker(0, 0)
	})
	heal.ConfigureTargetBreaker(1, 3*time.Hour)

	nsAmb := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "shop",
			Labels: map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient},
		},
	}
	cni1 := istioAmbientCNIPod("istio-cni-node-1", "node-1", base.Add(-2*time.Minute))
	cni1.Annotations = map[string]string{"passiontech.dev/self-heal": "disabled"}
	p1 := istioAmbientTestPod("shop", "p1", "node-1", nil, false, nil)
	p2 := istioAmbientTestPod("shop", "p2", "node-1", nil, false, nil)

	cs := fake.NewSimpleClientset(nsAmb, cni1, p1, p2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Dry-run via self-heal=disabled suppresses delete AND refunds TargetBreaker.
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected Fail reported under dry-run")
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("self-heal=disabled must suppress delete, got %v", err)
	}

	// ForceDryRun context also suppresses delete once self-heal annotation is removed.
	gotCNI, _ := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{})
	delete(gotCNI.Annotations, "passiontech.dev/self-heal")
	_, _ = cs.CoreV1().Pods("istio-system").Update(t.Context(), gotCNI, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(12*time.Minute))
	_ = probetest.Drive(t, heal.WithForceDryRun(t.Context()), p, chk)
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("WithForceDryRun must suppress delete, got %v", err)
	}

	// Maintenance hold (actively cordoned node) defers delete AND refunds TargetBreaker.
	cordonedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       "node.kubernetes.io/unschedulable",
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: ptr.To(metav1.NewTime(base)),
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	_, _ = cs.CoreV1().Nodes().Create(t.Context(), cordonedNode, metav1.CreateOptions{})
	probetest.FreezeNow(p, base.Add(18*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("maintenance hold must defer delete, got %v", err)
	}

	// Clear maintenance -> first real bounce succeeds (consumes TargetBreaker limit=1).
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "node-1", metav1.DeleteOptions{})
	probetest.FreezeNow(p, base.Add(24*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected real bounce after dry-run/maintenance cleared (breaker refunded), got %v", err)
	}

	// Recreate after 30m cooldown -> TargetBreaker(1, 3h) must block the second bounce!
	cni1Second := istioAmbientCNIPod("istio-cni-node-1-second", "node-1", base.Add(59*time.Minute))
	_, _ = cs.CoreV1().Pods("istio-system").Create(t.Context(), cni1Second, metav1.CreateOptions{})
	probetest.FreezeNow(p, base.Add(60*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-1-second", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected TargetBreaker to block 2nd bounce within 3h window, got %v", err)
	}
}

func TestIstioAmbientEnvoyXDSRejectsPromQL(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() { istioAmbientIssueGauge.Reset() })

	var rejectVal atomic.Int32
	rejectVal.Store(3)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		v := float64(rejectVal.Load())
		if v <= 0 {
			return nil
		}
		if strings.Contains(query, "envoy_cluster_manager_cds_update_rejected") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-gateway-0"},
				Value:  v,
			}}
		}
		if strings.Contains(query, "pilot_xds_pushes") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "istio-system", "pod": "istiod-0"},
				Value:  v,
			}}
		}
		return nil
	})

	egw := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "envoy-gateway-system",
			Name:      "envoy-gateway-0",
			UID:       "uid-egw",
			Labels:    map[string]string{"app.kubernetes.io/name": "envoy-gateway"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	istiod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "istio-system",
			Name:      "istiod-0",
			UID:       "uid-istiod",
			Labels:    map[string]string{"app": "istiod"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(egw, istiod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/health"
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	// Sweep 1 (t=0): inside 5m sustainment -> Pass.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass on initial xDS reject sighting, got %+v", res)
	}

	// Sweep 2 (t=6m): sustained -> Fail + gauges + EnvoyXDSUpdateRejected Events.
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected Fail on sustained xDS update rejects")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "envoy-gateway", "namespace": "envoy-gateway-system", "target": "envoy-gateway-0", "reason": istioAmbientReasonXDSReject,
	}); !ok || v != 1 {
		t.Fatalf("expected envoy-gateway gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "istiod", "namespace": "istio-system", "target": "istiod-0", "reason": istioAmbientReasonXDSReject,
	}); !ok || v != 1 {
		t.Fatalf("expected istiod gauge=1, got (%v, %v)", v, ok)
	}

	evsEGW, _ := cs.EventsV1().Events("envoy-gateway-system").List(t.Context(), metav1.ListOptions{})
	if len(evsEGW.Items) != 1 || evsEGW.Items[0].Reason != istioAmbientEventXDSReject {
		t.Fatalf("expected 1 %s event in envoy-gateway-system, got %+v", istioAmbientEventXDSReject, evsEGW.Items)
	}

	// Clear rejects -> Pass + gauges pruned.
	rejectVal.Store(0)
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after xDS rejects cleared, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "envoy-gateway", "namespace": "envoy-gateway-system", "target": "envoy-gateway-0", "reason": istioAmbientReasonXDSReject,
	}); ok {
		t.Fatal("expected xDS gauge pruned after recovery")
	}
}

func TestIstioAmbientExcludesCrashLoopRecoveredAndOldCNIAndInf(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	t.Cleanup(func() { istioAmbientIssueGauge.Reset() })

	nsAmb := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "shop",
			Labels: map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient},
		},
	}

	// node-1: recently restarted istio-cni-node, but pods are CrashLoopBackOff,
	// ImagePullBackOff, CreateContainerConfigError, or already recovered Ready=True.
	cniRecent := istioAmbientCNIPod("istio-cni-node-recent", "node-1", base.Add(-3*time.Minute))
	pCrash := istioAmbientTestPod("shop", "crash-1", "node-1", nil, false, nil)
	pCrash.Status.ContainerStatuses[0].State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}
	pImg := istioAmbientTestPod("shop", "img-1", "node-1", nil, false, nil)
	pImg.Status.ContainerStatuses[0].State.Waiting = &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}
	pCfg := istioAmbientTestPod("shop", "cfg-1", "node-1", nil, false, nil)
	pCfg.Status.ContainerStatuses[0].State.Waiting = &corev1.ContainerStateWaiting{Reason: "CreateContainerConfigError"}
	recentRestart := base.Add(-2 * time.Minute)
	pRecovered := istioAmbientTestPod("shop", "rec-1", "node-1", nil, true, &recentRestart)

	// node-2: old stable istio-cni-node (created 24h ago, 0 restarts) with 2 unready pods -> must NOT be bounced.
	cniOld := istioAmbientCNIPod("istio-cni-node-old", "node-2", base.Add(-24*time.Hour))
	pOldUnready1 := istioAmbientTestPod("shop", "app-1", "node-2", nil, false, nil)
	pOldUnready2 := istioAmbientTestPod("shop", "app-2", "node-2", nil, false, nil)

	// xDS PromQL returns +Inf, -Inf, NaN -> all ignored.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "envoy_cluster_manager_cds_update_rejected") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-gateway-0"}, Value: math.Inf(1)},
				{Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-gateway-1"}, Value: math.Inf(-1)},
				{Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-gateway-2"}, Value: math.NaN()},
			}
		}
		return nil
	})
	egw := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "envoy-gateway-system", Name: "envoy-gateway-0", UID: "uid-egw-inf",
			Labels: map[string]string{"app.kubernetes.io/name": "envoy-gateway"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(nsAmb, cniRecent, pCrash, pImg, pCfg, pRecovered, cniOld, pOldUnready1, pOldUnready2, egw)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/health"
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)

	// node-1 must have zero affected pods (no gauge).
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "istio-cni-node", "namespace": "istio-system", "target": "node-1", "reason": istioAmbientReasonProbeDrop,
	}); ok {
		t.Fatal("CrashLoopBackOff/ImagePullBackOff/CreateContainerConfigError/Ready=True pods must be excluded from affectedByNode")
	}
	// +Inf/-Inf/NaN samples must not emit xDS issue gauge.
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_istio_envoy_issue", map[string]string{
		"component": "envoy-gateway", "namespace": "envoy-gateway-system", "target": "envoy-gateway-0", "reason": istioAmbientReasonXDSReject,
	}); ok {
		t.Fatal("Inf/NaN PromQL samples must be ignored")
	}
	// Old healthy istio-cni-node on node-2 must NOT be bounced.
	if res.Pass {
		t.Fatal("expected node-2 unready pods to still report issue")
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-old", metav1.GetOptions{}); err != nil {
		t.Fatalf("old healthy istio-cni-node must NOT be bounced, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-recent", metav1.GetOptions{}); err != nil {
		t.Fatalf("istio-cni-node-recent must NOT be bounced for CrashLoop/recovered pods, got err=%v", err)
	}
}

func TestIstioAmbientCNIDaemonSetScopeAndTrustedNS(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		istioAmbientIssueGauge.Reset()
		heal.ConfigureTargetBreaker(0, 0)
	})
	heal.ConfigureTargetBreaker(0, 0)

	nsAmb := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "shop",
			Labels: map[string]string{istioAmbientLabelDataplaneMode: istioAmbientValAmbient},
		},
	}
	// Spoofed unowned pod and spoofed untrusted-namespace DaemonSet pod on node-spoof -> never identified as CNI or bounced.
	spoofUnowned := istioAmbientCNIPod("istio-cni-node-unowned", "node-spoof", base.Add(-2*time.Minute))
	spoofUnowned.OwnerReferences = nil
	spoofWrongNS := istioAmbientCNIPod("istio-cni-node-wrongns", "node-spoof", base.Add(-2*time.Minute))
	spoofWrongNS.Namespace = "app-ns"
	pSpoof1 := istioAmbientTestPod("shop", "s-1", "node-spoof", nil, false, nil)
	pSpoof2 := istioAmbientTestPod("shop", "s-2", "node-spoof", nil, false, nil)

	// Valid DaemonSet CNI pod on node-1 with an unrelated node cordoned -> ScopeNode allows bounce on node-1.
	unrelatedCordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-node"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}
	cni1 := istioAmbientCNIPod("istio-cni-node-real", "node-1", base.Add(-2*time.Minute))
	p1a := istioAmbientTestPod("shop", "a-1", "node-1", nil, false, nil)
	p1b := istioAmbientTestPod("shop", "a-2", "node-1", nil, false, nil)

	cs := fake.NewSimpleClientset(nsAmb, unrelatedCordoned, spoofUnowned, spoofWrongNS, pSpoof1, pSpoof2, cni1, p1a, p1b)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewIstioAmbientEnvoyGuardCheck(p).(*istioAmbientEnvoyGuardCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-unowned", metav1.GetOptions{}); err != nil {
		t.Fatalf("unowned CNI pod must never be bounced: %v", err)
	}
	if _, err := cs.CoreV1().Pods("app-ns").Get(t.Context(), "istio-cni-node-wrongns", metav1.GetOptions{}); err != nil {
		t.Fatalf("wrong-namespace CNI pod must never be bounced: %v", err)
	}
	if _, err := cs.CoreV1().Pods("istio-system").Get(t.Context(), "istio-cni-node-real", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("valid DaemonSet CNI pod on node-1 should bounce despite unrelated node cordoned (ScopeNode), got err=%v", err)
	}
}
