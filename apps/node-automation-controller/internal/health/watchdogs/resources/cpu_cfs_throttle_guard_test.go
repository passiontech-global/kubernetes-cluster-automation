package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestCPUCFSThrottleGuardSustainedDetectionAndInplaceResize(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED", "true")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"namespace":"kube-system","pod":"coredns-abc","container":"coredns"},"value":[1700000000,"0.75"]},
			{"metric":{"namespace":"default","pod":"user-app-0","container":"app"},"value":[1700000000,"0.90"]}
		]}}`)
	}))
	t.Cleanup(srv.Close)

	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU: resource.MustParse("4000m"),
			},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns-abc", UID: "pod-1"},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "coredns",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
					Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	userPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "user-app-0", UID: "pod-2"},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "app",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(node, pod, userPod)
	var resizePatch string
	var resizeCalls atomic.Int32
	cs.PrependReactor("patch", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetSubresource() == "resize" {
			resizeCalls.Add(1)
			resizePatch = string(pa.GetPatch())
			return true, pod, nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)
	chk := NewCPUCFSThrottleGuard(p)

	// Sweep 1: first seen -> Pass, no resize yet.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if !res1.Pass || resizeCalls.Load() != 0 {
		t.Fatalf("expected Pass on initial observation before 15m sustain, got %+v calls=%d", res1, resizeCalls.Load())
	}

	// Sweep 2 at +16m: sustained >=15m -> emits gauge + Warning Event + resize (+25% -> 250m).
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("expected FAIL on sustained CFS throttling, got %+v", res2)
	}
	if resizeCalls.Load() != 1 {
		t.Fatalf("resize calls = %d, want 1", resizeCalls.Load())
	}
	if !strings.Contains(resizePatch, `"250m"`) {
		t.Fatalf("expected 200m -> 250m CPU resize patch, got %s", resizePatch)
	}
	g := probetest.FindMetric(t, "node_automation_cpu_cfs_throttled",
		map[string]string{"namespace": "kube-system", "workload": "coredns-abc", "container": "coredns"})
	if g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected cpu cfs throttled gauge=1, got %v", g)
	}
	// Default namespace non-opted-in pod must not be flagged.
	if gu := probetest.FindMetric(t, "node_automation_cpu_cfs_throttled",
		map[string]string{"namespace": "default", "workload": "user-app-0", "container": "app"}); gu != nil {
		t.Fatalf("unexpected gauge for non-critical non-opted-in namespace: %v", gu)
	}
}

func TestCPUCFSThrottleGuardRespectsDryRunAnd2xCap(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED", "true")
	heal.ConfigureDryRun(false, map[string]bool{CheckNameCPUCFSThrottleGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"namespace":"cilium","pod":"cilium-1","container":"cilium-agent"},"value":[1700000000,"0.8"]}
		]}}`)
	}))
	t.Cleanup(srv.Close)

	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("4000m")},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "cilium",
			Name:        "cilium-1",
			UID:         "pod-c1",
			Annotations: map[string]string{kube.AnnoCPUCFSResizeOrigLimit: `{"cilium-agent":"100m"}`},
		},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "cilium-agent",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("150m")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(node, pod)
	var resizeCalls atomic.Int32
	cs.PrependReactor("patch", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetSubresource() == "resize" {
			resizeCalls.Add(1)
			return true, pod, nil
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)
	chk := NewCPUCFSThrottleGuard(p)

	probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on sustained throttling")
	}
	if resizeCalls.Load() != 0 {
		t.Fatalf("dry-run must suppress /resize patch, got %d", resizeCalls.Load())
	}

	// Verify 2x baseline cap math: orig=100m, cur=180m -> +25% = 225m -> clamped to 200m.
	capped := probefw.ComputeResizedLimit(corev1.ResourceCPU, resource.MustParse("180m"), resource.MustParse("100m"), cpuCFSMinBumpMilli, cpuCFSRoundStepMilli, cpuCFSMaxMultiplier)
	if capped.MilliValue() != 200 {
		t.Fatalf("capped limit = %dm, want 200m (2x baseline)", capped.MilliValue())
	}
}

func TestCPUCFSPrunesOrigLimitsWhenPromHitsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "live-pod", UID: "live-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
	}
	cs := fake.NewSimpleClientset(livePod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, time.Now())

	liveKey := cpuCFSOrigLimitKey(livePod, "app")
	staleKey := "kube-system/gone-pod/gone-uid/app"
	state := &cpuCFSGuardCheck{
		origLimits: map[string]resource.Quantity{
			liveKey:  resource.MustParse("100m"),
			staleKey: resource.MustParse("200m"),
		},
	}
	chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:            CheckNameCPUCFSThrottleGuard,
		Gauge:           cpuCFSThrottledGauge,
		WhyPrefix:       "cpu cfs throttling sustained: ",
		JoinSep:         ", ",
		EventCooldown:   cpuCFSEventCooldown,
		FirstSeenMinAge: cpuCFSSustainMinAge,
		Run:             state.run,
	})

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass on empty Prom hits, got %+v", res)
	}
	if _, ok := state.origLimits[liveKey]; !ok {
		t.Fatal("live pod origLimits entry was wrongly pruned")
	}
	if _, ok := state.origLimits[staleKey]; ok {
		t.Fatal("stale origLimits entry for deleted pod was NOT pruned when hits=0")
	}
}

func TestCPUCFSThrottleGuardPromFailureEmptyLedgerReturnsInfra(t *testing.T) {
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1"
	p.HTTPClient = &http.Client{Timeout: time.Second}
	probetest.FreezeNow(p, time.Now())

	chk := NewCPUCFSThrottleGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra == nil {
		t.Fatalf("expected Pass=false and Infra!=nil on Prom failure with empty ledger (M15), got %+v", res)
	}
}
