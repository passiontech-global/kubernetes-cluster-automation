// vip_bgp_speaker_guard_test.go — coverage for vip-bgp-speaker-guard (13A.2):
// absent no-op (zero PromQL/Lease calls), kube-vip lease on dead/NotReady node,
// MetalLB BGP session down & k8s update errors via PromSweep, streak < 2 no bounce,
// streak >= 2 with ReadySiblings >= 1 bounces, singleton never bounced, and dry-run.
package nethealth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func vipBGPNode(name string, ready bool) *corev1.Node {
	status := corev1.ConditionTrue
	if !ready {
		status = corev1.ConditionFalse
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}},
		},
	}
}

func vipBGPDSPod(ns, name, node string, labels map[string]string, ownerUID types.UID, ready bool) *corev1.Pod {
	condStatus := corev1.ConditionTrue
	if !ready {
		condStatus = corev1.ConditionFalse
	}
	var owners []metav1.OwnerReference
	if ownerUID != "" {
		owners = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "DaemonSet",
			Name:       "ds-" + string(ownerUID),
			UID:        ownerUID,
			Controller: ptr.To(true),
		}}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("pod-" + name),
			Labels:          labels,
			OwnerReferences: owners,
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
		},
	}
}

func vipBGPGaugeVal(t *testing.T, comp, node, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_vip_speaker_degraded",
		map[string]string{"component": comp, "node": node, "reason": reason})
}

func TestVIPBGPSpeakerGuardAbsentNoOp(t *testing.T) {
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	var promCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promCalls.Add(1)
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(
		vipBGPNode("w1", true),
		vipBGPDSPod("default", "nginx-1", "w1", map[string]string{"app": "nginx"}, "ds-nginx", true),
	)
	p := probetest.NewCheckProber(cs, nil, NewVIPBGPSpeakerGuardCheck)
	p.Deps.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true}
	p.Deps.HTTPClient = srv.Client()
	chk := probetest.MustCheck[*vipBGPSpeakerGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=true when no kube-vip/metallb-speaker exists, got %+v", res)
	}
	if promCalls.Load() != 0 {
		t.Fatalf("expected ZERO PromQL queries when absent, got %d", promCalls.Load())
	}
	for _, a := range cs.Actions() {
		if a.GetResource().Resource == "leases" {
			t.Fatalf("expected ZERO lease list calls when absent, got %v", a)
		}
	}
}

func TestVIPBGPSpeakerGuardKubeVIPLeaseDeadNode(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	n1 := vipBGPNode("cp-1", false) // NotReady holder node
	n2 := vipBGPNode("cp-2", true)
	kv1 := vipBGPDSPod("kube-system", "kube-vip-cp-1", "cp-1", map[string]string{"app.kubernetes.io/name": "kube-vip"}, "ds-kv", true)
	kv2 := vipBGPDSPod("kube-system", "kube-vip-cp-2", "cp-2", map[string]string{"app.kubernetes.io/name": "kube-vip"}, "ds-kv", true)
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "plndr-cp-lock"},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("cp-1")},
	}
	missingLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "plndr-svcs-lock"},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("cp-gone")},
	}

	cs := fake.NewSimpleClientset(n1, n2, kv1, kv2, lease, missingLease)
	p := probetest.NewCheckProber(cs, nil, NewVIPBGPSpeakerGuardCheck)
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*vipBGPSpeakerGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatal("expected Fail when kube-vip leases point to NotReady/missing nodes")
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentKubeVIP, "cp-1", vipBGPReasonLeaseUnhealthy); !ok || v != 1 {
		t.Fatalf("expected cp-1 lease unhealthy gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentKubeVIP, "cp-gone", vipBGPReasonLeaseUnhealthy); !ok || v != 1 {
		t.Fatalf("expected cp-gone lease unhealthy gauge=1, got (%v, %v)", v, ok)
	}
	evs, _ := cs.EventsV1().Events("kube-system").List(ctx, metav1.ListOptions{})
	if len(evs.Items) == 0 || evs.Items[0].Reason != vipBGPEventReason {
		t.Fatalf("expected %s event in kube-system, got %+v", vipBGPEventReason, evs.Items)
	}
}

func TestVIPBGPSpeakerGuardMetalLBPromAndStreakHeal(t *testing.T) {
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		switch q {
		case vipBGPQueryBGPDown:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w-1","pod":"metallb-speaker-1"},"value":[1,"0"]}]}}`)
		case vipBGPQueryK8sErr:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w-1","pod":"metallb-speaker-1"},"value":[1,"3"]}]}}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}
	}))
	defer srv.Close()

	n1 := vipBGPNode("w-1", true)
	n2 := vipBGPNode("w-2", true)
	sp1 := vipBGPDSPod("metallb-system", "metallb-speaker-1", "w-1",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)
	sp2 := vipBGPDSPod("metallb-system", "metallb-speaker-2", "w-2",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)

	cs := fake.NewSimpleClientset(n1, n2, sp1, sp2)
	var evictedPods []string
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			evictedPods = append(evictedPods, ev.Name)
			return true, ev, nil
		}
		return false, nil, nil
	})

	p := probetest.NewCheckProber(cs, nil, NewVIPBGPSpeakerGuardCheck)
	p.Deps.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true}
	p.Deps.HTTPClient = srv.Client()
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*vipBGPSpeakerGuardCheck](t, p)

	// Sweep 1: streak=1 -> detects BGP down & k8s errors, must NOT bounce yet.
	res1 := probetest.RunCheck(ctx, p.Deps, chk)
	if res1.Pass {
		t.Fatal("expected Fail on BGP session down")
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentMetalLB, "w-1", vipBGPReasonBGPDown); !ok || v != 1 {
		t.Fatalf("expected bgp_session_down gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentMetalLB, "w-1", vipBGPReasonK8sErr); !ok || v != 1 {
		t.Fatalf("expected k8s_client_update_errors gauge=1, got (%v, %v)", v, ok)
	}
	if len(evictedPods) != 0 {
		t.Fatalf("streak < 2 must NOT bounce speaker pod, got %v", evictedPods)
	}

	// Sweep 2 (dry-run): streak=2 reached, dry-run must suppress eviction.
	probetest.FreezeNow(p.Deps, base.Add(1*time.Minute))
	_ = probetest.RunCheck(heal.WithForceDryRun(ctx), p.Deps, chk)
	if len(evictedPods) != 0 {
		t.Fatalf("dry-run must NOT evict speaker pod, got %v", evictedPods)
	}

	// Sweep 3 (live): streak>=2 with ReadySiblings>=1 -> evicts metallb-speaker-1!
	probetest.FreezeNow(p.Deps, base.Add(2*time.Minute))
	_ = probetest.RunCheck(ctx, p.Deps, chk)
	if len(evictedPods) != 1 || evictedPods[0] != "metallb-speaker-1" {
		t.Fatalf("expected eviction of metallb-speaker-1 at streak >= 2, got %v", evictedPods)
	}
}

func TestVIPBGPSpeakerGuardSingletonNeverBounced(t *testing.T) {
	base := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	n1 := vipBGPNode("w-solo", true)
	spSolo := vipBGPDSPod("metallb-system", "metallb-speaker-solo", "w-solo",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-solo", false)

	cs := fake.NewSimpleClientset(n1, spSolo)
	evicted := false
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evicted = true
		}
		return false, nil, nil
	})

	p := probetest.NewCheckProber(cs, nil, NewVIPBGPSpeakerGuardCheck)
	chk := probetest.MustCheck[*vipBGPSpeakerGuardCheck](t, p)

	for i := range 3 {
		probetest.FreezeNow(p.Deps, base.Add(time.Duration(i)*time.Minute))
		res := probetest.RunCheck(ctx, p.Deps, chk)
		if res.Pass {
			t.Fatal("expected Fail for unready singleton speaker")
		}
	}
	if evicted {
		t.Fatal("singleton speaker pod (ReadySiblings == 0) must NEVER be evicted")
	}
}
