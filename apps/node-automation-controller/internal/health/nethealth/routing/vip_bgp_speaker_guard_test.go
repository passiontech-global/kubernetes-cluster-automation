// vip_bgp_speaker_guard_test.go — coverage for vip-bgp-speaker-guard (13A.2):
// absent no-op (zero PromQL/Lease calls), kube-vip lease on dead/NotReady node,
// MetalLB BGP session down & k8s update errors via PromSweep, streak < 2 no bounce,
// streak >= 2 with ReadySiblings >= 1 bounces, singleton never bounced, and dry-run.
package routing

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true}
	p.HTTPClient = srv.Client()
	chk := NewVIPBGPSpeakerGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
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
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewVIPBGPSpeakerGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected Fail when kube-vip leases point to NotReady/missing nodes")
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentKubeVIP, "cp-1", vipBGPReasonLeaseUnhealthy); !ok || v != 1 {
		t.Fatalf("expected cp-1 lease unhealthy gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentKubeVIP, "cp-gone", vipBGPReasonLeaseUnhealthy); !ok || v != 1 {
		t.Fatalf("expected cp-gone lease unhealthy gauge=1, got (%v, %v)", v, ok)
	}
	evs, _ := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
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

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true}
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	chk := NewVIPBGPSpeakerGuardCheck(p)

	// Sweep 1: streak=1 -> detects BGP down & k8s errors, must NOT bounce yet.
	res1 := probetest.Drive(t, t.Context(), p, chk)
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
	probetest.FreezeNow(p, base.Add(1*time.Minute))
	_ = probetest.Drive(t, heal.WithForceDryRun(t.Context()), p, chk)
	if len(evictedPods) != 0 {
		t.Fatalf("dry-run must NOT evict speaker pod, got %v", evictedPods)
	}

	// Sweep 3 (live): streak>=2 with ReadySiblings>=1 -> evicts metallb-speaker-1!
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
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

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewVIPBGPSpeakerGuardCheck(p)

	for i := range 3 {
		probetest.FreezeNow(p, base.Add(time.Duration(i)*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail for unready singleton speaker")
		}
	}
	if evicted {
		t.Fatal("singleton speaker pod (ReadySiblings == 0) must NEVER be evicted")
	}
}

func TestVIPBGPSpeakerGuardLeaseCarryAndIPv6InstanceMatch(t *testing.T) {
	base := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	// Part 1 (L5): IPv6 [2001:db8::1]:9100 instance resolves speaker Pod by HostIP/PodIP.
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if q == vipBGPQueryBGPDown {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"instance": "[2001:db8::1]:9100"},
				Value:  0,
			}}
		}
		return nil
	})
	n1 := vipBGPNode("w-ipv6", true)
	sp := vipBGPDSPod("metallb-system", "metallb-speaker-v6", "w-ipv6",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)
	sp.Status.PodIP = "2001:db8::1"
	kv := vipBGPDSPod("kube-system", "kube-vip-v6", "w-ipv6", map[string]string{"app.kubernetes.io/name": "kube-vip"}, "ds-kv", true)
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "plndr-cp-lock"},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("gone-holder")},
	}
	cs := fake.NewSimpleClientset(n1, sp, kv, lease)
	var errLeases atomic.Bool
	cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		if errLeases.Load() {
			return true, nil, apierrors.NewInternalError(errors.New("lease list error"))
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL, URLExplicit: true}
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	chk := NewVIPBGPSpeakerGuardCheck(p)

	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected fail on IPv6 instance BGP down + stale lease")
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentMetalLB, "w-ipv6", vipBGPReasonBGPDown); !ok || v != 1 {
		t.Fatalf("expected IPv6 instance matched to w-ipv6, got (%v, %v)", v, ok)
	}

	// Part 2 (M15): Lease list error carries lease_holder_unhealthy AND records InfraErr.
	errLeases.Store(true)
	p.InvalidateLeases(t.Context())
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Infra == nil {
		t.Fatalf("expected non-403 AllLeases error recorded on InfraErr (M15), got %+v", res2)
	}
	if v, ok := vipBGPGaugeVal(t, vipBGPComponentKubeVIP, "gone-holder", vipBGPReasonLeaseUnhealthy); !ok || v != 1 {
		t.Fatalf("expected carried lease_holder_unhealthy gauge=1, got (%v, %v)", v, ok)
	}
	_ = schema.GroupResource{}
}

func TestVIPBGPSpeakerGuardPreservesStreakOnPromErrAndVetoesMultiNodeBGPDown(t *testing.T) {
	base := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	var failProm, twoNodes atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failProm.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("query") == vipBGPQueryBGPDown {
			if twoNodes.Load() {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"node":"w-1","pod":"metallb-speaker-1"},"value":[1,"0"]},`+
					`{"metric":{"node":"w-2","pod":"metallb-speaker-2"},"value":[1,"0"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w-1","pod":"metallb-speaker-1"},"value":[1,"0"]}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	n1 := vipBGPNode("w-1", true)
	n2 := vipBGPNode("w-2", true)
	n3 := vipBGPNode("w-3", true)
	sp1 := vipBGPDSPod("metallb-system", "metallb-speaker-1", "w-1",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)
	sp2 := vipBGPDSPod("metallb-system", "metallb-speaker-2", "w-2",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)
	sp3 := vipBGPDSPod("metallb-system", "metallb-speaker-3", "w-3",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)

	cs := fake.NewSimpleClientset(n1, n2, n3, sp1, sp2, sp3)
	var evictedPods []string
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			evictedPods = append(evictedPods, ev.Name)
			return true, ev, nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true}
	p.HTTPClient = srv.Client()
	st := &vipBGPSpeakerGuardCheck{
		Deps:        p,
		healEnabled: true,
	}
	chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameVIPBGPSpeakerGuard,
		Gauge:     vipBGPSpeakerDegradedGauge,
		WhyPrefix: "vip/bgp speaker degraded: ",
		Run:       st.run,
	})

	// Sub-case A: >=2 nodes reporting bgp_session_down vetoes eviction across 3 sweeps.
	twoNodes.Store(true)
	for i := range 3 {
		probetest.FreezeNow(p, base.Add(time.Duration(i)*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("multi-node BGP down must still fail the check")
		}
	}
	if len(evictedPods) != 0 {
		t.Fatalf(">=2 nodes bgp_session_down must veto speaker eviction, got %v", evictedPods)
	}

	// Sub-case B: single-node BGP down -> Prom error on sweep 2 must preserve streak=1 -> sweep 3 reaches 2 and evicts.
	twoNodes.Store(false)
	st.wedgeStreaks.Clear()
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if got := st.wedgeStreaks.Count("metallb-system/metallb-speaker-1"); got != 1 {
		t.Fatalf("streak after sweep 1 = %d, want 1", got)
	}
	failProm.Store(true)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if got := st.wedgeStreaks.Count("metallb-system/metallb-speaker-1"); got != 1 {
		t.Fatalf("streak must be preserved when !promRes.OK(), got %d", got)
	}
	failProm.Store(false)
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if len(evictedPods) != 1 || evictedPods[0] != "metallb-speaker-1" {
		t.Fatalf("expected eviction on sweep 3 after preserved streak, got %v", evictedPods)
	}
}

func TestVIPBGPSpeakerGuardFleetFaultCorrelatorVetoes(t *testing.T) {
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	n1 := vipBGPNode("w-1", true)
	n1.Labels = map[string]string{corev1.LabelTopologyZone: "az-a"}
	n1.Status.Conditions = append(n1.Status.Conditions, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.HostNetworkProblems),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(base),
	})
	n2 := vipBGPNode("w-2", true)
	n2.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
	n2.Status.Conditions = append(n2.Status.Conditions, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(probefw.CondBGPPeerDown),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(base),
	})
	n3 := vipBGPNode("w-3", true)
	n3.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}

	sp1 := vipBGPDSPod("metallb-system", "metallb-speaker-1", "w-1",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", false)
	sp2 := vipBGPDSPod("metallb-system", "metallb-speaker-2", "w-2",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)
	sp3 := vipBGPDSPod("metallb-system", "metallb-speaker-3", "w-3",
		map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"}, "ds-mlb", true)

	cs := fake.NewSimpleClientset(n1, n2, n3, sp1, sp2, sp3)
	var evictedPods []string
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			evictedPods = append(evictedPods, ev.Name)
			return true, ev, nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewVIPBGPSpeakerGuardCheck(p)

	// SharedNetworkFault active -> 2 sweeps hit streak=2, but eviction is vetoed.
	for i := range 2 {
		probetest.FreezeNow(p, base.Add(time.Duration(i)*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
	}
	if len(evictedPods) != 0 {
		t.Fatalf("SharedNetworkFault must veto VIP/BGP speaker eviction, got %v", evictedPods)
	}

	// Clear SharedNetworkFault (single-node unready speaker on w-1) -> orthogonal eviction proceeds!
	for _, name := range []string{"w-1", "w-2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if len(evictedPods) != 1 || evictedPods[0] != "metallb-speaker-1" {
		t.Fatalf("expected orthogonal single-node speaker eviction once SharedNetworkFault cleared, got %v", evictedPods)
	}
}
