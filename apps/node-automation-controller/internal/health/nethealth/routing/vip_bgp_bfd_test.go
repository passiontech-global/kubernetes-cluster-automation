package routing

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func makeMetalLBTestCluster() (*fake.Clientset, *[]string) {
	dsUID := types.UID("ds-metallb-speaker")
	makeNode := func(name string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}
	makeSpeaker := func(name, node, ip string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "metallb-system",
				UID:       types.UID("uid-" + name),
				Labels:    map[string]string{"app.kubernetes.io/name": "metallb", "app.kubernetes.io/component": "speaker"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1",
					Kind:       "DaemonSet",
					Name:       "metallb-speaker",
					UID:        dsUID,
					Controller: boolPtr(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: node},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				PodIP:      ip,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
	}

	cs := fake.NewSimpleClientset(
		makeNode("w1"),
		makeNode("w2"),
		makeSpeaker("speaker-w1", "w1", "10.0.1.11"),
		makeSpeaker("speaker-w2", "w2", "10.0.1.12"),
	)
	var evicted []string
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		ca := a.(ktesting.CreateAction)
		if ca.GetSubresource() == "eviction" {
			ev := ca.GetObject().(*policyv1.Eviction)
			evicted = append(evicted, ev.Namespace+"/"+ev.Name)
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})
	return cs, &evicted
}

func boolPtr(b bool) *bool { return &b }

func TestVIPBGPSpeakerGuardBFDAsymmetryObserveOnlyDefaultAndOptInBounce(t *testing.T) {
	vipBGPSpeakerDegradedGauge.Reset()
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	// BGP up with peer="10.0.0.1:179" while BFD down with peer="10.0.0.1" (port parity test!).
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "metallb_bfd_session_up"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"instance": "10.0.1.11:7472", "peer": "10.0.0.1"}, Value: 0},
			}
		case strings.Contains(query, "metallb_bgp_session_up == 1"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod": "speaker-w1", "peer": "10.0.0.1:179"}, Value: 1},
			}
		default:
			return nil
		}
	})

	// 1. Default false -> observe-only (even across 3 sweeps), emits bfd_bgp_asymmetry gauge, NO eviction!
	cs1, evicted1 := makeMetalLBTestCluster()
	d1 := probetest.NewDeps(cs1, probetest.OpDyn())
	d1.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	pol1 := heal.NewPolicy()
	pol1.ConfigureBudget(10, time.Hour)
	pol1.ConfigureTargetBreaker(5, time.Hour)
	d1.Policy = pol1

	chk1 := NewVIPBGPSpeakerGuardCheck(d1)
	for i := range 3 {
		probetest.FreezeNow(d1, base.Add(time.Duration(i)*2*time.Minute))
		res := probetest.Drive(t, context.Background(), d1, chk1)
		if res.Pass {
			t.Fatalf("sweep %d: expected failure on BFD/BGP asymmetry", i)
		}
	}
	if got := testutil.ToFloat64(vipBGPSpeakerDegradedGauge.WithLabelValues(vipBGPComponentMetalLB, "w1", vipBGPReasonBFDBGPAsymmetry)); got != 1 {
		t.Fatalf("expected bfd_bgp_asymmetry gauge=1 on w1, got %v", got)
	}
	if len(*evicted1) != 0 {
		t.Fatalf("default false must NOT evict speaker pod on BFD down, got evicted=%v", *evicted1)
	}

	// 2. Opt-in NODE_AUTOMATION_VIP_BFD_HEAL_ENABLED=true -> evicts speaker-w1 on 2nd consecutive sweep!
	t.Setenv(vipBGPBFDHealEnv, "true")
	cs2, evicted2 := makeMetalLBTestCluster()
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	pol2 := heal.NewPolicy()
	pol2.ConfigureBudget(10, time.Hour)
	pol2.ConfigureTargetBreaker(5, time.Hour)
	d2.Policy = pol2

	chk2 := NewVIPBGPSpeakerGuardCheck(d2)
	probetest.FreezeNow(d2, base)
	_ = probetest.Drive(t, context.Background(), d2, chk2)
	if len(*evicted2) != 0 {
		t.Fatalf("must wait >=2 consecutive sweeps before evicting speaker, got evicted=%v", *evicted2)
	}

	probetest.FreezeNow(d2, base.Add(2*time.Minute))
	_ = probetest.Drive(t, context.Background(), d2, chk2)
	if len(*evicted2) != 1 || (*evicted2)[0] != "metallb-system/speaker-w1" {
		t.Fatalf("expected metallb-system/speaker-w1 evicted on sweep 2 when %s=true, got %v", vipBGPBFDHealEnv, *evicted2)
	}
}

func TestVIPBGPSpeakerGuardBFDOnlyDownMultiNodeVetoAndAbsentMetrics(t *testing.T) {
	vipBGPSpeakerDegradedGauge.Reset()
	t.Cleanup(func() { vipBGPSpeakerDegradedGauge.Reset() })

	t.Setenv(vipBGPBFDHealEnv, "true")
	base := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	// 1. >=2 nodes with BFD down (and no BGP up) -> emits bfd_session_down on both, VETOES eviction!
	srvMulti, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "metallb_bfd_session_up") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "peer": "10.0.0.1"}, Value: 0},
				{Labels: map[string]string{"node": "w2", "peer": "10.0.0.1"}, Value: 0},
			}
		}
		return nil
	})

	cs1, evicted1 := makeMetalLBTestCluster()
	d1 := probetest.NewDeps(cs1, probetest.OpDyn())
	d1.Cfg.HTTPContent.URL = srvMulti.URL + "/-/healthy"
	pol1 := heal.NewPolicy()
	pol1.ConfigureBudget(10, time.Hour)
	pol1.ConfigureTargetBreaker(5, time.Hour)
	d1.Policy = pol1

	chk1 := NewVIPBGPSpeakerGuardCheck(d1)
	for i := range 3 {
		probetest.FreezeNow(d1, base.Add(time.Duration(i)*2*time.Minute))
		res := probetest.Drive(t, context.Background(), d1, chk1)
		if res.Pass {
			t.Fatalf("expected failure on multi-node BFD down")
		}
	}
	if got := testutil.ToFloat64(vipBGPSpeakerDegradedGauge.WithLabelValues(vipBGPComponentMetalLB, "w1", vipBGPReasonBFDDown)); got != 1 {
		t.Fatalf("expected bfd_session_down gauge=1 on w1, got %v", got)
	}
	if got := testutil.ToFloat64(vipBGPSpeakerDegradedGauge.WithLabelValues(vipBGPComponentMetalLB, "w2", vipBGPReasonBFDDown)); got != 1 {
		t.Fatalf("expected bfd_session_down gauge=1 on w2, got %v", got)
	}
	if len(*evicted1) != 0 {
		t.Fatalf(">=2 nodes BFD down must veto speaker eviction, got evicted=%v", *evicted1)
	}

	// 2. Plain single-node bfd_session_down (BGP NOT up) must NOT evict speaker even when BFD heal is enabled!
	vipBGPSpeakerDegradedGauge.Reset()
	srvPlainBFD, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "metallb_bfd_session_up") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "peer": "10.0.0.1"}, Value: 0},
			}
		}
		return nil
	})
	csPlain, evictedPlain := makeMetalLBTestCluster()
	dPlain := probetest.NewDeps(csPlain, probetest.OpDyn())
	dPlain.Cfg.HTTPContent.URL = srvPlainBFD.URL + "/-/healthy"
	dPlain.Policy = pol1
	chkPlain := NewVIPBGPSpeakerGuardCheck(dPlain)
	for i := range 3 {
		probetest.FreezeNow(dPlain, base.Add(time.Duration(i)*2*time.Minute))
		_ = probetest.Drive(t, context.Background(), dPlain, chkPlain)
	}
	if len(*evictedPlain) != 0 {
		t.Fatalf("plain bfd_session_down (without BGP-up asymmetry) must NOT evict speaker, got evicted=%v", *evictedPlain)
	}

	// 3. Absent BFD metrics -> graceful clean Pass!
	vipBGPSpeakerDegradedGauge.Reset()
	srvEmpty, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	cs2, _ := makeMetalLBTestCluster()
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Cfg.HTTPContent.URL = srvEmpty.URL + "/-/healthy"
	probetest.FreezeNow(d2, base)
	chk2 := NewVIPBGPSpeakerGuardCheck(d2)
	resEmpty := probetest.Drive(t, context.Background(), d2, chk2)
	if !resEmpty.Pass || resEmpty.Infra != nil {
		t.Fatalf("expected clean pass when BFD metrics absent, got %+v", resEmpty)
	}
}
