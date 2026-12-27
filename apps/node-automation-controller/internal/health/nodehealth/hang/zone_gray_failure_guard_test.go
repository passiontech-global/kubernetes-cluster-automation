package hang

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func zoneGrayTestWorker(name, zone string, ready bool, extraConds ...corev1.NodeCondition) *corev1.Node {
	readyStatus := corev1.ConditionTrue
	if !ready {
		readyStatus = corev1.ConditionFalse
	}
	conds := []corev1.NodeCondition{{Type: corev1.NodeReady, Status: readyStatus}}
	conds = append(conds, extraConds...)
	labels := map[string]string{}
	if zone != "" {
		labels[corev1.LabelTopologyZone] = zone
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Status:     corev1.NodeStatus{Conditions: conds},
	}
}

func zoneGrayTestCP(name, zone string) *corev1.Node {
	n := zoneGrayTestWorker(name, zone, false)
	n.Labels["node-role.kubernetes.io/control-plane"] = ""
	return n
}

func TestZoneGrayFailureGuardDetectionAndHoldoff(t *testing.T) {
	t.Run("fewer than 2 zones skipped gracefully", func(t *testing.T) {
		w1 := zoneGrayTestWorker("w1", "az-a", false)
		w2 := zoneGrayTestWorker("w2", "az-a", false)
		cs := fake.NewSimpleClientset(w1, w2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		chk := chkPZoneGrayFailureGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected PASS on single-zone cluster, got %+v", res)
		}
	})

	t.Run("below 50 percent degraded ratio in zone skipped", func(t *testing.T) {
		// az-a has 1/3 degraded (33% < 50%); az-b & az-c healthy.
		nodes := []corev1.Node{
			*zoneGrayTestWorker("a1", "az-a", false),
			*zoneGrayTestWorker("a2", "az-a", true),
			*zoneGrayTestWorker("a3", "az-a", true),
			*zoneGrayTestWorker("b1", "az-b", true),
			*zoneGrayTestWorker("c1", "az-c", true),
		}
		cs := fake.NewSimpleClientset(&nodes[0], &nodes[1], &nodes[2], &nodes[3], &nodes[4])
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(15*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected PASS when degraded ratio < 50%%, got %+v", res)
		}
	})

	t.Run("holdoff below 10m passes, >=10m triggers alert and Warning event", func(t *testing.T) {
		base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		// az-a has 2/2 degraded (DiskSlowIO + CoreDNSUpstreamDegraded), az-b & az-c healthy.
		a1 := zoneGrayTestWorker("a1", "az-a", true, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.DiskSlowIO),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(base.Add(2 * time.Minute)),
		})
		a2 := zoneGrayTestWorker("a2", "az-a", true, corev1.NodeCondition{
			Type:              corev1.NodeConditionType("CoreDNSUpstreamDegraded"),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(base.Add(2 * time.Minute)),
		})
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		cs := fake.NewSimpleClientset(a1, a2, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		// t=0: first seen -> PASS.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("t=0 expected PASS during holdoff, got %+v", res)
		}
		// t=9m: still inside 10m holdoff -> PASS.
		probetest.FreezeNow(p, base.Add(9*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("t=9m expected PASS during holdoff, got %+v", res)
		}
		// t=10m: sustained -> FAIL + ZoneGrayFailureDetected Warning event.
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("t=10m expected FAIL for sustained zone gray failure")
		}
		if !strings.Contains(res.Why, "az-a (2/2 workers degraded)") {
			t.Fatalf("unexpected Why: %s", res.Why)
		}
		if m := probetest.FindMetric(t, "node_automation_zone_gray_failure", map[string]string{"zone": "az-a"}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected zone_gray_failure=1 for az-a, got %v", m)
		}
		evs, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != zoneGrayEventReason {
			t.Fatalf("expected 1 ZoneGrayFailureDetected event, got %+v", evs.Items)
		}
	})

	t.Run("fewer than 2 healthy zones remaining does NOT trigger zone gray-failure", func(t *testing.T) {
		// 3 zones, but 2 zones degraded -> only 1 healthy zone (<2) -> fleet issue, not zone gray-failure.
		a1 := zoneGrayTestWorker("a1", "az-a", false)
		b1 := zoneGrayTestWorker("b1", "az-b", false)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		cs := fake.NewSimpleClientset(a1, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(15*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected PASS when <2 healthy zones exist, got %+v", res)
		}
	})

	t.Run("PromQL per-node error correlation and CrashLoop pod ratio", func(t *testing.T) {
		// a1 degraded via PromQL error sample, a2 degraded via 2/2 CrashLoop pods.
		a1 := zoneGrayTestWorker("a1", "az-a", true)
		a2 := zoneGrayTestWorker("a2", "az-a", true)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		p1 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "p1"},
			Spec:       corev1.PodSpec{NodeName: "a2"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "c",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				}},
			},
		}
		p2 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "p2"},
			Spec:       corev1.PodSpec{NodeName: "a2"},
			Status:     corev1.PodStatus{Phase: corev1.PodPending},
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"a1"},"value":[1700000000,"5.2"]}]}}`))
		}))
		defer srv.Close()

		cs := fake.NewSimpleClientset(a1, a2, b1, c1, p1, p2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		p.Cfg.HTTPContent.URL = srv.URL + "/health"
		base := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || !strings.Contains(res.Why, "az-a (2/2 workers degraded)") {
			t.Fatalf("expected az-a degraded via PromQL + pod ratio, got %+v", res)
		}
	})
}

func TestZoneGrayFailureGuardSheddingAndRecovery(t *testing.T) {
	t.Run("default-on shedding taints workers ONLY (never CP), enforces max-1-zone cap, auto-untaints after 15m recovery", func(t *testing.T) {
		base := time.Date(2026, 11, 25, 13, 0, 0, 0, time.UTC)
		cpA := zoneGrayTestCP("cp-a", "az-a")
		a1 := zoneGrayTestWorker("a1", "az-a", true, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.NebulaSlowpath),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(base.Add(2 * time.Minute)),
		})
		a2 := zoneGrayTestWorker("a2", "az-a", false)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		cs := fake.NewSimpleClientset(cpA, a1, a2, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL at t=10m")
		}

		// Control plane must NEVER be tainted; workers in az-a MUST be tainted PreferNoSchedule.
		gotCP, _ := cs.CoreV1().Nodes().Get(t.Context(), "cp-a", metav1.GetOptions{})
		if kube.HasTaint(gotCP.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("control-plane node must NEVER receive zone-gray-failure taint")
		}
		for _, wName := range []string{"a1", "a2"} {
			gotW, _ := cs.CoreV1().Nodes().Get(t.Context(), wName, metav1.GetOptions{})
			if !kube.HasTaint(gotW.Spec.Taints, zoneGrayTaintKey) {
				t.Fatalf("expected worker %s in az-a to carry taint %s", wName, zoneGrayTaintKey)
			}
			for _, tt := range gotW.Spec.Taints {
				if tt.Key == zoneGrayTaintKey && tt.Effect != corev1.TaintEffectPreferNoSchedule {
					t.Fatalf("expected PreferNoSchedule effect, got %s", tt.Effect)
				}
			}
		}

		// Now add az-d healthy and degrade az-b: max-1-zone cap must block shedding az-b while az-a is tainted!
		d1 := zoneGrayTestWorker("d1", "az-d", true)
		_, _ = cs.CoreV1().Nodes().Create(t.Context(), d1, metav1.CreateOptions{})
		gotB1, _ := cs.CoreV1().Nodes().Get(t.Context(), "b1", metav1.GetOptions{})
		gotB1.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), gotB1, metav1.UpdateOptions{})

		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(22*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotB1, _ = cs.CoreV1().Nodes().Get(t.Context(), "b1", metav1.GetOptions{})
		if kube.HasTaint(gotB1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("max-1-zone cap must prevent shedding az-b while az-a is still tainted")
		}

		// Recover az-a workers and disable SHED_ENABLED -> auto-untaint MUST still recover after 15m!
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "false")
		chk2 := NewZoneGrayFailureGuardCheck(p)
		// Carry over az-a recovery test on a check with shedEnabled=false.
		for _, wName := range []string{"a1", "a2"} {
			gotW, _ := cs.CoreV1().Nodes().Get(t.Context(), wName, metav1.GetOptions{})
			gotW.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
			_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), gotW, metav1.UpdateOptions{})
		}
		// Restore b1 healthy too.
		gotB1.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), gotB1, metav1.UpdateOptions{})

		recoverBase := base.Add(30 * time.Minute)
		probetest.FreezeNow(p, recoverBase)
		_ = probetest.Drive(t, t.Context(), p, chk2)

		// At +14m, taint must still remain.
		probetest.FreezeNow(p, recoverBase.Add(14*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk2)
		gotA1, _ := cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if !kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("taint should remain before 15m recovery duration")
		}

		// At +15m, wave 1 removes taint from a1 while RecoveryPacer defers a2
		// (2/5 = 40% > 15% paces at ceil(5*0.10) = 1 node per 5m wave) even with SHED_ENABLED=false.
		probetest.FreezeNow(p, recoverBase.Add(15*time.Minute))
		res = probetest.Drive(t, t.Context(), p, chk2)
		if !res.Pass {
			t.Fatalf("expected PASS after recovery, got %+v", res)
		}
		gotA1, _ = cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("expected taint removed from a1 in wave 1 after >=15m recovery")
		}
		gotA2, _ := cs.CoreV1().Nodes().Get(t.Context(), "a2", metav1.GetOptions{})
		if !kube.HasTaint(gotA2.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("expected a2 deferred to wave 2 under RecoveryPacer 10%/5m pacing")
		}

		// At +20m (5m wave interval), wave 2 removes taint from a2.
		probetest.FreezeNow(p, recoverBase.Add(20*time.Minute))
		res = probetest.Drive(t, t.Context(), p, chk2)
		if !res.Pass {
			t.Fatalf("expected PASS after wave 2 recovery, got %+v", res)
		}
		for _, wName := range []string{"a1", "a2"} {
			gotW, _ := cs.CoreV1().Nodes().Get(t.Context(), wName, metav1.GetOptions{})
			if kube.HasTaint(gotW.Spec.Taints, zoneGrayTaintKey) {
				t.Fatalf("expected taint removed from %s after >=20m wave-2 recovery", wName)
			}
		}
	})

	t.Run("shedding blocked when cluster has fewer than 3 zones", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "true")

		// Only 2 zones (az-a degraded, az-b healthy) -> alert allowed? Wait: <2 healthy zones
		// won't even alert, and even if 2 healthy zones were somehow counted, <3 zones blocks shedding.
		a1 := zoneGrayTestWorker("a1", "az-a", false)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		cs := fake.NewSimpleClientset(a1, b1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		base := time.Date(2026, 11, 25, 14, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(15*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotA1, _ := cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("2-zone cluster must NEVER shed a zone")
		}
	})

	t.Run("taint-only control-plane node excluded and unrelated worker taints preserved", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "true")

		// Control-plane identified by taint only (no node-role label).
		cpTaintOnly := zoneGrayTestWorker("cp-taint", "az-a", false)
		cpTaintOnly.Spec.Taints = []corev1.Taint{{
			Key:    "node-role.kubernetes.io/control-plane",
			Effect: corev1.TaintEffectNoSchedule,
		}}
		a1 := zoneGrayTestWorker("a1", "az-a", false)
		a1.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		cs := fake.NewSimpleClientset(cpTaintOnly, a1, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		base := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); !shedEnabled {
			t.Fatal("expected NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED default true")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotCP, _ := cs.CoreV1().Nodes().Get(t.Context(), "cp-taint", metav1.GetOptions{})
		if kube.HasTaint(gotCP.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("taint-only control-plane node must NEVER receive zone-gray-failure taint")
		}
		gotA1, _ := cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if !kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) || !kube.HasTaint(gotA1.Spec.Taints, "dedicated") {
			t.Fatalf("expected both dedicated and zone-gray-failure taints on a1, got %+v", gotA1.Spec.Taints)
		}

		// Recover a1 and verify dedicated taint remains after zone-gray-failure untaints.
		gotA1.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), gotA1, metav1.UpdateOptions{})
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(27*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotA1, _ = cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) || !kube.HasTaint(gotA1.Spec.Taints, "dedicated") {
			t.Fatalf("expected zone-gray-failure removed while preserving dedicated taint, got %+v", gotA1.Spec.Taints)
		}
	})

	t.Run("single broken app rollout CrashLoopBackOff does not degrade workers; 403 taint refunds fleet grant", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "true")
		base := time.Date(2026, 11, 25, 16, 0, 0, 0, time.UTC)

		a1 := zoneGrayTestWorker("a1", "az-a", true)
		a2 := zoneGrayTestWorker("a2", "az-a", true)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)

		mkCrashPod := func(ns, name, node, rsName string) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: ns,
					Name:      name,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rsName,
						UID: "rs-uid", Controller: ptr.To(true),
					}},
				},
				Spec: corev1.PodSpec{NodeName: node},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name:  "app",
						State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
					}},
				},
			}
		}

		// Two CrashLoop pods on each worker in az-a, but ALL from ONE broken Deployment rollout ("web").
		p1 := mkCrashPod("apps", "web-1", "a1", "web-7b9c4d8f")
		p2 := mkCrashPod("apps", "web-2", "a1", "web-8c9d5e1a")
		p3 := mkCrashPod("apps", "web-3", "a2", "web-7b9c4d8f")
		p4 := mkCrashPod("apps", "web-4", "a2", "web-8c9d5e1a")

		csSingle := fake.NewSimpleClientset(a1, a2, b1, c1, p1, p2, p3, p4)
		pSingle := probetest.NewDeps(csSingle, probetest.OpDyn())
		probetest.FreezeNow(pSingle, base)
		chkSingle := NewZoneGrayFailureGuardCheck(pSingle)
		_ = probetest.Drive(t, t.Context(), pSingle, chkSingle)
		probetest.FreezeNow(pSingle, base.Add(15*time.Minute))
		if res := probetest.Drive(t, t.Context(), pSingle, chkSingle); !res.Pass {
			t.Fatalf("single broken app rollout must NOT taint/flag zone, got %+v", res)
		}

		// Now test 403 on all node taint patches refunds fleet grant.
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		a1Cond := zoneGrayTestWorker("a1", "az-a", false)
		cs403 := fake.NewSimpleClientset(a1Cond, b1, c1)
		cs403.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(corev1.Resource("nodes"), "a1", errors.New("forbidden"))
		})
		p403 := probetest.NewDeps(cs403, probetest.OpDyn())
		probetest.FreezeNow(p403, base)
		chk403 := NewZoneGrayFailureGuardCheck(p403)

		_ = probetest.Drive(t, t.Context(), p403, chk403)
		probetest.FreezeNow(p403, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), p403, chk403)

		proceed, _ := p403.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: base.Add(11 * time.Minute)})
		if !proceed {
			t.Fatal("expected fleet budget refunded when patched == 0 (all patches returned 403)")
		}
	})

	t.Run("real 500 API error does not refund fleet grant and increments error", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "true")
		base := time.Date(2026, 11, 25, 17, 0, 0, 0, time.UTC)
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		a1Cond := zoneGrayTestWorker("a1", "az-a", false)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)
		cs500 := fake.NewSimpleClientset(a1Cond, b1, c1)
		cs500.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("etcd timeout"))
		})
		p500 := probetest.NewDeps(cs500, probetest.OpDyn())
		probetest.FreezeNow(p500, base)
		chk500 := NewZoneGrayFailureGuardCheck(p500)

		_ = probetest.Drive(t, t.Context(), p500, chk500)
		t2 := base.Add(11 * time.Minute)
		probetest.FreezeNow(p500, t2)
		beforeErrs := probetest.CounterSnapshot(t, p500.Name)
		_ = probetest.Drive(t, t.Context(), p500, chk500)

		probetest.AssertCounterDelta(t, p500.Name, beforeErrs, 1)
		if proceed, _ := p500.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-spent", Cooldown: time.Minute, Now: t2}); proceed {
			t.Fatal("real 500 API error must NOT refund fleet budget grant")
		}
	})

	t.Run("shedding disabled via false detects gray failure without tainting", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "false")
		base := time.Date(2026, 11, 25, 18, 0, 0, 0, time.UTC)

		a1 := zoneGrayTestWorker("a1", "az-a", false)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)
		cs := fake.NewSimpleClientset(a1, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPZoneGrayFailureGuardCheck := NewZoneGrayFailureGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPZoneGrayFailureGuardCheck
		if _, _, shedEnabled := resolveZoneGrayOpts(); shedEnabled {
			t.Fatal("expected shedEnabled=false when opted out")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL even when shedding opted out")
		}
		gotA1, _ := cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("must NOT taint worker when NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED=false")
		}
	})

	t.Run("H38d ignores stale/zero agent heartbeats and sub-1.0 NIC error rates; query excludes virtual NICs", func(t *testing.T) {
		if !strings.Contains(zoneGrayPromQuery, `device!~"veth.*`) {
			t.Fatalf("expected virtual NIC exclusion in zoneGrayPromQuery, got %q", zoneGrayPromQuery)
		}
		base := time.Date(2026, 11, 25, 19, 0, 0, 0, time.UTC)
		a1 := zoneGrayTestWorker("a1", "az-a", true, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.DiskSlowIO),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(base.Add(-(zoneGrayCondHeartbeatMaxAge + time.Minute))),
		})
		a2 := zoneGrayTestWorker("a2", "az-a", true)
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"a2"},"value":[1700000000,"0.5"]}]}}`))
		}))
		defer srv.Close()

		cs := fake.NewSimpleClientset(a1, a2, b1, c1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL + "/health"
		probetest.FreezeNow(p, base)
		chk := NewZoneGrayFailureGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(15*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("expected PASS when agent heartbeat is frozen and NIC error rate < 1.0/s, got %+v", res)
		}
	})

	t.Run("M10 untaint honors cluster-wide maintenance hold", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", "true")
		base := time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC)
		a1 := zoneGrayTestWorker("a1", "az-a", true)
		a1.Spec.Taints = []corev1.Taint{{
			Key:    zoneGrayTaintKey,
			Value:  zoneGrayTaintValue,
			Effect: corev1.TaintEffectPreferNoSchedule,
		}}
		b1 := zoneGrayTestWorker("b1", "az-b", true)
		c1 := zoneGrayTestWorker("c1", "az-c", true)
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":""}`},
			},
		}
		cs := fake.NewSimpleClientset(a1, b1, c1, kuredDS)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewZoneGrayFailureGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotA1, _ := cs.CoreV1().Nodes().Get(t.Context(), "a1", metav1.GetOptions{})
		if !kube.HasTaint(gotA1.Spec.Taints, zoneGrayTaintKey) {
			t.Fatal("expected cluster-wide kured maintenance hold to defer zone gray-failure untaint")
		}
	})
}

func TestZoneGrayFailureGuardStickyZoneImbalance(t *testing.T) {
	base := time.Date(2026, 12, 3, 16, 0, 0, 0, time.UTC)

	a1 := zoneGrayTestWorker("a1", "az-a", true)
	b1 := zoneGrayTestWorker("b1", "az-b", true)
	c1 := zoneGrayTestWorker("c1", "az-c", true)

	mkDeploy := func(ns, name string, replicas int32) *appsv1.Deployment {
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("dep-" + name)},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(replicas)},
		}
	}
	mkRS := func(ns, name, depName string) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      name,
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "Deployment", Name: depName, Controller: ptr.To(true),
				}},
			},
		}
	}
	mkReadyPod := func(ns, name, node, rsName string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      name,
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rsName, Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: node},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
	}

	// 1. Pinned Deployment (replicas=4, 4/4 Ready pods in az-b -> 100% >= 85%).
	depPinned := mkDeploy("apps", "pinned-api", 4)
	rsPinned := mkRS("apps", "pinned-api-rs1", "pinned-api")
	p1 := mkReadyPod("apps", "pinned-1", "b1", "pinned-api-rs1")
	p2 := mkReadyPod("apps", "pinned-2", "b1", "pinned-api-rs1")
	p3 := mkReadyPod("apps", "pinned-3", "b1", "pinned-api-rs1")
	p4 := mkReadyPod("apps", "pinned-4", "b1", "pinned-api-rs1")

	// 2. Balanced Deployment (replicas=3, 1 pod per zone -> 33% < 85%).
	depBalanced := mkDeploy("apps", "balanced-api", 3)
	rsBalanced := mkRS("apps", "balanced-api-rs1", "balanced-api")
	bp1 := mkReadyPod("apps", "bal-1", "a1", "balanced-api-rs1")
	bp2 := mkReadyPod("apps", "bal-2", "b1", "balanced-api-rs1")
	bp3 := mkReadyPod("apps", "bal-3", "c1", "balanced-api-rs1")

	// 3. Small Deployment (replicas=2 < 3) in 1 zone -> must NOT be flagged.
	depSmall := mkDeploy("apps", "small-api", 2)
	rsSmall := mkRS("apps", "small-api-rs1", "small-api")
	sp1 := mkReadyPod("apps", "sm-1", "b1", "small-api-rs1")
	sp2 := mkReadyPod("apps", "sm-2", "b1", "small-api-rs1")

	cs := fake.NewSimpleClientset(
		a1, b1, c1,
		depPinned, rsPinned, p1, p2, p3, p4,
		depBalanced, rsBalanced, bp1, bp2, bp3,
		depSmall, rsSmall, sp1, sp2,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewZoneGrayFailureGuardCheck(p)

	// t=0 and t=29m: all zones healthy < 30m -> PASS.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=0 expected PASS before 30m healthy hold, got %+v", res)
	}
	probetest.FreezeNow(p, base.Add(29*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=29m expected PASS before 30m healthy hold, got %+v", res)
	}

	// t=30m: all zones healthy >= 30m -> flags pinned-api in az-b, ignores balanced-api and small-api.
	probetest.FreezeNow(p, base.Add(30*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("t=30m expected sticky zone imbalance FAIL, got %+v", res)
	}
	if !strings.Contains(res.Why, "apps/pinned-api") || strings.Contains(res.Why, "balanced-api") || strings.Contains(res.Why, "small-api") {
		t.Fatalf("unexpected Why: %s", res.Why)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_sticky_zone_imbalance", map[string]string{
		"namespace": "apps", "deployment": "pinned-api", "zone": "az-b",
	}); !ok || v != 1 {
		t.Fatalf("expected sticky_zone_imbalance=1 for apps/pinned-api in az-b, got (%v, %v)", v, ok)
	}

	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != stickyZoneImbalanceEventReason {
		t.Fatalf("expected 1 StickyZoneImbalance Warning event, got %+v", evs.Items)
	}

	// Strictly detect-only: zero Pod/Deployment mutations.
	for _, act := range cs.Actions() {
		if act.GetVerb() != "list" && act.GetVerb() != "get" && !(act.GetVerb() == "create" && act.GetResource().Resource == "events") {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}

	// t=2h (inside 6h cooldown): still flags, no duplicate event.
	probetest.FreezeNow(p, base.Add(2*time.Hour))
	_ = probetest.Drive(t, t.Context(), p, chk)
	evs, _ = cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 {
		t.Fatalf("expected 6h event cooldown to suppress duplicate StickyZoneImbalance, got %d", len(evs.Items))
	}

	// t=6h31m (past 6h cooldown): re-emits event.
	probetest.FreezeNow(p, base.Add(6*time.Hour+31*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	evs, _ = cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 events after 6h cooldown, got %d", len(evs.Items))
	}

	// Rebalance pods across zones -> PASS and gauge deleted.
	p3.Spec.NodeName = "a1"
	p4.Spec.NodeName = "c1"
	_, _ = cs.CoreV1().Pods("apps").Update(t.Context(), p3, metav1.UpdateOptions{})
	_, _ = cs.CoreV1().Pods("apps").Update(t.Context(), p4, metav1.UpdateOptions{})
	probetest.FreezeNow(p, base.Add(7*time.Hour))
	resClean := probetest.Drive(t, t.Context(), p, chk)
	if !resClean.Pass {
		t.Fatalf("expected PASS after pods rebalanced, got %+v", resClean)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_sticky_zone_imbalance", map[string]string{
		"namespace": "apps", "deployment": "pinned-api", "zone": "az-b",
	}); ok {
		t.Fatal("expected sticky_zone_imbalance gauge deleted after rebalance")
	}
}

func TestZoneGrayUntaintBypassesPartitionGuard(t *testing.T) {
	now := time.Now()
	pol := heal.NewPolicy()
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	workers := []corev1.Node{
		*zoneGrayTestWorker("w1", "az-a", true),
		*zoneGrayTestWorker("w2", "az-a", true),
		*zoneGrayTestWorker("w3", "az-b", true),
	}
	pol.ObserveClusterNodes(workers, now)
	workers[0] = *zoneGrayTestWorker("w1", "az-a", false)
	workers[1] = *zoneGrayTestWorker("w2", "az-a", false)
	pol.ObserveClusterNodes(workers, now.Add(time.Minute))
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	tainted := zoneGrayTestWorker("w1", "az-a", true)
	tainted.Spec.Taints = []corev1.Taint{{
		Key:    zoneGrayTaintKey,
		Value:  zoneGrayTaintValue,
		Effect: corev1.TaintEffectPreferNoSchedule,
	}}
	cs := fake.NewSimpleClientset(tainted)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	probetest.FreezeNow(p, now.Add(time.Minute))
	chk := &zoneGrayFailureGuardCheck{}

	ok := chk.zoneGrayUntaintZone(t.Context(), p, logr.Discard(), &zoneGrayZoneBucket{
		zone:           "az-a",
		taintedWorkers: []*corev1.Node{tainted},
	})
	if !ok {
		t.Fatal("expected zoneGrayUntaintZone to succeed while PartitionGuard is frozen")
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, zoneGrayTaintKey) {
		t.Fatal("expected zoneGrayUntaintZone to remove taint despite PartitionGuard freeze")
	}
}

func TestZoneGrayShedZoneChargesDisruptionBudgetPerWorker(t *testing.T) {
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, 10*time.Minute)
	pol.ConfigureGlobalDisruptionBudget(heal.GlobalDisruptionBudgetConfig{
		Enabled:        true,
		Enforce:        true,
		MaxMutations:   10,
		MinCordonFloor: 2,
		CordonPct:      5,
		Window:         15 * time.Minute,
		CoolOff:        15 * time.Minute,
	})

	w1 := zoneGrayTestWorker("w1", "az-a", true)
	w2 := zoneGrayTestWorker("w2", "az-a", true)
	w3 := zoneGrayTestWorker("w3", "az-a", true)
	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	probetest.FreezeNow(p, now)

	chk := &zoneGrayFailureGuardCheck{}
	ok := chk.zoneGrayShedZone(t.Context(), p, logr.Discard(), now, &zoneGrayZoneBucket{
		zone:            "az-a",
		workers:         []*corev1.Node{w1, w2, w3},
		degradedWorkers: []*corev1.Node{w1, w2, w3},
	})
	if !ok {
		t.Fatal("expected zoneGrayShedZone to taint up to cordon budget floor (2)")
	}
	tainted := 0
	for _, name := range []string{"w1", "w2", "w3"} {
		if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, zoneGrayTaintKey) {
			tainted++
		}
	}
	if tainted != 2 {
		t.Fatalf("tainted %d of 3 workers with cordon cap=2, want 2 (1 cordon hit per worker)", tainted)
	}
}
