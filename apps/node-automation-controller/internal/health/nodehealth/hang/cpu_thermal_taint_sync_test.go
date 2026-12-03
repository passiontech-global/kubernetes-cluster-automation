// cpu_thermal_taint_sync_test.go — coverage for CPUThermalThrottled
// taint reconciliation inside cpu-steal-taint-sync: apply on sustained
// throttling, dry-run and self-heal suppression, maintenance hold,
// frozen-heartbeat ignore, minority-node capacity guard, breaker/
// healthy-reset, and auto-untaint with GaugeLedger cleanup.
package hang

import (
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func thermalNode(name string, status corev1.ConditionStatus, age time.Duration, now time.Time) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionTrue, nil)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               cpuThermalCond,
		Status:             status,
		LastTransitionTime: metav1.NewTime(now.Add(-age)),
		LastHeartbeatTime:  metav1.NewTime(now),
	})
	return n
}

func hasThermalTaint(n *corev1.Node) bool {
	for _, t := range n.Spec.Taints {
		if t.Key == cpuThermalTaintKey &&
			t.Value == cpuThermalTaintValue &&
			t.Effect == corev1.TaintEffectPreferNoSchedule {
			return true
		}
	}
	return false
}

func TestCPUThermalApplyAndBelowThreshold(t *testing.T) {
	now := time.Now()
	wShort := thermalNode("therm-short", corev1.ConditionTrue, 9*time.Minute, now)
	wSustained := thermalNode("therm-sustained", corev1.ConditionTrue, 10*time.Minute, now)
	wHealthy1 := testutil.Node("therm-h1", corev1.ConditionTrue, nil)
	wHealthy2 := testutil.Node("therm-h2", corev1.ConditionTrue, nil)

	cs := fake.NewSimpleClientset(wShort, wSustained, wHealthy1, wHealthy2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)

	if res.Pass {
		t.Fatalf("sustained CPUThermalThrottled must fail check: %+v", res)
	}
	if !strings.Contains(res.Why, "CPUThermalThrottled") || !strings.Contains(res.Why, "therm-sustained") {
		t.Fatalf("unexpected Why: %q", res.Why)
	}
	if hasThermalTaint(testutil.GetNode(t, cs, "therm-short")) {
		t.Fatal("worker below 10m sustain threshold must not be tainted")
	}
	if !hasThermalTaint(testutil.GetNode(t, cs, "therm-sustained")) {
		t.Fatal("sustained thermally throttled worker was not tainted PreferNoSchedule")
	}
	for _, healthy := range []string{"therm-h1", "therm-h2"} {
		if kube.HasTaint(testutil.GetNode(t, cs, healthy).Spec.Taints, cpuThermalTaintKey) {
			t.Fatalf("healthy worker %s must not be tainted", healthy)
		}
	}

	m := probetest.FindMetric(t, "node_automation_cpu_thermal_tainted", map[string]string{"node": "therm-sustained"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected node_automation_cpu_thermal_tainted{node=therm-sustained}=1, got %+v", m)
	}
	if stealM := probetest.FindMetric(t, "node_automation_node_cpu_steal_tainted", map[string]string{"node": "therm-sustained"}); stealM != nil {
		t.Fatalf("cpu-steal gauge must not emit for thermal-only taint: %+v", stealM)
	}
}

func TestCPUThermalDryRunAndSelfHealSuppression(t *testing.T) {
	t.Run("dry-run module list suppresses taint", func(t *testing.T) {
		now := time.Now()
		w1 := thermalNode("therm-dr1", corev1.ConditionTrue, 12*time.Minute, now)
		w2 := testutil.Node("therm-dr2", corev1.ConditionTrue, nil)
		w3 := testutil.Node("therm-dr3", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3)

		heal.ConfigureDryRun(false, map[string]bool{CheckNameCPUStealTaintSync: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		var hookSignals []heal.DryRunSignal
		heal.SetDryRunHook(func(sig heal.DryRunSignal) { hookSignals = append(hookSignals, sig) })
		t.Cleanup(func() { heal.SetDryRunHook(nil) })

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPCpuStealTaintSyncCheck := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)
		probetest.FreezeNow(p, now)
		chk := chkPCpuStealTaintSyncCheck
		res := probetest.Drive(t, t.Context(), p, chk)

		if res.Pass {
			t.Fatalf("dry-run check must still fail on sustained thermal throttling: %+v", res)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "therm-dr1").Spec.Taints, cpuThermalTaintKey) {
			t.Fatal("taint applied during dry-run")
		}
		if len(hookSignals) != 1 || hookSignals[0].Module != CheckNameCPUStealTaintSync || hookSignals[0].Action != "taint-cpu-thermal" {
			t.Fatalf("unexpected dry-run hook signals: %+v", hookSignals)
		}
		evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		found := false
		for _, ev := range evs.Items {
			if ev.Reason == heal.EventReasonDryRun && ev.Regarding.Name == "therm-dr1" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected SelfHealDryRun event for therm-dr1, got %d events", len(evs.Items))
		}
		if m := probetest.FindMetric(t, "node_automation_cpu_thermal_tainted", map[string]string{"node": "therm-dr1"}); m != nil {
			t.Fatalf("dry-run must not emit cpu_thermal_tainted gauge: %+v", m)
		}
	})

	t.Run("passiontech.dev/self-heal=disabled suppresses taint", func(t *testing.T) {
		now := time.Now()
		w1 := thermalNode("therm-sh1", corev1.ConditionTrue, 12*time.Minute, now)
		w1.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		w2 := testutil.Node("therm-sh2", corev1.ConditionTrue, nil)
		w3 := testutil.Node("therm-sh3", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3)

		var hookSignals []heal.DryRunSignal
		heal.SetDryRunHook(func(sig heal.DryRunSignal) { hookSignals = append(hookSignals, sig) })
		t.Cleanup(func() { heal.SetDryRunHook(nil) })

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPCpuStealTaintSyncCheck := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)
		probetest.FreezeNow(p, now)
		chk := chkPCpuStealTaintSyncCheck
		res := probetest.Drive(t, t.Context(), p, chk)

		if res.Pass {
			t.Fatalf("self-heal=disabled check must still fail on sustained thermal throttling: %+v", res)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "therm-sh1").Spec.Taints, cpuThermalTaintKey) {
			t.Fatal("taint applied despite passiontech.dev/self-heal=disabled")
		}
		if len(hookSignals) != 1 || hookSignals[0].Reason != heal.SelfHealModeDisabled {
			t.Fatalf("expected disabled dry-run hook signal, got %+v", hookSignals)
		}
	})
}

func TestCPUThermalMaintenanceHoldDefersTaint(t *testing.T) {
	now := time.Now()
	w1 := thermalNode("therm-m1", corev1.ConditionTrue, 15*time.Minute, now)
	w2 := testutil.Node("therm-m2", corev1.ConditionTrue, nil)
	w3 := testutil.Node("therm-m3", corev1.ConditionTrue, nil)
	// A freshly cordoned worker activates the cluster maintenance hold.
	cordonAdded := metav1.NewTime(now.Add(-2 * time.Minute))
	wCordoned := testutil.Node("therm-mcordon", corev1.ConditionTrue, nil, corev1.Taint{
		Key:       kube.UnschedulableTaintKey,
		Effect:    corev1.TaintEffectNoSchedule,
		TimeAdded: &cordonAdded,
	})
	wCordoned.Spec.Unschedulable = true
	cs := fake.NewSimpleClientset(w1, w2, w3, wCordoned)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)

	if res.Pass {
		t.Fatalf("sustained thermal throttling must still report FAIL under maintenance hold: %+v", res)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "therm-m1").Spec.Taints, cpuThermalTaintKey) {
		t.Fatal("taint applied during active maintenance hold")
	}
}

func TestCPUThermalFrozenHeartbeatIgnored(t *testing.T) {
	now := time.Now()
	w1 := thermalNode("therm-z1", corev1.ConditionTrue, 15*time.Minute, now)
	for i, c := range w1.Status.Conditions {
		if c.Type == cpuThermalCond {
			w1.Status.Conditions[i].LastHeartbeatTime =
				metav1.NewTime(now.Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
		}
	}
	w2 := testutil.Node("therm-z2", corev1.ConditionTrue, nil)
	w3 := testutil.Node("therm-z3", corev1.ConditionTrue, nil)
	cs := fake.NewSimpleClientset(w1, w2, w3)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)

	if !res.Pass {
		t.Fatalf("frozen-heartbeat CPUThermalThrottled must not fail check: %+v", res)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "therm-z1").Spec.Taints, cpuThermalTaintKey) {
		t.Fatal("frozen-heartbeat zombie CPUThermalThrottled tainted worker")
	}

	// Refreshing heartbeat with the same sustain age must taint.
	for i, c := range w1.Status.Conditions {
		if c.Type == cpuThermalCond {
			w1.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(now)
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), w1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("live-heartbeat CPUThermalThrottled must fail check: %+v", res2)
	}
	if !hasThermalTaint(testutil.GetNode(t, cs, "therm-z1")) {
		t.Fatal("live-heartbeat CPUThermalThrottled did not taint worker")
	}
}

func TestCPUThermalCapacityGuard(t *testing.T) {
	t.Run("skips when fewer than 2 healthy workers remain", func(t *testing.T) {
		now := time.Now()
		w1 := thermalNode("therm-cap1", corev1.ConditionTrue, 15*time.Minute, now)
		w2 := thermalNode("therm-cap2", corev1.ConditionTrue, 15*time.Minute, now)
		w3 := testutil.Node("therm-cap3", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPCpuStealTaintSyncCheck := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)
		probetest.FreezeNow(p, now)
		chk := chkPCpuStealTaintSyncCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected failure when workers are throttled: %+v", res)
		}
		for _, name := range []string{"therm-cap1", "therm-cap2", "therm-cap3"} {
			if kube.HasTaint(testutil.GetNode(t, cs, name).Spec.Taints, cpuThermalTaintKey) {
				t.Fatalf("worker %s tainted with only 1 healthy worker remaining", name)
			}
		}
	})

	t.Run("never taints majority in 5-worker fleet", func(t *testing.T) {
		now := time.Now()
		w1 := thermalNode("therm-maj1", corev1.ConditionTrue, 15*time.Minute, now)
		w2 := thermalNode("therm-maj2", corev1.ConditionTrue, 15*time.Minute, now)
		w3 := thermalNode("therm-maj3", corev1.ConditionTrue, 15*time.Minute, now)
		w4 := testutil.Node("therm-maj4", corev1.ConditionTrue, nil)
		w5 := testutil.Node("therm-maj5", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3, w4, w5)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPCpuStealTaintSyncCheck := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)
		probetest.FreezeNow(p, now)
		chk := chkPCpuStealTaintSyncCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected failure when workers are throttled: %+v", res)
		}
		tainted := 0
		for _, name := range []string{"therm-maj1", "therm-maj2", "therm-maj3"} {
			if hasThermalTaint(testutil.GetNode(t, cs, name)) {
				tainted++
			}
		}
		if tainted != 2 {
			t.Fatalf("tainted %d/5 workers, want strict minority 2/5", tainted)
		}
	})

	t.Run("never taints half in 4-worker fleet", func(t *testing.T) {
		now := time.Now()
		w1 := thermalNode("therm-half1", corev1.ConditionTrue, 15*time.Minute, now)
		w2 := thermalNode("therm-half2", corev1.ConditionTrue, 15*time.Minute, now)
		w3 := testutil.Node("therm-half3", corev1.ConditionTrue, nil)
		w4 := testutil.Node("therm-half4", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3, w4)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPCpuStealTaintSyncCheck := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)
		probetest.FreezeNow(p, now)
		chk := chkPCpuStealTaintSyncCheck
		_ = probetest.Drive(t, t.Context(), p, chk)

		tainted := 0
		for _, name := range []string{"therm-half1", "therm-half2"} {
			if hasThermalTaint(testutil.GetNode(t, cs, name)) {
				tainted++
			}
		}
		if tainted != 1 {
			t.Fatalf("tainted %d/4 workers, want strict minority 1/4", tainted)
		}
	})
}

func TestCPUThermalAutoUntaintAndBreakerReset(t *testing.T) {
	runUntaintScenario := func(t *testing.T, removeCondition bool, suffix string) {
		t.Helper()
		base := time.Now()
		heal.ConfigureTargetBreaker(3, time.Hour)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })

		wName := "therm-u-" + suffix
		// Pre-consume 2 of 3 breaker grants; taint consumes the 3rd.
		heal.TryAcquireTarget(CheckNameCPUStealTaintSync, "cpu-thermal/"+wName, base.Add(-2*time.Minute))
		heal.TryAcquireTarget(CheckNameCPUStealTaintSync, "cpu-thermal/"+wName, base.Add(-time.Minute))

		w1 := thermalNode(wName, corev1.ConditionTrue, 15*time.Minute, base)
		w2 := testutil.Node("therm-u-h1-"+suffix, corev1.ConditionTrue, nil)
		w3 := testutil.Node("therm-u-h2-"+suffix, corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, w2, w3)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

		sctx := probetest.SweepCtx(t.Context(), p)
		if res := chk.Run(sctx); res.Pass {
			t.Fatalf("sustained thermal throttling must fail: %+v", res)
		}
		probetest.VerifySweep(sctx)
		if !hasThermalTaint(testutil.GetNode(t, cs, wName)) {
			t.Fatal("worker was not tainted on sweep 1")
		}

		// Clear CPUThermalThrottled (False or absent).
		cur := testutil.GetNode(t, cs, wName)
		if removeCondition {
			cur.Status.Conditions = slices.DeleteFunc(cur.Status.Conditions, func(c corev1.NodeCondition) bool {
				return c.Type == cpuThermalCond
			})
		} else {
			for i, c := range cur.Status.Conditions {
				if c.Type == cpuThermalCond {
					cur.Status.Conditions[i].Status = corev1.ConditionFalse
				}
			}
		}
		if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}

		// Sweep 2 at base: clear window just started, taint must stay.
		sctx2 := probetest.SweepCtx(t.Context(), p)
		if res := chk.Run(sctx2); !res.Pass {
			t.Fatalf("cleared thermal condition should pass: %+v", res)
		}
		probetest.VerifySweep(sctx2)
		if !hasThermalTaint(testutil.GetNode(t, cs, wName)) {
			t.Fatal("taint lifted before 10m clear window elapsed")
		}

		// Advance clock past 10m clear window -> taint lifts, gauge removed, breaker reset.
		later := base.Add(11 * time.Minute)
		probetest.FreezeNow(p, later)
		sctx3 := probetest.SweepCtx(t.Context(), p)
		if res := chk.Run(sctx3); !res.Pass {
			t.Fatalf("cleared thermal condition should pass after 10m: %+v", res)
		}
		probetest.VerifySweep(sctx3)

		got := testutil.GetNode(t, cs, wName)
		if kube.HasTaint(got.Spec.Taints, cpuThermalTaintKey) {
			t.Fatal("taint survived past 10m clear window")
		}
		if _, ok := got.Annotations[annoFirstSeenCPUThermalClear]; ok {
			t.Fatal("resolved thermal clear stamp lingered on node")
		}
		if m := probetest.FindMetric(t, "node_automation_cpu_thermal_tainted", map[string]string{"node": wName}); m != nil {
			t.Fatalf("cpu_thermal_tainted gauge not deleted on untaint: %+v", m)
		}

		// Breaker must have been cleared by heal.RecordTargetHealthy: 3 fresh
		// acquisitions should all succeed without opening the circuit.
		for range 3 {
			if ok, reason := heal.TryAcquireTarget(CheckNameCPUStealTaintSync, "cpu-thermal/"+wName, later); !ok {
				t.Fatalf("expected breaker history cleared by RecordTargetHealthy, got denied: %s", reason)
			}
		}
	}

	t.Run("condition False", func(t *testing.T) { runUntaintScenario(t, false, "false") })
	t.Run("condition absent", func(t *testing.T) { runUntaintScenario(t, true, "absent") })
}

func TestCPUThermalAndStealReconcileTogether(t *testing.T) {
	now := time.Now()
	wSteal := stealNode("combo-steal", corev1.ConditionTrue, 10*time.Minute)
	wThermal := thermalNode("combo-thermal", corev1.ConditionTrue, 12*time.Minute, now)
	wH1 := testutil.Node("combo-h1", corev1.ConditionTrue, nil)
	wH2 := testutil.Node("combo-h2", corev1.ConditionTrue, nil)
	cs := fake.NewSimpleClientset(wSteal, wThermal, wH1, wH2)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)

	if res.Pass {
		t.Fatalf("both sustained conditions must fail check: %+v", res)
	}
	if !strings.Contains(res.Why, "CPUStealPressure") || !strings.Contains(res.Why, "CPUThermalThrottled") {
		t.Fatalf("combined Why missing expected condition reports: %q", res.Why)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "combo-steal").Spec.Taints, kube.TaintCPUSteal) {
		t.Fatal("steal node not tainted")
	}
	if !hasThermalTaint(testutil.GetNode(t, cs, "combo-thermal")) {
		t.Fatal("thermal node not tainted")
	}
	if m := probetest.FindMetric(t, "node_automation_node_cpu_steal_tainted", map[string]string{"node": "combo-steal"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("steal gauge missing: %+v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_cpu_thermal_tainted", map[string]string{"node": "combo-thermal"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("thermal gauge missing: %+v", m)
	}
}

func TestCPUThermalDryRunSuppressesUntaint(t *testing.T) {
	now := time.Now()
	w1 := thermalNode("therm-dru1", corev1.ConditionFalse, 20*time.Minute, now)
	w1.Spec.Taints = append(w1.Spec.Taints, corev1.Taint{
		Key:    cpuThermalTaintKey,
		Value:  cpuThermalTaintValue,
		Effect: corev1.TaintEffectPreferNoSchedule,
	})
	w1.Annotations = map[string]string{
		annoFirstSeenCPUThermalClear: `{"therm-dru1":"` +
			now.Add(-(cpuThermalClearMinAge + time.Minute)).UTC().Format(time.RFC3339) + `"}`,
	}
	cs := fake.NewSimpleClientset(w1)

	heal.ConfigureDryRun(false, map[string]bool{CheckNameCPUStealTaintSync: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	var hookSignals []heal.DryRunSignal
	heal.SetDryRunHook(func(sig heal.DryRunSignal) { hookSignals = append(hookSignals, sig) })
	t.Cleanup(func() { heal.SetDryRunHook(nil) })

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("cleared thermal condition should pass: %+v", res)
	}
	if !hasThermalTaint(testutil.GetNode(t, cs, "therm-dru1")) {
		t.Fatal("untaint must be suppressed during dry-run")
	}
	if len(hookSignals) != 1 || hookSignals[0].Action != "untaint-cpu-thermal" {
		t.Fatalf("expected untaint-cpu-thermal dry-run signal, got %+v", hookSignals)
	}
}

func TestCPUThermalDefersUnderOpenCircuit(t *testing.T) {
	now := time.Now()
	w1 := thermalNode("therm-brk1", corev1.ConditionTrue, 15*time.Minute, now)
	w2 := testutil.Node("therm-brk2", corev1.ConditionTrue, nil)
	w3 := testutil.Node("therm-brk3", corev1.ConditionTrue, nil)
	cs := fake.NewSimpleClientset(w1, w2, w3)

	heal.ConfigureTargetBreaker(3, time.Hour)
	t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })
	for range 3 {
		heal.TryAcquireTarget(CheckNameCPUStealTaintSync, "cpu-thermal/therm-brk1", now)
	}

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("sustained thermal throttling must still fail under open circuit: %+v", res)
	}
	if kube.HasTaint(testutil.GetNode(t, cs, "therm-brk1").Spec.Taints, cpuThermalTaintKey) {
		t.Fatal("thermal taint applied while target circuit is open")
	}
}

func TestCPUThermalUntaintRestartResume(t *testing.T) {
	now := time.Now()
	w1 := thermalNode("therm-res1", corev1.ConditionFalse, 20*time.Minute, now)
	w1.Spec.Taints = append(w1.Spec.Taints, corev1.Taint{
		Key:    cpuThermalTaintKey,
		Value:  cpuThermalTaintValue,
		Effect: corev1.TaintEffectPreferNoSchedule,
	})
	w1.Annotations = map[string]string{
		annoFirstSeenCPUThermalClear: `{"therm-res1":"` +
			now.Add(-(cpuThermalClearMinAge + time.Minute)).UTC().Format(time.RFC3339) + `"}`,
	}
	cs := fake.NewSimpleClientset(w1)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewCPUStealTaintSyncCheck(p).(*cpuStealTaintSyncCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("cleared thermal condition should pass: %+v", res)
	}
	got := testutil.GetNode(t, cs, "therm-res1")
	if kube.HasTaint(got.Spec.Taints, cpuThermalTaintKey) {
		t.Fatal("persisted clear window did not resume — thermal taint survived first sweep")
	}
	if _, ok := got.Annotations[annoFirstSeenCPUThermalClear]; ok {
		t.Fatal("resolved thermal clear stamp lingered on node")
	}
}
