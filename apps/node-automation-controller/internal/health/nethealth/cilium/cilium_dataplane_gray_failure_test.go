package cilium

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func cleanupGrayFailureMetrics(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ciliumGrayFailurePartitionGauge.Set(0)
		ciliumGrayFailureGauge.Reset()
		ciliumGrayFailureShedGauge.Reset()
		ciliumDatapathDegradedGauge.DeleteLabelValues("unreachable_health_endpoints")
	})
	ciliumGrayFailurePartitionGauge.Set(0)
	ciliumGrayFailureGauge.Reset()
	ciliumGrayFailureShedGauge.Reset()
	ciliumDatapathDegradedGauge.DeleteLabelValues("unreachable_health_endpoints")
}

func makeGrayFailureWorkers(count int) []runtime.Object {
	objs := make([]runtime.Object, 0, count*2)
	for i := range count {
		name := fmt.Sprintf("w%d", i+1)
		n := probetest.ReadyWorkerNode(name, "", 0, false)
		n.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: fmt.Sprintf("10.0.0.%d", i+1)},
			{Type: corev1.NodeHostName, Address: name},
		}
		objs = append(objs, n)
		objs = append(objs, ciliumAgentPod(name, time.Hour))
	}
	return objs
}

func hasGrayFailureTaint(n *corev1.Node) (corev1.Taint, bool) {
	for _, tt := range n.Spec.Taints {
		if tt.Key == ciliumGrayFailureTaintKey {
			return tt, true
		}
	}
	return corev1.Taint{}, false
}

func listEventReasons(t *testing.T, cs *fake.Clientset) map[string]int {
	t.Helper()
	evts, err := cs.EventsV1().Events("").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	counts := map[string]int{}
	for i := range evts.Items {
		counts[evts.Items[i].Reason]++
	}
	return counts
}

func TestCiliumDataplaneGrayFailureGraduatedLifecycleAndAutoRecovery(t *testing.T) {
	cleanupGrayFailureMetrics(t)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Toggleable PromQL state: degraded edges against w1 (including pod+IP labels
	// to verify real-world Cilium label extraction), then clean.
	var mu sync.Mutex
	degraded := true
	samplesFn := func() []probetest.PromTestSample {
		mu.Lock()
		defer mu.Unlock()
		if !degraded {
			return nil
		}
		return []probetest.PromTestSample{
			// 4/4 reporting peers cannot reach w1 (inDegree(w1) = 1.00 >= 0.60);
			// also mix source_node/target_node, pod+target IP, and instance+peer.
			{Labels: map[string]string{"source_node": "w2", "target_node": "w1"}, Value: 1},
			{Labels: map[string]string{"pod": "cilium-w3", "namespace": "kube-system", "target": "10.0.0.1:4240"}, Value: 1},
			{Labels: map[string]string{"instance": "10.0.0.4:9962", "destination_node": "w1"}, Value: 1},
			{Labels: map[string]string{"node": "w5", "peer": "http://10.0.0.1:4240/hello"}, Value: 1},
			// w1 also cannot reach w2..w5 (outDegree(w1) = 1.00, while healthy peers have inDegree = 0.25 < 0.60).
			{Labels: map[string]string{"node": "w1", "target_node": "w2"}, Value: 1},
			{Labels: map[string]string{"node": "w1", "target_node": "w3"}, Value: 1},
			{Labels: map[string]string{"node": "w1", "target_node": "w4"}, Value: 1},
			{Labels: map[string]string{"node": "w1", "target_node": "w5"}, Value: 1},
		}
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "cilium_unreachable_health_endpoints") {
			return samplesFn()
		}
		return nil
	})

	objs := makeGrayFailureWorkers(5)
	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = heal.NewPolicy()
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewCiliumDatapathMapGuardCheck(d)

	// 1. t=0m: onset observed -> gauge=1, event emitted, NO taint, NO cordon.
	probetest.FreezeNow(d, now)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected check to fail while w1 exhibits quorum-triangulated gray failure")
	}
	if m := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure", map[string]string{"node": "w1"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gray_failure gauge=1 for w1 at t=0m, got %v", m)
	}
	if pm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_partition", nil); pm != nil && pm.GetGauge().GetValue() != 0 {
		t.Fatalf("expected partition gauge=0 for 1/5 outlier, got %v", pm.GetGauge().GetValue())
	}

	// 2. t=4m59s: still <5m -> NO taint, NO cordon.
	probetest.FreezeNow(d, now.Add(4*time.Minute+59*time.Second))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
		t.Fatalf("t=4m59s must not taint or cordon w1, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
	}

	// 3. t=5m: >=5m sustained -> PreferNoSchedule taint applied, NOT cordoned yet.
	probetest.FreezeNow(d, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	tt, hasTaint := hasGrayFailureTaint(w1)
	if !hasTaint || tt.Value != ciliumGrayFailureTaintValue || tt.Effect != corev1.TaintEffectPreferNoSchedule {
		t.Fatalf("t=5m expected %s=true:PreferNoSchedule on w1, got taints=%+v", ciliumGrayFailureTaintKey, w1.Spec.Taints)
	}
	if w1.Spec.Unschedulable {
		t.Fatal("t=5m must NOT cordon w1 before 10m continuous failure")
	}
	if sm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_shed", map[string]string{"node": "w1", "stage": "tainted"}); sm == nil || sm.GetGauge().GetValue() != 1 {
		t.Fatalf("expected shed gauge stage=tainted for w1 at t=5m, got %v", sm)
	}

	// 4. t=9m59s: still <10m -> tainted, NOT cordoned.
	probetest.FreezeNow(d, now.Add(9*time.Minute+59*time.Second))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if w1.Spec.Unschedulable {
		t.Fatal("t=9m59s must NOT cordon w1 before 10m continuous failure")
	}

	// 5. t=10m: >=10m continuous failure -> cordoned + AnnoPreCordonedBy stamped.
	probetest.FreezeNow(d, now.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !w1.Spec.Unschedulable {
		t.Fatal("t=10m expected w1 to be cordoned")
	}
	if w1.Annotations[kube.AnnoPreCordonedBy] != ciliumGrayFailurePreCordonedValue {
		t.Fatalf("expected %s=%q, got %v", kube.AnnoPreCordonedBy, ciliumGrayFailurePreCordonedValue, w1.Annotations)
	}
	if sm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_shed", map[string]string{"node": "w1", "stage": "cordoned"}); sm == nil || sm.GetGauge().GetValue() != 1 {
		t.Fatalf("expected shed gauge stage=cordoned for w1 at t=10m, got %v", sm)
	}
	// Healthy peers w2..w5 must remain untouched.
	for i := 2; i <= 5; i++ {
		wn, _ := cs.CoreV1().Nodes().Get(t.Context(), fmt.Sprintf("w%d", i), metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(wn); ok || wn.Spec.Unschedulable {
			t.Fatalf("healthy peer w%d must not be tainted or cordoned", i)
		}
	}

	// 6. t=12m: reachability recovers (inDegree == 0) -> recovery timer starts, still tainted+cordoned.
	mu.Lock()
	degraded = false
	mu.Unlock()
	probetest.FreezeNow(d, now.Add(12*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if _, ok := hasGrayFailureTaint(w1); !ok || !w1.Spec.Unschedulable {
		t.Fatal("t=12m (0m clean) must keep taint and cordon until 10m clean dwell")
	}

	// 7. t=21m59s (9m59s clean): still held.
	probetest.FreezeNow(d, now.Add(21*time.Minute+59*time.Second))
	_ = probetest.Drive(t, t.Context(), d, chk)
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if _, ok := hasGrayFailureTaint(w1); !ok || !w1.Spec.Unschedulable {
		t.Fatal("t=21m59s (9m59s clean) must keep taint and cordon until 10m clean dwell")
	}

	// 8. t=22m (10m clean): auto-untaint + auto-uncordon + precordon stamp cleared.
	probetest.FreezeNow(d, now.Add(22*time.Minute))
	res = probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass {
		t.Fatalf("expected pass after clean recovery, got %+v", res)
	}
	w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if _, ok := hasGrayFailureTaint(w1); ok {
		t.Fatalf("t=22m expected gray-failure taint removed on w1, got %+v", w1.Spec.Taints)
	}
	if w1.Spec.Unschedulable {
		t.Fatal("t=22m expected w1 uncordoned after 10m clean dwell")
	}
	if _, stillStamped := w1.Annotations[kube.AnnoPreCordonedBy]; stillStamped {
		t.Fatalf("expected %s cleared on uncordon, got %v", kube.AnnoPreCordonedBy, w1.Annotations)
	}
	if gm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure", map[string]string{"node": "w1"}); gm != nil {
		t.Fatalf("expected gray_failure gauge deleted after recovery, got %v", gm)
	}

	reasons := listEventReasons(t, cs)
	for _, want := range []string{
		ciliumGrayFailureEventDetected,
		ciliumGrayFailureEventTainted,
		ciliumGrayFailureEventCordoned,
		ciliumGrayFailureEventRecovered,
	} {
		if reasons[want] == 0 {
			t.Fatalf("expected event reason %q, got %v", want, reasons)
		}
	}
}

func TestCiliumDataplaneGrayFailureSubQuorumDoesNotTrigger(t *testing.T) {
	cleanupGrayFailureMetrics(t)

	now := time.Date(2026, 12, 10, 13, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "cilium_unreachable_health_endpoints") {
			// Only 2/4 = 0.50 (< 0.60 quorum) report w1 unreachable.
			return []probetest.PromTestSample{
				{Labels: map[string]string{"source_node": "w2", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w3", "target_node": "w1"}, Value: 1},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = heal.NewPolicy()
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewCiliumDatapathMapGuardCheck(d)

	for _, off := range []time.Duration{0, 6 * time.Minute, 15 * time.Minute} {
		probetest.FreezeNow(d, now.Add(off))
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
		t.Fatalf("inDegree=0.50 (<0.60) must never taint or cordon w1, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
	}
}

func TestCiliumDataplaneGrayFailurePartitionBreakerHardAbortAndEscalate(t *testing.T) {
	cleanupGrayFailureMetrics(t)

	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		samples []probetest.PromTestSample
	}{
		{
			name: "2 of 5 (40%) victims with inDegree>=0.60",
			samples: []probetest.PromTestSample{
				// w3, w4, w5 cannot reach w1 or w2 -> inDegree(w1)=0.75, inDegree(w2)=0.75 -> 2/5 = 40% > 20%.
				{Labels: map[string]string{"source_node": "w3", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w4", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w5", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w3", "target_node": "w2"}, Value: 1},
				{Labels: map[string]string{"source_node": "w4", "target_node": "w2"}, Value: 1},
				{Labels: map[string]string{"source_node": "w5", "target_node": "w2"}, Value: 1},
			},
		},
		{
			name: "2 of 5 (40%) asymmetric split with outDegree>=0.60",
			samples: []probetest.PromTestSample{
				// w1 and w2 cannot reach w3, w4, w5 -> outDegree(w1)=0.75, outDegree(w2)=0.75 -> 2/5 = 40% > 20%.
				{Labels: map[string]string{"source_node": "w1", "target_node": "w3"}, Value: 1},
				{Labels: map[string]string{"source_node": "w1", "target_node": "w4"}, Value: 1},
				{Labels: map[string]string{"source_node": "w1", "target_node": "w5"}, Value: 1},
				{Labels: map[string]string{"source_node": "w2", "target_node": "w3"}, Value: 1},
				{Labels: map[string]string{"source_node": "w2", "target_node": "w4"}, Value: 1},
				{Labels: map[string]string{"source_node": "w2", "target_node": "w5"}, Value: 1},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanupGrayFailureMetrics(t)

			var escMu sync.Mutex
			var escEvts []heal.EscalationEvent
			escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ev heal.EscalationEvent
				if json.NewDecoder(r.Body).Decode(&ev) == nil {
					escMu.Lock()
					escEvts = append(escEvts, ev)
					escMu.Unlock()
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer escSrv.Close()

			srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
				if strings.Contains(q, "cilium_unreachable_health_endpoints") {
					return tc.samples
				}
				return nil
			})

			pol := heal.NewPolicy()
			if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
				t.Fatalf("configure escalation: %v", err)
			}

			cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
			d := probetest.NewDeps(cs, probetest.OpDyn())
			d.Policy = pol
			d.Cfg.HTTPContent.URL = srv.URL
			d.HTTPClient = srv.Client()
			chk := NewCiliumDatapathMapGuardCheck(d)

			for _, off := range []time.Duration{0, 6 * time.Minute, 12 * time.Minute} {
				probetest.FreezeNow(d, now.Add(off))
				res := probetest.Drive(t, t.Context(), d, chk)
				if res.Pass {
					t.Fatalf("partition at +%s must fail check", off)
				}
			}
			pol.ShutdownEscalation(context.Background())

			for i := 1; i <= 5; i++ {
				wn, _ := cs.CoreV1().Nodes().Get(t.Context(), fmt.Sprintf("w%d", i), metav1.GetOptions{})
				if _, ok := hasGrayFailureTaint(wn); ok || wn.Spec.Unschedulable {
					t.Fatalf("HARD ABORT must NEVER taint or cordon w%d during partition, got taints=%v unschedulable=%v",
						i, wn.Spec.Taints, wn.Spec.Unschedulable)
				}
			}

			if pm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_partition", nil); pm == nil || pm.GetGauge().GetValue() != 1 {
				t.Fatalf("expected partition gauge=1, got %v", pm)
			}
			reasons := listEventReasons(t, cs)
			if reasons[ciliumGrayFailureEventPartition] != 1 {
				t.Fatalf("expected 1 deduped %s event, got %v", ciliumGrayFailureEventPartition, reasons)
			}

			escMu.Lock()
			defer escMu.Unlock()
			if len(escEvts) == 0 || escEvts[0].GuardrailReason != "cilium_dataplane_partition_abort" {
				t.Fatalf("expected cilium_dataplane_partition_abort escalation, got %+v", escEvts)
			}
		})
	}
}

func TestCiliumDataplaneGrayFailureSmallFleetObserveOnly(t *testing.T) {
	cleanupGrayFailureMetrics(t)

	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
			escMu.Lock()
			escEvts = append(escEvts, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "cilium_unreachable_health_endpoints") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"source_node": "w2", "target_node": "w1"}, Value: 1},
			}
		}
		return nil
	})

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	// 2 Ready workers + 1 control-plane + 1 NotReady worker -> only 2 Ready workers (< 3).
	objs := makeGrayFailureWorkers(2)
	cp := probetest.ReadyWorkerNode("cp1", "", 0, false)
	cp.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	notReady := probetest.ReadyWorkerNode("w3", "", 0, false)
	notReady.Status.Conditions[0].Status = corev1.ConditionFalse
	objs = append(objs, cp, notReady)

	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewCiliumDatapathMapGuardCheck(d)

	for _, off := range []time.Duration{0, 6 * time.Minute, 12 * time.Minute} {
		probetest.FreezeNow(d, now.Add(off))
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	pol.ShutdownEscalation(context.Background())

	for _, name := range []string{"w1", "w2", "cp1", "w3"} {
		wn, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(wn); ok || wn.Spec.Unschedulable {
			t.Fatalf("<3 Ready workers must be observe-only (touched %s)", name)
		}
	}
	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvts) != 0 {
		t.Fatalf("<3 Ready workers must not escalate, got %+v", escEvts)
	}
}

func TestCiliumDataplaneGrayFailureRespectsFreezeMaintenanceSelfHealDryRunAndOptOut(t *testing.T) {
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

	promSrv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "cilium_unreachable_health_endpoints") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"source_node": "w2", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w3", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w4", "target_node": "w1"}, Value: 1},
				{Labels: map[string]string{"source_node": "w5", "target_node": "w1"}, Value: 1},
			}
		}
		return nil
	})

	drive3 := func(t *testing.T, cs *fake.Clientset, pol *heal.Policy) {
		t.Helper()
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)
		for _, off := range []time.Duration{0, 6 * time.Minute, 12 * time.Minute} {
			probetest.FreezeNow(d, now.Add(off))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
	}

	t.Run("emergency freeze blocks taint and cordon", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)
		freezeCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: "node-automation-freeze"},
			Data:       map[string]string{"freeze": "true", "reason": "incident-freeze"},
		}
		cs := fake.NewSimpleClientset(append(makeGrayFailureWorkers(5), freezeCM)...)
		drive3(t, cs, heal.NewPolicy())
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("emergency freeze must block taint and cordon, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
	})

	t.Run("node maintenance lock blocks taint and cordon", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   ciliumGrayFailureKuredNS,
				Name:        ciliumGrayFailureKuredName,
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w1"}`},
			},
		}
		cs := fake.NewSimpleClientset(append(makeGrayFailureWorkers(5), kuredDS)...)
		drive3(t, cs, heal.NewPolicy())
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("node maintenance lock must block taint and cordon, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
	})

	t.Run("passiontech.dev/self-heal=disabled blocks taint and cordon", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)
		objs := makeGrayFailureWorkers(5)
		objs[0].(*corev1.Node).Annotations = map[string]string{
			kube.AnnoSelfHeal: "disabled",
		}
		cs := fake.NewSimpleClientset(objs...)
		drive3(t, cs, heal.NewPolicy())
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("self-heal=disabled must block taint and cordon, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
	})

	t.Run("dry-run blocks taint and cordon", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)
		cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		drive3(t, cs, pol)
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("dry-run must block taint and cordon, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
	})

	t.Run("opt-out env keeps observe-only and allows clean auto-recovery", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)
		t.Setenv(EnvCiliumGrayFailureHealEnabled, "false")
		cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
		drive3(t, cs, heal.NewPolicy())
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("heal=false must suppress taint and cordon, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
		if gm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure", map[string]string{"node": "w1"}); gm == nil || gm.GetGauge().GetValue() != 1 {
			t.Fatalf("heal=false must still emit gray_failure gauge, got %v", gm)
		}
	})
}

func TestCiliumDataplaneGrayFailureH7RecoveryGatesAndRecoveryPacer(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	cleanSrv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })

	t.Run("H7 gates defer auto-untaint and uncordon when fence, local remediation, coord, or self-heal=disabled active", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		objs := makeGrayFailureWorkers(5)
		// w1: tainted + cordoned by us, but also carries a fence taint.
		w1 := objs[0].(*corev1.Node)
		w1.Spec.Taints = []corev1.Taint{
			{Key: ciliumGrayFailureTaintKey, Value: ciliumGrayFailureTaintValue, Effect: corev1.TaintEffectPreferNoSchedule},
			{Key: kube.TaintNetworkPartitioned, Value: "true", Effect: corev1.TaintEffectNoSchedule},
		}
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue}

		// w2: tainted + cordoned by us, but L1 local remediation active.
		w2 := objs[2].(*corev1.Node)
		w2.Spec.Taints = []corev1.Taint{
			{Key: ciliumGrayFailureTaintKey, Value: ciliumGrayFailureTaintValue, Effect: corev1.TaintEffectPreferNoSchedule},
		}
		w2.Spec.Unschedulable = true
		w2.Annotations = map[string]string{
			kube.AnnoPreCordonedBy:             ciliumGrayFailurePreCordonedValue,
			nodecond.AnnoLocalRemediationUntil: now.Add(15 * time.Minute).Format(time.RFC3339),
		}

		// w3: tainted + cordoned by us, but kured DaemonSet holds lock for w3.
		w3 := objs[4].(*corev1.Node)
		w3.Spec.Taints = []corev1.Taint{
			{Key: ciliumGrayFailureTaintKey, Value: ciliumGrayFailureTaintValue, Effect: corev1.TaintEffectPreferNoSchedule},
		}
		w3.Spec.Unschedulable = true
		w3.Annotations = map[string]string{kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue}

		// w4: manually cordoned (NO AnnoPreCordonedBy == cilium-dataplane-gray-failure), NOT tainted.
		w4 := objs[6].(*corev1.Node)
		w4.Spec.Unschedulable = true
		w4.Annotations = map[string]string{kube.AnnoPreCordonedBy: "node-hang-precordon"}

		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   ciliumGrayFailureKuredNS,
				Name:        ciliumGrayFailureKuredName,
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w3"}`},
			},
		}

		cs := fake.NewSimpleClientset(append(objs, kuredDS)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = cleanSrv.URL
		d.HTTPClient = cleanSrv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)

		for _, name := range []string{"w1", "w2", "w3"} {
			got, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if _, ok := hasGrayFailureTaint(got); !ok || !got.Spec.Unschedulable {
				t.Fatalf("H7 gate must defer untaint/uncordon for %s, got taints=%v unschedulable=%v", name, got.Spec.Taints, got.Spec.Unschedulable)
			}
		}
		gotW4, _ := cs.CoreV1().Nodes().Get(t.Context(), "w4", metav1.GetOptions{})
		if !gotW4.Spec.Unschedulable || gotW4.Annotations[kube.AnnoPreCordonedBy] != "node-hang-precordon" {
			t.Fatalf("must NEVER touch sibling/manual cordon on w4, got unschedulable=%v annos=%v", gotW4.Spec.Unschedulable, gotW4.Annotations)
		}
	})

	t.Run("RecoveryPacer paces multi-node recovery at 10% per 5m wave", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		// Ensure no active storm gauges linger in global registry.
		objs := makeGrayFailureWorkers(10)
		for _, idx := range []int{0, 2, 4} { // w1, w2, w3
			n := objs[idx].(*corev1.Node)
			n.Spec.Taints = []corev1.Taint{
				{Key: ciliumGrayFailureTaintKey, Value: ciliumGrayFailureTaintValue, Effect: corev1.TaintEffectPreferNoSchedule},
			}
			n.Spec.Unschedulable = true
			n.Annotations = map[string]string{kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue}
		}

		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = cleanSrv.URL
		d.HTTPClient = cleanSrv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		// t=0m: start recovery timer.
		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, t.Context(), d, chk)

		// t=10m: 3/10 (30% > 15% small batch) eligible -> wave 1 releases w1 only (10% of 10 = 1).
		probetest.FreezeNow(d, now.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		gw1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		gw2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
		gw3, _ := cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(gw1); ok || gw1.Spec.Unschedulable {
			t.Fatalf("wave 1 at +10m expected w1 recovered, got taints=%v unschedulable=%v", gw1.Spec.Taints, gw1.Spec.Unschedulable)
		}
		if _, ok := hasGrayFailureTaint(gw2); !ok || !gw2.Spec.Unschedulable {
			t.Fatalf("wave 1 at +10m expected w2 deferred by RecoveryPacer")
		}
		if _, ok := hasGrayFailureTaint(gw3); !ok || !gw3.Spec.Unschedulable {
			t.Fatalf("wave 1 at +10m expected w3 deferred by RecoveryPacer")
		}

		// t=15m: wave 2 releases w2, defers w3.
		probetest.FreezeNow(d, now.Add(15*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		gw2, _ = cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
		gw3, _ = cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(gw2); ok || gw2.Spec.Unschedulable {
			t.Fatalf("wave 2 at +15m expected w2 recovered, got taints=%v unschedulable=%v", gw2.Spec.Taints, gw2.Spec.Unschedulable)
		}
		if _, ok := hasGrayFailureTaint(gw3); !ok || !gw3.Spec.Unschedulable {
			t.Fatalf("wave 2 at +15m expected w3 still deferred")
		}

		// t=20m: wave 3 releases w3.
		probetest.FreezeNow(d, now.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		gw3, _ = cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(gw3); ok || gw3.Spec.Unschedulable {
			t.Fatalf("wave 3 at +20m expected w3 recovered, got taints=%v unschedulable=%v", gw3.Spec.Taints, gw3.Spec.Unschedulable)
		}
	})
}

func TestCiliumDataplaneGrayFailureScalarUnlabeledQuorumAndEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

	t.Run("unlabeled stock Cilium 5-worker single victim (w1=4, w2..w5=1) triangulates and remediates", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		var mu sync.Mutex
		degraded := true
		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if !strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			if !degraded {
				return nil
			}
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod": "cilium-w1", "namespace": "kube-system"}, Value: 4},
				{Labels: map[string]string{"pod": "cilium-w2", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "cilium-w3", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "cilium-w4", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "cilium-w5", "namespace": "kube-system"}, Value: 1},
			}
		})

		cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); !ok || w1.Spec.Unschedulable {
			t.Fatalf("t=5m expected taint only on w1, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}

		probetest.FreezeNow(d, now.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if !w1.Spec.Unschedulable {
			t.Fatal("t=10m expected cordon on w1")
		}

		// Partial recovery: peers report 0 (inDeg=0), while w1 still reports 4 (unattribOut>0).
		// Auto-recovery must NOT advance until w1 also drops clean!
		mu.Lock()
		degraded = false
		mu.Unlock()
		srvOutOnly, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"pod": "cilium-w1", "namespace": "kube-system"}, Value: 4},
				}
			}
			return nil
		})
		d.Cfg.HTTPContent.URL = srvOutOnly.URL
		d.HTTPClient = srvOutOnly.Client()
		probetest.FreezeNow(d, now.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(25*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); !ok || !w1.Spec.Unschedulable {
			t.Fatalf("must NOT recover while unattribOut > 0, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}

		// Fully clean -> 10m dwell -> untaints and uncordons.
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		probetest.FreezeNow(d, now.Add(26*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(36*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("expected full auto-recovery after 10m clean, got taints=%v unschedulable=%v", w1.Spec.Taints, w1.Spec.Unschedulable)
		}
	})

	t.Run("unlabeled noisy local agent (w1=4, w2..w5=0) yields zero false positive or partition", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "w1"}, Value: 4},
				}
			}
			return nil
		})
		cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		for _, off := range []time.Duration{0, 6 * time.Minute, 12 * time.Minute} {
			probetest.FreezeNow(d, now.Add(off))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); ok || w1.Spec.Unschedulable {
			t.Fatalf("noisy local agent with 0 peer corroboration must not taint/cordon w1")
		}
		if pm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_partition", nil); pm != nil && pm.GetGauge().GetValue() != 0 {
			t.Fatalf("noisy local agent must not trigger partition gauge, got %v", pm.GetGauge().GetValue())
		}
	})

	t.Run("unlabeled 2/5 partition (w1=3, w2=3, w3..w5=2) triggers HARD ABORT and escalate", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		var escMu sync.Mutex
		var escEvts []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.NewDecoder(r.Body).Decode(&ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "w1"}, Value: 3},
					{Labels: map[string]string{"node": "w2"}, Value: 3},
					{Labels: map[string]string{"node": "w3"}, Value: 2},
					{Labels: map[string]string{"node": "w4"}, Value: 2},
					{Labels: map[string]string{"node": "w5"}, Value: 2},
				}
			}
			return nil
		})
		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}
		cs := fake.NewSimpleClientset(makeGrayFailureWorkers(5)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		for _, off := range []time.Duration{0, 6 * time.Minute, 12 * time.Minute} {
			probetest.FreezeNow(d, now.Add(off))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		pol.ShutdownEscalation(context.Background())

		for i := 1; i <= 5; i++ {
			wn, _ := cs.CoreV1().Nodes().Get(t.Context(), fmt.Sprintf("w%d", i), metav1.GetOptions{})
			if _, ok := hasGrayFailureTaint(wn); ok || wn.Spec.Unschedulable {
				t.Fatalf("unlabeled partition must never taint/cordon w%d", i)
			}
		}
		if pm := probetest.FindMetric(t, "node_automation_cilium_dataplane_gray_failure_partition", nil); pm == nil || pm.GetGauge().GetValue() != 1 {
			t.Fatalf("expected partition gauge=1, got %v", pm)
		}
		escMu.Lock()
		defer escMu.Unlock()
		if len(escEvts) == 0 || escEvts[0].GuardrailReason != "cilium_dataplane_partition_abort" {
			t.Fatalf("expected partition escalation, got %+v", escEvts)
		}
	})

	t.Run("directed outDeg > 0 with inDeg == 0 blocks premature auto-recovery", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"source_node": "w1", "target_node": "w2"}, Value: 1},
				}
			}
			return nil
		})
		objs := makeGrayFailureWorkers(5)
		w1 := objs[0].(*corev1.Node)
		w1.Spec.Taints = []corev1.Taint{
			{Key: ciliumGrayFailureTaintKey, Value: ciliumGrayFailureTaintValue, Effect: corev1.TaintEffectPreferNoSchedule},
		}
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue}

		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(15*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		gotW1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(gotW1); !ok || !gotW1.Spec.Unschedulable {
			t.Fatalf("must NOT recover while outDegree > 0, got taints=%v unschedulable=%v", gotW1.Spec.Taints, gotW1.Spec.Unschedulable)
		}
	})

	t.Run("freeze lift at age >= 10m applies PreferNoSchedule first, never jumps straight to cordon in same sweep", func(t *testing.T) {
		cleanupGrayFailureMetrics(t)

		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "cilium_unreachable_health_endpoints") {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"source_node": "w2", "target_node": "w1"}, Value: 1},
					{Labels: map[string]string{"source_node": "w3", "target_node": "w1"}, Value: 1},
					{Labels: map[string]string{"source_node": "w4", "target_node": "w1"}, Value: 1},
					{Labels: map[string]string{"source_node": "w5", "target_node": "w1"}, Value: 1},
				}
			}
			return nil
		})
		freezeCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: "node-automation-freeze"},
			Data:       map[string]string{"freeze": "true", "reason": "test-freeze"},
		}
		cs := fake.NewSimpleClientset(append(makeGrayFailureWorkers(5), freezeCM)...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		chk := NewCiliumDatapathMapGuardCheck(d)

		// Frozen across t=0m..10m -> no taint, no cordon.
		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, now.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)

		// Lift freeze at t=12m -> sweep must ONLY taint PreferNoSchedule, NOT cordon in same sweep!
		_ = cs.CoreV1().ConfigMaps("node-ops").Delete(t.Context(), "node-automation-freeze", metav1.DeleteOptions{})
		probetest.FreezeNow(d, now.Add(12*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if _, ok := hasGrayFailureTaint(w1); !ok {
			t.Fatal("expected PreferNoSchedule taint on first sweep after freeze lift")
		}
		if w1.Spec.Unschedulable {
			t.Fatal("must NOT jump directly to cordon in the same sweep as initial tainting")
		}

		// Subsequent sweep at t=13m -> now cordons.
		probetest.FreezeNow(d, now.Add(13*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		w1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if !w1.Spec.Unschedulable {
			t.Fatal("expected cordon on subsequent sweep after taint was already applied")
		}
	})
}
