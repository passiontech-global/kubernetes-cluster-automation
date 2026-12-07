package pvc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func csiROPVC(ns, name, pvName string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
	}
}

func csiROPV(name, ns, pvcName string) *corev1.PersistentVolume {
	return &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.PersistentVolumeSpec{
			ClaimRef: &corev1.ObjectReference{Namespace: ns, Name: pvcName},
		},
	}
}

func recordEvictionsWithUID(cs *fake.Clientset) (*[]string, *[]types.UID) {
	var mu sync.Mutex
	var evicted []string
	var uids []types.UID
	cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := act.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ev, ok := ca.GetObject().(*policyv1.Eviction)
		if !ok {
			return false, nil, nil
		}
		var gotUID types.UID
		if ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil && ev.DeleteOptions.Preconditions.UID != nil {
			gotUID = *ev.DeleteOptions.Preconditions.UID
		}
		mu.Lock()
		evicted = append(evicted, ev.Namespace+"/"+ev.Name)
		uids = append(uids, gotUID)
		mu.Unlock()
		return true, ev, nil
	})
	return &evicted, &uids
}

func TestCSIReadonlyVolumeGuardPromUnconfiguredAndDetectOnlyDefault(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})

	// 1. Unconfigured Prometheus -> clean no-op Pass without InfraErr.
	csUnconf := fake.NewSimpleClientset(staleMountNode("w1", false))
	pUnconf := probetest.NewDeps(csUnconf, probetest.OpDyn())
	pUnconf.Cfg.HTTPContent = probefw.HTTPContentConfig{}
	chkUnconf := NewCSIReadonlyVolumeGuardCheck(pUnconf)
	resUnconf := probetest.Drive(t, t.Context(), pUnconf, chkUnconf)
	if !resUnconf.Pass || resUnconf.Infra != nil {
		t.Fatalf("expected clean Pass without InfraErr when Prom unconfigured, got %+v", resUnconf)
	}

	// 2. Default detect-only (env unset) -> detects + Warning Event, 0 evictions.
	pod := staleMountPod("apps", "worker-0", "uid-w0", "w1", "uid-rs", true, nil, "data-0")
	pvc := csiROPVC("apps", "data-0", "pv-0")
	pv := csiROPV("pv-0", "apps", "data-0")
	node := staleMountNode("w1", false)

	var active atomic.Bool
	active.Store(true)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if active.Load() && strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "pod_uid": "uid-w0", "pv": "pv-0"},
				Value:  1,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(node, pod, pvc, pv)
	evicted, _ := recordEvictionsWithUID(cs)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewCSIReadonlyVolumeGuardCheck(d)
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if res1.Pass || !strings.Contains(res1.Why, "pv=pv-0") {
		t.Fatalf("expected FAIL on RO CSI volume, got %+v", res1)
	}
	if len(*evicted) != 0 {
		t.Fatalf("detect-only default must perform 0 evictions, got %v", *evicted)
	}
	if m := probetest.FindMetric(t, "node_automation_csi_readonly_volume_detected", map[string]string{
		"namespace": "apps", "pod": "worker-0", "node": "w1", "pv": "pv-0",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected detected gauge=1, got %v", m)
	}

	active.Store(false)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_csi_readonly_volume_detected", map[string]string{
		"namespace": "apps", "pod": "worker-0", "node": "w1", "pv": "pv-0",
	}); m != nil {
		t.Fatalf("expected detected gauge cleaned up on recovery, got %v", m)
	}
}

func TestCSIReadonlyVolumeGuardSurgicalEvictionOwnershipAndDBQuorum(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	node := staleMountNode("w1", false)

	unowned := staleMountPod("apps", "naked-pod", "uid-naked", "w1", "", true, nil, "pvc-naked")
	dbUnhealthy0 := staleMountPod("db", "pg-0", "uid-pg0", "w1", "uid-sts-pg", true,
		map[string]string{"cnpg.io/cluster": "pg-prod"}, "pvc-pg0")
	dbUnhealthy1 := staleMountPod("db", "pg-1", "uid-pg1", "w2", "uid-sts-pg", false,
		map[string]string{"cnpg.io/cluster": "pg-prod"}, "pvc-pg1")
	ownedSafe := staleMountPod("apps", "app-0", "uid-app0", "w1", "uid-rs-app", true, nil, "pvc-app0")

	// First sweep: unowned + degraded DB (only 1 ready sibling) skipped -> 0 evictions.
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-naked", "pv": "pv-naked"}, Value: 1},
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-pg0", "pv": "pv-pg0"}, Value: 1},
			}
		}
		return nil
	})
	cs1 := fake.NewSimpleClientset(
		node, unowned, dbUnhealthy0, dbUnhealthy1,
		csiROPVC("apps", "pvc-naked", "pv-naked"),
		csiROPVC("db", "pvc-pg0", "pv-pg0"),
	)
	ev1, _ := recordEvictionsWithUID(cs1)
	d1 := probetest.NewDeps(cs1, probetest.OpDyn())
	d1.Cfg.HTTPContent.URL = srv.URL
	d1.HTTPClient = srv.Client()
	probetest.FreezeNow(d1, now)
	chk1 := NewCSIReadonlyVolumeGuardCheck(d1)
	_ = probetest.Drive(t, t.Context(), d1, chk1)
	if len(*ev1) != 0 {
		t.Fatalf("expected unowned & degraded DB pods skipped, got %v", *ev1)
	}

	// Healthy isolated owned pod -> PDB-safe eviction with UID precondition.
	srv2, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "pod_uid": "uid-app0", "pv": "pv-app0"}, Value: 1,
			}}
		}
		return nil
	})
	cs2 := fake.NewSimpleClientset(node, ownedSafe, csiROPVC("apps", "pvc-app0", "pv-app0"))
	ev2, uids2 := recordEvictionsWithUID(cs2)
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Cfg.HTTPContent.URL = srv2.URL
	d2.HTTPClient = srv2.Client()
	probetest.FreezeNow(d2, now)
	chk2 := NewCSIReadonlyVolumeGuardCheck(d2)
	_ = probetest.Drive(t, t.Context(), d2, chk2)
	if len(*ev2) != 1 || (*ev2)[0] != "apps/app-0" {
		t.Fatalf("expected 1 eviction of apps/app-0, got %v", *ev2)
	}
	if len(*uids2) != 1 || (*uids2)[0] != "uid-app0" {
		t.Fatalf("expected UID precondition uid-app0 on Eviction, got %v", *uids2)
	}
}

func TestCSIReadonlyVolumeGuardBlastRadiusHaltAndEscalate(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	n1 := staleMountNode("w1", false)
	n2 := staleMountNode("w2", false)

	tests := []struct {
		name       string
		objs       []runtime.Object
		samples    []probetest.PromTestSample
		wantReason string
	}{
		{
			name: ">=3 PVCs on same node halts & escalates",
			objs: []runtime.Object{
				n1,
				staleMountPod("apps", "p1", "uid-1", "w1", "rs-1", true, nil, "pvc-1"),
				staleMountPod("apps", "p2", "uid-2", "w1", "rs-2", true, nil, "pvc-2"),
				staleMountPod("apps", "p3", "uid-3", "w1", "rs-3", true, nil, "pvc-3"),
				csiROPVC("apps", "pvc-1", "pv-1"),
				csiROPVC("apps", "pvc-2", "pv-2"),
				csiROPVC("apps", "pvc-3", "pv-3"),
			},
			samples: []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-1", "pv": "pv-1"}, Value: 1},
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-2", "pv": "pv-2"}, Value: 1},
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-3", "pv": "pv-3"}, Value: 1},
			},
			wantReason: "csi_readonly_multi_pvc_node",
		},
		{
			name: ">=2 nodes cluster-wide halts & escalates",
			objs: []runtime.Object{
				n1, n2,
				staleMountPod("apps", "p1", "uid-1", "w1", "rs-1", true, nil, "pvc-1"),
				staleMountPod("apps", "p2", "uid-2", "w2", "rs-2", true, nil, "pvc-2"),
				csiROPVC("apps", "pvc-1", "pv-1"),
				csiROPVC("apps", "pvc-2", "pv-2"),
			},
			samples: []probetest.PromTestSample{
				{Labels: map[string]string{"node": "w1", "pod_uid": "uid-1", "pv": "pv-1"}, Value: 1},
				{Labels: map[string]string{"node": "w2", "pod_uid": "uid-2", "pv": "pv-2"}, Value: 1},
			},
			wantReason: "csi_readonly_multi_node",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var evts []heal.EscalationEvent
			escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ev heal.EscalationEvent
				if json.NewDecoder(r.Body).Decode(&ev) == nil {
					mu.Lock()
					evts = append(evts, ev)
					mu.Unlock()
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer escSrv.Close()

			pol := heal.NewPolicy()
			if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
				t.Fatalf("configure escalation: %v", err)
			}

			srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
				if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
					return tc.samples
				}
				return nil
			})
			cs := fake.NewSimpleClientset(tc.objs...)
			evicted, _ := recordEvictionsWithUID(cs)
			d := probetest.NewDeps(cs, probetest.OpDyn())
			d.Policy = pol
			d.Cfg.HTTPContent.URL = srv.URL
			d.HTTPClient = srv.Client()

			chk := NewCSIReadonlyVolumeGuardCheck(d)
			res := probetest.Drive(t, t.Context(), d, chk)
			pol.ShutdownEscalation(context.Background())

			if res.Pass {
				t.Fatal("expected FAIL on blast-radius trigger")
			}
			if len(*evicted) != 0 {
				t.Fatalf("blast-radius halt must perform 0 evictions, got %v", *evicted)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(evts) != 1 || evts[0].GuardrailReason != tc.wantReason {
				t.Fatalf("expected 1 escalation reason=%q, got %+v", tc.wantReason, evts)
			}
		})
	}
}

func TestCSIReadonlyVolumeGuard1hCooldownAnd6hRepeatEscalation(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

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

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })

	var curPodUID atomic.Value
	curPodUID.Store("uid-pod-1")

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"node":    "w1",
					"pod_uid": curPodUID.Load().(string),
					"pv":      "pv-shared",
				},
				Value: 1,
			}}
		}
		return nil
	})

	node := staleMountNode("w1", false)
	pod1 := staleMountPod("apps", "worker-a", "uid-pod-1", "w1", "rs-w", true, nil, "data-shared")
	pvc := csiROPVC("apps", "data-shared", "pv-shared")
	cs := fake.NewSimpleClientset(node, pod1, pvc)
	evicted, _ := recordEvictionsWithUID(cs)

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewCSIReadonlyVolumeGuardCheck(d)

	// t=0: Pod1 evicted once.
	probetest.FreezeNow(d, now)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if len(*evicted) != 1 {
		t.Fatalf("expected 1 eviction at t=0, got %v", *evicted)
	}

	// Recreate replacement Pod2 mounting the same PVC; clear census before next sweep.
	_ = cs.CoreV1().Pods("apps").Delete(t.Context(), pod1.Name, metav1.DeleteOptions{})
	pod2 := staleMountPod("apps", "worker-b", "uid-pod-2", "w1", "rs-w", true, nil, "data-shared")
	_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), pod2, metav1.CreateOptions{})
	curPodUID.Store("uid-pod-2")

	// t=30m: inside 1h per-PVC cooldown -> no second eviction.
	probetest.FreezeNow(d, now.Add(30*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if len(*evicted) != 1 {
		t.Fatalf("1h per-PVC cooldown must prevent eviction at t=30m, got %v", *evicted)
	}

	// t=2h: past 1h cooldown, STILL inside 6h repeat cap -> no loop eviction AND escalates!
	probetest.FreezeNow(d, now.Add(2*time.Hour))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if len(*evicted) != 1 {
		t.Fatalf("6h max-1-eviction cap must prevent eviction at t=2h, got %v", *evicted)
	}

	// t=6h1m: 6h window elapsed -> eligible for 1 eviction again!
	probetest.FreezeNow(d, now.Add(6*time.Hour+time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	pol.ShutdownEscalation(context.Background())

	if len(*evicted) != 2 || (*evicted)[1] != "apps/worker-b" {
		t.Fatalf("expected 2nd eviction only after 6h window expired, got %v", *evicted)
	}

	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvts) != 1 || escEvts[0].GuardrailReason != "csi_readonly_repeat_within_6h" {
		t.Fatalf("expected 1 repeat escalation at t=2h, got %+v", escEvts)
	}
}

func TestCSIReadonlyVolumeGuardRespectsDryRunAndMaintenance(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "pod_uid": "uid-p1", "pv": "pv-1"}, Value: 1,
			}}
		}
		return nil
	})

	// 1. DRY_RUN=true -> 0 evictions.
	csDry := fake.NewSimpleClientset(
		staleMountNode("w1", false),
		staleMountPod("apps", "p1", "uid-p1", "w1", "rs-1", true, nil, "pvc-1"),
		csiROPVC("apps", "pvc-1", "pv-1"),
	)
	evDry, _ := recordEvictionsWithUID(csDry)
	polDry := heal.NewPolicy()
	polDry.ConfigureDryRun(true, nil)
	dDry := probetest.NewDeps(csDry, probetest.OpDyn())
	dDry.Policy = polDry
	dDry.Cfg.HTTPContent.URL = srv.URL
	dDry.HTTPClient = srv.Client()
	probetest.FreezeNow(dDry, now)
	_ = probetest.Drive(t, t.Context(), dDry, NewCSIReadonlyVolumeGuardCheck(dDry))
	if len(*evDry) != 0 {
		t.Fatalf("DRY_RUN must perform 0 evictions, got %v", *evDry)
	}

	// 2. Maintenance active (freshly cordoned node) -> 0 evictions.
	cordoned := staleMountNode("w1", false)
	cordoned.Spec.Unschedulable = true
	csMaint := fake.NewSimpleClientset(
		cordoned,
		staleMountPod("apps", "p1", "uid-p1", "w1", "rs-1", true, nil, "pvc-1"),
		csiROPVC("apps", "pvc-1", "pv-1"),
	)
	evMaint, _ := recordEvictionsWithUID(csMaint)
	dMaint := probetest.NewDeps(csMaint, probetest.OpDyn())
	dMaint.Cfg.HTTPContent.URL = srv.URL
	dMaint.HTTPClient = srv.Client()
	probetest.FreezeNow(dMaint, now)
	_ = probetest.Drive(t, t.Context(), dMaint, NewCSIReadonlyVolumeGuardCheck(dMaint))
	if len(*evMaint) != 0 {
		t.Fatalf("maintenance mutex must suppress eviction, got %v", *evMaint)
	}
}

func TestCSIReadonlyVolumeGuardFleetFaultCorrelatorVetoAndPassthrough(t *testing.T) {
	csiReadonlyDetectedGauge.Reset()
	csiReadonlyEvictedTotal.Reset()
	t.Cleanup(func() {
		csiReadonlyDetectedGauge.Reset()
		csiReadonlyEvictedTotal.Reset()
	})
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "node_host_agent_csi_volume_readonly") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"node": "w1", "pod_uid": "uid-p1", "pv": "pv-1"}, Value: 1,
			}}
		}
		return nil
	})

	w1 := staleMountNode("w1", false)
	w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.FilesystemReadOnly),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now),
	})
	w2 := staleMountNode("w2", false)
	w2.Status.Conditions = append(w2.Status.Conditions, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.KernelHungTasks),
		Status:            corev1.ConditionTrue,
		Message:           "wchan_class=remote_storage",
		LastHeartbeatTime: metav1.NewTime(now),
	})
	pod := staleMountPod("apps", "p1", "uid-p1", "w1", "rs-1", true, nil, "pvc-1")
	pvc := csiROPVC("apps", "pvc-1", "pv-1")

	cs := fake.NewSimpleClientset(w1, w2, pod, pvc)
	evicted, _ := recordEvictionsWithUID(cs)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, now)

	// SharedStorageFault halts even single-pod RO CSI eviction.
	res := probetest.Drive(t, t.Context(), d, NewCSIReadonlyVolumeGuardCheck(d))
	if res.Pass {
		t.Fatal("expected FAIL detection")
	}
	if len(*evicted) != 0 {
		t.Fatalf("SharedStorageFault must halt CSI readonly eviction, got %v", *evicted)
	}

	// Clear SharedStorageFault (only UpstreamNTPFault remains — orthogonal!) -> eviction proceeds!
	for _, nName := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), nName, metav1.GetOptions{})
		n.Status.Conditions = []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			{Type: corev1.NodeConditionType(nodecond.ClockUnsynchronized), Status: corev1.ConditionTrue, LastHeartbeatTime: metav1.NewTime(now)},
		}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{})
	}
	res2 := probetest.Drive(t, t.Context(), d, NewCSIReadonlyVolumeGuardCheck(d))
	if res2.Pass {
		t.Fatal("expected FAIL detection")
	}
	if len(*evicted) != 1 || (*evicted)[0] != "apps/p1" {
		t.Fatalf("orthogonal UpstreamNTPFault must allow single-node CSI readonly eviction, got %v", *evicted)
	}
}
