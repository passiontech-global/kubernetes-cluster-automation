// localpv_stranded_pods_hol_test.go — unit tests for W17-P2-9 OrderedReady
// StatefulSet HOL-blocked escalation in localpv-stranded-pods.
package localpv

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestOrderedReadySTSHOLEscalation(t *testing.T) {
	t.Cleanup(func() {
		localPVStrandedPodsGauge.Reset()
		localPVStrandedStatefulPodGauge.Reset()
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makeSTSAndPod := func(ns, stsName string, ordinal int, policy appsv1.PodManagementPolicyType, desired, ready int32, deadNode string) (*appsv1.StatefulSet, *corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume) {
		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      stsName,
				UID:       types.UID("sts-" + ns + "-" + stsName),
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas:            ptr.To(desired),
				PodManagementPolicy: policy,
			},
			Status: appsv1.StatefulSetStatus{
				Replicas:      desired,
				ReadyReplicas: ready,
			},
		}
		podName := stsName + "-" + string(rune('0'+ordinal))
		pvcName := "data-" + podName
		pvName := "pv-" + podName
		pod := pendingPodForPVC(ns, podName, pvcName, 12*time.Minute, base)
		pod.OwnerReferences = []metav1.OwnerReference{
			*metav1.NewControllerRef(sts, appsv1.SchemeGroupVersion.WithKind("StatefulSet")),
		}
		pvc := testPVC(ns, pvcName, pvName, "openebs-hostpath", corev1.ClaimBound)
		pv := nodePinnedPV(pvName, deadNode)
		return sts, pod, pvc, pv
	}

	t.Run("OrderedReady STS stranded on missing node emits quorum-aware Escalate and never deletes PVC", func(t *testing.T) {
		var mu sync.Mutex
		var gotEvents []heal.EscalationEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
				mu.Lock()
				gotEvents = append(gotEvents, ev)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{
			WebhookURL: srv.URL,
			Now:        func() time.Time { return base },
		}); err != nil {
			t.Fatalf("ConfigureEscalation: %v", err)
		}
		t.Cleanup(func() { pol.ShutdownEscalation(t.Context()) })

		stsWarn, podWarn, pvcWarn, pvWarn := makeSTSAndPod("db", "pg-warn", 1, appsv1.OrderedReadyPodManagement, 3, 2, "dead-node-1")
		stsCrit, podCrit, pvcCrit, pvCrit := makeSTSAndPod("db", "pg-crit", 0, "", 3, 1, "dead-node-2")

		cs := fake.NewSimpleClientset(stsWarn, podWarn, pvcWarn, pvWarn, stsCrit, podCrit, pvcCrit, pvCrit)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetResource().Resource == "persistentvolumeclaims" || a.GetResource().Resource == "pods" {
				deletes.Add(1)
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		probetest.FreezeNow(d, base)

		chk := NewLocalPVStrandedCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected check FAIL when OrderedReady STS pods are stranded")
		}
		if deletes.Load() != 0 {
			t.Fatalf("stateful DB PVCs/pods must NEVER be auto-deleted, got %d deletes", deletes.Load())
		}

		// Wait for async escalation worker to deliver both events.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(gotEvents)
			mu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		pol.ShutdownEscalation(t.Context())

		mu.Lock()
		defer mu.Unlock()
		if len(gotEvents) != 2 {
			t.Fatalf("got %d escalation events, want 2: %+v", len(gotEvents), gotEvents)
		}
		byName := map[string]heal.EscalationEvent{}
		for _, ev := range gotEvents {
			byName[ev.TargetName] = ev
		}
		wEv := byName["pg-warn"]
		if wEv.Severity != "warning" || wEv.GuardrailReason != stsHOLGuardrailReason || wEv.TargetKind != "StatefulSet" {
			t.Fatalf("pg-warn escalation = %+v", wEv)
		}
		if wEv.Forensics == nil || wEv.Forensics.Snippets["ordinal"] != "1" ||
			wEv.Forensics.Snippets["ready_replicas"] != "2" ||
			wEv.Forensics.Snippets["desired_replicas"] != "3" ||
			wEv.Forensics.Snippets["missing_node"] != "dead-node-1" ||
			wEv.Forensics.Snippets["quorum_healthy"] != "true" {
			t.Fatalf("pg-warn forensics = %+v", wEv.Forensics)
		}
		cEv := byName["pg-crit"]
		if cEv.Severity != "critical" || cEv.Forensics == nil || cEv.Forensics.Snippets["quorum_healthy"] != "false" {
			t.Fatalf("pg-crit escalation = %+v", cEv)
		}

		// Warning Event emitted on StatefulSet.
		evs, err := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list db events: %v", err)
		}
		var holEvents int
		for _, ev := range evs.Items {
			if ev.Reason == stsHOLEventReason {
				holEvents++
			}
		}
		if holEvents != 2 {
			t.Fatalf("expected 2 %s events, got %d", stsHOLEventReason, holEvents)
		}
	})

	t.Run("ParallelPodManagement STS does not trigger OrderedReady HOL escalation", func(t *testing.T) {
		var mu sync.Mutex
		var gotEvents []heal.EscalationEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
				mu.Lock()
				gotEvents = append(gotEvents, ev)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
			t.Fatalf("ConfigureEscalation: %v", err)
		}
		stsPar, podPar, pvcPar, pvPar := makeSTSAndPod("db", "par-sts", 0, appsv1.ParallelPodManagement, 3, 2, "dead-node")
		cs := fake.NewSimpleClientset(stsPar, podPar, pvcPar, pvPar)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		probetest.FreezeNow(d, base)

		_ = probetest.Drive(t, t.Context(), d, NewLocalPVStrandedCheck(d))
		pol.ShutdownEscalation(t.Context())

		mu.Lock()
		defer mu.Unlock()
		if len(gotEvents) != 0 {
			t.Fatalf("Parallel STS must not fire OrderedReady HOL escalation, got %+v", gotEvents)
		}
	})
}
