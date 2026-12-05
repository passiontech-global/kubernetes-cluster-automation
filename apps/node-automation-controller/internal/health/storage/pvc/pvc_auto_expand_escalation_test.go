package pvc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestPVCAutoExpandRunawayEscalatesWarning(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	t.Cleanup(pvcLowFreeSpaceGauge.Reset)
	t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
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

	base := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	sc := makeExpandableSC("fast-csi", true)
	pvc := makeBoundPVC("apps", "runaway", "fast-csi", "10Gi", "10Gi", nil)
	cs := fake.NewSimpleClientset(sc, pvc)
	srv := mockPromLowFreeServer(t, [3]string{"apps", "runaway", "0.05"})

	p := pvcAutoExpandProber(cs)
	p.Policy = pol
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewPVCAutoExpandCheck(p).(*pvcAutoExpandCheck)

	probetest.FreezeNow(p, base)
	_ = runAutoExpandSweep(chk, p)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	_ = runAutoExpandSweep(chk, p)

	cur, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
	cur.Status.Capacity = corev1.ResourceList{
		corev1.ResourceStorage: cur.Spec.Resources.Requests[corev1.ResourceStorage],
	}
	_, _ = cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), cur, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(6*time.Hour+30*time.Minute))
	_ = runAutoExpandSweep(chk, p)
	cur2, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
	cur2.Status.Capacity = corev1.ResourceList{
		corev1.ResourceStorage: cur2.Spec.Resources.Requests[corev1.ResourceStorage],
	}
	_, _ = cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), cur2, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(13*time.Hour))
	_ = runAutoExpandSweep(chk, p)
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].Severity != "warning" || evts[0].GuardrailReason != pvcAutoExpandRunawayReason || evts[0].TargetName != "runaway" {
		t.Fatalf("expected 1 warning runaway escalation for apps/runaway, got %+v", evts)
	}
}
