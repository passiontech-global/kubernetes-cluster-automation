package apiserver

import (
	"context"
	json "encoding/json/v2"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCRDStoredVersionsGuardTerminatingEscalatesWarning(t *testing.T) {
	crdTerminatingWedgedGauge.Reset()
	t.Cleanup(crdTerminatingWedgedGauge.Reset)

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: srv.URL,
		Now:        func() time.Time { return base },
	}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	crd := crdStoredVerTestMakeCRD(
		"wedged.example.com", "example.com", "wedgeds", "Wedged",
		[]any{map[string]any{"name": "v1", "served": true, "storage": true}},
		[]any{"v1"},
		nil,
	)
	crd.SetDeletionTimestamp(&metav1.Time{Time: base.Add(-20 * time.Minute)})
	crd.SetFinalizers([]string{"customresourcecleanup.apiextensions.k8s.io"})
	crd.SetUID(types.UID("uid-wedged"))

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
	dyn := testutil.NewFakeDyn(kinds, crd)

	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	p.Policy = pol
	probetest.FreezeNow(p, base)
	chk := NewCRDStoredVersionsGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	pol.ShutdownEscalation(context.Background())

	if res.Pass {
		t.Fatal("expected FAIL for terminating CRD >= 15m")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].Severity != "warning" || evts[0].GuardrailReason != "crd_terminating_wedged" || evts[0].TargetName != "wedged.example.com" {
		t.Fatalf("expected 1 warning crd_terminating_wedged escalation, got %+v", evts)
	}
}
