package hang

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestNodeHangPrecordonEscalatesCritical(t *testing.T) {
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

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	// 1. Correlated NebulaIsolated (>=50%) suppresses precordon & escalates critical.
	// 2. Fleet cordon cap (>35%: 1/3 already cordoned, w3 trying to cordon -> 2/3 > 35%) escalates critical.
	w1 := probetest.ReadyWorkerNode("w1", nodecond.NebulaIsolated, 10*time.Minute, true)
	w2 := probetest.ReadyWorkerNode("w2", nodecond.NebulaIsolated, 10*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", nodecond.KubeletPLEGUnhealthy, 10*time.Minute, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	_ = probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	reasons := map[string]string{}
	for _, ev := range evts {
		reasons[ev.GuardrailReason] = ev.Severity
	}
	if reasons["correlated_suppression_nebula_isolated"] != "critical" {
		t.Fatalf("missing critical correlated_suppression escalation, got %+v", evts)
	}
	if reasons["fleet_cordon_cap_35pct"] != "critical" {
		t.Fatalf("missing critical fleet_cordon_cap_35pct escalation, got %+v", evts)
	}
}
