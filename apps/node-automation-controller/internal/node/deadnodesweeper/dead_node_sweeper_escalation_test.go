package deadnodesweeper

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestDeadNodeSweeperBranchBEscalatesCritical(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")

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

	stuckStateful := stuckTerminatingPod("db", "pg-0", "w1", 20*time.Minute)
	stuckStateful.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-0"},
		},
	}}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-rwo"},
	}

	cs := fake.NewSimpleClientset(
		unknownNode("w1", 45*time.Minute),
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckStateful,
		pvWithModes("pv-rwo", corev1.ReadWriteOnce),
		pvc,
	)
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s.queue = "dead-node-sweeper"

	if err := s.run(heal.WithPolicy(context.Background(), pol)); err != nil {
		t.Fatal(err)
	}
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].Severity != "critical" || evts[0].GuardrailReason != "unfenced_stateful_blocked" || evts[0].TargetName != "w1" {
		t.Fatalf("expected critical unfenced_stateful_blocked escalation for w1, got %+v", evts)
	}
	if evts[0].Forensics == nil || !strings.Contains(evts[0].Forensics.Snippets["stateful_holders"], "claimed_pvcs=db/data-pg-0") {
		t.Fatalf("expected stateful_holders Forensics bundle on unfenced_stateful_blocked escalation, got %+v", evts[0].Forensics)
	}
}
