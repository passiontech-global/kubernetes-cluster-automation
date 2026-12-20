package apiserver

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestAPFQuarantineDSRolloutAmplificationObserveOnlyDefault(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	apfDSRolloutAmpGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
		apfDSRolloutAmpGauge.Reset()
	})

	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	respRate := 200.0 * 1024.0 // 200 KiB/s baseline

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "apiserver_response_sizes") {
			mu.Lock()
			v := respRate
			mu.Unlock()
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "observability", "service_account": "otel-agent"}, Value: v},
				{Labels: map[string]string{"namespace": "observability", "service_account": "old-agent"}, Value: v},
			}
		}
		return nil
	})

	recentDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "otel-agent",
			Namespace:         "observability",
			CreationTimestamp: metav1.NewTime(base.Add(-10 * time.Minute)),
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{ServiceAccountName: "otel-agent"},
			},
		},
	}
	oldDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "old-agent",
			Namespace:         "observability",
			CreationTimestamp: metav1.NewTime(base.Add(-3 * time.Hour)),
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{ServiceAccountName: "old-agent"},
			},
		},
	}

	cs := fake.NewSimpleClientset(recentDS, oldDS)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	var escMu sync.Mutex
	var escalations []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			escMu.Lock()
			escalations = append(escalations, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	d.Policy = pol
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })

	chk := NewAPFQuarantineBreakerCheck(d)

	// Sweep 1: baseline 200 KiB/s -> clean pass, records baseline.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass {
		t.Fatalf("expected clean pass on baseline sweep, got %+v", res1)
	}

	// Sweep 2: 10x jump (2 MiB/s) -> attributes recent DS only, emits Event + Escalate, NO FlowSchema (default false).
	mu.Lock()
	respRate = 2.0 * 1024.0 * 1024.0
	mu.Unlock()
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatalf("expected failure on >=5x DaemonSet rollout amplification, got pass")
	}

	if got := testutil.ToFloat64(apfDSRolloutAmpGauge.WithLabelValues("observability", "otel-agent", "otel-agent")); got != 1 {
		t.Fatalf("expected ds rollout amplification gauge=1 for otel-agent, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_apf_ds_rollout_amplification", map[string]string{
		"namespace": "observability", "daemonset": "old-agent",
	}); m != nil {
		t.Fatalf("expected old DaemonSet (>30m) not to be attributed, got metric %+v", m)
	}
	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	gotEsc := append([]heal.EscalationEvent(nil), escalations...)
	escMu.Unlock()
	if len(gotEsc) != 1 || gotEsc[0].GuardrailReason != "ds_rollout_api_amplification" {
		t.Fatalf("expected 1 ds_rollout_api_amplification escalation, got %+v", gotEsc)
	}

	evs, err := cs.EventsV1().Events("observability").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	foundEvent := false
	for _, ev := range evs.Items {
		if ev.Reason == apfDSRolloutEventReason && ev.Regarding.Kind == "DaemonSet" && ev.Regarding.Name == "otel-agent" {
			foundEvent = true
		}
	}
	if !foundEvent {
		t.Fatalf("expected Warning Event %s for DaemonSet observability/otel-agent", apfDSRolloutEventReason)
	}

	// Default false -> no FlowSchema or PLC created.
	fsName := quarantineFlowSchemaName("observability", "otel-agent")
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no FlowSchema when fast-track disabled, got err=%v", err)
	}
}

func TestAPFQuarantineDSRolloutFastTrackOptInAndCoreExemptions(t *testing.T) {
	apfQuarantineStormGauge.Reset()
	apfQuarantineActiveGauge.Reset()
	apfDSRolloutAmpGauge.Reset()
	t.Cleanup(func() {
		apfQuarantineStormGauge.Reset()
		apfQuarantineActiveGauge.Reset()
		apfDSRolloutAmpGauge.Reset()
	})

	t.Setenv(apfDSRolloutFastTrackEnv, "true")
	t.Setenv("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", "false")
	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	respRate := 200.0 * 1024.0

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "apiserver_response_sizes") {
			mu.Lock()
			v := respRate
			mu.Unlock()
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "monitoring", "service_account": "rogue-telemetry"}, Value: v},
				// Core namespaces MUST remain strictly exempt even on fresh rollout + 10x spike.
				{Labels: map[string]string{"namespace": "kube-system", "service_account": "cilium"}, Value: v},
				{Labels: map[string]string{"namespace": "cilium-system", "service_account": "cilium"}, Value: v},
				{Labels: map[string]string{"namespace": "node-ops", "service_account": "node-host-agent"}, Value: v},
			}
		}
		return nil
	})

	rogueDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "rogue-telemetry",
			Namespace:  "monitoring",
			Generation: 2,
			// Updated via owned pod <30m ago even though DS object itself is older.
			CreationTimestamp: metav1.NewTime(base.Add(-24 * time.Hour)),
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{ServiceAccountName: "rogue-telemetry"},
			},
		},
		Status: appsv1.DaemonSetStatus{ObservedGeneration: 2, UpdatedNumberScheduled: 1},
	}
	roguePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "rogue-telemetry-abc",
			Namespace:         "monitoring",
			CreationTimestamp: metav1.NewTime(base.Add(-5 * time.Minute)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "DaemonSet", Name: "rogue-telemetry"}},
		},
	}
	coreDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "cilium",
			Namespace:         "kube-system",
			CreationTimestamp: metav1.NewTime(base.Add(-5 * time.Minute)),
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{ServiceAccountName: "cilium"},
			},
		},
	}

	cs := fake.NewSimpleClientset(rogueDS, roguePod, coreDS)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewAPFQuarantineBreakerCheck(d)

	// Sweep 1: baseline.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)

	// Sweep 2: 8x jump (1.6 MiB/s) -> fast-tracks FlowSchema on first spike sweep!
	mu.Lock()
	respRate = 1.6 * 1024.0 * 1024.0
	mu.Unlock()
	probetest.FreezeNow(d, base.Add(3*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatalf("expected failure on fast-track rollout spike")
	}

	fsName := quarantineFlowSchemaName("monitoring", "rogue-telemetry")
	fs, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected fast-tracked quarantine FlowSchema %s created on first spike sweep: %v", fsName, err)
	}
	if fs.Annotations[apfQuarantineUntilAnno] == "" {
		t.Fatalf("expected TTL annotation on fast-tracked FlowSchema")
	}

	// Core namespace DS must NOT be quarantined.
	coreFS := quarantineFlowSchemaName("kube-system", "cilium")
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), coreFS, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("core namespace kube-system/cilium must NEVER be quarantined, got err=%v", err)
	}

	// Sweep 3 (3m later): APF 429 throttling drops respRate < 1 MiB/s -> FlowSchema
	// MUST stay held during min-hold dwell (no create/delete flap loop).
	mu.Lock()
	respRate = 100.0 * 1024.0
	mu.Unlock()
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); err != nil {
		t.Fatalf("fast-track FlowSchema must NOT flap-delete when throttling drops respRate < 1 MiB/s during min-hold dwell: %v", err)
	}

	// Sweep 4 (after min-hold dwell elapses with calm traffic): FlowSchema is cleanly removed.
	probetest.FreezeNow(d, base.Add(3*time.Minute+apfDSRolloutMinHold+time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if _, err := cs.FlowcontrolV1().FlowSchemas().Get(context.Background(), fsName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected fast-track FlowSchema deleted after min-hold dwell with calm traffic, got err=%v", err)
	}
}
