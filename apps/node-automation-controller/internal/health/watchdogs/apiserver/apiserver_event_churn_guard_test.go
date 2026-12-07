// apiserver_event_churn_guard_test.go — coverage for apiserver-event-churn-guard:
// core/v1 Event count & top (involvedObject, reason) flooders, PromQL
// UPDATE/PATCH write-churn attribution, graceful Prometheus unavailability via
// CarryLedger, deduped Warning Event, and opt-in emergency GC preserving recent
// Warning events with 500/sweep cap and cooldown.
package apiserver

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type eventChurnTestHarness struct {
	*apiserverEventChurnGuardCheck
	mc *probefw.ManagedCheck
}

func (h *eventChurnTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newEventChurnTestHarness(d *probefw.Deps) *eventChurnTestHarness {
	c := &apiserverEventChurnGuardCheck{
		Deps:           d,
		gcEnabled:      envx.Gate("NODE_AUTOMATION_EVENT_STORM_GC_ENABLED", true),
		totalThreshold: eventChurnTotalThreshold,
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameAPIServerEventChurnGuard,
		WhyPrefix:     "apiserver event churn: ",
		JoinSep:       ", ",
		EventCooldown: eventChurnEventCooldown,
		EventMaxSweep: 20,
		Run:           c.run,
	})
	return &eventChurnTestHarness{apiserverEventChurnGuardCheck: c, mc: mc}
}

func makeCoreEvent(ns, name, evType, reason, invKind, invNS, invName string, ts time.Time, count int32) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(ts),
		},
		Type:          evType,
		Reason:        reason,
		Count:         count,
		LastTimestamp: metav1.NewTime(ts),
		InvolvedObject: corev1.ObjectReference{
			Kind:      invKind,
			Namespace: invNS,
			Name:      invName,
		},
	}
}

func TestAPIServerEventChurnPromQLAndCarryLedger(t *testing.T) {
	eventChurnFlooderGauge.Reset()
	eventChurnWriteChurnGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("Prometheus unavailable with empty ledger passes cleanly", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			makeCoreEvent("apps", "ev-1", corev1.EventTypeNormal, "Pulled", "Pod", "apps", "web-1", base.Add(-time.Minute), 1),
		)
		d := probetest.NewDeps(cs, probetest.OpDyn()) // default dead Prom endpoint
		probetest.FreezeNow(d, base)
		chk := newEventChurnTestHarness(d)
		if chk.totalThreshold != 20000 || !chk.gcEnabled {
			t.Fatalf("unexpected defaults: threshold=%d gcEnabled=%v", chk.totalThreshold, chk.gcEnabled)
		}

		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("healthy cluster with Prom unavailable must pass: %+v", res)
		}
	})

	t.Run("PromQL write-churn flags, carries on Prom outage, and prunes on recovery", func(t *testing.T) {
		promUp := true
		breach := true
		srv, lastQ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if !promUp {
				return nil
			}
			if !breach {
				return nil
			}
			return []probetest.PromTestSample{
				{Labels: map[string]string{"resource": "pods", "client": "argocd-ctrl"}, Value: 12.5},
			}
		})

		cs := fake.NewSimpleClientset()
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		probetest.FreezeNow(d, base)
		chk := NewAPIServerEventChurnGuard(d)

		// Sweep 1: PromQL detects write churn.
		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass {
			t.Fatal("expected FAIL on write-churn breach")
		}
		if *lastQ != eventChurnWriteQuery ||
			!strings.Contains(*lastQ, `verb=~"PUT|PATCH"`) ||
			!strings.Contains(*lastQ, `resource!="leases"`) ||
			!strings.Contains(*lastQ, `sum by (resource, client)`) {
			t.Fatalf("unexpected PromQL query: %q", *lastQ)
		}
		if got := testutil.ToFloat64(eventChurnWriteChurnGauge.WithLabelValues("pods", "argocd-ctrl")); got != 12.5 {
			t.Fatalf("write churn gauge = %v, want 12.5", got)
		}

		// Sweep 2: Prometheus goes unreachable -> CarryLedger keeps FAIL & gauge alive.
		d.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass {
			t.Fatal("CarryLedger must keep FAIL while Prom unavailable")
		}
		if got := testutil.ToFloat64(eventChurnWriteChurnGauge.WithLabelValues("pods", "argocd-ctrl")); got != 12.5 {
			t.Fatalf("carried write churn gauge = %v, want 12.5", got)
		}

		// Sweep 3: Prometheus recovers with 0 rate -> clean Pass & gauge pruned.
		breach = false
		d.Cfg.HTTPContent.URL = srv.URL
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		res3 := probetest.Drive(t, t.Context(), d, chk)
		if !res3.Pass {
			t.Fatalf("recovered cluster must pass: %+v", res3)
		}
		if got := testutil.ToFloat64(eventChurnWriteChurnGauge.WithLabelValues("pods", "argocd-ctrl")); got != 0 {
			t.Fatalf("pruned write churn gauge = %v, want 0", got)
		}
	})
}

func TestAPIServerEventChurnFlooderAndEmergencyGC(t *testing.T) {
	eventChurnFlooderGauge.Reset()
	eventChurnWriteChurnGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("detects flooders and preserves recent Warning events when GC default-on enabled", func(t *testing.T) {
		var objs []runtime.Object
		// 550 old Normal events (>15m) -> exceed 500/sweep cap and test cap enforcement.
		for i := 0; i < 550; i++ {
			objs = append(objs, makeCoreEvent("apps", fmt.Sprintf("norm-old-%03d", i),
				corev1.EventTypeNormal, "Scheduled", "Pod", "apps", "noisy-pod",
				base.Add(-30*time.Minute-time.Duration(i)*time.Second), 1))
		}
		// 2 duplicate old Warning events (>15m) -> oldest deleted, newest preserved.
		objs = append(objs,
			makeCoreEvent("apps", "warn-old-dup-1", corev1.EventTypeWarning, "BackOff", "Pod", "apps", "crash-pod", base.Add(-40*time.Minute), 1),
			makeCoreEvent("apps", "warn-old-dup-2", corev1.EventTypeWarning, "BackOff", "Pod", "apps", "crash-pod", base.Add(-20*time.Minute), 1),
		)
		// Recent Warning event (<=15m) -> MUST be preserved.
		objs = append(objs,
			makeCoreEvent("apps", "warn-recent", corev1.EventTypeWarning, "FailedMount", "Pod", "apps", "stuck-pod", base.Add(-5*time.Minute), 1),
		)

		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := newEventChurnTestHarness(d)
		if !chk.gcEnabled {
			t.Fatal("expected NODE_AUTOMATION_EVENT_STORM_GC_ENABLED default true")
		}
		chk.totalThreshold = 100 // lower threshold for fast unit test

		deleted := 0
		cs.PrependReactor("delete", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			deleted++
			return false, nil, nil
		})

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL on event storm")
		}
		if deleted != eventChurnGCMaxDeletesPerSweep {
			t.Fatalf("deleted = %d, want cap %d", deleted, eventChurnGCMaxDeletesPerSweep)
		}
		// Recent Warning event must still exist!
		if _, err := cs.CoreV1().Events("apps").Get(t.Context(), "warn-recent", metav1.GetOptions{}); err != nil {
			t.Fatalf("recent Warning event was deleted: %v", err)
		}
		// Newest old Warning event (warn-old-dup-2) must be preserved; oldest (warn-old-dup-1) was older so eligible.
		if _, err := cs.CoreV1().Events("apps").Get(t.Context(), "warn-old-dup-2", metav1.GetOptions{}); err != nil {
			t.Fatalf("newest representative of old Warning group was deleted: %v", err)
		}
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Pod/apps", "Scheduled")); got != 550 {
			t.Fatalf("flooder gauge = %v, want 550", got)
		}
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Pod/apps/noisy-pod", "Scheduled")); got != 0 {
			t.Fatalf("unnormalized flooder gauge = %v, want 0", got)
		}
		if !strings.Contains(res.Why, "Pod/apps/noisy-pod") {
			t.Fatalf("finding must preserve full Kind/ns/name, got %q", res.Why)
		}

		// Warning Event emitted in default for cluster-scoped Namespace regarding.
		evs, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != eventChurnEventReason {
			t.Fatalf("expected 1 APIServerEventChurn Warning Event, got %+v", evs.Items)
		}
		if !strings.Contains(evs.Items[0].Note, "Pod/apps/noisy-pod") {
			t.Fatalf("Warning Event note must preserve full Kind/ns/name, got %q", evs.Items[0].Note)
		}

		// Cooldown check: immediate second sweep at +2m must NOT delete again.
		probetest.FreezeNow(d, base.Add(2*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if deleted != eventChurnGCMaxDeletesPerSweep {
			t.Fatalf("cooldown violated: deleted grew to %d", deleted)
		}
	})

	t.Run("GC disabled explicitly via false does not delete events", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_EVENT_STORM_GC_ENABLED", "false")
		var objs []runtime.Object
		for i := 0; i < 210; i++ {
			objs = append(objs, makeCoreEvent("apps", fmt.Sprintf("ev-%03d", i),
				corev1.EventTypeNormal, "Pulled", "Pod", "apps", "flood-pod", base.Add(-time.Hour), 1))
		}
		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := newEventChurnTestHarness(d)
		if chk.gcEnabled {
			t.Fatal("expected gcEnabled=false when opted out")
		}
		chk.totalThreshold = 100

		deleted := 0
		cs.PrependReactor("delete", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			deleted++
			return false, nil, nil
		})
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL")
		}
		if deleted != 0 {
			t.Fatalf("GC disabled via false deleted %d events", deleted)
		}
	})

	t.Run("normalizes involved_object cardinality without GaugeLedger collision and uses bounded page size", func(t *testing.T) {
		eventChurnFlooderGauge.Reset()
		if opts := eventChurnListOpts(); opts.Limit != probefw.HealthListPageSize || opts.ResourceVersion != "0" {
			t.Fatalf("eventChurnListOpts = %+v, want Limit=%d ResourceVersion=0", opts, probefw.HealthListPageSize)
		}

		var objs []runtime.Object
		for i := 0; i < 210; i++ {
			objs = append(objs, makeCoreEvent("apps", fmt.Sprintf("pod-a-%03d", i),
				corev1.EventTypeNormal, "Scheduled", "Pod", "apps", "ephemeral-pod-a", base.Add(-2*time.Minute), 1))
		}
		for i := 0; i < 205; i++ {
			objs = append(objs, makeCoreEvent("apps", fmt.Sprintf("pod-b-%03d", i),
				corev1.EventTypeNormal, "Scheduled", "Pod", "apps", "ephemeral-pod-b", base.Add(-time.Minute), 1))
		}
		for i := 0; i < 202; i++ {
			objs = append(objs, makeCoreEvent("default", fmt.Sprintf("node-%03d", i),
				corev1.EventTypeWarning, "NodeNotReady", "Node", "", "worker-1", base.Add(-time.Minute), 1))
		}

		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := newEventChurnTestHarness(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL on flooders")
		}
		// Both ephemeral pods aggregate onto normalized ("Pod/apps", "Scheduled") = 415; Node collapses to "Node".
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Pod/apps", "Scheduled")); got != 415 {
			t.Fatalf("normalized Pod/apps gauge = %v, want 415", got)
		}
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Node", "NodeNotReady")); got != 202 {
			t.Fatalf("normalized Node gauge = %v, want 202", got)
		}
		for _, want := range []string{"Pod/apps/ephemeral-pod-a", "Pod/apps/ephemeral-pod-b", "Node/worker-1"} {
			if !strings.Contains(res.Why, want) {
				t.Fatalf("finding %q missing full object %q", res.Why, want)
			}
		}

		// When pod-b drops out of events, pod-a keeps ("Pod/apps", "Scheduled") alive without collision delete.
		var objs2 []runtime.Object
		for i := 0; i < 210; i++ {
			objs2 = append(objs2, makeCoreEvent("apps", fmt.Sprintf("pod-a-%03d", i),
				corev1.EventTypeNormal, "Scheduled", "Pod", "apps", "ephemeral-pod-a", base.Add(-2*time.Minute), 1))
		}
		cs2 := fake.NewSimpleClientset(objs2...)
		d2 := probetest.NewDeps(cs2, probetest.OpDyn())
		probetest.FreezeNow(d2, base.Add(time.Minute))
		chk.Deps = d2
		res2 := probetest.Drive(t, t.Context(), d2, chk)
		if res2.Pass {
			t.Fatal("expected FAIL on remaining flooder")
		}
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Pod/apps", "Scheduled")); got != 210 {
			t.Fatalf("remaining Pod/apps gauge = %v, want 210", got)
		}
		if got := testutil.ToFloat64(eventChurnFlooderGauge.WithLabelValues("Node", "NodeNotReady")); got != 0 {
			t.Fatalf("stale Node gauge = %v, want 0", got)
		}
	})

	t.Run("prorates long-lived recurring events and tracks intra-window burst deltas", func(t *testing.T) {
		eventChurnFlooderGauge.Reset()
		eventChurnWriteChurnGauge.Reset()

		// Simulate a 62h-old single Event with Count=1223 firing every ~3m:
		// lifetime count exceeds 1000, but 30m rate is ~10 — must NOT trip flooder.
		longLived := makeCoreEvent("kube-system", "vmi3507437.long",
			corev1.EventTypeWarning, "FailedNetworkChecks", "Node", "", "vmi3507437",
			base.Add(-time.Minute), 1223)
		longLived.FirstTimestamp = metav1.NewTime(base.Add(-62 * time.Hour))
		longLived.CreationTimestamp = metav1.NewTime(base.Add(-62 * time.Hour))

		cs := fake.NewSimpleClientset(longLived)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := newEventChurnTestHarness(d)

		res1 := probetest.Drive(t, t.Context(), d, chk)
		if !res1.Pass {
			t.Fatalf("long-lived 62h event at ~10 hits/30m must not trigger flooder: %+v", res1)
		}

		// Sweep 2 at +5m with +1100 sudden burst on the same long-lived Event MUST trigger via delta tracking.
		burst := longLived.DeepCopy()
		burst.Count = 2323
		burst.LastTimestamp = metav1.NewTime(base.Add(4 * time.Minute))
		if _, err := cs.CoreV1().Events("kube-system").Update(t.Context(), burst, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("update burst event: %v", err)
		}
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass {
			t.Fatal("expected FAIL when long-lived event bursts +1100 within 5m")
		}
		if !strings.Contains(res2.Why, "FailedNetworkChecks") {
			t.Fatalf("unexpected burst finding: %q", res2.Why)
		}

		// Fresh event (<30m old) with Count=1200 MUST still trigger on first sweep.
		freshBurst := makeCoreEvent("apps", "fresh-burst",
			corev1.EventTypeWarning, "BackOff", "Pod", "apps", "crasher",
			base.Add(9*time.Minute), 1200)
		freshBurst.FirstTimestamp = metav1.NewTime(base.Add(2 * time.Minute))
		freshBurst.CreationTimestamp = metav1.NewTime(base.Add(2 * time.Minute))
		cs3 := fake.NewSimpleClientset(freshBurst)
		d3 := probetest.NewDeps(cs3, probetest.OpDyn())
		probetest.FreezeNow(d3, base.Add(10*time.Minute))
		chk3 := newEventChurnTestHarness(d3)
		res3 := probetest.Drive(t, t.Context(), d3, chk3)
		if res3.Pass {
			t.Fatal("expected FAIL on fresh 1200-hit burst within 30m")
		}
		if !strings.Contains(res3.Why, "recent=1200") {
			t.Fatalf("expected full recent=1200 on fresh burst, got %q", res3.Why)
		}
	})
}
