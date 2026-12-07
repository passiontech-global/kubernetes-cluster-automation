package probefw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

func TestManagedCheckGaugeAndAbortPreservesLedgers(t *testing.T) {
	t.Parallel()
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "test_managed_check_gauge"}, []string{"item"})
	now := time.Unix(1700000000, 0)
	abortErr := context.DeadlineExceeded

	state := "fail"
	chk := NewManagedCheck(&Deps{Now: func() time.Time { return now }}, CheckSpec{
		Name:            "test-managed",
		Gauge:           g,
		WhyPrefix:       "bad: ",
		FirstSeenMinAge: 5 * time.Minute,
		Run: func(_ context.Context, sc *SweepContext) Result {
			switch state {
			case "abort":
				return Result{Infra: abortErr}
			case "fail":
				_ = sc.Persisted("k1", 0)
				sc.Emit("k1", []string{"alpha"}, "alpha")
			case "clear":
			}
			return sc.Finish()
		},
	})

	res := chk.Run(t.Context())
	if res.Pass || !strings.Contains(res.Why, "bad: alpha") {
		t.Fatalf("expected failure with alpha, got %+v", res)
	}
	if got := testutil.ToFloat64(g.WithLabelValues("alpha")); got != 1 {
		t.Fatalf("expected gauge=1, got %v", got)
	}
	if chk.FirstSeen().Len() != 1 || len(chk.Emitted().Last()) != 1 {
		t.Fatalf("expected both ledgers populated, got fs=%d emitted=%d", chk.FirstSeen().Len(), len(chk.Emitted().Last()))
	}

	// Early abort without sc.Finish() must preserve both FirstSeen and GaugeLedger.
	state = "abort"
	res = chk.Run(t.Context())
	if !errors.Is(res.Infra, abortErr) {
		t.Fatalf("expected abortErr, got %+v", res)
	}
	if got := testutil.ToFloat64(g.WithLabelValues("alpha")); got != 1 {
		t.Fatalf("abort must preserve gauge=1, got %v", got)
	}
	if chk.FirstSeen().Len() != 1 || len(chk.Emitted().Last()) != 1 {
		t.Fatalf("abort must preserve ledgers, got fs=%d emitted=%d", chk.FirstSeen().Len(), len(chk.Emitted().Last()))
	}

	// Clean clear prunes both ledgers and deletes the stale series.
	state = "clear"
	res = chk.Run(t.Context())
	if !res.Pass {
		t.Fatalf("expected pass, got %+v", res)
	}
	if got := testutil.CollectAndCount(g); got != 0 {
		t.Fatalf("expected gauge series deleted, got count=%d", got)
	}
	if chk.FirstSeen().Len() != 0 || len(chk.Emitted().Last()) != 0 {
		t.Fatalf("expected cleared ledgers, got fs=%d emitted=%d", chk.FirstSeen().Len(), len(chk.Emitted().Last()))
	}
}

func TestManagedCheckFirstSeenAndHeavyCadenceAndEvents(t *testing.T) {
	t.Parallel()
	cs := k8sfake.NewClientset()
	now := time.Unix(1700000000, 0)
	runs := 0
	trigger := true

	chk := NewManagedCheck(&Deps{
		Name: "managed-cadence",
		CS:   cs,
		Now:  func() time.Time { return now },
	}, CheckSpec{
		EventCooldown:   30 * time.Minute,
		EventMaxSweep:   5,
		FirstSeenMinAge: 10 * time.Minute,
		HeavyCadence:    &HeavyCadence{Interval: 2 * time.Minute},
		Run: func(ctx context.Context, sc *SweepContext) Result {
			runs++
			if trigger && sc.Persisted("sig1") {
				sc.Events.Emit(ctx, "ev.sig1", k8sevents.WarningEvent{
					Namespace: "default",
					Regarding: corev1.ObjectReference{
						Kind: "Pod", Namespace: "default", Name: "p1",
					},
					Reason: "TestReason",
					Note:   "test message",
				})
				sc.Report.Find("sig1")
			}
			return sc.Finish()
		},
	})

	// t=0: first sight -> tracks in FirstSeen, does not breach yet.
	res := chk.Run(t.Context())
	if !res.Pass || runs != 1 || chk.FirstSeen().Len() != 1 {
		t.Fatalf("t=0 unexpected: res=%+v runs=%d fs=%d", res, runs, chk.FirstSeen().Len())
	}

	// t=+1m: inside HeavyCadence interval -> skipped (runs stays 1).
	now = now.Add(time.Minute)
	res = chk.Run(t.Context())
	if !res.Pass || runs != 1 {
		t.Fatalf("t=1m should hit cadence cache: res=%+v runs=%d", res, runs)
	}

	// t=+11m: past HeavyCadence and FirstSeenMinAge -> breaches and emits 1 event.
	now = now.Add(10 * time.Minute)
	res = chk.Run(t.Context())
	if res.Pass || res.Why != "sig1" || runs != 2 {
		t.Fatalf("t=11m expected fail: res=%+v runs=%d", res, runs)
	}
	evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 {
		t.Fatalf("expected 1 emitted event, got %d err=%v", len(evs.Items), err)
	}

	// t=+14m: breach resolves -> FirstSeen pruned.
	trigger = false
	now = now.Add(3 * time.Minute)
	res = chk.Run(t.Context())
	if !res.Pass || chk.FirstSeen().Len() != 0 {
		t.Fatalf("t=14m expected clean prune: res=%+v fs=%d", res, chk.FirstSeen().Len())
	}
}

func TestManagedCheckPromSweepManagedCarryForward(t *testing.T) {
	t.Parallel()
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "test_managed_prom_gauge"}, []string{"reason"})
	failProm := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failProm {
			http.Error(w, "prom down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"42"]}]}}`))
	}))
	defer srv.Close()

	d := NewDeps("managed-prom", nil, nil, nil, Config{
		Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
		HTTPContent: HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true},
	})
	d.HTTPClient = srv.Client()
	d.promEndpointOverride = srv.URL + "/api/v1/query"
	chk := NewManagedCheck(d, CheckSpec{
		Name:      "managed-prom",
		Gauge:     g,
		WhyPrefix: "prom: ",
		Run: func(ctx context.Context, sc *SweepContext) Result {
			ps := sc.PromSweepManaged(ctx, PromSweepOpts{
				Queries:          []PromSweepQuery{{Name: "q", Query: "up"}},
				QueryErrorReason: "prom unavailable",
			})
			if ps.Skipped() || !ps.OK() {
				return sc.Finish()
			}
			if q := ps.At(0); q.Err == nil && len(q.Samples) > 0 {
				sc.Emit("r1", []string{"hot"}, "hot")
			}
			return sc.Finish()
		},
	})

	// Initial fail sets r1.
	res := chk.Run(t.Context())
	if res.Pass || !strings.Contains(res.Why, "prom: hot") {
		t.Fatalf("expected initial fail, got %+v", res)
	}

	// Prom error carries forward r1 with Infra.
	failProm = true
	res = chk.Run(t.Context())
	if res.Pass || res.Infra == nil || len(chk.Emitted().Last()) != 1 {
		t.Fatalf("expected carried failure with Infra, got %+v last=%v", res, chk.Emitted().Last())
	}
}

func TestManagedCheckSpecNameVsCheckName(t *testing.T) {
	t.Parallel()
	mc := NewManagedCheck(&Deps{Name: "cluster-health-probes"}, CheckSpec{Name: "edge-ingress-differential-probe"})
	if got := mc.CheckName(); got != "cluster-health-probes" {
		t.Fatalf("CheckName() = %q, want cluster-health-probes", got)
	}
	if got := mc.SpecName(); got != "edge-ingress-differential-probe" {
		t.Fatalf("SpecName() = %q, want edge-ingress-differential-probe", got)
	}
	fallback := NewManagedCheck(&Deps{Name: "standalone-mod"}, CheckSpec{})
	if got := fallback.SpecName(); got != "standalone-mod" {
		t.Fatalf("SpecName() fallback = %q, want standalone-mod", got)
	}
}
