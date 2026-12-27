// apiserver_relist_storm_test.go — coverage for the
// apiserver-relist-storm-breaker check: the two-signal storm
// signature (watcher churn AND LIST p99, both above threshold),
// the 10-minute persistence window, the offender gauge + deduped
// cluster Event, the opted-in CronJob suspend/restore pair (only
// check-stamped objects are resurrected), the inconclusive-carry
// posture on query failure, and the "-/-" fallback when the
// top-talker query fails.
package apiserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// relistStormProber wires the shared prober to a fake Prometheus
// answering the three signature queries: watchers/p99 scalars plus
// the topk offender list (nil top = no offender samples).
func relistStormProber(t *testing.T, cs *fake.Clientset,
	watchers, p99 float64, top []probetest.PromTestSample) *probefw.Deps {

	t.Helper()
	srv, _ := probetest.PromTestServer(t,
		func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "terminated_watchers"):
				return []probetest.PromTestSample{{Value: watchers}}
			case strings.Contains(query, "histogram_quantile"):
				return []probetest.PromTestSample{{Value: p99}}
			case strings.Contains(query, "topk"):
				return top
			}
			return nil
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	return p
}

// stormCronJob builds a CronJob in the storm-suspend fixture shapes:
// optIn carries AnnoRelistStormSuspend="true" (suspend must be
// explicitly false — a nil spec.suspend is skipped by design), and
// stampedBy pre-sets AnnoRelistStormSuspendedBy.
func stormCronJob(ns, name string, optIn bool, suspend *bool,
	stampedBy string) *batchv1.CronJob {

	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			Annotations: map[string]string{}},
		Spec: batchv1.CronJobSpec{
			Schedule: "*/5 * * * *", Suspend: suspend},
	}
	if optIn {
		cj.Annotations[kube.AnnoRelistStormSuspend] = "true"
	}
	if stampedBy != "" {
		cj.Annotations[kube.AnnoRelistStormSuspendedBy] = stampedBy
	}
	return cj
}

type relistStormTestHarness struct {
	*apiserverRelistStormCheck
	mc *probefw.ManagedCheck
}

func (h *relistStormTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func (h *relistStormTestHarness) FirstSeen() *state.FirstSeenLedger {
	return h.mc.FirstSeen()
}

// relistStormCheck extracts this check's instance from the prober.
func relistStormCheck(t *testing.T, p *probefw.Deps) *relistStormTestHarness {
	t.Helper()
	c := &apiserverRelistStormCheck{Deps: p, restoreDue: true}
	mc := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:            CheckNameAPIServerRelistStorm,
		Gauge:           apiserverRelistStormGauge,
		WhyPrefix:       "apiserver relist storm: ",
		JoinSep:         ", ",
		EventCooldown:   relistStormEventCooldown,
		EventMaxSweep:   20,
		FirstSeenMinAge: relistStormMinAge,
		Run:             c.run,
	})
	return &relistStormTestHarness{apiserverRelistStormCheck: c, mc: mc}
}

// Quiet metrics — watchers under 5/s or LIST p99 under 5s — never
// arm the signature: the check passes and the seen ledger stays
// empty so a later real storm still gets its full window.
func TestRelistStormQuietPasses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		watchers float64
		p99      float64
	}{
		{"both quiet", 0.5, 0.4},
		{"watchers hot but p99 fine", 42, 1.0},
		{"p99 hot but watchers fine", 1.0, 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset()
			p := relistStormProber(t, cs, tc.watchers, tc.p99, nil)
			base := time.Now()
			probetest.FreezeNow(p, base)
			ch := relistStormCheck(t, p)
			if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
				t.Fatalf("quiet signature failed: %+v", res)
			}
			if keys := probetest.LedgerKeys(ch.FirstSeen()); len(keys) != 0 {
				t.Fatalf("seen ledger armed on a quiet sweep: %v", keys)
			}
		})
	}
}

// The storm signature alone is not enough — it must persist
// relistStormMinAge before the check fails the sweep. The first
// breaching sweep arms the window and still passes.
func TestRelistStormPersistenceWindow(t *testing.T) {
	cs := fake.NewSimpleClientset()
	top := []probetest.PromTestSample{
		{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 30},
	}
	p := relistStormProber(t, cs, 20, 9, top)
	base := time.Now()
	ch := relistStormCheck(t, p)

	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("first breaching sweep must pass inside the window: %+v", res)
	}
	probetest.FreezeNow(p, base.Add(relistStormMinAge-time.Minute))
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("sweep inside the persistence window must pass: %+v", res)
	}
	probetest.FreezeNow(p, base.Add(relistStormMinAge+time.Minute))
	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("storm persisted past relistStormMinAge must fail the check")
	}
	if !strings.Contains(res.Why, "popeye/pods") {
		t.Fatalf("Why = %q, want the offender pair named", res.Why)
	}
	t.Cleanup(func() {
		apiserverRelistStormGauge.DeleteLabelValues("popeye", "pods")
	})
}

// Once proven, the check emits one gauge series per top LIST
// offender and ONE deduped cluster Event per cooldown window —
// the storm can last hours, the event must not.
func TestRelistStormEmitsGaugeAndDedupedEvent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	top := []probetest.PromTestSample{
		{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 30},
		{Labels: map[string]string{"client": "k9s", "resource": "nodes"}, Value: 12},
	}
	p := relistStormProber(t, cs, 20, 9, top)
	base := time.Now()
	ch := relistStormCheck(t, p)
	// Seed the persistence window already elapsed.
	ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, base)
	t.Cleanup(func() {
		apiserverRelistStormGauge.DeleteLabelValues("popeye", "pods")
		apiserverRelistStormGauge.DeleteLabelValues("k9s", "nodes")
	})

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("proven storm must fail the check")
	}
	for _, lv := range [][2]string{{"popeye", "pods"}, {"k9s", "nodes"}} {
		m := probetest.FindMetric(t, "node_automation_apiserver_relist_storm",
			map[string]string{"client": lv[0], "resource": lv[1]})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("offender gauge %v/%v missing", lv[0], lv[1])
		}
	}
	events, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || events.Items[0].Reason != "APIServerRelistStorm" {
		t.Fatalf("storm events = %+v, want one APIServerRelistStorm", events.Items)
	}

	// A second proven sweep inside the event cooldown adds no event.
	probetest.FreezeNow(p, base.Add(time.Minute))
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("still-storming sweep must fail")
	}
	events, _ = cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if len(events.Items) != 1 {
		t.Fatalf("event cooldown leaked: %d events", len(events.Items))
	}
}

// A proven storm suspends every opted-in CronJob (explicit
// spec.suspend=false + the opt-in annotation) and stamps them with
// AnnoRelistStormSuspendedBy; a manually-suspended CronJob and an
// opted-in one already suspended are left alone.
func TestRelistStormSuspendsOptedInCronJobs(t *testing.T) {
	running := ptr.To(false)
	cs := fake.NewSimpleClientset(
		stormCronJob("tools", "scanner", true, running, ""),
		stormCronJob("tools", "manual", false, ptr.To(true), ""),
		stormCronJob("tools", "already-suspended", true, ptr.To(true), ""),
	)
	p := relistStormProber(t, cs, 20, 9,
		[]probetest.PromTestSample{
			{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 30}})
	base := time.Now()
	ch := relistStormCheck(t, p)
	ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, base)
	t.Cleanup(func() {
		apiserverRelistStormGauge.DeleteLabelValues("popeye", "pods")
	})

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("proven storm must fail")
	}
	get := func(name string) *batchv1.CronJob {
		cj, err := cs.BatchV1().CronJobs("tools").Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return cj
	}
	scanner := get("scanner")
	if scanner.Spec.Suspend == nil || !*scanner.Spec.Suspend {
		t.Fatal("opted-in CronJob not suspended")
	}
	if scanner.Annotations[kube.AnnoRelistStormSuspendedBy] == "" {
		t.Fatal("suspended CronJob missing the check's own stamp")
	}
	manual := get("manual")
	if manual.Annotations[kube.AnnoRelistStormSuspendedBy] != "" {
		t.Fatal("manually-suspended CronJob stamped — restore would resurrect it")
	}
	already := get("already-suspended")
	if already.Annotations[kube.AnnoRelistStormSuspendedBy] != "" {
		t.Fatal("already-suspended CronJob re-stamped")
	}
}

// On recovery only the CronJobs carrying the check's own stamp are
// unsuspended — the stamp is removed with the suspend flip, and a
// CronJob suspended by anyone else stays suspended forever.
func TestRelistStormRestoresOnlySelfSuspendedCronJobs(t *testing.T) {
	cs := fake.NewSimpleClientset(
		stormCronJob("tools", "ours", false, ptr.To(true), "2026-11-09T00:00:00Z"),
		stormCronJob("tools", "theirs", false, ptr.To(true), ""),
		stormCronJob("tools", "opted-running", true, ptr.To(false), ""),
	)
	p := relistStormProber(t, cs, 0.1, 0.2, nil) // quiet — storm cleared
	base := time.Now()
	ch := relistStormCheck(t, p)
	probetest.FreezeNow(p, base)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("quiet sweep must pass: %+v", res)
	}
	get := func(name string) *batchv1.CronJob {
		cj, err := cs.BatchV1().CronJobs("tools").Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return cj
	}
	ours := get("ours")
	if ours.Spec.Suspend == nil || *ours.Spec.Suspend {
		t.Fatal("self-suspended CronJob not restored")
	}
	if ours.Annotations[kube.AnnoRelistStormSuspendedBy] != "" {
		t.Fatal("restore left the suspended-by stamp behind")
	}
	if s := get("theirs"); s.Spec.Suspend == nil || !*s.Spec.Suspend {
		t.Fatal("manually-suspended CronJob resurrected by the restore")
	}
	if s := get("opted-running"); s.Spec.Suspend == nil || *s.Spec.Suspend {
		t.Fatal("running opted-in CronJob suspended on a quiet sweep")
	}
}

// A failed signature query is inconclusive, not clear: the check
// reports Infra and carries every held offender tuple forward —
// one scrape flap must not read as "storm resolved" and prune the
// live series (which would also re-arm the persistence window).
func TestRelistStormQueryErrorIsInfraAndCarries(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := relistStormProber(t, cs, 20, 9,
		[]probetest.PromTestSample{
			{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 30}})
	base := time.Now()
	ch := relistStormCheck(t, p)
	ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, base)
	t.Cleanup(func() {
		apiserverRelistStormGauge.DeleteLabelValues("popeye", "pods")
	})

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("proven storm must fail")
	}
	m := probetest.FindMetric(t, "node_automation_apiserver_relist_storm",
		map[string]string{"client": "popeye", "resource": "pods"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("precondition: offender series not emitted")
	}

	// Point the query endpoint at a dead address — both signature
	// reads fail.
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	p.HTTPClient = &http.Client{Timeout: time.Second}
	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Infra == nil {
		t.Fatal("query failure must mark the check infra-failed")
	}
	m = probetest.FindMetric(t, "node_automation_apiserver_relist_storm",
		map[string]string{"client": "popeye", "resource": "pods"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("held offender series pruned by a scrape flap — must carry")
	}
	// And the persistence clock survives: recovery does not re-arm.
	if _, ok := ch.FirstSeen().Seen("storm", base); !ok {
		t.Fatal("inconclusive sweep dropped the storm first-seen")
	}
}

// When the top-talker query fails the storm is still reported —
// under the "-/-" unnamed-offender pair — rather than dropping the
// signal entirely; and empty labels on real samples normalize to
// "-" too.
func TestRelistStormTopTalkerFailureAndEmptyLabels(t *testing.T) {
	newQueryServer := func(t *testing.T, topErr bool,
		top []probetest.PromTestSample) *httptest.Server {

		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "terminated_watchers"):
				fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"20"]}]}}`)
			case strings.Contains(q, "histogram_quantile"):
				fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"9"]}]}}`)
			case strings.Contains(q, "topk"):
				if topErr {
					fmt.Fprint(w, `{"status":"error","error":"query blew up"}`)
					return
				}
				// Reuse the shared renderer shape for the sample list.
				var b strings.Builder
				b.WriteString(`{"status":"success","data":{"resultType":"vector","result":[`)
				for i, s := range top {
					if i > 0 {
						b.WriteString(",")
					}
					b.WriteString(`{"metric":{`)
					first := true
					for k, v := range s.Labels {
						if !first {
							b.WriteString(",")
						}
						first = false
						fmt.Fprintf(&b, "%q:%q", k, v)
					}
					b.WriteString(`},"value":[1,"30"]}`)
				}
				b.WriteString(`]}}`)
				fmt.Fprint(w, b.String())
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("topk failure still reports storm", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		srv := newQueryServer(t, true, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		base := time.Now()
		ch := relistStormCheck(t, p)
		ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
		probetest.FreezeNow(p, base)
		t.Cleanup(func() {
			apiserverRelistStormGauge.DeleteLabelValues("-", "-")
		})

		res := probetest.Drive(t, t.Context(), ch.Deps, ch)
		if res.Pass {
			t.Fatal("storm with a failed topk query must still fail")
		}
		if res.Infra == nil {
			t.Fatal("topk failure must surface as Infra")
		}
		m := probetest.FindMetric(t, "node_automation_apiserver_relist_storm",
			map[string]string{"client": "-", "resource": "-"})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatal("unnamed-offender -/- series missing")
		}
	})

	t.Run("empty labels normalize to dashes", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		srv := newQueryServer(t, false,
			[]probetest.PromTestSample{{Labels: map[string]string{}, Value: 1}})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		base := time.Now()
		ch := relistStormCheck(t, p)
		ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
		probetest.FreezeNow(p, base)
		t.Cleanup(func() {
			apiserverRelistStormGauge.DeleteLabelValues("-", "-")
		})

		if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
			t.Fatal("proven storm must fail")
		}
		m := probetest.FindMetric(t, "node_automation_apiserver_relist_storm",
			map[string]string{"client": "-", "resource": "-"})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatal("empty-label sample did not normalize to -/-")
		}
	})
}

// sumSamples totals every sample — a multi-series surprise must not
// silently under-read the scalar signature.
func TestRelistStormSumSamples(t *testing.T) {
	if got := probefw.SumPromSamples(nil); got != 0 {
		t.Fatalf("SumPromSamples(nil) = %v", got)
	}
	got := probefw.SumPromSamples([]promq.Sample{{Value: 2}, {Value: 3.5}})
	if got != 5.5 {
		t.Fatalf("SumPromSamples = %v, want 5.5", got)
	}
}

// When no CronJob in the cluster is an unsuspended opted-in target,
// suspendOptedInCronJobs stamps the relief cooldown without consulting
// the fleet heal budget.
func TestRelistStormNoOptedInCronJobsSpendsNoBudget(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	cs := fake.NewSimpleClientset()
	p := relistStormProber(t, cs, 20, 9,
		[]probetest.PromTestSample{
			{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 30}})
	base := time.Now()
	ch := relistStormCheck(t, p)
	ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, base)
	t.Cleanup(func() {
		apiserverRelistStormGauge.DeleteLabelValues("popeye", "pods")
	})

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("proven storm must fail")
	}
	proceed, unverifiable := heal.Gate(t.Context(), logr.Discard(), nil, cs, probetest.OpDyn(), "probe", base)
	if !proceed || unverifiable {
		t.Fatalf("relist storm with 0 opted-in CronJobs spent a budget token: Gate = (%v,%v)",
			proceed, unverifiable)
	}
}

func TestRelistStormRestoreDeferredDuringMaintenance(t *testing.T) {
	now := time.Now()
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-drain"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       corev1.TaintNodeUnschedulable,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: &metav1.Time{Time: now.Add(-5 * time.Minute)},
			}},
		},
	}
	cs := fake.NewSimpleClientset(
		cordoned,
		stormCronJob("tools", "ours", false, ptr.To(true), "2026-11-09T00:00:00Z"),
	)
	p := relistStormProber(t, cs, 0.1, 0.2, nil)
	ch := relistStormCheck(t, p)
	probetest.FreezeNow(p, now)
	ch.suspended = true
	ch.restoreDue = true

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("clean sweep must pass: %+v", res)
	}
	if !ch.suspended || !ch.restoreDue {
		t.Fatal("deferred restore must keep suspended/restoreDue armed for retry")
	}
	ours, _ := cs.BatchV1().CronJobs("tools").Get(t.Context(), "ours", metav1.GetOptions{})
	if ours.Spec.Suspend == nil || !*ours.Spec.Suspend {
		t.Fatal("restore mutated CronJob while maintenance mutex was held")
	}
}

func TestRelistStormRefundsBudgetWhenPatchedZero(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	cj := stormCronJob("tools", "popeye", true, nil, "")
	cs := fake.NewSimpleClientset(cj)
	p := relistStormProber(t, cs, 20, 9, nil)
	ch := relistStormCheck(t, p)
	ch.FirstSeen().Seed("storm", now.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, now)

	heal.ConfigureDryRun(false, map[string]bool{CheckNameAPIServerRelistStorm: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	_ = probetest.Drive(t, t.Context(), ch.Deps, ch)
	heal.ConfigureDryRun(false, nil)

	got, _ := cs.BatchV1().CronJobs("tools").Get(t.Context(), "popeye", metav1.GetOptions{})
	if got.Spec.Suspend != nil && *got.Spec.Suspend {
		t.Fatal("dry-run must not suspend CronJob")
	}
	if proceed, _ := ch.HealAllowed(probetest.SweepCtx(t.Context(), ch.Deps), logr.Discard(), heal.GateOpts{Key: "verify-budget", Cooldown: time.Minute, Now: now}); !proceed {
		t.Fatal("relist-storm suspend with patched==0 leaked fleet budget grant")
	}
}

type relistRTFunc func(*http.Request) (*http.Response, error)

func (f relistRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRelistStormPromUnconfiguredVsCircuitOpen(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Unconfigured Prometheus -> clean skip without InfraErr.
	pUnconf := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	pUnconf.Cfg.HTTPContent.URL = ""
	chUnconf := relistStormCheck(t, pUnconf)
	probetest.FreezeNow(pUnconf, base)
	if res := probetest.Drive(t, t.Context(), chUnconf.Deps, chUnconf); !res.Pass || res.Infra != nil {
		t.Fatalf("unconfigured Prom must pass cleanly without InfraErr, got %+v", res)
	}

	// Active storm followed by errPromCircuitOpen -> carries gauge and sets InfraErr.
	p := relistStormProber(t, fake.NewSimpleClientset(), 20, 9, []probetest.PromTestSample{{
		Labels: map[string]string{"client": "c1", "resource": "pods"},
		Value:  10,
	}})
	ch := relistStormCheck(t, p)
	ch.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatalf("expected storm FAIL, got %+v", res)
	}

	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: relistRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctx := probetest.SweepCtx(t.Context(), ch.Deps)
	for i := range 3 {
		_, _ = p.PromQuery(sctx, "up{r=\""+string(rune('a'+i))+"\"}")
	}
	res := ch.Run(sctx)
	if res.Pass || res.Infra == nil || !strings.Contains(res.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected carried FAIL with circuit-open InfraErr, got %+v", res)
	}
	if !apiserverRelistStormGauge.DeleteLabelValues("c1", "pods") {
		t.Fatal("expected carried relist storm gauge on circuit-open")
	}
}

func TestRelistStormRestoreBypassesPartitionGuard(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pol := apiserverFrozenPartitionPolicy(base)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	cs := fake.NewSimpleClientset(
		stormCronJob("tools", "ours", false, ptr.To(true), "2026-11-09T00:00:00Z"),
	)
	p := relistStormProber(t, cs, 0.1, 0.2, nil)
	p.Policy = pol
	probetest.FreezeNow(p, base)

	ch := relistStormCheck(t, p)
	ch.suspended = true
	ch.restoreDue = true

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("expected quiet restore Pass, got %+v", res)
	}
	ours, err := cs.BatchV1().CronJobs("tools").Get(t.Context(), "ours", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ours.Spec.Suspend == nil || *ours.Spec.Suspend {
		t.Fatal("expected relist-storm restore to unsuspend CronJob despite frozen PartitionGuard")
	}
	if ours.Annotations[kube.AnnoRelistStormSuspendedBy] != "" {
		t.Fatalf("expected AnnoRelistStormSuspendedBy cleared, got %+v", ours.Annotations)
	}
	if ch.restoreDue || ch.suspended {
		t.Fatalf("expected restoreDue/suspended cleared after restore, got restoreDue=%v suspended=%v", ch.restoreDue, ch.suspended)
	}
}

func TestRelistStormPerObject403ContinuesAndKeepsRestoreArmed(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Suspend loop: 403 on first CronJob must continue and suspend the second.
	csSusp := fake.NewSimpleClientset(
		stormCronJob("alpha", "cj-deny", true, ptr.To(false), ""),
		stormCronJob("beta", "cj-allow", true, ptr.To(false), ""),
	)
	csSusp.PrependReactor("patch", "cronjobs", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetName() == "cj-deny" {
			return true, nil, apierrors.NewForbidden(batchv1.Resource("cronjobs"), "cj-deny", errors.New("rbac"))
		}
		return false, nil, nil
	})
	pSusp := relistStormProber(t, csSusp, 20, 9, []probetest.PromTestSample{{
		Labels: map[string]string{"client": "c1", "resource": "pods"},
		Value:  10,
	}})
	chSusp := relistStormCheck(t, pSusp)
	chSusp.FirstSeen().Seed("storm", base.Add(-relistStormMinAge-time.Minute))
	probetest.FreezeNow(pSusp, base)
	_ = probetest.Drive(t, t.Context(), chSusp.Deps, chSusp)
	gotAllow, err := csSusp.BatchV1().CronJobs("beta").Get(t.Context(), "cj-allow", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotAllow.Spec.Suspend == nil || !*gotAllow.Spec.Suspend {
		t.Fatal("expected cj-allow suspended despite 403 on cj-deny")
	}

	// Restore loop: 403 on first CronJob must continue to restore second AND keep restoreDue armed.
	csRest := fake.NewSimpleClientset(
		stormCronJob("alpha", "cj-deny", false, ptr.To(true), "2026-11-09T00:00:00Z"),
		stormCronJob("beta", "cj-allow", false, ptr.To(true), "2026-11-09T00:00:00Z"),
	)
	csRest.PrependReactor("patch", "cronjobs", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetName() == "cj-deny" {
			return true, nil, apierrors.NewForbidden(batchv1.Resource("cronjobs"), "cj-deny", errors.New("rbac"))
		}
		return false, nil, nil
	})
	pRest := relistStormProber(t, csRest, 0.1, 0.2, nil)
	probetest.FreezeNow(pRest, base)
	chRest := relistStormCheck(t, pRest)
	chRest.suspended = true
	chRest.restoreDue = true
	_ = probetest.Drive(t, t.Context(), chRest.Deps, chRest)
	gotRest, _ := csRest.BatchV1().CronJobs("beta").Get(t.Context(), "cj-allow", metav1.GetOptions{})
	if gotRest.Spec.Suspend == nil || *gotRest.Spec.Suspend {
		t.Fatal("expected cj-allow restored despite 403 on cj-deny")
	}
	if !chRest.restoreDue {
		t.Fatal("expected restoreDue to remain armed when cj-deny returned 403")
	}
}
