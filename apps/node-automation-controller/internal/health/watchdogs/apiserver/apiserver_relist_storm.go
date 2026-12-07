// apiserver_relist_storm.go — the apiserver-relist-storm-breaker
// check (apiserver-relist-storm-breaker): the 410-Gone relist storm signature — a flood of
// clients whose watches die (apiserver_terminated_watchers_total
// climbing) while cluster-scoped LIST latency blows past 5s
// (apiserver_request_duration_seconds_bucket p99). Left alone the
// storm feeds itself: every LIST client retries, LISTs get slower,
// more watches time out. Once the signature persists past
// relistStormMinAge the check names the top LIST offenders
// (client/resource labels on the gauge + a deduped cluster Event)
// and suspends the CronJobs that opted in via
// kube.AnnoRelistStormSuspend — the background scanners (popeye)
// that are exactly the LIST-heavy clients a storm cannot afford.
// On recovery only the CronJobs carrying the check's own
// kube.AnnoRelistStormSuspendedBy stamp are unsuspended — a
// CronJob an operator suspended by hand is never resurrected.
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// apiserverRelistStormCheck is the relist-storm detector + relief
// valve.
type apiserverRelistStormCheck struct {
	*probefw.Deps

	// seen tracks the storm signature's first-seen sweep — the
	// persistence window; pruned on recovery so a later storm
	// re-arms.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger — storm pairs that stop
	// breaching get DeleteLabelValues'd rather than leaking a
	// stale 1.
	emitted state.GaugeLedger[string]
	// eventHealed is the in-RAM half of the Event dedupe cooldown —
	// a storm emits ONE cluster event per window, not one per sweep.
	eventHealed state.CooldownSet
	// restoreDue/suspended gate restoreSuspendedCronJobs: without
	// them every non-storm sweep would LIST every CronJob
	// cluster-wide just to discover nothing is stamped. restoreDue
	// starts true so a controller restart still finds CronJobs a
	// previous process suspended; suspended flips on the first
	// successful relief patch and re-arms the restore pass.
	restoreDue bool
	suspended  bool
}

// NewAPIServerRelistStormCheck builds the apiserver-relist-storm-breaker check.
func NewAPIServerRelistStormCheck(d *probefw.Deps) probefw.Check {
	return &apiserverRelistStormCheck{Deps: d, restoreDue: true}
}

const (
	CheckNameAPIServerRelistStorm = "apiserver-relist-storm-breaker"

	// The storm signature needs BOTH halves: watchers dying fast
	// (relist churn) AND cluster-scoped LIST latency past 5s —
	// either alone is routine (a deploy wave kills watches; a big
	// CRD list is slow once).
	relistStormWatcherRate    = 5.0 // terminated watchers/sec over 2m
	relistStormListP99Seconds = 5.0 // LIST p99 latency in seconds
	// The signature must hold this long before relief fires — a
	// scrape flap or a single deploy wave must not suspend CronJobs.
	relistStormMinAge = 10 * time.Minute
	// One cluster Event per window — the storm can last hours.
	relistStormEventCooldown = 30 * time.Minute
	// The CronJob suspend/restore pass re-checks the maintenance
	// mutex at most this often (idempotent patches — the cooldown
	// exists to keep the sweep cheap, not to gate correctness).
	relistStormReliefCooldown = 15 * time.Minute
)

var (
	// apiserver-relist-storm-breaker — 1 per top LIST-offender
	// (client, resource) pair while the storm signature persists.
	apiserverRelistStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apiserver_relist_storm",
		Help: "1 while an apiserver relist storm is active, per top LIST-offender client/resource pair — apiserver-relist-storm-breaker.",
	}, []string{"client", "resource"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(apiserverRelistStormGauge)
}

// relistStormQueries are the three PromQL reads the signature is
// built from: watcher churn, LIST p99 latency, and the top cluster-
// scoped LIST talkers that name the offender.
const (
	relistStormWatchersQuery   = `sum(rate(apiserver_terminated_watchers_total[2m]))`
	relistStormListP99Query    = `histogram_quantile(0.99, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb="LIST"}[5m])))`
	relistStormTopTalkersQuery = `topk(5, sum by (client, resource) ` +
		`(rate(apiserver_request_total{verb="LIST",scope="cluster"}[5m])))`
)

// Run evaluates the relist-storm signature: watcher churn above
// relistStormWatcherRate AND LIST p99 above
// relistStormListP99Seconds, persisted relistStormMinAge. Past the
// window it emits the offender gauge, fires one deduped Event, and
// runs the CronJob relief pass; on recovery it restores only the
// CronJobs it suspended itself.
func (p *apiserverRelistStormCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventHealed.PruneExpired(now, relistStormEventCooldown)
	var rep probefw.SweepReport

	runProm, gateErr := p.ShouldRunAPIServerPromQL(ctx)
	if !runProm {
		if gateErr != nil && !errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			rep.CarryAsInfra(&p.emitted, "prometheus unavailable", gateErr)
			return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
				"apiserver relist storm: ", ", ")
		}
		if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			rep.CarryLedger(&p.emitted, "prometheus unconfigured")
		} else {
			p.seen.Forget("storm")
		}
		return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
			"apiserver relist storm: ", ", ")
	}

	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "watchers", Query: relistStormWatchersQuery},
			{Name: "list_p99", Query: relistStormListP99Query},
		},
		Report: &rep,
		Ledger: &p.emitted,
	})
	if !sw.OK() {
		return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
			"apiserver relist storm: ", ", ")
	}
	watchers := sw.At(0).Samples
	p99 := sw.At(1).Samples

	storm := sumSamples(watchers) > relistStormWatcherRate &&
		sumSamples(p99) > relistStormListP99Seconds
	if !storm {
		p.seen.Forget("storm")
		if (p.restoreDue || p.suspended) &&
			p.restoreSuspendedCronJobs(ctx, log, now) {
			p.restoreDue = false
			p.suspended = false
		}
		return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
			"apiserver relist storm: ", ", ")
	}
	first, _ := p.seen.Observe("storm", now)
	if now.Sub(first) < relistStormMinAge {
		return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
			"apiserver relist storm: ", ", ")
	}

	// Storm proven — name the offenders. The topk query is
	// best-effort: a failure still leaves the storm reported under
	// a "-" pair rather than dropping the signal.
	topSw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "top_talkers", Query: relistStormTopTalkersQuery}},
	})
	if !topSw.OK() && !topSw.Unconfigured {
		log.Info("WARN: relist storm top-talker query failed — offenders unnamed",
			"error", topSw.Err)
		rep.InfraErr(fmt.Errorf("relist storm top-talker query: %w", topSw.Err))
	}
	top := topSw.At(0).Samples
	emitted := false
	for _, s := range top {
		client := s.Label("client")
		resource := s.Label("resource")
		if client == "" {
			client = "-"
		}
		if resource == "" {
			resource = "-"
		}
		key := client + "/" + resource
		rep.Emit(apiserverRelistStormGauge, key, []string{client, resource}, key)
		emitted = true
	}
	if !emitted {
		rep.Emit(apiserverRelistStormGauge, "-/-", []string{"-", "-"}, "-")
	}

	p.emitRelistStormEvent(ctx, log, top, now)
	p.suspendOptedInCronJobs(ctx, log, now)
	return rep.Result(&p.emitted, apiserverRelistStormGauge.DeleteLabelValues,
		"apiserver relist storm: ", ", ")
}

// sumSamples totals a PromQuery result — the scalar queries above
// return at most one sample, but summing keeps a multi-series
// surprise from silently under-reading.
func sumSamples(samples []promq.Sample) float64 {
	total := 0.0
	for _, s := range samples {
		total += s.Value
	}
	return total
}

// emitRelistStormEvent fires ONE deduped Warning event per cooldown
// window naming the top LIST offenders — the on-call breadcrumb a
// metric alone cannot carry (which client is melting the apiserver).
func (p *apiserverRelistStormCheck) emitRelistStormEvent(ctx context.Context,
	log logr.Logger, top []promq.Sample, now time.Time) {

	ck := probefw.SelfHealKey(CheckNameAPIServerRelistStorm, "event")
	msg := "apiserver relist storm: watcher churn + LIST p99 >5s sustained"
	if len(top) > 0 {
		s := top[0]
		msg = fmt.Sprintf("apiserver relist storm: top LIST offender %s/%s",
			s.Label("client"), s.Label("resource"))
	}
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventHealed, relistStormEventCooldown, 20, cmp.Or(p.Name, CheckNameAPIServerRelistStorm), now)
	em.OnError = func() { p.IncError(ctx) }
	em.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      "apiserver-relist-storm-" + now.Format("20060102-150405"),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason: "APIServerRelistStorm",
		Note:   msg,
	})
}

// suspendOptedInCronJobs flips spec.suspend=true on every CronJob
// carrying kube.AnnoRelistStormSuspend="true" — once per relief
// cooldown window, gated on the shared maintenance mutex (fail
// closed: an unverifiable verdict skips the pass entirely). Only
// CronJobs not already suspended get the check's own
// AnnoRelistStormSuspendedBy stamp, so restore never touches a
// manually-suspended or already-running object.
func (p *apiserverRelistStormCheck) suspendOptedInCronJobs(ctx context.Context,
	log logr.Logger, now time.Time) {

	ck := probefw.SelfHealKey(CheckNameAPIServerRelistStorm, "cronjob-relief")
	if p.Heals.CooledDown(ck, relistStormReliefCooldown, now) {
		return
	}
	cjs, err := p.AllCronJobs(ctx)
	if err != nil {
		p.IncError(ctx)
		log.Info("WARN: relist storm cronjob list failed", "error", err)
		return
	}
	// Collect eligible opted-in CronJobs BEFORE consulting the
	// maintenance mutex / fleet heal budget so a cluster with no
	// opted-in CronJobs (or all opted-in CronJobs already suspended)
	// spends zero budget tokens while still stamping the relief
	// cooldown for the window.
	var targets []*batchv1.CronJob
	for i := range cjs {
		cj := &cjs[i]
		// spec.suspend is a *bool — nil means "not suspended" (the
		// API default), so the skip must test the pointed-to value,
		// not nil-ness: `Suspend == nil || *Suspend` skipped EVERY
		// CronJob that never declared suspend explicitly.
		if kube.EffectiveAnno(ctx, cj, kube.AnnoRelistStormSuspend) != "true" ||
			(cj.Spec.Suspend != nil && *cj.Spec.Suspend) ||
			kube.EffectiveAnno(ctx, cj, kube.AnnoRelistStormSuspendedBy) != "" {
			continue
		}
		targets = append(targets, cj)
	}
	if len(targets) == 0 {
		// Nothing patched — no stamp: the relief cooldown marks a
		// DELIVERED relief pass, and stamping an empty pass would
		// suppress the next storm's real suspend for the window.
		return
	}
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: relistStormReliefCooldown, Now: now})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return
	case !proceed:
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerRelistStorm)
	patched := 0
	for _, cj := range targets {
		patch := []byte(fmt.Sprintf(
			`{"spec":{"suspend":true},"metadata":{"annotations":{%q:%q}}}`,
			kube.AnnoRelistStormSuspendedBy,
			now.Format(time.RFC3339)))
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    cj,
			Action: "relist-storm-suspend",
			Now:    now,
			Policy: p.Policy,
		}, func(pctx context.Context) error {
			_, perr := p.CS.BatchV1().CronJobs(cj.Namespace).Patch(pctx,
				cj.Name, types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			p.IncError(ctx)
			log.Error(err, "relist storm cronjob suspend failed",
				"cronjob", cj.Namespace+"/"+cj.Name)
			continue
		}
		if !executed {
			continue
		}
		log.Info("ACTION: suspended cronjob for relist-storm relief",
			"cronjob", cj.Namespace+"/"+cj.Name)
		// Record the landed annotation half on the sweep overlay —
		// a later check reading AnnoRelistStormSuspendedBy through
		// EffectiveAnno sees this stamp instead of the pre-patch
		// snapshot (the spec.suspend half still needs the caller's
		// own bookkeeping — the overlay only tracks annotations).
		kube.RecordAnnoPatch(ctx, cj, patch)
		p.suspended = true
		patched++
	}
	// Stamp the relief cooldown only when the pass DELIVERED at
	// least one suspend — a pass whose every patch failed (or
	// whose gate deferred mid-loop) must not suppress the next
	// storm sweep's retry for the whole window, and refunds its grant.
	if patched > 0 {
		p.Heals.Stamp(ck, now)
		// spec.suspend landed — later checks must see the patched
		// CronJobs, not the pre-patch census.
		p.InvalidateCronJobs(ctx)
	} else {
		p.RefundGrant(ctx, now)
	}
}

// restoreSuspendedCronJobs unsuspends every CronJob carrying the
// check's own AnnoRelistStormSuspendedBy stamp — the storm cleared,
// so the relief window ends. Objects suspended by anyone else (no
// stamp) are left alone by construction. Returns true only when the
// pass completed cleanly — a failed list or patch keeps the caller's
// restoreDue/suspended flags armed so the next sweep retries instead
// of stranding stamped CronJobs suspended forever.
func (p *apiserverRelistStormCheck) restoreSuspendedCronJobs(ctx context.Context,
	log logr.Logger, now time.Time) bool {

	cjs, err := p.AllCronJobs(ctx)
	if err != nil {
		p.IncError(ctx)
		log.Info("WARN: relist storm cronjob restore list failed", "error", err)
		return false
	}
	var targets []*batchv1.CronJob
	for i := range cjs {
		cj := &cjs[i]
		if kube.EffectiveAnno(ctx, cj, kube.AnnoRelistStormSuspendedBy) != "" {
			targets = append(targets, cj)
		}
	}
	if len(targets) == 0 {
		return true
	}
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAPIServerRelistStorm, "cronjob-restore"), Now: now, SkipPartitionGuard: true})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return false
	case !proceed:
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerRelistStorm)
	ok := true
	restored := 0
	for _, cj := range targets {
		patch := []byte(fmt.Sprintf(
			`{"spec":{"suspend":false},"metadata":{"annotations":{%q:null}}}`,
			kube.AnnoRelistStormSuspendedBy))
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    cj,
			Action: "relist-storm-restore",
			Now:    now,
			Policy: p.Policy,
		}, func(pctx context.Context) error {
			_, perr := p.CS.BatchV1().CronJobs(cj.Namespace).Patch(pctx,
				cj.Name, types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			p.IncError(ctx)
			log.Error(err, "relist storm cronjob restore failed",
				"cronjob", cj.Namespace+"/"+cj.Name)
			ok = false
			continue
		}
		if !executed {
			ok = false
			continue
		}
		log.Info("ACTION: restored cronjob after relist-storm relief",
			"cronjob", cj.Namespace+"/"+cj.Name)
		// Record the stamp removal on the sweep overlay — a later
		// check must not resurrect the cleared stamp off the
		// pre-patch snapshot.
		kube.RecordAnnoPatch(ctx, cj, patch)
		restored++
	}
	if restored == 0 {
		p.RefundGrant(ctx, now)
	}
	if restored > 0 {
		// Refresh the CronJob census for checks still to run this sweep
		// whenever at least one restore patch landed.
		p.InvalidateCronJobs(ctx)
	}
	return ok
}
