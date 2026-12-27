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
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// apiserverRelistStormCheck is the relist-storm detector + relief
// valve.
type apiserverRelistStormCheck struct {
	*probefw.Deps

	// restoreDue/suspended gate restoreSuspendedCronJobs: without
	// them every non-storm sweep would LIST every CronJob
	// cluster-wide just to discover nothing is stamped. restoreDue
	// starts true so a controller restart still finds CronJobs a
	// previous process suspended; suspended flips on the first
	// successful relief patch and re-arms the restore pass.
	restoreDue  bool
	suspended   bool
	watchStream watchStreamGuard
}

// NewAPIServerRelistStormCheck builds the apiserver-relist-storm-breaker check.
func NewAPIServerRelistStormCheck(d *probefw.Deps) probefw.Check {
	c := &apiserverRelistStormCheck{Deps: d, restoreDue: true}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameAPIServerRelistStorm,
		Gauge:           apiserverRelistStormGauge,
		WhyPrefix:       "apiserver relist storm: ",
		JoinSep:         ", ",
		EventCooldown:   relistStormEventCooldown,
		EventMaxSweep:   20,
		FirstSeenMinAge: relistStormMinAge,
		Run:             c.run,
	})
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

// run evaluates the relist-storm signature: watcher churn above
// relistStormWatcherRate AND LIST p99 above
// relistStormListP99Seconds, persisted relistStormMinAge. Past the
// window it emits the offender gauge, fires one deduped Event, and
// runs the CronJob relief pass; on recovery it restores only the
// CronJobs it suspended itself.
func (p *apiserverRelistStormCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	p.watchStream.run(ctx, sc)
	return runAPIServerStormBreaker(ctx, sc, stormBreakerSpec{
		checkName:     CheckNameAPIServerRelistStorm,
		sigQuery1Name: "watchers",
		sigQuery1:     relistStormWatchersQuery,
		sigThreshold1: relistStormWatcherRate,
		sigQuery2Name: "list_p99",
		sigQuery2:     relistStormListP99Query,
		sigThreshold2: relistStormListP99Seconds,
		topQuery:      relistStormTopTalkersQuery,
		topErrLabel:   "relist storm top-talker query",
		topLogMsg:     "WARN: relist storm top-talker query failed — offenders unnamed",
		eventCooldown: relistStormEventCooldown,
		eventNamePref: "apiserver-relist-storm-",
		eventReason:   "APIServerRelistStorm",
		eventFallback: "apiserver relist storm: watcher churn + LIST p99 >5s sustained",
		eventOffender: "apiserver relist storm: top LIST offender %s/%s",
		onRecover: func(ctx context.Context, log logr.Logger, now time.Time) {
			if (p.restoreDue || p.suspended) &&
				p.restoreSuspendedCronJobs(ctx, log, now) {
				p.restoreDue = false
				p.suspended = false
			}
		},
		onStorm: func(ctx context.Context, log logr.Logger, now time.Time) {
			p.suspendOptedInCronJobs(ctx, log, now)
		},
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
		if apierrors.IsForbidden(err) {
			log.V(1).Info("relist storm cronjob list skipped (403)", "error", err)
			return
		}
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
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerRelistStorm)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: relistStormReliefCooldown, Now: now})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return
	case !proceed:
		return
	}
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
			if apierrors.IsForbidden(err) {
				log.V(1).Info("relist storm cronjob suspend skipped (403)",
					"cronjob", cj.Namespace+"/"+cj.Name, "error", err)
				continue
			}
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
		if apierrors.IsForbidden(err) {
			log.V(1).Info("relist storm cronjob restore list skipped (403)", "error", err)
			return true
		}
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
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerRelistStorm)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAPIServerRelistStorm, "cronjob-restore"), Now: now, SkipPartitionGuard: true})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return false
	case !proceed:
		return false
	}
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
			if apierrors.IsForbidden(err) {
				log.V(1).Info("relist storm cronjob restore skipped (403)",
					"cronjob", cj.Namespace+"/"+cj.Name, "error", err)
				ok = false
				continue
			}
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
		p.RefundFleetBudget(ctx, now)
	}
	if restored > 0 {
		// Refresh the CronJob census for checks still to run this sweep
		// whenever at least one restore patch landed.
		p.InvalidateCronJobs(ctx)
	}
	return ok
}
