// cronjob_allow_runaway_guard.go — the cronjob-allow-runaway-guard check (Wave 8):
// detects non-suspended CronJobs with ConcurrencyPolicy=AllowConcurrent (or the
// empty default) and spec.jobTemplate.spec.activeDeadlineSeconds==nil whose
// status.active pileup reaches >=5 active Jobs sustained >=30m.
//
// Without activeDeadlineSeconds or concurrency caps, a hanging Job on an Allow
// schedule spawns unbounded parallel Jobs until node PIDs, pods, or DB pools
// exhaust.
//
// Emits node_automation_cronjob_allow_runaway{namespace,cronjob} and a
// cooldown-deduped Warning Event (CronJobAllowRunaway). Excess Job cleanup is
// opt-in via NODE_AUTOMATION_CRONJOB_ALLOW_KILL_RUNAWAY=true or CronJob
// annotation passiontech.dev/allow-kill-runaway="true", UID-deleting the
// oldest excess active Jobs while preserving the 2 newest active Jobs under
// HealAllowed (maintenance mutex + cooldown + per-sweep cap).
package watchdogs

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCronJobAllowRunawayGuard is the registry check name for cronjob-allow-runaway-guard.
	CheckNameCronJobAllowRunawayGuard = "cronjob-allow-runaway-guard"

	cjAllowMinActive          = 5
	cjAllowKeepNewest         = 2
	cjAllowMinAge             = 30 * time.Minute
	cjAllowHealCooldown       = 30 * time.Minute
	cjAllowEventCooldown      = time.Hour
	cjAllowMaxDeletesPerSweep = 10
	cjAllowEventReason        = "CronJobAllowRunaway"

	annoCronJobAllowKillRunaway = "passiontech.dev/allow-kill-runaway"
)

var cjAllowRunawayGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cronjob_allow_runaway",
	Help: "1 while a non-suspended AllowConcurrent CronJob without activeDeadlineSeconds sustains >=5 active Jobs for >=30m — cronjob-allow-runaway-guard.",
}, []string{"namespace", "cronjob"})

func init() {
	ctrlmetrics.Registry.MustRegister(cjAllowRunawayGauge)
}

type cjAllowRunawayGuardCheck struct {
	*probefw.Deps

	killRunaway bool

	seen          state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewCronJobAllowRunawayGuard constructs the cronjob-allow-runaway-guard check,
// resolving env knobs once at construction.
func NewCronJobAllowRunawayGuard(d *probefw.Deps) probefw.Check {
	return &cjAllowRunawayGuardCheck{
		Deps:        d,
		killRunaway: envx.Gate("NODE_AUTOMATION_CRONJOB_ALLOW_KILL_RUNAWAY", false),
	}
}

func (p *cjAllowRunawayGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, cjAllowEventCooldown)
	var rep probefw.SweepReport

	cjList, err := p.AllCronJobs(ctx)
	if err != nil {
		rep.CarryLedger(&p.emitted, "cronjob list error")
		rep.InfraErr(fmt.Errorf("list cronjobs: %w", err))
		return rep.Result(&p.emitted, cjAllowRunawayGauge.DeleteLabelValues,
			"cronjob allow runaway: ", ", ")
	}

	seen := map[string]bool{}
	var healTargets []*batchv1.CronJob

	for i := range cjList {
		cj := &cjList[i]
		if !isAllowRunawayCandidate(cj) {
			continue
		}
		key := cj.Namespace + "/" + cj.Name
		seen[key] = true
		first, tracked := p.seen.Observe(key, now)
		if !tracked || now.Sub(first) < cjAllowMinAge {
			continue
		}

		rep.Flag(cjAllowRunawayGauge, key, []string{cj.Namespace, cj.Name})
		rep.Find(fmt.Sprintf("%s (active=%d)", key, len(cj.Status.Active)))
		p.emitAllowRunawayEvent(ctx, log, cj, now)

		annos := kube.EffectiveAnnos(ctx, cj)
		if p.killRunaway || strings.EqualFold(strings.TrimSpace(annos[annoCronJobAllowKillRunaway]), "true") {
			healTargets = append(healTargets, cj)
		}
	}

	p.seen.Prune(func(key string) bool { return seen[key] })

	if len(healTargets) > 0 {
		p.remediateRunaways(ctx, log, now, &rep, healTargets)
	}

	return rep.Result(&p.emitted, cjAllowRunawayGauge.DeleteLabelValues,
		"cronjob allow runaway: ", ", ")
}

func isAllowRunawayCandidate(cj *batchv1.CronJob) bool {
	if cj.Spec.Suspend != nil && *cj.Spec.Suspend {
		return false
	}
	if cj.Spec.ConcurrencyPolicy != "" && cj.Spec.ConcurrencyPolicy != batchv1.AllowConcurrent {
		return false
	}
	if cj.Spec.JobTemplate.Spec.ActiveDeadlineSeconds != nil {
		return false
	}
	return len(cj.Status.Active) >= cjAllowMinActive
}

func (p *cjAllowRunawayGuardCheck) remediateRunaways(ctx context.Context,
	log logr.Logger, now time.Time, rep *probefw.SweepReport, targets []*batchv1.CronJob) {

	jobList, err := p.AllJobs(ctx)
	if err != nil {
		rep.InfraErr(fmt.Errorf("list jobs for runaway cleanup: %w", err))
		return
	}

	jobsByKey := make(map[string]*batchv1.Job, len(jobList))
	for i := range jobList {
		j := &jobList[i]
		jobsByKey[j.Namespace+"/"+j.Name] = j
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameCronJobAllowRunawayGuard)
	totalDeleted := 0
	for _, cj := range targets {
		if totalDeleted >= cjAllowMaxDeletesPerSweep {
			log.Info("cronjob allow runaway cleanup capped for this sweep",
				"cap", cjAllowMaxDeletesPerSweep)
			break
		}
		excess := collectExcessActiveJobs(cj, jobsByKey)
		if len(excess) == 0 {
			continue
		}

		cjKey := cj.Namespace + "/" + cj.Name
		healKey := probefw.SelfHealKey(CheckNameCronJobAllowRunawayGuard, cjKey)
		proceed, unverifiable := p.HealAllowed(ctx, log, &p.Heals,
			healKey, cjAllowHealCooldown, now)
		switch {
		case unverifiable:
			metrics.IncError(p.Name)
			return
		case !proceed:
			continue
		}

		attempted := false
		delivered := 0
		for _, job := range excess {
			if totalDeleted >= cjAllowMaxDeletesPerSweep {
				break
			}
			prop := metav1.DeletePropagationBackground
			executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    job,
				Action: "delete-runaway-job",
				Now:    now,
			}, func(dctx context.Context) error {
				return p.CS.BatchV1().Jobs(job.Namespace).Delete(dctx, job.Name,
					kube.UIDDeleteOptions(job.UID, prop))
			})
			switch {
			case apierrors.IsNotFound(err) || apierrors.IsConflict(err):
				continue
			case apierrors.IsForbidden(err):
				log.Info("WARN: cronjob allow runaway job delete forbidden (RBAC)",
					"cronjob", cjKey, "job", job.Namespace+"/"+job.Name)
				continue
			case err != nil:
				attempted = true
				metrics.IncError(p.Name)
				log.Error(err, "cronjob allow runaway job delete failed",
					"cronjob", cjKey, "job", job.Namespace+"/"+job.Name)
				continue
			}
			if !executed {
				continue
			}
			attempted = true
			delivered++
			totalDeleted++
			rep.Find("healed: deleted excess job " + job.Namespace + "/" + job.Name + " on " + cjKey)
			log.Info("ACTION: deleted oldest excess active Job on AllowConcurrent CronJob",
				"cronjob", cjKey, "job", job.Namespace+"/"+job.Name)
		}

		if delivered == 0 && !attempted {
			heal.RefundGrant(now)
			continue
		}
		if delivered > 0 {
			p.Heals.Stamp(healKey, now)
		}
	}

	if totalDeleted > 0 {
		p.InvalidateJobs(ctx)
	}
}

func collectExcessActiveJobs(cj *batchv1.CronJob, jobsByKey map[string]*batchv1.Job) []*batchv1.Job {
	var active []*batchv1.Job
	seenJob := map[string]bool{}
	for _, ref := range cj.Status.Active {
		if ref.Name == "" {
			continue
		}
		jKey := cj.Namespace + "/" + ref.Name
		if seenJob[jKey] {
			continue
		}
		job := jobsByKey[jKey]
		if job == nil || job.DeletionTimestamp != nil {
			continue
		}
		if ref.UID != "" && job.UID != ref.UID {
			continue
		}
		if owner := metav1.GetControllerOf(job); owner == nil || owner.UID != cj.UID {
			continue
		}
		seenJob[jKey] = true
		active = append(active, job)
	}

	if len(active) <= cjAllowKeepNewest {
		return nil
	}

	slices.SortFunc(active, func(a, b *batchv1.Job) int {
		at := cjAllowJobStart(a)
		bt := cjAllowJobStart(b)
		if c := at.Compare(bt); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	return active[:len(active)-cjAllowKeepNewest]
}

func cjAllowJobStart(job *batchv1.Job) time.Time {
	if job.Status.StartTime != nil && !job.Status.StartTime.IsZero() {
		return job.Status.StartTime.Time
	}
	return job.CreationTimestamp.Time
}

func (p *cjAllowRunawayGuardCheck) emitAllowRunawayEvent(ctx context.Context,
	log logr.Logger, cj *batchv1.CronJob, now time.Time) {

	key := cj.Namespace + "/" + cj.Name
	ck := probefw.SelfHealKey(CheckNameCronJobAllowRunawayGuard, "event/"+key)
	if p.eventCooldown.CooledDown(ck, cjAllowEventCooldown, now) {
		return
	}
	msg := fmt.Sprintf("AllowConcurrent CronJob %s has %d active Jobs without activeDeadlineSeconds",
		key, len(cj.Status.Active))
	if err := kube.EmitWarningEvent(ctx, p.CS, kube.WarningEvent{
		Name:      kube.TruncatedEventName("cronjob-allow-runaway."+cj.Name, key, now),
		Namespace: cj.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "batch/v1",
			Kind:       "CronJob",
			Namespace:  cj.Namespace,
			Name:       cj.Name,
			UID:        cj.UID,
		},
		Reason:            cjAllowEventReason,
		Note:              msg,
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: cronjob allow runaway event create failed (RBAC?)",
			"cronjob", key, "error", err)
		return
	}
	p.eventCooldown.Stamp(ck, now)
	log.Info("EVENT: CronJobAllowRunaway", "cronjob", key, "active", len(cj.Status.Active))
}
