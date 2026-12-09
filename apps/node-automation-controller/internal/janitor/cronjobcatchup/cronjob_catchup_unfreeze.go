// cronjob-catchup TooManyMissedStarts auto-unfreezer: stamp
// startingDeadlineSeconds on CronJobs the controller permanently
// skipped past the >100-missed-starts cap.
// split from cronjob_catchup.go (see its header for the module contract).
package cronjobcatchup

import (
	"context"
	"errors"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// unfreezeDeadline stamps spec.startingDeadlineSeconds=3600 plus the
// provenance annotation onto a CronJob that crossed the >100-missed
// cap — the controller treats the deadline as "count misses only
// inside the window", so the job schedules again instead of being
// skipped forever. Merge patch: the annotation adds a single key and
// the spec field cannot clobber a concurrent writer's spec edits
// (merge preserves every key not named). A patch failure is
// metered+logged but absorbed — the next sweep retries. Reports
// whether the patch landed so the caller can skip its own catch-up
// spawn this cycle (KCM creates the recovery Job itself).
func (c *cronJobCatchup) unfreezeDeadline(ctx context.Context, log logr.Logger, cj *batchv1.CronJob, now time.Time) (patched, stillMissed bool) {
	// Live quorum confirm: the sweep's CronJob list reads the watch
	// cache (RV="0"), so verify the live object still lacks
	// startingDeadlineSeconds and is not suspended/deleting before
	// patching.
	liveCJ, err := c.cs.BatchV1().CronJobs(cj.Namespace).Get(ctx, cj.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		log.Info("skip: cronjob gone before deadline patch",
			"cronjob", cj.Namespace+"/"+cj.Name)
		return false, false
	}
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			metrics.IncError(c.queue)
			log.Error(err, "live cronjob get failed — deadline patch skipped (fail closed)",
				"cronjob", cj.Namespace+"/"+cj.Name)
		}
		return false, true
	}
	if liveCJ.DeletionTimestamp != nil ||
		(liveCJ.Spec.Suspend != nil && *liveCJ.Spec.Suspend) ||
		liveCJ.Spec.StartingDeadlineSeconds != nil {
		log.Info("skip: live cronjob no longer eligible for deadline patch",
			"cronjob", liveCJ.Namespace+"/"+liveCJ.Name)
		return false, false
	}
	liveSched, ok := c.parseSchedule(log, liveCJ)
	if !ok {
		return false, false
	}
	liveAnchor := liveCJ.CreationTimestamp.Time
	if liveCJ.Status.LastScheduleTime != nil {
		liveAnchor = liveCJ.Status.LastScheduleTime.Time
	}
	if !missedOver100(liveSched, liveAnchor, now) {
		log.Info("skip: live cronjob no longer >100 missed starts",
			"cronjob", liveCJ.Namespace+"/"+liveCJ.Name)
		return false, false
	}

	budgetGranted := false
	if c.verdict != nil || c.dyn != nil {
		proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
			Verdict:            c.verdict,
			CS:                 c.cs,
			Dyn:                c.dyn,
			Key:                "unfreeze/" + liveCJ.Namespace + "/" + liveCJ.Name,
			Now:                now,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			if ctx.Err() == nil {
				metrics.IncError(c.queue)
			}
			return false, true
		}
		if !proceed {
			return false, true
		}
		budgetGranted = true
	}

	// MergePatchAnnosWithFields builds the annotations half and grafts
	// the spec field onto the same doc in one marshal so the provenance
	// stamp and the deadline land in ONE merge patch (merge preserves
	// every key not named, so a concurrent spec writer is not clobbered).
	payload, err := kube.MergePatchAnnosWithFields(
		map[string]any{deadlinePatchedAnno: now.UTC().Format(time.RFC3339)},
		map[string]any{"spec": map[string]any{"startingDeadlineSeconds": deadlinePatchSeconds}},
	)
	if err != nil {
		metrics.IncError(c.queue)
		log.Error(err, "marshal deadline patch",
			"cronjob", liveCJ.Namespace+"/"+liveCJ.Name)
		return false, true
	}
	// Flux-owned CronJobs get their spec reverted by the GitOps
	// reconcile — stamping startingDeadlineSeconds on one is the
	// patch half of a Heal-Revert Loop, so the shared conflict gate
	// decides (report, never fight).
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.cs,
		Obj:           liveCJ,
		Action:        "unfreeze-cronjob-deadline",
		Now:           now,
		FluxKind:      "cronjob",
		FluxKey:       liveCJ.Namespace + "/" + liveCJ.Name,
		BudgetGranted: budgetGranted,
	}, func(ctx context.Context) error {
		_, perr := c.cs.BatchV1().CronJobs(liveCJ.Namespace).Patch(ctx, liveCJ.Name,
			types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			metrics.IncError(c.queue)
			log.Error(err, "startingDeadlineSeconds patch failed",
				"cronjob", liveCJ.Namespace+"/"+liveCJ.Name)
		}
		return false, true
	}
	if !executed {
		return false, true
	}
	log.Info("PATCH: startingDeadlineSeconds=3600 — CronJob crossed the >100 missed-start cap",
		"cronjob", liveCJ.Namespace+"/"+liveCJ.Name,
		"schedule", liveCJ.Spec.Schedule)
	return true, true
}
