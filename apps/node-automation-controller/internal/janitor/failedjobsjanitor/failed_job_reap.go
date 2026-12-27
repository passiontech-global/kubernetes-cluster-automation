// failed_job_reap.go — duty 1 of failed-jobs-janitor: the failed-Job
// retention sweep (port of hooks/80-failed-jobs-janitor.sh).
//
// Deletes Jobs stuck in Failed=True for >24h. Safety: only Failed=True
// with a lastTransitionTime older than 24h — Active retries and fresh
// failures (still worth debugging) are kept, Complete/Running are
// never touched. Capped at 50 delete attempts per run to bound churn.
package failedjobsjanitor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)

const (
	failedJobMaxAge    = 24 * time.Hour
	failedJobCap       = 50 // bound delete churn per run
	succeededJobMaxAge = 7 * 24 * time.Hour
	succeededJobCap    = 50 // bound hourly Complete-Job TTL GC churn
)

// failedJobTarget is one vetted Job past retention — everything the
// delete + log lines need carried forward from the filter pass.
type failedJobTarget struct {
	ns, name    string
	uid         types.UID
	ageHours    int
	cronJobName string
	obj         *batchv1.Job
}

func (j *failedJobsJanitor) sweepFailedJobs(ctx context.Context) error {
	log := logf.FromContext(ctx)

	// Streamed pages, not a materialized cluster-wide job slice: the
	// filter pass needs Status.Conditions (metadata-only lists cannot
	// serve it), but it only ever extracts the tiny failedJobTarget
	// tuples — each page's objects die with the page instead of
	// pinning every Job in the cluster until the deletes run.
	var targets []failedJobTarget
	var succeededStandalone []failedJobTarget
	var succeededCronOwned []failedJobTarget
	now := j.now.Now()
	err := kube.ListEach(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.Jobs(j.cs, metav1.NamespaceAll),
		func(page []batchv1.Job) error {
			for i := range page {
				job := &page[i]
				if job.DeletionTimestamp != nil {
					continue // already terminating — a second delete just burns a cap slot
				}
				var failedAt, completeAt *metav1.Time
				for ci := range job.Status.Conditions {
					c := &job.Status.Conditions[ci]
					if c.Status != corev1.ConditionTrue {
						continue
					}
					switch c.Type {
					case batchv1.JobFailed:
						if !c.LastTransitionTime.IsZero() && failedAt == nil {
							failedAt = &c.LastTransitionTime
						}
					case batchv1.JobComplete:
						if !c.LastTransitionTime.IsZero() && completeAt == nil {
							completeAt = &c.LastTransitionTime
						}
					}
				}
				if failedAt != nil {
					if age := now.Sub(failedAt.Time); age > failedJobMaxAge {
						cp := *job
						targets = append(targets, failedJobTarget{
							ns:       job.Namespace,
							name:     job.Name,
							uid:      job.UID,
							ageHours: int(age.Hours()),
							obj:      &cp,
						})
					}
					continue
				}
				if j.succeededJobGCDisabled || job.Spec.TTLSecondsAfterFinished != nil {
					continue
				}
				completedTS := job.Status.CompletionTime
				if completedTS == nil || completedTS.IsZero() {
					completedTS = completeAt
				}
				if completedTS == nil || completedTS.IsZero() {
					continue
				}
				age := now.Sub(completedTS.Time)
				if age <= succeededJobMaxAge {
					continue
				}
				cronName, eligibleOwner := succeededJobOwnerEligible(job.OwnerReferences)
				if !eligibleOwner {
					continue
				}
				cp := *job
				t := failedJobTarget{
					ns:          job.Namespace,
					name:        job.Name,
					uid:         job.UID,
					ageHours:    int(age.Hours()),
					cronJobName: cronName,
					obj:         &cp,
				}
				if cronName != "" {
					succeededCronOwned = append(succeededCronOwned, t)
				} else {
					succeededStandalone = append(succeededStandalone, t)
				}
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("list jobs: %w", err)
	}

	deleted, failed, capped := reap.Sweep(ctx, log, targets, reap.Options[failedJobTarget]{
		// The cap bounds delete attempts (failed deletes churn the
		// apiserver the same way) — leftover targets drain next run.
		Cap: failedJobCap,
		Less: func(a, b failedJobTarget) bool {
			if a.ageHours != b.ageHours {
				return a.ageHours > b.ageHours
			}
			if a.ns != b.ns {
				return a.ns < b.ns
			}
			return a.name < b.name
		},
		LogTarget: func(log logr.Logger, t failedJobTarget) {
			log.Info("DELETE: Failed past retention",
				"job", t.ns+"/"+t.name, "failedForHours", t.ageHours)
		},
		Delete: func(ctx context.Context, t failedJobTarget) error {
			// UID precondition: the listed object is what we vetted — a
			// same-named Job recreated in between must not inherit the
			// delete.
			return reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
				CS:     j.cs,
				Obj:    t.obj,
				Action: "delete-failed-job",
				Now:    now,
			}, func(ctx context.Context) error {
				return j.cs.BatchV1().Jobs(t.ns).Delete(ctx, t.name,
					kube.UIDDeleteOptions(t.uid, metav1.DeletePropagationBackground))
			})
		},
		OnError: reap.DeleteErrorHandler("job",
			func(t failedJobTarget) string { return t.ns + "/" + t.name },
			func() { metrics.IncError(j.queue) }),
	})
	if capped {
		log.Info("SKIP rest: cap reached", "cap", failedJobCap)
	}
	log.Info("sweep done", "deleted", deleted, "failed", failed)

	if !j.succeededJobGCDisabled {
		j.sweepSucceededJobs(ctx, log, succeededStandalone, succeededCronOwned)
	}
	return nil
}

// succeededJobOwnerEligible reports whether a Complete Job is free of a
// non-CronJob controller managing its history. Returns (cronJobName, true)
// for a CronJob-owned Job (caller verifies the CronJob is no longer live),
// ("", true) for an ownerless Job, or ("", false) when another controller
// owns the Job.
func succeededJobOwnerEligible(owners []metav1.OwnerReference) (string, bool) {
	if len(owners) == 0 {
		return "", true
	}
	var cronName string
	for _, ref := range owners {
		if ref.Kind != "CronJob" {
			return "", false
		}
		if cronName == "" {
			cronName = ref.Name
		}
	}
	return cronName, true
}

func (j *failedJobsJanitor) sweepSucceededJobs(ctx context.Context, log logr.Logger,
	standalone, cronOwned []failedJobTarget) {

	targets := standalone
	if len(cronOwned) > 0 {
		cronJobs, err := kube.ListAll(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
			kube.CronJobs(j.cs, metav1.NamespaceAll))
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(j.queue)
			}
			log.Error(err, "list cronjobs failed — skipping CronJob-owned Complete Job GC (fail closed)")
		} else {
			live := make(map[string]bool, len(cronJobs))
			for i := range cronJobs {
				live[cronJobs[i].Namespace+"/"+cronJobs[i].Name] = true
			}
			for _, t := range cronOwned {
				if !live[t.ns+"/"+t.cronJobName] {
					targets = append(targets, t)
				}
			}
		}
	}
	if len(targets) == 0 {
		return
	}
	deleted, failed, capped := reap.Sweep(ctx, log, targets, reap.Options[failedJobTarget]{
		Cap: succeededJobCap,
		Less: func(a, b failedJobTarget) bool {
			if a.ageHours != b.ageHours {
				return a.ageHours > b.ageHours
			}
			if a.ns != b.ns {
				return a.ns < b.ns
			}
			return a.name < b.name
		},
		LogTarget: func(log logr.Logger, t failedJobTarget) {
			log.Info("DELETE: Complete Job without TTL past 7d retention",
				"job", t.ns+"/"+t.name, "completeForHours", t.ageHours)
		},
		Delete: func(ctx context.Context, t failedJobTarget) error {
			return reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
				CS:     j.cs,
				Obj:    t.obj,
				Action: "delete-succeeded-job",
				Now:    j.now.Now(),
			}, func(ctx context.Context) error {
				return j.cs.BatchV1().Jobs(t.ns).Delete(ctx, t.name,
					kube.UIDDeleteOptions(t.uid, metav1.DeletePropagationBackground))
			})
		},
		OnError: reap.DeleteErrorHandler("succeeded-job",
			func(t failedJobTarget) string { return t.ns + "/" + t.name },
			func() { metrics.IncError(j.queue) }),
	})
	if deleted > 0 {
		metrics.SucceededJobsCollectedTotal.Add(float64(deleted))
	}
	if capped {
		log.Info("SKIP rest: succeeded-job GC cap reached", "cap", succeededJobCap)
	}
	log.Info("succeeded-job GC done", "deleted", deleted, "failed", failed)
}
