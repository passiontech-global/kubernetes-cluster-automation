package cronjobcatchup

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/robfig/cron/v3"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	typedbatchv1 "k8s.io/client-go/kubernetes/typed/batch/v1"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders (cc-prefixed)
// ---------------------------------------------------------------------------

// ccCronJob builds an opted-in CronJob with a JobTemplate worth
// checking for clone fidelity.
func ccCronJob(ns, name, schedule string, lastSchedule *metav1.Time) *batchv1.CronJob {
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			Annotations: map[string]string{catchupAnno: "true"},
			// A real CronJob always carries a creation timestamp —
			// stale() anchors the missed-tick math on it when
			// lastScheduleTime is nil.
			CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Hour)),
		},
		Spec: batchv1.CronJobSpec{
			Schedule: schedule,
			JobTemplate: batchv1.JobTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      map[string]string{"app": "nightly"},
					Annotations: map[string]string{"team": "ops"},
				},
				Spec: batchv1.JobSpec{
					BackoffLimit: ptr.To(int32(2)),
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							RestartPolicy: corev1.RestartPolicyNever,
							Containers:    []corev1.Container{{Name: "c", Image: "img:1"}},
						},
					},
				},
			},
		},
		Status: batchv1.CronJobStatus{LastScheduleTime: lastSchedule},
	}
}

func ccJobCount(t *testing.T, cs *fake.Clientset, ns string) int {
	t.Helper()
	jobs, err := cs.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return len(jobs.Items)
}

func newCatchup(cs *fake.Clientset) *cronJobCatchup {
	return &cronJobCatchup{cs: cs}
}

// newCatchupAt pins the clock seam so staleness against a real cron
// schedule is deterministic.
func newCatchupAt(cs *fake.Clientset, now time.Time) *cronJobCatchup {
	return &cronJobCatchup{cs: cs, now: func() time.Time { return now }}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// A stale CronJob without the opt-in annotation is left alone —
// backlog replay is only safe for jobs known to be idempotent.
func TestCronJobCatchupNoAnnotationSkips(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	delete(cj.Annotations, catchupAnno)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up job created for a non-opted-in cronjob (%d jobs)", n)
	}
}

// suspend:true is the operator's explicit "do not run" — even an
// opted-in, stale CronJob must not be replayed.
func TestCronJobCatchupSuspendedSkips(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cj.Spec.Suspend = ptr.To(true)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up job created for a suspended cronjob (%d jobs)", n)
	}
}

// nil lastScheduleTime = never scheduled (or status wiped): the
// creation timestamp anchors the missed-tick math — a job created
// 2h ago on a */5 schedule missed its very first tick long past the
// grace bound, so it IS stale. The spawned Job must be a faithful
// JobTemplate clone living in the CronJob's own namespace.
func TestCronJobCatchupNilLastScheduleCreates(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", len(jobs.Items))
	}
	j := jobs.Items[0]
	if !strings.HasPrefix(j.Name, "nightly-catchup-") {
		t.Fatalf("job name %q lacks the <cj>-catchup- prefix", j.Name)
	}
	if j.Namespace != "ops" {
		t.Fatalf("job landed in %q, want the cronjob namespace ops", j.Namespace)
	}
	// JobTemplate metadata cloned + module stamps applied.
	if j.Labels["app"] != "nightly" || j.Annotations["team"] != "ops" {
		t.Fatalf("JobTemplate metadata not cloned: labels=%v annotations=%v",
			j.Labels, j.Annotations)
	}
	if j.Labels[catchupLabel] != "nightly" {
		t.Fatalf("missed-catchup label missing: %v", j.Labels)
	}
	if j.Annotations["cronjob.kubernetes.io/instantiate"] != "manual" {
		t.Fatal("instantiate=manual annotation missing")
	}
	// Spec DeepCopy'd — including the pointer fields.
	if j.Spec.BackoffLimit == nil || *j.Spec.BackoffLimit != 2 {
		t.Fatalf("spec not cloned: backoffLimit=%v", j.Spec.BackoffLimit)
	}
	if len(j.Spec.Template.Spec.Containers) != 1 ||
		j.Spec.Template.Spec.Containers[0].Image != "img:1" {
		t.Fatal("pod template not cloned")
	}
}

// A brand-new opted-in CronJob whose first tick hasn't arrived yet
// is NOT stale: nil lastScheduleTime anchors at creation, and the
// next tick after a 2h-old creation on a daily schedule always lies
// in the future — the job hasn't missed anything. (The old
// nil-==stale rule would have fired an immediate replay.)
func TestCronJobCatchupFreshCronJobNotStale(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "0 3 * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up job created for a cronjob whose first tick hasn't passed (%d jobs)", n)
	}
}

// A CronJob that scheduled recently is healthy — threshold is
// max(2*period, period+30m), and 10m ago is far inside it for an
// hourly job.
func TestCronJobCatchupFreshLastScheduleSkips(t *testing.T) {
	fresh := metav1.NewTime(time.Now().Add(-10 * time.Minute))
	cj := ccCronJob("ops", "hourly", "17 * * * *", &fresh)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up job created for a healthy cronjob (%d jobs)", n)
	}
}

// A stale lastScheduleTime (2h ago on a */5 job, threshold 35m)
// triggers exactly one catch-up.
func TestCronJobCatchupStaleCreates(t *testing.T) {
	stale := metav1.NewTime(time.Now().Add(-2 * time.Hour))
	cj := ccCronJob("ops", "frequent", "*/5 * * * *", &stale)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", n)
	}
}

// An Active Job owned by the CronJob means a scheduled run is in
// flight — a catch-up on top of it would double-fire the workload.
func TestCronJobCatchupActiveOwnedJobSkips(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	active := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ops", Name: "nightly-29381234",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "CronJob",
				Name: "nightly", Controller: ptr.To(true),
			}},
		},
		Status: batchv1.JobStatus{Active: 1},
	}
	cs := fake.NewSimpleClientset(cj, active)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("expected only the owned active job, got %d", n)
	}
}

// A catch-up Job carrying the missed-catchup label younger than 24h
// already covers this CronJob.
func TestCronJobCatchupLabelDedupeSkips(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	prior := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ops",
			Name:              "nightly-catchup-123",
			Labels:            map[string]string{catchupLabel: "nightly"},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Hour)),
		},
	}
	cs := fake.NewSimpleClientset(cj, prior)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("label dedupe failed: %d jobs", n)
	}
}

// The dedupe index keeps the NEWEST labeled Job per CronJob. An old
// catch-up (past the window) lingering beside a fresh one must not
// mask the fresh one — the typed List is name-ascending and unix
// suffixes sort by age, so indexing the FIRST hit indexes the OLDEST
// and the window check passes, spawning a duplicate catch-up (the
// double-fire this fail-closed dedupe exists to prevent).
func TestCronJobCatchupDedupeKeepsNewestLabeledJob(t *testing.T) {
	now := time.Now()
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	stale := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ops",
			Name:              "nightly-catchup-100",
			Labels:            map[string]string{catchupLabel: "nightly"},
			CreationTimestamp: metav1.NewTime(now.Add(-48 * time.Hour)), // past the window
		},
	}
	fresh := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ops",
			Name:              "nightly-catchup-200",
			Labels:            map[string]string{catchupLabel: "nightly"},
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)), // inside the window
		},
	}
	cs := fake.NewSimpleClientset(cj, stale, fresh)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 2 {
		t.Fatalf("fresh labeled Job masked by stale sibling: %d jobs, want 2 (no duplicate catch-up)", n)
	}
}

// The in-memory daily cap holds even when the created catch-up Job is
// gone — the label dedupe alone could not cover a deleted Job.
func TestCronJobCatchupDailyCap(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", n)
	}
	// Simulate the catch-up finishing and being pruned before the
	// next sweep — only the daily cap can block a second spawn.
	jobs, _ := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
	if err := cs.BatchV1().Jobs("ops").Delete(ctx, jobs.Items[0].Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("daily cap failed: %d jobs after the first catch-up was pruned", n)
	}
}

// An unparseable schedule is warned on and skipped — never blocks the
// rest of the sweep and never errors the run.
func TestCronJobCatchupInvalidScheduleSkips(t *testing.T) {
	bad := ccCronJob("ops", "broken", "not-a-cron", nil)
	good := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(bad, good)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatalf("invalid schedule errored the run: %v", err)
	}
	jobs, err := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 || !strings.HasPrefix(jobs.Items[0].Name, "nightly-catchup-") {
		t.Fatalf("expected only the nightly catch-up, got %+v", jobs.Items)
	}
}

// A jobs list failure leaves the dedupe state UNVERIFIABLE — deduped()
// fails CLOSED (the catch-up is deferred, the next sweep retries) and
// meters the failure once. Double-firing a workload is the worse side
// of the bet.
func TestCronJobCatchupDedupeListErrorFailsClosed(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	// The sweep performs exactly one jobs list — fail that one; the
	// assertion's own list afterwards falls through.
	var failed atomic.Bool
	cs.PrependReactor("list", "jobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			if failed.CompareAndSwap(false, true) {
				return true, nil, errors.New("jobs list boom")
			}
			return false, nil, nil
		})
	c := newCatchup(cs)
	c.queue = "cronjob-catchup" // the IncError label the assertion reads
	before := testutil.QueueErrorCount(t, "cronjob-catchup")
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up spawned although the dedupe list failed (%d jobs)", n)
	}
	if got := testutil.QueueErrorCount(t, "cronjob-catchup") - before; got != 1 {
		t.Fatalf("dedupe list failure metered %v times, want 1 (once per sweep)", got)
	}
}

// A Job create failure is metered+logged but does NOT arm the in-memory
// daily cap — the next sweep must retry the spawn.
func TestCronJobCatchupCreateErrorDoesNotArmCap(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	var creates int32
	cs.PrependReactor("create", "jobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&creates, 1)
			return true, nil, errors.New("quota exhausted")
		})
	c := newCatchup(cs)
	for i := 0; i < 2; i++ {
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt32(&creates); got != 2 {
		t.Fatalf("expected a create retry on the second run (cap must stay unarmed), got %d attempts", got)
	}
	if c.lastCatchup.Len() != 0 {
		t.Fatal("daily cap armed despite the failed create")
	}
}

// A JobTemplate carrying no labels/annotations at all: the spawn must
// still stamp the missed-catchup label and the instantiate annotation
// (maps.Clone(nil) must not leave nil maps behind).
func TestCronJobCatchupBareJobTemplate(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cj.Spec.JobTemplate.Labels = nil
	cj.Spec.JobTemplate.Annotations = nil
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", len(jobs.Items))
	}
	j := jobs.Items[0]
	if j.Labels[catchupLabel] != "nightly" {
		t.Fatalf("missed-catchup label missing on bare template: %v", j.Labels)
	}
	if j.Annotations["cronjob.kubernetes.io/instantiate"] != "manual" {
		t.Fatalf("instantiate annotation missing on bare template: %v", j.Annotations)
	}
}

// The daily-cap map is pruned for CronJobs that vanished — a deleted
// CronJob must not pin a stale cap entry forever.
func TestCronJobCatchupPrunesCapForDeletedCronJob(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	c.lastCatchup.Stamp("ops/gone", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) // vanished CJ's stale entry
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.lastCatchup.Last("ops/gone"); ok {
		t.Fatal("cap entry for a deleted CronJob not pruned")
	}
	// The live stale CronJob still spawned and re-armed the cooldown —
	// the prune must only drop absent keys.
	if _, ok := c.lastCatchup.Last("ops/nightly"); !ok {
		t.Fatal("live CronJob's cooldown entry missing after spawn")
	}
}

// A CronJob list failure aborts the sweep — the periodic wrapper
// meters the error.
func TestCronJobCatchupListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "cronjobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	c := newCatchup(cs)
	if err := c.run(ctx); err == nil {
		t.Fatal("expected error when the cronjob list fails")
	}
}

// capped lazily initializes the daily-cap map — a reconciler built
// without Setup (e.g. an early test construct) must not panic.
func TestCronJobCatchupCappedLazyInit(t *testing.T) {
	c := &cronJobCatchup{}
	if c.capped("ops/nightly", catchupDedupeAge) {
		t.Fatal("never-fired cronjob reported as capped")
	}
	c.lastCatchup.Stamp("ops/nightly", time.Now())
	if !c.capped("ops/nightly", catchupDedupeAge) {
		t.Fatal("stamped cronjob not reported as capped")
	}
}

// A 52-char CronJob name must not overflow the 63-char Job-name
// ceiling: the catch-up suffix is kept whole and only the
// CronJob-name portion is truncated.
func TestCronJobCatchupLongNameTruncated(t *testing.T) {
	longName := strings.Repeat("a", 45) + "-" + strings.Repeat("b", 6) // 52 chars
	cj := ccCronJob("ops", longName, "*/5 * * * *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", len(jobs.Items))
	}
	name := jobs.Items[0].Name
	if len(name) > 63 {
		t.Fatalf("job name %q is %d chars — Create would fail Invalid", name, len(name))
	}
	if !strings.Contains(name, "-catchup-") {
		t.Fatalf("job name %q lost the -catchup-<unix> suffix", name)
	}
	// Trailing separators would still violate DNS-1123.
	if strings.HasSuffix(name[:strings.Index(name, "-catchup-")], "-") {
		t.Fatalf("truncated name portion ends on a separator: %q", name)
	}
}

// A weekday-only CronJob idle since Friday must NOT be flagged stale
// over the weekend — its next tick (Monday 09:00) is still in the
// future. The old two-future-ticks period math compared raw
// lastScheduleTime age and fired ~once a day all weekend.
func TestCronJobCatchupWeekdayScheduleWeekendNotStale(t *testing.T) {
	// 2026-01-03 is a Saturday; the last weekday tick ran Friday
	// 2026-01-02 17:00.
	now := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	if now.Weekday() != time.Saturday {
		t.Fatalf("test premise broken: %v is not a Saturday", now)
	}
	last := metav1.NewTime(time.Date(2026, 1, 2, 17, 0, 0, 0, time.UTC))
	cj := ccCronJob("ops", "weekday", "0 9-17 * * 1-5", &last)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("weekday-only cronjob flagged stale on a Saturday (%d jobs)", n)
	}
}

// The same weekday-only schedule DOES catch up once a real tick is
// missed past its grace: Monday noon with a Friday lastScheduleTime
// means the Monday 09:00 tick never ran (period to the next tick is
// 1h → threshold 2h).
func TestCronJobCatchupWeekdayScheduleMissedTickStale(t *testing.T) {
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC) // Monday noon
	if now.Weekday() != time.Monday {
		t.Fatalf("test premise broken: %v is not a Monday", now)
	}
	last := metav1.NewTime(time.Date(2026, 1, 2, 17, 0, 0, 0, time.UTC)) // Friday 17:00
	cj := ccCronJob("ops", "weekday", "0 9-17 * * 1-5", &last)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("missed weekday tick not caught up (%d jobs)", n)
	}
}

// A missed tick still inside its grace bound is not stale yet — the
// daily job that missed this morning's 03:00 tick gets a full
// 2*period (48h) before a replay is spawned.
func TestCronJobCatchupMissedTickInsideGraceNotStale(t *testing.T) {
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)                 // Monday noon
	last := metav1.NewTime(time.Date(2026, 1, 4, 3, 0, 0, 0, time.UTC)) // Sunday 03:00
	cj := ccCronJob("ops", "daily", "0 3 * * *", &last)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("missed tick inside the grace bound flagged stale (%d jobs)", n)
	}
}

// A daily run missed beyond max(2*period, period+30m) is stale:
// last tick Sunday 03:00, the Monday 03:00 tick is now 57h old —
// past the 48h threshold — so a catch-up fires.
func TestCronJobCatchupMissedDailyRunStale(t *testing.T) {
	now := time.Date(2026, 1, 7, 12, 0, 0, 0, time.UTC)                 // Wednesday noon
	last := metav1.NewTime(time.Date(2026, 1, 4, 3, 0, 0, 0, time.UTC)) // Sunday 03:00
	cj := ccCronJob("ops", "daily", "0 3 * * *", &last)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("missed daily run not caught up (%d jobs)", n)
	}
}

// spec.timeZone shifts where the ticks land: an hourly job in
// Asia/Kathmandu (UTC+5:45) ticks at :15 UTC. The 11:15 UTC tick
// missed 1h55m ago is inside the 2h grace — a UTC interpretation
// would have flagged the 11:00 UTC tick missed 2h10m ago as stale.
func TestCronJobCatchupTimeZoneHonored(t *testing.T) {
	now := time.Date(2026, 1, 5, 13, 10, 0, 0, time.UTC)
	last := metav1.NewTime(time.Date(2026, 1, 5, 10, 15, 0, 0, time.UTC))
	cj := ccCronJob("ops", "tz-hourly", "0 * * * *", &last)
	cj.Spec.TimeZone = ptr.To("Asia/Kathmandu")
	cs := fake.NewSimpleClientset(cj)
	c := newCatchupAt(cs, now)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("spec.timeZone ignored — UTC tick math flagged stale (%d jobs)", n)
	}
}

// ---------------------------------------------------------------------------
// cronjob-catchup — TooManyMissedStarts detector + auto-unfreezer
// ---------------------------------------------------------------------------

// missedOver100 counts the schedule ticks owed between anchor and now
// — the kube-controller-manager >100 cap engages at 101.
func TestMissedOver100(t *testing.T) {
	anchor := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hourly, err := cron.ParseStandard("0 * * * *")
	if err != nil {
		t.Fatal(err)
	}
	// Exactly 100 ticks owed — at the cap, not over it.
	if missedOver100(hourly, anchor, anchor.Add(100*time.Hour+time.Minute)) {
		t.Fatal("exactly 100 missed ticks must not trip the >100 cap")
	}
	// 101 ticks — one over.
	if !missedOver100(hourly, anchor, anchor.Add(101*time.Hour+time.Minute)) {
		t.Fatal("101 missed ticks must trip the >100 cap")
	}
	// A dense schedule hits the cap fast: */5 over 9h owes 108 ticks.
	frequent, err := cron.ParseStandard("*/5 * * * *")
	if err != nil {
		t.Fatal(err)
	}
	if !missedOver100(frequent, anchor, anchor.Add(9*time.Hour)) {
		t.Fatal("*/5 schedule idle 9h missed >100 ticks")
	}
	// A sparse schedule idle the same 9h owes nothing at all.
	if missedOver100(hourly, anchor, anchor.Add(9*time.Hour)) {
		t.Fatal("hourly schedule idle 9h owes only 9 ticks")
	}
}

// A CronJob past the >100 missed cap gets
// spec.startingDeadlineSeconds=3600 + the provenance annotation
// merge-patched in — no opt-in annotation required (the deadline is
// inert repair, not a backlog replay) — and the gauge goes to 1.
func TestCronJobCatchupTooManyMissedStartsPatchesDeadline(t *testing.T) {
	cj := ccCronJob("ops", "deadhourly", "0 * * * *", nil)
	delete(cj.Annotations, catchupAnno) // not opted in — still unfrozen
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	t.Cleanup(func() {
		metrics.CronJobTooManyMissedStarts.DeleteLabelValues("ops", "deadhourly")
	})

	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := cs.BatchV1().CronJobs("ops").Get(ctx, "deadhourly", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Spec.StartingDeadlineSeconds == nil ||
		*got.Spec.StartingDeadlineSeconds != deadlinePatchSeconds {
		t.Fatalf("startingDeadlineSeconds = %v, want %d",
			got.Spec.StartingDeadlineSeconds, deadlinePatchSeconds)
	}
	if got.Annotations[deadlinePatchedAnno] == "" {
		t.Fatal("deadline-patched annotation missing")
	}
	v, ok := testutil.GaugeSeriesValue(t,
		"node_automation_cronjob_too_many_missed_starts",
		map[string]string{"namespace": "ops", "cronjob": "deadhourly"})
	if !ok || v != 1 {
		t.Fatalf("TooManyMissedStarts gauge = %v,%v want 1", v, ok)
	}
	// Not opted in → no catch-up Job, ever.
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("unfreeze must not spawn a catch-up job (%d jobs)", n)
	}

	// Next sweep: the deadline is set now, so the >100 cap cannot
	// re-evaluate — the emitted series gets pruned rather than
	// pinning at 1 forever.
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := testutil.GaugeSeriesValue(t,
		"node_automation_cronjob_too_many_missed_starts",
		map[string]string{"namespace": "ops", "cronjob": "deadhourly"}); ok {
		t.Fatal("gauge series must be pruned once the deadline is set")
	}
}

// A CronJob that already carries spec.startingDeadlineSeconds is left
// alone — the controller's >100 cap cannot engage while it is set.
func TestCronJobCatchupDeadlineAlreadySetNoPatch(t *testing.T) {
	cj := ccCronJob("ops", "bounded", "*/5 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-200 * time.Hour))
	cj.Spec.StartingDeadlineSeconds = ptr.To(int64(60))
	cs := fake.NewSimpleClientset(cj)
	var patches int32
	cs.PrependReactor("patch", "cronjobs",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&patches, 1)
			return false, nil, nil
		})
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&patches); got != 0 {
		t.Fatalf("cronjob with a deadline must not be patched, got %d patch(es)", got)
	}
	if _, ok := testutil.GaugeSeriesValue(t,
		"node_automation_cronjob_too_many_missed_starts",
		map[string]string{"namespace": "ops", "cronjob": "bounded"}); ok {
		t.Fatal("no gauge series for a deadline-carrying cronjob")
	}
}

// Suspended CronJobs are never evaluated — honoring the operator's
// pause beats every other check.
func TestCronJobCatchupSuspendedNoDeadlinePatch(t *testing.T) {
	cj := ccCronJob("ops", "paused", "*/5 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-200 * time.Hour))
	cj.Spec.Suspend = ptr.To(true)
	cs := fake.NewSimpleClientset(cj)
	var patches int32
	cs.PrependReactor("patch", "cronjobs",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&patches, 1)
			return false, nil, nil
		})
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&patches); got != 0 {
		t.Fatalf("suspended cronjob must not be patched, got %d patch(es)", got)
	}
}

// Under the cap — a 50h-old hourly job owes only 50 ticks — nothing
// is patched and nothing is emitted.
func TestCronJobCatchupUnderMissedCapNoPatch(t *testing.T) {
	cj := ccCronJob("ops", "young", "0 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-50 * time.Hour))
	cs := fake.NewSimpleClientset(cj)
	var patches int32
	cs.PrependReactor("patch", "cronjobs",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&patches, 1)
			return false, nil, nil
		})
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&patches); got != 0 {
		t.Fatalf("cronjob under the missed cap must not be patched, got %d patch(es)", got)
	}
	if _, ok := testutil.GaugeSeriesValue(t,
		"node_automation_cronjob_too_many_missed_starts",
		map[string]string{"namespace": "ops", "cronjob": "young"}); ok {
		t.Fatal("no gauge series under the missed cap")
	}
}

// The dedupe index is ONE cluster-wide Jobs list per sweep, no matter
// how many opted-in CronJobs need the check — and the ns-keyed verdicts
// survive the switch: same-named CronJobs in different namespaces
// dedupe independently, each against its own namespace's proof.
func TestCronJobCatchupDedupeIndexesJobsOncePerSweep(t *testing.T) {
	stale := metav1.NewTime(time.Now().Add(-2 * time.Hour))
	ops := ccCronJob("ops", "nightly", "*/5 * * * *", &stale)
	team := ccCronJob("team", "nightly", "*/5 * * * *", &stale)
	// team/nightly has a fresh catch-up — ops/nightly must NOT inherit it.
	teamPrior := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "team",
			Name:              "nightly-catchup-123",
			Labels:            map[string]string{catchupLabel: "nightly"},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Hour)),
		},
	}
	// ops/nightly has an active owned job instead.
	opsActive := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ops", Name: "nightly-29381234",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "CronJob",
				Name: "nightly", Controller: ptr.To(true),
			}},
		},
		Status: batchv1.JobStatus{Active: 1},
	}
	cs := fake.NewSimpleClientset(ops, team, teamPrior, opsActive)
	var jobLists int32
	cs.PrependReactor("list", "jobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&jobLists, 1)
			return false, nil, nil // fall through to the tracker
		})
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&jobLists); got != 1 {
		t.Fatalf("jobs lists = %d, want exactly 1 per sweep", got)
	}
	// team/nightly deduped off its own labeled job; ops/nightly
	// deduped off its own active job — neither spawned anything and
	// neither saw the other's proof.
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("ops jobs = %d, want the pre-existing active job only", n)
	}
	if n := ccJobCount(t, cs, "team"); n != 1 {
		t.Fatalf("team jobs = %d, want the pre-existing labeled job only", n)
	}
}

// The CronJob's OWN status.active list dedupes by itself — the
// controller's record of in-flight runs counts even when no matching
// Job object is visible in the snapshot.
func TestCronJobCatchupCronJobActiveRefsSkip(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	cj.Status.Active = []corev1.ObjectReference{{
		Kind: "Job", Namespace: "ops", Name: "nightly-29381234",
	}}
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up spawned although the cronjob reports active refs (%d jobs)", n)
	}
}

// A freshly-created owned Job has not written status yet (no active
// pods, no Complete/Failed condition) — it still dedupes, or a replay
// on top of the just-scheduled run would double-fire the workload.
func TestCronJobCatchupFreshOwnedJobSkips(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	fresh := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ops", Name: "nightly-29381234",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "CronJob",
				Name: "nightly", Controller: ptr.To(true),
			}},
		},
		// zero Status: the Job controller has not reconciled it yet.
	}
	cs := fake.NewSimpleClientset(cj, fresh)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 1 {
		t.Fatalf("catch-up spawned although the fresh owned job is still active (%d jobs)", n)
	}
}

// A TERMINAL owned job no longer dedupes — a completed/failed run is
// exactly the shape the catch-up is allowed to replay.
func TestCronJobCatchupCompletedOwnedJobReplays(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	done := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ops", Name: "nightly-29381234",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "CronJob",
				Name: "nightly", Controller: ptr.To(true),
			}},
		},
		Status: batchv1.JobStatus{Conditions: []batchv1.JobCondition{{
			Type: batchv1.JobComplete, Status: corev1.ConditionTrue,
		}}},
	}
	cs := fake.NewSimpleClientset(cj, done)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 2 {
		t.Fatalf("completed job deduped the replay: %d jobs, want 2", n)
	}
}

// An impossible schedule (`0 0 31 2 *` — Feb 31 never exists) makes
// cron.Next return the zero time: missedOver100 must stop iterating
// on it (not spin) and report no missed ticks.
func TestMissedOver100ZeroNextTerminates(t *testing.T) {
	never, err := cron.ParseStandard("0 0 31 2 *")
	if err != nil {
		t.Fatal(err)
	}
	anchor := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if next := never.Next(anchor); !next.IsZero() {
		t.Fatalf("impossible schedule returned %v, want the zero time", next)
	}
	if missedOver100(never, anchor, anchor.Add(1000*time.Hour)) {
		t.Fatal("a schedule with no next tick cannot owe misses")
	}
}

// The same impossible schedule never reads as stale — the zero Next
// is not a missed tick in the past, so no catch-up spawns and the
// sweep terminates instead of spinning.
func TestCronJobCatchupImpossibleScheduleNotStale(t *testing.T) {
	cj := ccCronJob("ops", "never", "0 0 31 2 *", nil)
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := ccJobCount(t, cs, "ops"); n != 0 {
		t.Fatalf("catch-up spawned for a schedule that can never fire (%d jobs)", n)
	}
}

// ---------------------------------------------------------------------------
// unfreezeDeadline — the >100-missed cap repair patch
// ---------------------------------------------------------------------------

// The repair lands the provenance annotation AND
// spec.startingDeadlineSeconds=3600 in one merge patch — merge
// preserves every spec key not named, so a concurrent writer's
// edits cannot be clobbered. Reports true so the caller skips its
// own catch-up spawn this cycle (KCM's recovery Job is the catch-up).
func TestUnfreezeDeadlineStamps(t *testing.T) {
	cj := ccCronJob("batch", "nightly", "0 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj)
	c := newCatchup(cs)
	if patched, _ := c.unfreezeDeadline(ctx, logr.Discard(), cj, time.Now()); !patched {
		t.Fatal("unfreezeDeadline reported failure on a clean patch")
	}
	got, err := cs.BatchV1().CronJobs("batch").Get(ctx, "nightly", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Spec.StartingDeadlineSeconds == nil ||
		*got.Spec.StartingDeadlineSeconds != deadlinePatchSeconds {
		t.Fatalf("startingDeadlineSeconds = %v, want %d",
			got.Spec.StartingDeadlineSeconds, deadlinePatchSeconds)
	}
	if _, ok := got.Annotations[deadlinePatchedAnno]; !ok {
		t.Fatal("provenance annotation not stamped — the repair is invisible to audit")
	}
}

// A patch failure is counted and returns false — absorbed (the
// sweep retries next cycle) but metered, and the caller still spawns
// its own catch-up this cycle since the deadline repair never landed.
func TestUnfreezeDeadlinePatchErrorCounted(t *testing.T) {
	cj := ccCronJob("batch", "nightly", "0 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(time.Now().Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj)
	cs.PrependReactor("patch", "cronjobs",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	c := newCatchup(cs)
	c.queue = "cronjob-catchup"
	before := testutil.QueueErrorCount(t, "cronjob-catchup")
	if patched, _ := c.unfreezeDeadline(ctx, logr.Discard(), cj, time.Now()); patched {
		t.Fatal("unfreezeDeadline reported success on a failed patch")
	}
	if got := testutil.QueueErrorCount(t, "cronjob-catchup") - before; got != 1 {
		t.Fatalf("queue errors delta = %v, want 1", got)
	}
}

type ccRecordingCS struct {
	kubernetes.Interface
	cjListOpts  []metav1.ListOptions
	jobListOpts []metav1.ListOptions
	cjGetOpts   []metav1.GetOptions
}

type ccRecordingBatchV1 struct {
	typedbatchv1.BatchV1Interface
	parent *ccRecordingCS
}

type ccRecordingCronJobs struct {
	typedbatchv1.CronJobInterface
	parent *ccRecordingCS
}

type ccRecordingJobs struct {
	typedbatchv1.JobInterface
	parent *ccRecordingCS
}

func (c *ccRecordingCS) BatchV1() typedbatchv1.BatchV1Interface {
	return &ccRecordingBatchV1{BatchV1Interface: c.Interface.BatchV1(), parent: c}
}

func (b *ccRecordingBatchV1) CronJobs(ns string) typedbatchv1.CronJobInterface {
	return &ccRecordingCronJobs{CronJobInterface: b.BatchV1Interface.CronJobs(ns), parent: b.parent}
}

func (b *ccRecordingBatchV1) Jobs(ns string) typedbatchv1.JobInterface {
	return &ccRecordingJobs{JobInterface: b.BatchV1Interface.Jobs(ns), parent: b.parent}
}

func (c *ccRecordingCronJobs) List(ctx context.Context, opts metav1.ListOptions) (*batchv1.CronJobList, error) {
	c.parent.cjListOpts = append(c.parent.cjListOpts, opts)
	return c.CronJobInterface.List(ctx, opts)
}

func (c *ccRecordingCronJobs) Get(ctx context.Context, name string, opts metav1.GetOptions) (*batchv1.CronJob, error) {
	c.parent.cjGetOpts = append(c.parent.cjGetOpts, opts)
	return c.CronJobInterface.Get(ctx, name, opts)
}

func (j *ccRecordingJobs) List(ctx context.Context, opts metav1.ListOptions) (*batchv1.JobList, error) {
	j.parent.jobListOpts = append(j.parent.jobListOpts, opts)
	return j.JobInterface.List(ctx, opts)
}

// Both cluster-wide census LISTs (CronJobs and Jobs) serve from the watch cache
// (ResourceVersion="0", Limit=0 via pageOpts), while spawn issues a live
// quorum CronJobs.Get (ResourceVersion="").
func TestCronJobCatchupResourceVersionZero(t *testing.T) {
	cj := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
	fakeCS := fake.NewSimpleClientset(cj)
	rec := &ccRecordingCS{Interface: fakeCS}
	c := &cronJobCatchup{cs: rec}
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.cjListOpts) != 1 || len(rec.jobListOpts) != 1 {
		t.Fatalf("list counts = (cronjobs=%d, jobs=%d), want (1, 1)",
			len(rec.cjListOpts), len(rec.jobListOpts))
	}
	if opts := rec.cjListOpts[0]; opts.ResourceVersion != "0" || opts.Limit != 0 {
		t.Fatalf("cronjobs list = (RV=%q, Limit=%d), want (\"0\", 0)",
			opts.ResourceVersion, opts.Limit)
	}
	if opts := rec.jobListOpts[0]; opts.ResourceVersion != "0" || opts.Limit != 0 {
		t.Fatalf("jobs list = (RV=%q, Limit=%d), want (\"0\", 0)",
			opts.ResourceVersion, opts.Limit)
	}
	if len(rec.cjGetOpts) != 1 || rec.cjGetOpts[0].ResourceVersion != "" {
		t.Fatalf("spawn CronJob.Get opts = %+v, want 1 live Get with RV=\"\"", rec.cjGetOpts)
	}
	if n := ccJobCount(t, fakeCS, "ops"); n != 1 {
		t.Fatalf("expected 1 catch-up job, got %d", n)
	}
}

// Stale RV="0" snapshot vs live state in spawn: if the live CronJob was
// suspended, already has an active Job, became non-stale, or vanished, spawn
// skips cleanly without creating a Job or metering an error; a live Get error
// fails closed and meters once.
func TestCronJobCatchupSpawnLiveConfirmSkipsStaleCache(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name     string
		mutate   func(live *batchv1.CronJob)
		deleteCJ bool
		getErr   error
		wantErr  float64
	}{
		{
			name:   "suspended live",
			mutate: func(live *batchv1.CronJob) { live.Spec.Suspend = ptr.To(true) },
		},
		{
			name: "active live",
			mutate: func(live *batchv1.CronJob) {
				live.Status.Active = []corev1.ObjectReference{{Kind: "Job", Namespace: "ops", Name: "nightly-1"}}
			},
		},
		{
			name:     "deleted live",
			deleteCJ: true,
		},
		{
			name: "not stale live",
			mutate: func(live *batchv1.CronJob) {
				live.Status.LastScheduleTime = ptr.To(metav1.NewTime(now.Add(-time.Minute)))
			},
		},
		{
			name:    "get error fails closed",
			getErr:  errors.New("live get failed"),
			wantErr: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := ccCronJob("ops", "nightly", "*/5 * * * *", nil)
			stale.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))

			var objs []runtime.Object
			if !tc.deleteCJ {
				live := stale.DeepCopy()
				if tc.mutate != nil {
					tc.mutate(live)
				}
				objs = append(objs, live)
			}
			cs := fake.NewSimpleClientset(objs...)
			cs.PrependReactor("list", "cronjobs",
				func(ktesting.Action) (bool, runtime.Object, error) {
					return true, &batchv1.CronJobList{Items: []batchv1.CronJob{*stale.DeepCopy()}}, nil
				})
			if tc.getErr != nil {
				cs.PrependReactor("get", "cronjobs",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, tc.getErr
					})
			}

			c := newCatchupAt(cs, now)
			c.queue = "cronjob-catchup"
			before := testutil.QueueErrorCount(t, "cronjob-catchup")
			if err := c.run(ctx); err != nil {
				t.Fatal(err)
			}
			if n := ccJobCount(t, cs, "ops"); n != 0 {
				t.Fatalf("spawned %d catch-up job(s) despite stale-cache confirm guard", n)
			}
			if got := testutil.QueueErrorCount(t, "cronjob-catchup") - before; got != tc.wantErr {
				t.Fatalf("queue error delta = %v, want %v", got, tc.wantErr)
			}
		})
	}
}

// Stale RV="0" snapshot vs live state in unfreezeDeadline: if the live CronJob
// already carries StartingDeadlineSeconds, was suspended, or vanished, the
// patch is skipped cleanly; a live Get error fails closed and meters once.
func TestCronJobCatchupUnfreezeLiveConfirmSkipsStaleCache(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mutate   func(live *batchv1.CronJob)
		deleteCJ bool
		getErr   error
		wantErr  float64
	}{
		{
			name:   "startingDeadlineSeconds already set live",
			mutate: func(live *batchv1.CronJob) { live.Spec.StartingDeadlineSeconds = ptr.To(int64(120)) },
		},
		{
			name:   "suspended live",
			mutate: func(live *batchv1.CronJob) { live.Spec.Suspend = ptr.To(true) },
		},
		{
			name:     "deleted live",
			deleteCJ: true,
		},
		{
			name:    "get error fails closed",
			getErr:  errors.New("live get failed"),
			wantErr: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := ccCronJob("batch", "nightly", "0 0 * * *", nil)
			var objs []runtime.Object
			if !tc.deleteCJ {
				live := stale.DeepCopy()
				if tc.mutate != nil {
					tc.mutate(live)
				}
				objs = append(objs, live)
			}
			cs := fake.NewSimpleClientset(objs...)
			var patches atomic.Int32
			cs.PrependReactor("patch", "cronjobs",
				func(ktesting.Action) (bool, runtime.Object, error) {
					patches.Add(1)
					return false, nil, nil
				})
			if tc.getErr != nil {
				cs.PrependReactor("get", "cronjobs",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, tc.getErr
					})
			}

			c := newCatchup(cs)
			c.queue = "cronjob-catchup"
			before := testutil.QueueErrorCount(t, "cronjob-catchup")
			if patched, _ := c.unfreezeDeadline(ctx, logr.Discard(), stale, time.Now()); patched {
				t.Fatal("unfreezeDeadline returned true despite stale-cache skip")
			}
			if got := patches.Load(); got != 0 {
				t.Fatalf("patches = %d, want 0", got)
			}
			if got := testutil.QueueErrorCount(t, "cronjob-catchup") - before; got != tc.wantErr {
				t.Fatalf("queue error delta = %v, want %v", got, tc.wantErr)
			}
		})
	}
}

func TestCronJobCatchupHardeningH28M25M26L13(t *testing.T) {
	t.Run("CooldownSet dedupe holds across UTC midnight and across multi-day weekly periods (H28)", func(t *testing.T) {
		// 1) Cross UTC midnight: spawn at 23:50 UTC, TTL-delete Job, sweep at 00:05 UTC -> blocked.
		t1 := time.Date(2026, 12, 1, 23, 50, 0, 0, time.UTC)
		cur := t1
		cj := ccCronJob("ops", "hourly", "0 * * * *", ptr.To(metav1.NewTime(t1.Add(-10*time.Hour))))
		cj.Spec.StartingDeadlineSeconds = ptr.To(int64(3600))
		cs := fake.NewSimpleClientset(cj)
		c := &cronJobCatchup{cs: cs, now: func() time.Time { return cur }}
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := ccJobCount(t, cs, "ops"); n != 1 {
			t.Fatalf("first spawn count = %d, want 1", n)
		}
		jobs, _ := cs.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
		_ = cs.BatchV1().Jobs("ops").Delete(ctx, jobs.Items[0].Name, metav1.DeleteOptions{})

		cur = t1.Add(15 * time.Minute) // 00:05 UTC next day
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := ccJobCount(t, cs, "ops"); n != 0 {
			t.Fatalf("spawned duplicate across UTC midnight: %d jobs", n)
		}

		// 2) Weekly CronJob: TTL-cleaned catch-up Job must not replay after 2 days (< 7d).
		tWeek := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		curW := tWeek
		weekly := ccCronJob("ops", "weekly", "0 0 * * 0", ptr.To(metav1.NewTime(tWeek.Add(-30*24*time.Hour))))
		weekly.Spec.StartingDeadlineSeconds = ptr.To(int64(3600))
		csW := fake.NewSimpleClientset(weekly)
		cW := &cronJobCatchup{cs: csW, now: func() time.Time { return curW }}
		if err := cW.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := ccJobCount(t, csW, "ops"); n != 1 {
			t.Fatalf("weekly initial spawn = %d, want 1", n)
		}
		wJobs, _ := csW.BatchV1().Jobs("ops").List(ctx, metav1.ListOptions{})
		_ = csW.BatchV1().Jobs("ops").Delete(ctx, wJobs.Items[0].Name, metav1.DeleteOptions{})

		curW = tWeek.Add(2 * 24 * time.Hour)
		if err := cW.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := ccJobCount(t, csW, "ops"); n != 0 {
			t.Fatalf("weekly cronjob replayed after 2 days: %d jobs", n)
		}
		curW = tWeek.Add(8 * 24 * time.Hour)
		if err := cW.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := ccJobCount(t, csW, "ops"); n != 1 {
			t.Fatalf("weekly cronjob did not re-arm after 8 days: %d jobs", n)
		}
	})

	t.Run("unfreezeDeadline re-checks missedOver100 live and suppresses unconfirmed gauge (M25)", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		stale := ccCronJob("batch", "caughtup", "0 * * * *", nil)
		stale.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
		live := stale.DeepCopy()
		live.Status.LastScheduleTime = &metav1.Time{Time: now.Add(-10 * time.Minute)}
		cs := fake.NewSimpleClientset(live)
		// Force watch-cache List (RV="0") to return the stale snapshot without LastScheduleTime.
		cs.PrependReactor("list", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, &batchv1.CronJobList{Items: []batchv1.CronJob{*stale}}, nil
		})
		var patches atomic.Int32
		cs.PrependReactor("patch", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})
		t.Cleanup(func() {
			metrics.CronJobTooManyMissedStarts.DeleteLabelValues("batch", "caughtup")
		})
		c := newCatchupAt(cs, now)
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		if patches.Load() != 0 {
			t.Fatalf("patches = %d, want 0 when live object already caught up", patches.Load())
		}
		if _, ok := testutil.GaugeSeriesValue(t,
			"node_automation_cronjob_too_many_missed_starts",
			map[string]string{"namespace": "batch", "cronjob": "caughtup"}); ok {
			t.Fatal("pre-confirm gauge series emitted despite live caught-up object")
		}
	})

	t.Run("maintenance mutex vetoes unfreeze and catch-up spawn via heal.Allowed (M26)", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		cordonedNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "maint-node"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		cj := ccCronJob("ops", "nightly", "0 * * * *", nil)
		cj.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
		cs := fake.NewSimpleClientset(cordonedNode, cj)
		c := &cronJobCatchup{
			cs: cs, dyn: testutil.NewDynamicClient(), verdict: &maintenance.Verdict{},
			now: func() time.Time { return now },
		}
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotCJ, _ := cs.BatchV1().CronJobs("ops").Get(ctx, "nightly", metav1.GetOptions{})
		if gotCJ.Spec.StartingDeadlineSeconds != nil {
			t.Fatal("unfreeze mutated CronJob despite active maintenance mutex")
		}
		if n := ccJobCount(t, cs, "ops"); n != 0 {
			t.Fatalf("spawned %d catch-up jobs despite active maintenance mutex", n)
		}
	})

	t.Run("zero Next(missed) on >5y leap-year gap does not overflow 2*period (L13)", func(t *testing.T) {
		// 2096-02-29 -> 2100 is NOT a leap year, so next Feb 29 is 2104 (8y > 5y robfig/cron cap -> Next returns zero).
		now := time.Date(2096, 3, 1, 0, 0, 0, 0, time.UTC)
		last := metav1.NewTime(time.Date(2092, 2, 29, 0, 0, 0, 0, time.UTC))
		cj := ccCronJob("ops", "leap", "0 0 29 2 *", &last)
		c := newCatchupAt(fake.NewSimpleClientset(cj), now)
		stale, ok := c.stale(logr.Discard(), cj)
		if !ok || !stale {
			t.Fatalf("stale = (%v,%v), want (true,true) without time.Duration overflow", stale, ok)
		}
	})

	t.Run("unfreeze skips PartitionGuard during cluster partition freeze", func(t *testing.T) {
		now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		pol := heal.NewPolicy()
		pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
		workers := []corev1.Node{
			*testutil.Node("w1", corev1.ConditionTrue, nil),
			*testutil.Node("w2", corev1.ConditionTrue, nil),
			*testutil.Node("w3", corev1.ConditionTrue, nil),
		}
		pol.ObserveClusterNodes(workers, now)
		workers[0] = *testutil.Node("w1", corev1.ConditionFalse, nil)
		workers[1] = *testutil.Node("w2", corev1.ConditionFalse, nil)
		pol.ObserveClusterNodes(workers, now.Add(time.Minute))
		if frozen, _ := pol.PartitionFrozen(); !frozen {
			t.Fatal("expected PartitionGuard frozen")
		}

		cj := ccCronJob("ops", "nightly", "0 * * * *", nil)
		cj.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
		cs := fake.NewSimpleClientset(cj)
		c := &cronJobCatchup{
			cs: cs, dyn: testutil.NewDynamicClient(), verdict: &maintenance.Verdict{},
			now: func() time.Time { return now.Add(time.Minute) },
		}
		if err := c.run(heal.WithPolicy(ctx, pol)); err != nil {
			t.Fatal(err)
		}
		gotCJ, _ := cs.BatchV1().CronJobs("ops").Get(ctx, "nightly", metav1.GetOptions{})
		if gotCJ.Spec.StartingDeadlineSeconds == nil {
			t.Fatal("expected cronjobcatchup unfreeze to bypass PartitionGuard and patch startingDeadlineSeconds")
		}
	})
}

func TestCronJobCatchupUnfreezeGetErrorPreservesMissedGauge(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cj := ccCronJob("ops", "missed-cj", "0 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj)

	var failGet atomic.Bool
	cs.PrependReactor("get", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
		if failGet.Load() {
			return true, nil, errors.New("transient apiserver 500")
		}
		return false, nil, nil
	})
	// Fail the patch on sweep 1 so startingDeadlineSeconds stays nil and gauge stays 1.
	cs.PrependReactor("patch", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("patch unavailable")
	})

	c := &cronJobCatchup{
		cs: cs, dyn: testutil.NewDynamicClient(), queue: "cronjob-catchup-l11-test",
		now: func() time.Time { return now },
	}
	if err := c.run(ctx); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cronjob_too_many_missed_starts", map[string]string{
		"namespace": "ops", "cronjob": "missed-cj",
	}); !ok || v != 1 {
		t.Fatalf("sweep 1 missed gauge = (%v, %v), want (1, true)", v, ok)
	}

	// Sweep 2: live Get fails transiently — gauge must remain 1 (L11).
	failGet.Store(true)
	if err := c.run(ctx); err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cronjob_too_many_missed_starts", map[string]string{
		"namespace": "ops", "cronjob": "missed-cj",
	}); !ok || v != 1 {
		t.Fatalf("sweep 2 missed gauge after transient Get error = (%v, %v), want (1, true)", v, ok)
	}
}

func TestCronJobCatchupCanceledCtxShortCircuitsLoopWithoutIncError(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cj1 := ccCronJob("ops", "cj-1", "0 * * * *", nil)
	cj1.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
	cj2 := ccCronJob("ops", "cj-2", "0 * * * *", nil)
	cj2.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj1, cj2)

	cctx, cancel := context.WithCancel(ctx)
	var getCalls atomic.Int32
	cs.PrependReactor("get", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
		getCalls.Add(1)
		cancel()
		return true, nil, context.Canceled
	})

	c := &cronJobCatchup{
		cs: cs, dyn: testutil.NewDynamicClient(), queue: "cronjob-catchup-l12-test",
		now: func() time.Time { return now },
	}
	before := testutil.QueueErrorCount(t, c.queue)
	if err := c.run(cctx); err != nil {
		t.Fatalf("canceled run returned err = %v, want nil", err)
	}
	if got := getCalls.Load(); got != 1 {
		t.Fatalf("get calls after ctx cancel = %d, want 1 (loop must short-circuit)", got)
	}
	if got := testutil.QueueErrorCount(t, c.queue) - before; got != 0 {
		t.Fatalf("canceled ctx bumped IncError by %v, want 0", got)
	}
}

func TestCronJobCatchupDeadlineExceededSingleIncError(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cj := ccCronJob("ops", "cj-deadline", "0 * * * *", nil)
	cj.CreationTimestamp = metav1.NewTime(now.Add(-200 * time.Hour))
	cs := fake.NewSimpleClientset(cj)

	cs.PrependReactor("get", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, context.DeadlineExceeded
	})

	c := &cronJobCatchup{
		cs: cs, dyn: testutil.NewDynamicClient(), queue: "cronjob-catchup-deadline-test",
		now: func() time.Time { return now },
	}
	before := testutil.QueueErrorCount(t, c.queue)
	pCtx, pCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	p := &shared.Periodic{
		Name:              c.queue,
		Interval:          time.Hour,
		SkipInitialJitter: true,
		Fn: func(runCtx context.Context) error {
			// Wrap runCtx with an already-expired deadline so ctx.Err() == context.DeadlineExceeded.
			dctx, dcancel := context.WithDeadline(runCtx, time.Now().Add(-time.Second))
			defer dcancel()
			err := c.run(dctx)
			pCancel() // stop Periodic loop right after this single run
			return err
		},
	}
	go func() {
		defer close(done)
		_ = p.Start(pCtx)
	}()
	<-done

	// Must be metered ONCE (by Periodic.invokeOnce), NEVER twice (helper + Periodic).
	if got := testutil.QueueErrorCount(t, c.queue) - before; got != 1 {
		t.Fatalf("DeadlineExceeded IncError delta = %v, want 1", got)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cronjob_too_many_missed_starts", map[string]string{
		"namespace": "ops", "cronjob": "cj-deadline",
	}); ok {
		t.Fatal("aborted DeadlineExceeded Get must not emit CronJobTooManyMissedStarts before break")
	}
}

// Package-wide test context shared by this package's _test files.
var ctx = context.Background()
