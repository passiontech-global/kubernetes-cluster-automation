package failedjobsjanitor

import (
	"fmt"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func fjjCompleteJob(ns, name string, age time.Duration, ttl *int32, owners ...metav1.OwnerReference) *batchv1.Job {
	now := time.Now()
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("uid-" + ns + "-" + name),
			OwnerReferences: owners,
		},
		Spec: batchv1.JobSpec{
			TTLSecondsAfterFinished: ttl,
		},
		Status: batchv1.JobStatus{
			Conditions: []batchv1.JobCondition{{
				Type:               batchv1.JobComplete,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-age)),
			}},
		},
	}
}

func TestSucceededJobGCEligibilityAndSafety(t *testing.T) {
	liveCJ := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "live-cj"},
	}
	cjOwner := func(name string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: "batch/v1", Kind: "CronJob", Name: name}
	}
	deployOwner := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "other-ctrl"}

	cs := fake.NewSimpleClientset(
		liveCJ,
		fjjCompleteJob("ns-a", "old-standalone", 8*24*time.Hour, nil),
		fjjCompleteJob("ns-a", "fresh-standalone", 6*24*time.Hour, nil),
		fjjCompleteJob("ns-a", "old-with-ttl", 8*24*time.Hour, ptr.To[int32](3600)),
		fjjCompleteJob("ns-a", "old-non-cron-owner", 8*24*time.Hour, nil, deployOwner),
		fjjCompleteJob("ns-a", "old-live-cj-owned", 8*24*time.Hour, nil, cjOwner("live-cj")),
		fjjCompleteJob("ns-a", "old-orphan-cj-owned", 8*24*time.Hour, nil, cjOwner("deleted-cj")),
	)
	before := promtestutil.ToFloat64(metrics.SucceededJobsCollectedTotal)

	j := &failedJobsJanitor{cs: cs, queue: "failed-jobs-janitor", now: time.Now}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}

	if fjjJobExists(t, cs, "ns-a", "old-standalone") {
		t.Fatal("expected old standalone Complete Job without TTL to be deleted")
	}
	if fjjJobExists(t, cs, "ns-a", "old-orphan-cj-owned") {
		t.Fatal("expected Complete Job owned by deleted CronJob to be deleted")
	}
	for _, keep := range []string{"fresh-standalone", "old-with-ttl", "old-non-cron-owner", "old-live-cj-owned"} {
		if !fjjJobExists(t, cs, "ns-a", keep) {
			t.Fatalf("expected Complete Job %q to be preserved", keep)
		}
	}
	if got := promtestutil.ToFloat64(metrics.SucceededJobsCollectedTotal) - before; got != 2 {
		t.Fatalf("metrics.SucceededJobsCollectedTotal delta = %v, want 2", got)
	}
}

func TestSucceededJobGCCapFifty(t *testing.T) {
	objs := make([]runtime.Object, 0, succeededJobCap+5)
	for i := 0; i < succeededJobCap+5; i++ {
		objs = append(objs, fjjCompleteJob("ns-cap", fmt.Sprintf("done-%02d", i), 8*24*time.Hour, nil))
	}
	cs := fake.NewSimpleClientset(objs...)
	j := &failedJobsJanitor{cs: cs, queue: "failed-jobs-janitor", now: time.Now}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	remaining, err := cs.BatchV1().Jobs("ns-cap").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining.Items) != 5 {
		t.Fatalf("remaining Jobs = %d, want 5 after cap=%d", len(remaining.Items), succeededJobCap)
	}
}

func TestSucceededJobGCGateDisabledViaSetup(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_SUCCEEDED_JOB_GC_ENABLED", "false")
	mgr := testutil.NewStubManager()
	cs := fake.NewSimpleClientset(
		fjjCompleteJob("ns-a", "old-complete", 10*24*time.Hour, nil),
		failedJob("ns-a", "old-failed", 30*time.Hour),
	)
	if err := Setup(shared.Deps{
		Name: "failed-jobs-janitor",
		Mgr:  mgr,
		CS:   cs,
		Dyn:  nil,
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	p := mgr.Added[0].(*shared.Periodic)
	if err := p.Fn(ctx); err != nil {
		t.Fatalf("periodic run: %v", err)
	}
	if !fjjJobExists(t, cs, "ns-a", "old-complete") {
		t.Fatal("Complete Job deleted despite NODE_AUTOMATION_SUCCEEDED_JOB_GC_ENABLED=false")
	}
	if fjjJobExists(t, cs, "ns-a", "old-failed") {
		t.Fatal("Failed Job GC should remain active when only succeeded Job GC is disabled")
	}
}
