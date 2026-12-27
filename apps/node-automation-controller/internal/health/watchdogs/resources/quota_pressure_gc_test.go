package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func qpQuota(ns, name string, used, hard map[corev1.ResourceName]string) *corev1.ResourceQuota {
	u := corev1.ResourceList{}
	for k, v := range used {
		u[k] = resource.MustParse(v)
	}
	h := corev1.ResourceList{}
	for k, v := range hard {
		h[k] = resource.MustParse(v)
	}
	return &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.ResourceQuotaSpec{Hard: h},
		Status:     corev1.ResourceQuotaStatus{Hard: h, Used: u},
	}
}

func qpPod(ns, name, uid string, phase corev1.PodPhase, reason string, finishedAt time.Time) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID(uid),
			CreationTimestamp: metav1.NewTime(finishedAt.Add(-time.Minute)),
		},
		Status: corev1.PodStatus{
			Phase:  phase,
			Reason: reason,
		},
	}
	if phase == corev1.PodSucceeded || phase == corev1.PodFailed {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: "c",
			State: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(finishedAt)},
			},
		}}
	}
	return p
}

func qpJob(ns, name, uid string, condType batchv1.JobConditionType, completedAt time.Time, ttl *int32, owners []metav1.OwnerReference) *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID(uid),
			OwnerReferences:   owners,
			CreationTimestamp: metav1.NewTime(completedAt.Add(-time.Minute)),
		},
		Spec: batchv1.JobSpec{
			TTLSecondsAfterFinished: ttl,
		},
		Status: batchv1.JobStatus{
			CompletionTime: &metav1.Time{Time: completedAt},
			Conditions: []batchv1.JobCondition{{
				Type:               condType,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(completedAt),
			}},
		},
	}
}

func qpHelmSecret(ns, rel string, ver int, status string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      fmt.Sprintf("sh.helm.release.v1.%s.v%d", rel, ver),
			UID:       types.UID(fmt.Sprintf("%s-%s-v%d", ns, rel, ver)),
			Labels: map[string]string{
				"owner":   "helm",
				"name":    rel,
				"version": fmt.Sprintf("%d", ver),
				"status":  status,
			},
		},
		Type: quotaPressureHelmReleaseType,
	}
}

func TestQuotaPressureGCDefaultOnReapsTerminalAndPreservesActive(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	rqApps := qpQuota("apps", "ns-quota",
		map[corev1.ResourceName]string{"count/pods": "85", "count/secrets": "40"},
		map[corev1.ResourceName]string{"count/pods": "100", "count/secrets": "100"},
	)
	// Below threshold -> untouched.
	rqLow := qpQuota("low-ns", "low-quota",
		map[corev1.ResourceName]string{"pods": "84"},
		map[corev1.ResourceName]string{"pods": "100"},
	)
	// System namespace -> ignored.
	rqSys := qpQuota("kube-system", "sys-quota",
		map[corev1.ResourceName]string{"pods": "95"},
		map[corev1.ResourceName]string{"pods": "100"},
	)

	var objs []runtime.Object
	objs = append(objs, rqApps, rqLow, rqSys)

	// 28 old terminal pods (>15m) -> cap 25 reaped, 3 remain.
	for i := range 28 {
		phase := corev1.PodSucceeded
		reason := ""
		if i%3 == 0 {
			phase = corev1.PodFailed
			reason = "Evicted"
		}
		objs = append(objs, qpPod("apps", fmt.Sprintf("old-term-%02d", i), fmt.Sprintf("pod-%02d", i),
			phase, reason, base.Add(-time.Duration(20+i)*time.Minute)))
	}
	// Fresh terminal (<15m), Running, Pending, and other-ns pods -> preserved.
	objs = append(objs,
		qpPod("apps", "fresh-term", "p-fresh", corev1.PodSucceeded, "", base.Add(-10*time.Minute)),
		qpPod("apps", "running-pod", "p-run", corev1.PodRunning, "", base.Add(-time.Hour)),
		qpPod("apps", "pending-pod", "p-pend", corev1.PodPending, "", base.Add(-time.Hour)),
		qpPod("low-ns", "low-old-term", "p-low", corev1.PodSucceeded, "", base.Add(-time.Hour)),
	)

	// 22 eligible terminal Jobs (>15m) + 1 fresh terminal Job (<15m) + protected Jobs -> cap 20 reaped, 3 + 3 remain.
	oldJobDoneAt := base.Add(-30 * time.Minute)
	for i := range 22 {
		cond := batchv1.JobComplete
		if i%2 == 1 {
			cond = batchv1.JobFailed
		}
		objs = append(objs, qpJob("apps", fmt.Sprintf("term-job-%02d", i), fmt.Sprintf("job-%02d", i), cond, oldJobDoneAt, nil, nil))
	}
	liveCJ := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "nightly"}}
	objs = append(objs, liveCJ)
	objs = append(objs,
		qpJob("apps", "fresh-term-job", "job-fresh", batchv1.JobComplete, base.Add(-5*time.Minute), nil, nil),
		qpJob("apps", "ttl-job", "job-ttl", batchv1.JobComplete, oldJobDoneAt, ptr.To(int32(3600)), nil),
		qpJob("apps", "cj-job", "job-cj", batchv1.JobComplete, oldJobDoneAt, nil, []metav1.OwnerReference{{Kind: "CronJob", Name: "nightly"}}),
		qpJob("apps", "wf-job", "job-wf", batchv1.JobComplete, oldJobDoneAt, nil, []metav1.OwnerReference{{Kind: "Workflow", Name: "wf"}}),
	)

	// Helm secrets: 6 superseded + 1 failed + 1 pending-upgrade + 1 deployed -> 3 oldest superseded reaped.
	for v := 1; v <= 6; v++ {
		objs = append(objs, qpHelmSecret("apps", "myrel", v, "superseded"))
	}
	objs = append(objs,
		qpHelmSecret("apps", "myrel", 7, "failed"),
		qpHelmSecret("apps", "myrel", 8, "pending-upgrade"),
		qpHelmSecret("apps", "myrel", 9, "deployed"),
	)

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = heal.NewPolicy()
	probetest.FreezeNow(p, base)
	chk := NewQuotaPressureGC(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil || !strings.Contains(res.Why, "apps count/pods") {
		t.Fatalf("expected apps quota pressure finding, got %+v", res)
	}

	podsAfter, _ := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	// 28 - 25 = 3 old terminal + 3 (fresh-term, running-pod, pending-pod) = 6.
	if len(podsAfter.Items) != 6 {
		t.Fatalf("expected 6 pods remaining in apps (25 reaped), got %d", len(podsAfter.Items))
	}
	lowPods, _ := cs.CoreV1().Pods("low-ns").List(t.Context(), metav1.ListOptions{})
	if len(lowPods.Items) != 1 {
		t.Fatalf("low-ns pod must NOT be reaped, got %d", len(lowPods.Items))
	}

	jobsAfter, _ := cs.BatchV1().Jobs("apps").List(t.Context(), metav1.ListOptions{})
	// 22 - 20 = 2 eligible + 1 fresh (<15m) + 3 protected = 6.
	if len(jobsAfter.Items) != 6 {
		t.Fatalf("expected 6 jobs remaining in apps (20 reaped, fresh-term-job preserved), got %d", len(jobsAfter.Items))
	}

	secretsAfter, _ := cs.CoreV1().Secrets("apps").List(t.Context(), metav1.ListOptions{})
	// Kept: v4, v5, v6 (superseded), v7 (failed), v8 (pending-upgrade), v9 (deployed) = 6.
	if len(secretsAfter.Items) != 6 {
		t.Fatalf("expected 6 helm secrets remaining (3 oldest superseded reaped), got %d", len(secretsAfter.Items))
	}
	for _, s := range secretsAfter.Items {
		if s.Labels["status"] == "superseded" && (s.Labels["version"] == "1" || s.Labels["version"] == "2" || s.Labels["version"] == "3") {
			t.Fatalf("expected old superseded secret %s to be reaped", s.Name)
		}
	}

	// Quota itself must never be mutated.
	gotRQ, _ := cs.CoreV1().ResourceQuotas("apps").Get(t.Context(), "ns-quota", metav1.GetOptions{})
	if gotRQ.Spec.Hard[corev1.ResourceName("count/pods")] != resource.MustParse("100") {
		t.Fatalf("ResourceQuota must NEVER be modified, got %v", gotRQ.Spec.Hard)
	}

	// Cooldown blocks immediate re-GC of remaining 3 terminal pods within 15m.
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	podsCooldown, _ := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsCooldown.Items) != 6 {
		t.Fatalf("expected 15m per-NS cooldown to preserve remaining pods, got %d", len(podsCooldown.Items))
	}

	// After 16m, remaining 3 old terminal pods (plus fresh-term, now 26m old) are reaped; only running+pending remain.
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	podsAfterCD, _ := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsAfterCD.Items) != 2 {
		t.Fatalf("expected only running+pending pods remaining after cooldown, got %d", len(podsAfterCD.Items))
	}
}

func TestQuotaPressureGCDryRunAndMaintenanceHold(t *testing.T) {
	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	rq := qpQuota("apps", "q",
		map[corev1.ResourceName]string{"jobs.batch": "90"},
		map[corev1.ResourceName]string{"jobs.batch": "100"},
	)
	pod := qpPod("apps", "term-p", "uid-p", corev1.PodSucceeded, "", base.Add(-30*time.Minute))
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: new(metav1.NewTime(base.Add(-5 * time.Minute))),
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}

	// Dry-run suppresses deletes.
	csDry := fake.NewSimpleClientset(rq.DeepCopy(), pod.DeepCopy())
	pDry := probetest.NewDeps(csDry, probetest.OpDyn())
	pDry.Policy = heal.NewPolicy()
	pDry.Policy.ConfigureDryRun(true, nil)
	probetest.FreezeNow(pDry, base)
	_ = probetest.Drive(t, t.Context(), pDry, NewQuotaPressureGC(pDry))
	podsDry, _ := csDry.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsDry.Items) != 1 {
		t.Fatalf("dry-run must NOT delete pod, got %d", len(podsDry.Items))
	}

	// Maintenance hold blocks GC until cleared.
	csHold := fake.NewSimpleClientset(rq.DeepCopy(), pod.DeepCopy(), cordoned)
	pHold := probetest.NewDeps(csHold, probetest.OpDyn())
	pHold.Policy = heal.NewPolicy()
	probetest.FreezeNow(pHold, base)
	chk := NewQuotaPressureGC(pHold)
	_ = probetest.Drive(t, t.Context(), pHold, chk)
	podsHold, _ := csHold.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsHold.Items) != 1 {
		t.Fatalf("maintenance hold must block GC, got %d", len(podsHold.Items))
	}
}

func TestQuotaPressureGCListErrorGaugeRecoveryAndCountJobsBatch(t *testing.T) {
	quotaPressureGCGauge.Reset()
	t.Cleanup(quotaPressureGCGauge.Reset)
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	rq := qpQuota("apps", "job-quota",
		map[corev1.ResourceName]string{"count/jobs.batch": "90"},
		map[corev1.ResourceName]string{"count/jobs.batch": "100"},
	)
	oldPod := qpPod("apps", "old-p", "uid-old-p", corev1.PodSucceeded, "", base.Add(-30*time.Minute))
	oldJob := qpJob("apps", "old-j", "uid-old-j", batchv1.JobComplete, base.Add(-30*time.Minute), nil, nil)

	cs := fake.NewSimpleClientset(rq, oldPod, oldJob)
	failPods := true
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if failPods {
			return true, nil, apierrors.NewInternalError(errors.New("pod list error"))
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, base)
	chk := NewQuotaPressureGC(d)

	// Sweep 1: AllPods errors AFTER sc.Emit -> Infra error returned, and emitted gauge stays tracked!
	sctx1 := probetest.SweepCtx(context.Background(), d)
	res1 := chk.Run(sctx1)
	if res1.Infra == nil {
		t.Fatalf("expected Infra error on AllPods failure, got %+v", res1)
	}

	// Sweep 2: AllPods recovers AND count/jobs.batch triggers GC + overlay tombstoning.
	failPods = false
	probetest.FreezeNow(d, base.Add(time.Minute))
	sctx2 := probefw.WithSweepSnapshot(context.Background(), d)
	res2 := chk.Run(sctx2)
	if res2.Pass || res2.Infra != nil || !strings.Contains(res2.Why, "count/jobs.batch") {
		t.Fatalf("expected count/jobs.batch quota pressure finding, got %+v", res2)
	}
	if !kube.IsPodDeleted(sctx2, oldPod.UID) {
		t.Fatal("expected kube.MarkPodDeleted tombstone on sweep context after reapQuotaPods")
	}
	jobsAfterGC, err := d.AllJobs(sctx2)
	if err != nil || len(jobsAfterGC) != 0 {
		t.Fatalf("expected InvalidateJobs to reflect deleted job in sweep snapshot, got len=%d err=%v", len(jobsAfterGC), err)
	}

	// Sweep 3: quota drops below 85% -> gauge emitted during sweep 1 & 2 MUST be cleanly deleted (no leak)!
	rqHealthy := qpQuota("apps", "job-quota",
		map[corev1.ResourceName]string{"count/jobs.batch": "10"},
		map[corev1.ResourceName]string{"count/jobs.batch": "100"},
	)
	if _, err := cs.CoreV1().ResourceQuotas("apps").UpdateStatus(t.Context(), rqHealthy, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if !res3.Pass || res3.Infra != nil {
		t.Fatalf("expected Pass after quota recovery, got %+v", res3)
	}
	if cnt := testutil.CollectAndCount(quotaPressureGCGauge); cnt != 0 {
		t.Fatalf("expected 0 quotaPressureGCGauge series after recovery (no gauge leak), got %d", cnt)
	}
}

func TestSelectSupersededHelmTargetsRejectsNonHelmSecrets(t *testing.T) {
	makeSec := func(name string, typ corev1.SecretType, labels map[string]string) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, Labels: labels},
			Type:       typ,
		}
	}
	// Non-Helm Opaque secrets with sh.helm.release.v1.* prefix must be ignored.
	opaque1 := makeSec("sh.helm.release.v1.fake.v1", corev1.SecretTypeOpaque, map[string]string{"owner": "helm", "name": "fake", "status": "superseded", "version": "1"})
	opaque2 := makeSec("sh.helm.release.v1.fake.v2", corev1.SecretTypeOpaque, map[string]string{"owner": "helm", "name": "fake", "status": "superseded", "version": "2"})
	opaque3 := makeSec("sh.helm.release.v1.fake.v3", corev1.SecretTypeOpaque, map[string]string{"owner": "helm", "name": "fake", "status": "superseded", "version": "3"})
	opaque4 := makeSec("sh.helm.release.v1.fake.v4", corev1.SecretTypeOpaque, map[string]string{"owner": "helm", "name": "fake", "status": "superseded", "version": "4"})

	// Missing owner=helm label must be ignored even with empty Type (PartialObjectMetadata).
	noOwner1 := makeSec("sh.helm.release.v1.noown.v1", "", map[string]string{"name": "noown", "status": "superseded", "version": "1"})
	noOwner2 := makeSec("sh.helm.release.v1.noown.v2", "", map[string]string{"name": "noown", "status": "superseded", "version": "2"})
	noOwner3 := makeSec("sh.helm.release.v1.noown.v3", "", map[string]string{"name": "noown", "status": "superseded", "version": "3"})
	noOwner4 := makeSec("sh.helm.release.v1.noown.v4", "", map[string]string{"name": "noown", "status": "superseded", "version": "4"})

	// PartialObjectMetadata (Type=="") without sh.helm.release.v1. prefix must be ignored.
	badPrefix1 := makeSec("app-secret-1", "", map[string]string{"owner": "helm", "name": "bp", "status": "superseded", "version": "1"})
	badPrefix2 := makeSec("app-secret-2", "", map[string]string{"owner": "helm", "name": "bp", "status": "superseded", "version": "2"})
	badPrefix3 := makeSec("app-secret-3", "", map[string]string{"owner": "helm", "name": "bp", "status": "superseded", "version": "3"})
	badPrefix4 := makeSec("app-secret-4", "", map[string]string{"owner": "helm", "name": "bp", "status": "superseded", "version": "4"})

	// Legitimate Helm release secrets (empty Type from PartialObjectMetadata + prefix + owner=helm) ARE selected.
	real1 := makeSec("sh.helm.release.v1.good.v1", "", map[string]string{"owner": "helm", "name": "good", "status": "superseded", "version": "1"})
	real2 := makeSec("sh.helm.release.v1.good.v2", "", map[string]string{"owner": "helm", "name": "good", "status": "superseded", "version": "2"})
	real3 := makeSec("sh.helm.release.v1.good.v3", "", map[string]string{"owner": "helm", "name": "good", "status": "superseded", "version": "3"})
	real4 := makeSec("sh.helm.release.v1.good.v4", "", map[string]string{"owner": "helm", "name": "good", "status": "superseded", "version": "4"})

	targets := selectSupersededHelmTargets([]*corev1.Secret{
		opaque1, opaque2, opaque3, opaque4,
		noOwner1, noOwner2, noOwner3, noOwner4,
		badPrefix1, badPrefix2, badPrefix3, badPrefix4,
		real1, real2, real3, real4,
	})
	if len(targets) != 1 || targets[0].secret.Name != "sh.helm.release.v1.good.v1" {
		t.Fatalf("selectSupersededHelmTargets = %+v, want only sh.helm.release.v1.good.v1", targets)
	}
}
