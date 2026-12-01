package certdriftauditor

import (
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

func nebulaStatusCM(caPresent string, nodeNotAfterJSON string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: nebulaPKINamespace, Name: nebulaRotatorStatusCM},
		Data: map[string]string{
			"ca_present":          caPresent,
			"node_not_after_json": nodeNotAfterJSON,
		},
	}
}

func nebulaCronJob(annos map[string]string, suspend bool) *batchv1.CronJob {
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   nebulaPKINamespace,
			Name:        nebulaRotatorCronJob,
			UID:         "cj-nebula-1",
			Annotations: annos,
		},
		Spec: batchv1.CronJobSpec{
			Suspend: &suspend,
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							RestartPolicy: corev1.RestartPolicyNever,
							Containers:    []corev1.Container{{Name: "rotator", Image: "rotator:v1"}},
						},
					},
				},
			},
		},
	}
}

func TestAuditNebulaPKI(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	exp15d := now.Add(15 * 24 * time.Hour).Unix()
	exp30d := now.Add(30 * 24 * time.Hour).Unix()

	t.Run("triggers manual Job when ca_present=1 and min cert expiry <21d, honors 24h cooldown", func(t *testing.T) {
		cm := nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d,"worker-2":%d}`, exp15d, exp30d))
		cj := nebulaCronJob(nil, false)
		cs := fake.NewSimpleClientset(cm, cj)
		a := &certDriftAuditor{
			cs:    cs,
			dyn:   cdaDyn(),
			queue: "cert-drift-auditor",
			now:   shared.NewClock(func() time.Time { return now }),
		}

		before := testutil.ToFloat64(metrics.NebulaCertRotatorTriggersTotal)
		if err := a.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("auditNebulaPKI: %v", err)
		}
		jobs, err := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs.Items) != 1 {
			t.Fatalf("created jobs = %d, want 1", len(jobs.Items))
		}
		job := jobs.Items[0]
		if job.Annotations["cronjob.kubernetes.io/instantiate"] != "manual" {
			t.Fatalf("missing manual instantiate annotation: %+v", job.Annotations)
		}
		if !metav1.IsControlledBy(&job, cj) {
			t.Fatal("manual Job must carry ControllerRef to CronJob")
		}
		if after := testutil.ToFloat64(metrics.NebulaCertRotatorTriggersTotal); after != before+1 {
			t.Fatalf("metrics.NebulaCertRotatorTriggersTotal = %v, want %v", after, before+1)
		}
		gotCJ, _ := cs.BatchV1().CronJobs(nebulaPKINamespace).Get(ctx, nebulaRotatorCronJob, metav1.GetOptions{})
		if gotCJ.Annotations[kube.AnnoLastNebulaRotatorTrigger] == "" {
			t.Fatal("expected last-nebula-rotator-trigger annotation stamped on CronJob")
		}

		// Second sweep inside 24h must not create another Job (even if Job completed/deleted).
		_ = cs.BatchV1().Jobs(nebulaPKINamespace).Delete(ctx, job.Name, metav1.DeleteOptions{})
		a.now = shared.NewClock(func() time.Time { return now.Add(2 * time.Hour) })
		if err := a.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("second sweep: %v", err)
		}
		jobs2, _ := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
		if len(jobs2.Items) != 0 {
			t.Fatalf("expected 0 jobs inside 24h cooldown, got %d", len(jobs2.Items))
		}

		// Fresh auditor instance (simulating operator restart) still honors persisted annotation inside 24h.
		aRestarted := &certDriftAuditor{
			cs:    cs,
			dyn:   cdaDyn(),
			queue: "cert-drift-auditor",
			now:   shared.NewClock(func() time.Time { return now.Add(12 * time.Hour) }),
		}
		if err := aRestarted.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("restarted sweep inside 24h: %v", err)
		}
		jobs3, _ := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
		if len(jobs3.Items) != 0 {
			t.Fatalf("expected 0 jobs after restart inside 24h persisted cooldown, got %d", len(jobs3.Items))
		}
	})

	t.Run("skips when ca_present != 1 or all certs >= 21d or cronjob suspended or dry-run", func(t *testing.T) {
		cases := []struct {
			name string
			cm   *corev1.ConfigMap
			cj   *batchv1.CronJob
			dry  bool
		}{
			{
				name: "ca_present=0",
				cm:   nebulaStatusCM("0", fmt.Sprintf(`{"worker-1":%d}`, exp15d)),
				cj:   nebulaCronJob(nil, false),
			},
			{
				name: "all certs >= 21d",
				cm:   nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp30d)),
				cj:   nebulaCronJob(nil, false),
			},
			{
				name: "cronjob suspended",
				cm:   nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp15d)),
				cj:   nebulaCronJob(nil, true),
			},
			{
				name: "self-heal=audit on cronjob",
				cm:   nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp15d)),
				cj:   nebulaCronJob(map[string]string{kube.AnnoSelfHeal: "audit"}, false),
			},
			{
				name: "NODE_AUTOMATION_DRY_RUN_MODULES",
				cm:   nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp15d)),
				cj:   nebulaCronJob(nil, false),
				dry:  true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cs := fake.NewSimpleClientset(tc.cm, tc.cj)
				a := &certDriftAuditor{
					cs:    cs,
					dyn:   cdaDyn(),
					queue: "cert-drift-auditor",
					now:   shared.NewClock(func() time.Time { return now }),
				}
				runCtx := ctx
				if tc.dry {
					t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
					heal.ConfigureDryRun(false, map[string]bool{"cert-drift-auditor": true})
					runCtx = heal.WithModule(ctx, "cert-drift-auditor")
				}
				if err := a.auditNebulaPKI(runCtx); err != nil {
					t.Fatalf("auditNebulaPKI: %v", err)
				}
				jobs, _ := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
				if len(jobs.Items) != 0 {
					t.Fatalf("case %q should create 0 jobs, got %d", tc.name, len(jobs.Items))
				}
			})
		}
	})
}
