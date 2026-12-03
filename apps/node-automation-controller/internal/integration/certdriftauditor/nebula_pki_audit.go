// nebula_pki_audit.go — P1 nebula-pki rotator Job trigger inside
// cert-drift-auditor: inspects ConfigMap node-ops/nebula-cert-rotator-status;
// when ca_present is true and the minimum node certificate expiry is <21d,
// triggers one 24h-cooldown-gated manual batch/v1 Job from
// CronJob/nebula-cert-rotator using the shared ManualJobFromCronJob helper.
package certdriftauditor

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	nebulaPKINamespace       = "node-ops"
	nebulaRotatorStatusCM    = "nebula-cert-rotator-status"
	nebulaRotatorCronJob     = "nebula-cert-rotator"
	nebulaMinExpiryThreshold = 21 * 24 * time.Hour
	nebulaRotatorCooldown    = 24 * time.Hour
)

func (a *certDriftAuditor) auditNebulaPKI(ctx context.Context) error {
	if a.cs == nil {
		return nil
	}
	log := logf.FromContext(ctx)
	now := a.now.Now()

	cm, err := a.cs.CoreV1().ConfigMaps(nebulaPKINamespace).Get(ctx, nebulaRotatorStatusCM, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
			return nil
		}
		return fmt.Errorf("get %s/%s: %w", nebulaPKINamespace, nebulaRotatorStatusCM, err)
	}
	if !nebulaCAPresent(cm.Data["ca_present"]) {
		return nil
	}
	minRem, minNode, ok := nebulaMinCertRemaining(cm.Data["node_not_after_json"], now)
	if !ok || minRem >= nebulaMinExpiryThreshold {
		return nil
	}

	ledgerKey := nebulaPKINamespace + "/" + nebulaRotatorCronJob
	if a.nebulaRotatorHeals.CooledDown(ledgerKey, nebulaRotatorCooldown, now) {
		log.Info("skip nebula-cert-rotator trigger: inside 24h cooldown",
			"node", minNode, "remaining", minRem.Truncate(time.Minute))
		return nil
	}

	liveCJ, err := a.cs.BatchV1().CronJobs(nebulaPKINamespace).Get(ctx, nebulaRotatorCronJob, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
			return nil
		}
		return fmt.Errorf("get cronjob %s/%s: %w", nebulaPKINamespace, nebulaRotatorCronJob, err)
	}
	if liveCJ.DeletionTimestamp != nil ||
		(liveCJ.Spec.Suspend != nil && *liveCJ.Spec.Suspend) ||
		len(liveCJ.Status.Active) > 0 {
		log.Info("skip nebula-cert-rotator trigger: cronjob suspended, deleting, or already active",
			"cronjob", ledgerKey)
		return nil
	}
	activeJob, err := a.hasActiveNebulaRotatorJob(ctx, liveCJ)
	if err != nil {
		return err
	}
	if activeJob {
		log.Info("skip nebula-cert-rotator trigger: owned job already active",
			"cronjob", ledgerKey)
		return nil
	}

	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Obj: liveCJ, AnnoKey: kube.AnnoLastNebulaRotatorTrigger, Verdict: a.verdict, CS: a.cs, Dyn: a.dyn, Heals: &a.nebulaRotatorHeals, Key: ledgerKey, Cooldown: nebulaRotatorCooldown, Now: now})
	if unverifiable {
		metrics.IncError(a.queue)
		return nil
	}
	if !proceed {
		return nil
	}

	suffix := fmt.Sprintf("-rotator-%d", now.Unix())
	job := kube.ManualJobFromCronJob(liveCJ, suffix, map[string]string{
		"passiontech.dev/nebula-rotator-trigger": liveCJ.Name,
	})
	executed, err := heal.CreateObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           liveCJ,
		Action:        "trigger-nebula-rotator-job",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		_, cerr := a.cs.BatchV1().Jobs(nebulaPKINamespace).Create(ctx, job, metav1.CreateOptions{})
		return cerr
	})
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
		return fmt.Errorf("create nebula rotator job %s/%s: %w", nebulaPKINamespace, job.Name, err)
	}
	if !executed {
		return nil
	}
	// Stamp the in-RAM cooldown immediately after Job creation so a transient
	// failure in StampPersisted cannot spawn duplicate rotator Jobs every sweep.
	a.nebulaRotatorHeals.Stamp(ledgerKey, now)

	if err := heal.StampPersisted(ctx, liveCJ,
		func(ctx context.Context, data []byte) error {
			_, serr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     a.cs,
				Obj:    liveCJ,
				Action: "stamp-annotation",
				Now:    now,
			}, func(ctx context.Context) error {
				_, perr := a.cs.BatchV1().CronJobs(nebulaPKINamespace).
					Patch(ctx, liveCJ.Name, types.MergePatchType, data, metav1.PatchOptions{})
				return perr
			})
			return serr
		}, kube.AnnoLastNebulaRotatorTrigger, &a.nebulaRotatorHeals, ledgerKey, now); err != nil {
		metrics.IncError(a.queue)
		log.Error(err, "stamp nebula-cert-rotator trigger cooldown failed", "cronjob", ledgerKey)
	}

	metrics.NebulaCertRotatorTriggersTotal.Inc()
	_ = k8sevents.EmitWarningEvent(ctx, a.cs, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("nebula-rotator-trigger."+liveCJ.Name, ledgerKey+"/"+job.Name, now),
		Namespace: nebulaPKINamespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "batch/v1",
			Kind:       "CronJob",
			Namespace:  nebulaPKINamespace,
			Name:       liveCJ.Name,
			UID:        liveCJ.UID,
		},
		Reason: "NebulaCertRotatorTriggered",
		Note: fmt.Sprintf("Triggered manual Job %s because Nebula node %s cert expires in %s (<21d)",
			job.Name, minNode, minRem.Truncate(time.Minute)),
		ReportingInstance: a.queue,
		Now:               now,
	})
	log.Info("ACTION: triggered manual nebula-cert-rotator job",
		"job", nebulaPKINamespace+"/"+job.Name, "minNode", minNode, "remaining", minRem.Truncate(time.Minute))
	return nil
}

func (a *certDriftAuditor) hasActiveNebulaRotatorJob(ctx context.Context, cj *batchv1.CronJob) (bool, error) {
	jobs, err := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize},
		kube.Jobs(a.cs, nebulaPKINamespace))
	if err != nil {
		if apierrors.IsForbidden(err) {
			logf.FromContext(ctx).Info("skip nebula-cert-rotator trigger: list jobs forbidden — fail closed",
				"namespace", nebulaPKINamespace)
			return true, nil
		}
		return false, fmt.Errorf("list jobs in %s: %w", nebulaPKINamespace, err)
	}
	for i := range jobs {
		j := &jobs[i]
		if j.DeletionTimestamp != nil {
			continue
		}
		if !metav1.IsControlledBy(j, cj) {
			continue
		}
		if !nebulaJobTerminal(j) {
			return true, nil
		}
	}
	return false, nil
}

func nebulaJobTerminal(j *batchv1.Job) bool {
	for _, c := range j.Status.Conditions {
		if (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func nebulaCAPresent(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "1" || s == "true"
}

func nebulaMinCertRemaining(raw string, now time.Time) (time.Duration, string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, "", false
	}
	var entries map[string]any
	if err := json.Unmarshal([]byte(raw), &entries); err != nil || len(entries) == 0 {
		return 0, "", false
	}
	var minRem time.Duration
	minNode := ""
	found := false
	for node, val := range entries {
		exp, ok := parseNebulaExpiry(val)
		if !ok {
			continue
		}
		rem := exp.Sub(now)
		if !found || rem < minRem || (rem == minRem && node < minNode) {
			minRem = rem
			minNode = node
			found = true
		}
	}
	return minRem, minNode, found
}

func parseNebulaExpiry(v any) (time.Time, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 {
			return time.Time{}, false
		}
		sec := int64(x)
		nsec := int64((x - float64(sec)) * float64(time.Second))
		return time.Unix(sec, nsec).UTC(), true
	case int64:
		if x <= 0 {
			return time.Time{}, false
		}
		return time.Unix(x, 0).UTC(), true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseNebulaExpiry(f)
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
