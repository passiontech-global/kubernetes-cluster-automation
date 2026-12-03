// volsync_dr_rpo_guard.go — health check "volsync-dr-rpo-guard" (12B.6a):
// strictly presence-gated detect-only guard for VolSync disaster recovery
// (ReplicationSource / ReplicationDestination RPO breaches, sustained sync
// failures, and stuck mover Jobs holding stale Restic locks).
//
// Presence gate:
//   - Lists ReplicationSource and ReplicationDestination (volsync.backube/v1alpha1)
//     via AllUnstructured. When BOTH CRDs are absent (kube.IsCRDAbsent), returns
//     Pass=true immediately without listing Jobs or Pods.
//
// Signatures:
//   - RPO breach: parses spec.trigger.schedule (default fallback 1h -> 2h
//     threshold, minimum 30m) and flags status.lastSyncTime older than
//     2 * interval (or never synced past threshold).
//   - Sync failure: flags Synchronizing=False with failure reason/status
//     sustained >= 30m.
//   - Mover Job stuck: flags active volsync-src-* / volsync-dst-* Jobs
//     running >= 2h (stale Restic lock).
//
// Emits node_automation_volsync_dr_issue{namespace,kind,name,reason} and
// cooldown-deduped Warning Events (VolSyncRPOBreach, VolSyncMoverStuck).
//
// SYMBOL HYGIENE: every package-private symbol uses the volsync* prefix.
package pvc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameVolSyncDRRPOGuard is the registry check name for 12B.6a.
	CheckNameVolSyncDRRPOGuard = "volsync-dr-rpo-guard"

	volsyncDefaultInterval  = 1 * time.Hour
	volsyncMinRPOThreshold  = 30 * time.Minute
	volsyncSyncFailMinAge   = 30 * time.Minute
	volsyncMoverStuckMinAge = 2 * time.Hour
	volsyncEventCooldown    = 30 * time.Minute
	volsyncReasonRPOBreach  = "rpo_breach"
	volsyncReasonSyncFailed = "sync_failed"
	volsyncReasonMoverStuck = "mover_stuck"
	volsyncEventRPOBreach   = "VolSyncRPOBreach"
	volsyncEventMoverStuck  = "VolSyncMoverStuck"
	volsyncKindRepSource    = "ReplicationSource"
	volsyncKindRepDest      = "ReplicationDestination"
)

var (
	volsyncReplicationSourceGVR = schema.GroupVersionResource{
		Group:    "volsync.backube",
		Version:  "v1alpha1",
		Resource: "replicationsources",
	}
	volsyncReplicationDestGVR = schema.GroupVersionResource{
		Group:    "volsync.backube",
		Version:  "v1alpha1",
		Resource: "replicationdestinations",
	}

	volsyncDRIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_volsync_dr_issue",
		Help: "1 while a VolSync ReplicationSource/ReplicationDestination has an RPO breach or sustained sync failure, or a mover Job is stuck active >=2h.",
	}, []string{"namespace", "kind", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(volsyncDRIssueGauge)
}

type volsyncDRRPOGuardCheck struct {
	*probefw.Deps

	syncFailSeen  state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewVolSyncDRRPOGuardCheck constructs the volsync-dr-rpo-guard check.
func NewVolSyncDRRPOGuardCheck(d *probefw.Deps) probefw.Check {
	return &volsyncDRRPOGuardCheck{Deps: d}
}

func (c *volsyncDRRPOGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, volsyncEventCooldown)

	if r := c.RequireDyn("volsync dr rpo guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	srcs, srcAbsent, srcOK := c.listVolSyncKind(ctx, log, volsyncReplicationSourceGVR, volsyncKindRepSource, &rep)
	dsts, dstAbsent, dstOK := c.listVolSyncKind(ctx, log, volsyncReplicationDestGVR, volsyncKindRepDest, &rep)

	// Strictly presence-gated: if both VolSync CRDs are absent, return Pass=true
	// immediately without listing Jobs or Pods.
	if srcAbsent && dstAbsent {
		c.syncFailSeen.Prune(func(string) bool { return false })
		return rep.Result(&c.emitted, volsyncDRIssueGauge.DeleteLabelValues,
			"volsync dr/rpo issues: ", ", ")
	}

	liveSyncFail := make(map[string]bool)
	if srcOK {
		c.auditVolSyncObjects(ctx, log, now, volsyncKindRepSource, srcs, liveSyncFail, &rep)
	}
	if dstOK {
		c.auditVolSyncObjects(ctx, log, now, volsyncKindRepDest, dsts, liveSyncFail, &rep)
	}
	c.syncFailSeen.Prune(func(k string) bool {
		if liveSyncFail[k] {
			return true
		}
		if !srcOK && strings.HasPrefix(k, volsyncKindRepSource+"/") {
			return true
		}
		if !dstOK && strings.HasPrefix(k, volsyncKindRepDest+"/") {
			return true
		}
		return false
	})

	c.auditMoverJobs(ctx, log, now, &rep)

	return rep.Result(&c.emitted, volsyncDRIssueGauge.DeleteLabelValues,
		"volsync dr/rpo issues: ", ", ")
}

func (c *volsyncDRRPOGuardCheck) listVolSyncKind(
	ctx context.Context,
	log logr.Logger,
	gvr schema.GroupVersionResource,
	kind string,
	rep *probefw.SweepReport,
) (items []unstructured.Unstructured, absent, ok bool) {
	items, err := c.AllUnstructured(ctx, gvr)
	switch {
	case err == nil:
		return items, false, true
	case kube.IsCRDAbsent(err):
		return nil, true, false
	case apierrors.IsForbidden(err):
		log.V(1).Info("volsync CRD list skipped (403)", "kind", kind, "error", err)
		rep.CarryLedgerWhere(&c.emitted, "volsync list forbidden (403)", func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == kind
		})
		return nil, false, false
	default:
		rep.CarryLedgerWhere(&c.emitted, "volsync list error", func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == kind
		})
		rep.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
		return nil, false, false
	}
}

func (c *volsyncDRRPOGuardCheck) auditVolSyncObjects(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	defaultKind string,
	objs []unstructured.Unstructured,
	liveSyncFail map[string]bool,
	rep *probefw.SweepReport,
) {
	for i := range objs {
		obj := &objs[i]
		if obj.GetDeletionTimestamp() != nil {
			continue
		}
		if paused, ok := k8smeta.NestedBool(obj.Object, "spec", "paused"); ok && paused {
			continue
		}
		ns, name := obj.GetNamespace(), obj.GetName()
		kind := obj.GetKind()
		if kind == "" {
			kind = defaultKind
		}

		// 1. RPO breach check.
		schedule, _ := k8smeta.NestedString(obj.Object, "spec", "trigger", "schedule")
		manual, _ := k8smeta.NestedString(obj.Object, "spec", "trigger", "manual")
		lastSync, hasLastSync := k8smeta.NestedTime(obj.Object, "status", "lastSyncTime")
		threshold := volsyncRPOThreshold(schedule)

		rpoBreached := false
		var rpoDetail string
		switch {
		case schedule == "" && manual != "":
			// Manual-only trigger without a cron schedule has no periodic RPO.
		case hasLastSync:
			if age := now.Sub(lastSync); age > threshold {
				rpoBreached = true
				rpoDetail = fmt.Sprintf("%s %s/%s lastSyncTime %s ago (>%s RPO)",
					kind, ns, name, age.Truncate(time.Minute), threshold)
			}
		case schedule != "":
			ct := obj.GetCreationTimestamp().Time
			if !ct.IsZero() && now.Sub(ct) > threshold {
				rpoBreached = true
				rpoDetail = fmt.Sprintf("%s %s/%s never synced for %s (>%s RPO)",
					kind, ns, name, now.Sub(ct).Truncate(time.Minute), threshold)
			}
		}
		if rpoBreached {
			gk := kind + "/" + ns + "/" + name + "/" + volsyncReasonRPOBreach
			rep.Emit(volsyncDRIssueGauge, gk,
				[]string{ns, kind, name, volsyncReasonRPOBreach}, rpoDetail)
			c.emitVolSyncWarning(ctx, log, now, obj, kind, volsyncEventRPOBreach, rpoDetail)
		}

		// 2. Synchronizing=False / failed sync sustained >=30m.
		if failed, failDetail := volsyncDetectSustainedSyncFailure(obj, kind, now, &c.syncFailSeen, liveSyncFail, log); failed {
			gk := kind + "/" + ns + "/" + name + "/" + volsyncReasonSyncFailed
			rep.Emit(volsyncDRIssueGauge, gk,
				[]string{ns, kind, name, volsyncReasonSyncFailed}, failDetail)
			c.emitVolSyncWarning(ctx, log, now, obj, kind, volsyncEventRPOBreach, failDetail)
		}
	}
}

func (c *volsyncDRRPOGuardCheck) auditMoverJobs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
) {
	jobs, err := c.AllJobs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("volsync mover job list skipped (403)", "error", err)
			rep.CarryLedgerWhere(&c.emitted, "job list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] == volsyncReasonMoverStuck
			})
			return
		}
		rep.CarryLedgerWhere(&c.emitted, "job list error", func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == volsyncReasonMoverStuck
		})
		rep.InfraErr(fmt.Errorf("list jobs: %w", err))
		return
	}

	for i := range jobs {
		j := &jobs[i]
		if j.DeletionTimestamp != nil || !volsyncIsMoverJobName(j.Name) {
			continue
		}
		if !volsyncIsJobActive(j) {
			continue
		}
		start := j.CreationTimestamp.Time
		if j.Status.StartTime != nil && !j.Status.StartTime.IsZero() {
			start = j.Status.StartTime.Time
		}
		if start.IsZero() {
			continue
		}
		age := now.Sub(start)
		if age < volsyncMoverStuckMinAge {
			continue
		}
		gk := "Job/" + j.Namespace + "/" + j.Name + "/" + volsyncReasonMoverStuck
		detail := fmt.Sprintf("Job %s/%s active %s (>=%s, possible stale Restic lock)",
			j.Namespace, j.Name, age.Truncate(time.Minute), volsyncMoverStuckMinAge)
		rep.Emit(volsyncDRIssueGauge, gk,
			[]string{j.Namespace, "Job", j.Name, volsyncReasonMoverStuck}, detail)
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
			probefw.SelfHealKey(CheckNameVolSyncDRRPOGuard, "ev/"+gk),
			volsyncEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("volsync-mover-"+j.Name, gk, now),
				Namespace: j.Namespace,
				Reason:    volsyncEventMoverStuck,
				Note:      detail,
				Regarding: corev1.ObjectReference{
					APIVersion: "batch/v1",
					Kind:       "Job",
					Namespace:  j.Namespace,
					Name:       j.Name,
					UID:        j.UID,
				},
				ReportingInstance: c.Name,
			})
	}
}

func (c *volsyncDRRPOGuardCheck) emitVolSyncWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	obj *unstructured.Unstructured,
	kind, reason, note string,
) {
	ns, name := obj.GetNamespace(), obj.GetName()
	apiVer := obj.GetAPIVersion()
	if apiVer == "" {
		apiVer = volsyncReplicationSourceGVR.Group + "/" + volsyncReplicationSourceGVR.Version
	}
	ck := probefw.SelfHealKey(CheckNameVolSyncDRRPOGuard, "ev/"+reason+"/"+kind+"/"+ns+"/"+name)
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, ck, volsyncEventCooldown, now, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("volsync-"+name, ck, now),
		Namespace: ns,
		Reason:    reason,
		Note:      note,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVer,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        obj.GetUID(),
		},
		ReportingInstance: c.Name,
	})
}

func volsyncRPOThreshold(schedule string) time.Duration {
	threshold := 2 * volsyncScheduleInterval(schedule)
	if threshold < volsyncMinRPOThreshold {
		return volsyncMinRPOThreshold
	}
	return threshold
}

func volsyncScheduleInterval(schedule string) time.Duration {
	fields := strings.Fields(strings.TrimSpace(schedule))
	for len(fields) > 0 && (strings.HasPrefix(fields[0], "CRON_TZ=") || strings.HasPrefix(fields[0], "TZ=")) {
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return volsyncDefaultInterval
	}
	s := strings.Join(fields, " ")
	switch strings.ToLower(s) {
	case "@hourly":
		return time.Hour
	case "@daily", "@midnight":
		return 24 * time.Hour
	case "@weekly":
		return 7 * 24 * time.Hour
	case "@monthly":
		return 31 * 24 * time.Hour
	case "@yearly", "@annually":
		return 365 * 24 * time.Hour
	}
	if strings.HasPrefix(strings.ToLower(s), "@every ") {
		if d, err := time.ParseDuration(strings.TrimSpace(s[len("@every "):])); err == nil && d > 0 {
			return d
		}
	}

	if len(fields) != 5 {
		return volsyncDefaultInterval
	}
	minF, hourF, domF, monF, dowF := fields[0], fields[1], fields[2], fields[3], fields[4]

	if monF != "*" {
		if strings.HasPrefix(monF, "*/") {
			if m, err := strconv.Atoi(strings.TrimPrefix(monF, "*/")); err == nil && m > 0 {
				return time.Duration(m) * 31 * 24 * time.Hour
			}
		}
		if strings.Contains(monF, ",") {
			parts := strings.Split(monF, ",")
			if len(parts) > 1 && 365/len(parts) > 0 {
				return time.Duration(365/len(parts)) * 24 * time.Hour
			}
		}
		return 365 * 24 * time.Hour
	}

	if domF != "*" {
		if strings.HasPrefix(domF, "*/") {
			if d, err := strconv.Atoi(strings.TrimPrefix(domF, "*/")); err == nil && d > 0 {
				return time.Duration(d) * 24 * time.Hour
			}
		}
		if strings.Contains(domF, ",") {
			parts := strings.Split(domF, ",")
			if len(parts) > 1 && 31/len(parts) > 0 {
				return time.Duration(31/len(parts)) * 24 * time.Hour
			}
		}
		return 31 * 24 * time.Hour
	}

	if dowF != "*" {
		return 7 * 24 * time.Hour
	}

	if hourF == "*" {
		if strings.HasPrefix(minF, "*/") {
			if n, err := strconv.Atoi(strings.TrimPrefix(minF, "*/")); err == nil && n > 0 {
				return time.Duration(n) * time.Minute
			}
		}
		if minF == "*" {
			return time.Minute
		}
		if strings.Contains(minF, ",") {
			parts := strings.Split(minF, ",")
			if len(parts) > 1 && 60/len(parts) > 0 {
				return time.Duration(60/len(parts)) * time.Minute
			}
		}
		if _, err := strconv.Atoi(minF); err == nil {
			return time.Hour
		}
		return volsyncDefaultInterval
	}

	if strings.HasPrefix(hourF, "*/") {
		if h, err := strconv.Atoi(strings.TrimPrefix(hourF, "*/")); err == nil && h > 0 {
			return time.Duration(h) * time.Hour
		}
	}
	if strings.Contains(hourF, ",") {
		parts := strings.Split(hourF, ",")
		if len(parts) > 1 && 24/len(parts) > 0 {
			return time.Duration(24/len(parts)) * time.Hour
		}
	}
	if _, err := strconv.Atoi(hourF); err == nil {
		return 24 * time.Hour
	}
	if strings.HasPrefix(minF, "*/") || minF == "*" || strings.Contains(minF, ",") {
		return 24 * time.Hour
	}
	if _, err := strconv.Atoi(minF); err == nil {
		return 24 * time.Hour
	}
	return volsyncDefaultInterval
}

func volsyncDetectSustainedSyncFailure(
	obj *unstructured.Unstructured,
	kind string,
	now time.Time,
	seen *state.FirstSeenLedger,
	live map[string]bool,
	log logr.Logger,
) (bool, string) {
	ns, name := obj.GetNamespace(), obj.GetName()
	lk := kind + "/" + ns + "/" + name
	latestRes, _ := k8smeta.NestedString(obj.Object, "status", "latestMoverStatus", "result")
	moverFailed := volsyncIsFailedMoverResult(latestRes)

	conds := k8smeta.Conditions(obj.Object, "status", "conditions")
	for _, cond := range conds {
		if cond.Type != "Synchronizing" {
			continue
		}
		if cond.Status != "False" {
			return false, ""
		}
		if volsyncIsHealthyIdleReason(cond.Reason) && !moverFailed {
			return false, ""
		}
		if cond.Reason == "" && cond.Message == "" && !moverFailed {
			return false, ""
		}
		persisted := false
		if !cond.LastTransitionTime.IsZero() {
			persisted = now.Sub(cond.LastTransitionTime) >= volsyncSyncFailMinAge
		} else {
			live[lk] = true
			persisted = probefw.Persisted(seen, lk, now, volsyncSyncFailMinAge, log)
		}
		if !persisted {
			return false, ""
		}
		reason := cond.Reason
		if reason == "" {
			reason = latestRes
		}
		return true, fmt.Sprintf("%s %s/%s sync failed (%s) >=%s",
			kind, ns, name, reason, volsyncSyncFailMinAge)
	}

	if moverFailed {
		live[lk] = true
		if probefw.Persisted(seen, lk, now, volsyncSyncFailMinAge, log) {
			return true, fmt.Sprintf("%s %s/%s latestMoverStatus.result=%s >=%s",
				kind, ns, name, latestRes, volsyncSyncFailMinAge)
		}
	}
	return false, ""
}

func volsyncIsHealthyIdleReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "waitingforschedule", "syncsuccessful", "success", "succeeded", "completed", "idle":
		return true
	default:
		return false
	}
}

func volsyncIsFailedMoverResult(res string) bool {
	switch strings.ToLower(strings.TrimSpace(res)) {
	case "failed", "error":
		return true
	default:
		return false
	}
}

func volsyncIsMoverJobName(name string) bool {
	return strings.HasPrefix(name, "volsync-src-") || strings.HasPrefix(name, "volsync-dst-")
}

func volsyncIsJobActive(j *batchv1.Job) bool {
	if j.Status.CompletionTime != nil {
		return false
	}
	for _, c := range j.Status.Conditions {
		if (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == corev1.ConditionTrue {
			return false
		}
	}
	return true
}
