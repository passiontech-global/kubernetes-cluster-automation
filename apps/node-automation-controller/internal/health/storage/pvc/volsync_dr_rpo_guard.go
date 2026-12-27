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
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameVolSyncDRRPOGuard is the registry check name for 12B.6a.
	CheckNameVolSyncDRRPOGuard = "volsync-dr-rpo-guard"

	// EnvVolSyncUnlockEnabled toggles automatic stale Restic repository
	// unlock patching on ReplicationSource resources (O2H-1). Default ON.
	EnvVolSyncUnlockEnabled = "NODE_AUTOMATION_VOLSYNC_UNLOCK_ENABLED"

	volsyncDefaultInterval     = 1 * time.Hour
	volsyncMinRPOThreshold     = 30 * time.Minute
	volsyncSyncFailMinAge      = 30 * time.Minute
	volsyncMoverStuckMinAge    = 2 * time.Hour
	volsyncEventCooldown       = 30 * time.Minute
	volsyncUnlockCooldown      = 6 * time.Hour
	volsyncUnlockBreakerLimit  = 2
	volsyncUnlockBreakerWindow = 24 * time.Hour
	volsyncReasonRPOBreach     = "rpo_breach"
	volsyncReasonSyncFailed    = "sync_failed"
	volsyncReasonMoverStuck    = "mover_stuck"
	volsyncEventRPOBreach      = "VolSyncRPOBreach"
	volsyncEventMoverStuck     = "VolSyncMoverStuck"
	volsyncEventUnlocked       = "VolSyncResticUnlocked"
	volsyncKindRepSource       = "ReplicationSource"
	volsyncKindRepDest         = "ReplicationDestination"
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

	unlockEnabled   bool
	unlockBreaker   *heal.TargetBreaker
	escalateCooling state.CooldownSet
}

// NewVolSyncDRRPOGuardCheck constructs the volsync-dr-rpo-guard check.
func NewVolSyncDRRPOGuardCheck(d *probefw.Deps) probefw.Check {
	c := &volsyncDRRPOGuardCheck{
		Deps:          d,
		unlockEnabled: envx.Gate(EnvVolSyncUnlockEnabled, true),
		unlockBreaker: heal.NewTargetBreaker(volsyncUnlockBreakerLimit, volsyncUnlockBreakerWindow),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameVolSyncDRRPOGuard,
		Gauge:     volsyncDRIssueGauge,
		WhyPrefix: "volsync dr/rpo issues: ",
		Run:       c.run,
	})
}

func (c *volsyncDRRPOGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	now := sc.Now
	sc.Check.EventCooldown().PruneExpired(now, volsyncEventCooldown)
	c.escalateCooling.PruneExpired(now, volsyncUnlockCooldown)

	if r := c.RequireDyn("volsync dr rpo guard"); r != nil {
		return *r
	}

	srcs, srcAbsent, srcOK := c.listVolSyncKind(ctx, sc, volsyncReplicationSourceGVR, volsyncKindRepSource)
	dsts, dstAbsent, dstOK := c.listVolSyncKind(ctx, sc, volsyncReplicationDestGVR, volsyncKindRepDest)

	// Strictly presence-gated: if both VolSync CRDs are absent, return Pass=true
	// immediately without listing Jobs or Pods.
	if srcAbsent && dstAbsent {
		sc.Check.FirstSeen().Prune(func(string) bool { return false })
		return sc.Finish()
	}

	liveSyncFail := make(map[string]bool)
	if srcOK {
		c.auditVolSyncObjects(ctx, sc, volsyncKindRepSource, srcs, liveSyncFail)
	}
	if dstOK {
		c.auditVolSyncObjects(ctx, sc, volsyncKindRepDest, dsts, liveSyncFail)
	}
	sc.Check.FirstSeen().Prune(func(k string) bool {
		if liveSyncFail[k] {
			sc.TrackFirstSeen(k)
			return true
		}
		if !srcOK && strings.HasPrefix(k, volsyncKindRepSource+"/") {
			sc.TrackFirstSeen(k)
			return true
		}
		if !dstOK && strings.HasPrefix(k, volsyncKindRepDest+"/") {
			sc.TrackFirstSeen(k)
			return true
		}
		return false
	})

	c.auditMoverJobs(ctx, sc)

	return sc.Finish()
}

func (c *volsyncDRRPOGuardCheck) listVolSyncKind(
	ctx context.Context,
	sc *probefw.SweepContext,
	gvr schema.GroupVersionResource,
	kind string,
) (items []unstructured.Unstructured, absent, ok bool) {
	items, err := c.AllUnstructured(ctx, gvr)
	switch {
	case err == nil:
		return items, false, true
	case kube.IsCRDAbsent(err):
		return nil, true, false
	case apierrors.IsForbidden(err):
		sc.Log.V(1).Info("volsync CRD list skipped (403)", "kind", kind, "error", err)
		sc.CarryLedgerWhere("volsync list forbidden (403)", func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == kind
		})
		return nil, false, false
	default:
		sc.CarryLedgerWhere("volsync list error", func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == kind
		})
		sc.Report.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
		return nil, false, false
	}
}

func (c *volsyncDRRPOGuardCheck) auditVolSyncObjects(
	ctx context.Context,
	sc *probefw.SweepContext,
	defaultKind string,
	objs []unstructured.Unstructured,
	liveSyncFail map[string]bool,
) {
	log := sc.Log
	now := sc.Now
	rep := &sc.Report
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
			c.emitVolSyncWarning(ctx, sc, obj, kind, volsyncEventRPOBreach, rpoDetail)
		}

		// 2. Synchronizing=False / failed sync sustained >=30m.
		if failed, failDetail := volsyncDetectSustainedSyncFailure(obj, kind, now, sc.Check.FirstSeen(), liveSyncFail, log); failed {
			gk := kind + "/" + ns + "/" + name + "/" + volsyncReasonSyncFailed
			rep.Emit(volsyncDRIssueGauge, gk,
				[]string{ns, kind, name, volsyncReasonSyncFailed}, failDetail)
			c.emitVolSyncWarning(ctx, sc, obj, kind, volsyncEventRPOBreach, failDetail)

			if c.unlockEnabled && kind == volsyncKindRepSource && volsyncSyncRepoLocked(obj) {
				c.maybeUnlockResticRepo(ctx, log, now, obj)
			}
		} else if c.unlockBreaker != nil && kind == volsyncKindRepSource && volsyncSyncSucceeded(obj) {
			c.unlockBreaker.RecordTargetHealthy(CheckNameVolSyncDRRPOGuard, ns+"/"+name)
		}
	}
}

func volsyncSyncRepoLocked(obj *unstructured.Unstructured) bool {
	for _, cond := range k8smeta.Conditions(obj.Object, "status", "conditions") {
		if cond.Type != "Synchronizing" || cond.Status != "False" {
			continue
		}
		msg := strings.ToLower(cond.Message)
		if strings.Contains(msg, "repo already locked") || strings.Contains(msg, "repository is already locked") {
			return true
		}
	}
	return false
}

func volsyncSyncSucceeded(obj *unstructured.Unstructured) bool {
	latestRes, _ := k8smeta.NestedString(obj.Object, "status", "latestMoverStatus", "result")
	if volsyncIsFailedMoverResult(latestRes) {
		return false
	}
	for _, cond := range k8smeta.Conditions(obj.Object, "status", "conditions") {
		if cond.Type == "Synchronizing" {
			return cond.Status == "False" && volsyncIsHealthyIdleReason(cond.Reason)
		}
	}
	return false
}

var errVolsyncActiveMoverPodFound = errors.New("active volsync mover pod found")

func volsyncHasActiveMoverPod(ctx context.Context, cs kubernetes.Interface, ns, srcName string) (bool, error) {
	prefix := "volsync-src-" + srcName
	err := kube.ListEach(ctx, metav1.ListOptions{
		Limit: probefw.HealthListPageSize,
	}, kube.Pods(cs, ns), func(page []corev1.Pod) error {
		for i := range page {
			p := &page[i]
			// Only skip definitively terminated pods; Running, Pending, Unknown, or empty
			// Phase can still hold or be acquiring a repository lock.
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if p.Labels["job-name"] == prefix ||
				p.Labels["app.kubernetes.io/instance"] == prefix ||
				p.Labels["volsync.backube/source"] == srcName ||
				volsyncPodOwnedByJob(p, prefix) {
				return errVolsyncActiveMoverPodFound
			}
		}
		return nil
	})
	if errors.Is(err, errVolsyncActiveMoverPodFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func volsyncPodOwnedByJob(p *corev1.Pod, jobName string) bool {
	for i := range p.OwnerReferences {
		or := &p.OwnerReferences[i]
		if or.Kind == "Job" && or.Name == jobName {
			return true
		}
	}
	return false
}

func (c *volsyncDRRPOGuardCheck) maybeUnlockResticRepo(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	obj *unstructured.Unstructured,
) {
	if c.CS == nil || c.Dyn == nil {
		return
	}
	if resticCfg, hasRestic, _ := unstructured.NestedMap(obj.Object, "spec", "restic"); !hasRestic || resticCfg == nil {
		return
	}
	if c.unlockBreaker == nil {
		c.unlockBreaker = heal.NewTargetBreaker(volsyncUnlockBreakerLimit, volsyncUnlockBreakerWindow)
	}
	ns, name := obj.GetNamespace(), obj.GetName()
	targetKey := ns + "/" + name
	healsKey := probefw.SelfHealKey(CheckNameVolSyncDRRPOGuard, "unlock/"+targetKey)
	if c.Heals.CooledDown(healsKey, volsyncUnlockCooldown, now) {
		return
	}

	active, podErr := volsyncHasActiveMoverPod(ctx, c.CS, ns, name)
	if podErr != nil {
		log.V(1).Info("skip volsync restic auto-unlock: live mover pod verification failed",
			"source", targetKey, "error", podErr)
		return
	}
	if active {
		log.Info("skip volsync restic auto-unlock: active mover pod present",
			"source", targetKey)
		return
	}

	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		Obj:      obj,
		Heals:    &c.Heals,
		Key:      healsKey,
		Cooldown: volsyncUnlockCooldown,
		CS:       c.CS,
		Dyn:      c.Dyn,
		Now:      now,
		Policy:   c.Policy,
	})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	pol := heal.ResolvePolicy(ctx, c.Policy)
	allowed, breakReason := c.unlockBreaker.TryAcquireTarget(CheckNameVolSyncDRRPOGuard, targetKey, now)
	if !allowed {
		c.RefundGrant(ctx, now)
		escKey := "unlock-breaker/" + targetKey
		if !c.escalateCooling.CooledDown(escKey, volsyncUnlockCooldown, now) {
			c.escalateCooling.Stamp(escKey, now)
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameVolSyncDRRPOGuard,
				Severity:          "error",
				GuardrailReason:   breakReason,
				TargetKind:        volsyncKindRepSource,
				TargetNamespace:   ns,
				TargetName:        name,
				EvidenceSummary:   fmt.Sprintf("VolSync ReplicationSource %s kept reporting 'repo already locked' after %d unlock attempts in 24h", targetKey, volsyncUnlockBreakerLimit),
				ManualRunbookHint: fmt.Sprintf("Inspect restic repository locks and backup storage backend for ReplicationSource %s; auto-unlock circuit breaker tripped (%s)", targetKey, breakReason),
			})
		}
		return
	}

	nonce := "unlock-" + now.UTC().Format(time.RFC3339)
	patchBytes, merr := json.Marshal(map[string]any{
		"spec": map[string]any{
			"restic": map[string]any{
				"unlock": nonce,
			},
		},
	})
	if merr != nil {
		c.RefundGrant(ctx, now)
		c.unlockBreaker.Refund(CheckNameVolSyncDRRPOGuard, targetKey, now)
		return
	}

	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           obj,
		Action:        "volsync_restic_unlock",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "replicationsource",
		FluxKey:       targetKey,
		Policy:        c.Policy,
	}, func(patchCtx context.Context) error {
		_, err := c.Dyn.Resource(volsyncReplicationSourceGVR).Namespace(ns).Patch(
			patchCtx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		c.unlockBreaker.Refund(CheckNameVolSyncDRRPOGuard, targetKey, now)
		if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
			log.Info("WARN: volsync restic auto-unlock patch skipped", "source", targetKey, "error", perr)
			return
		}
		c.IncError(ctx)
		log.Error(perr, "patch volsync ReplicationSource spec.restic.unlock", "source", targetKey)
		return
	}
	if !executed {
		c.unlockBreaker.Refund(CheckNameVolSyncDRRPOGuard, targetKey, now)
		return
	}

	c.Heals.Stamp(healsKey, now)
	c.InvalidateUnstructuredGVR(ctx, volsyncReplicationSourceGVR)
	apiVer := obj.GetAPIVersion()
	if apiVer == "" {
		apiVer = volsyncReplicationSourceGVR.Group + "/" + volsyncReplicationSourceGVR.Version
	}
	if evErr := k8sevents.EmitNormalEvent(ctx, c.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("volsync-restic-unlocked", ns+"/"+name, now),
		Namespace: ns,
		Reason:    volsyncEventUnlocked,
		Note:      fmt.Sprintf("Patched ReplicationSource %s spec.restic.unlock=%q after >=30m stale repo lock with 0 active mover pods", targetKey, nonce),
		Regarding: corev1.ObjectReference{
			APIVersion: apiVer,
			Kind:       volsyncKindRepSource,
			Namespace:  ns,
			Name:       name,
			UID:        obj.GetUID(),
		},
		ReportingInstance: c.Name,
		Now:               now,
	}); evErr != nil {
		log.Info("WARN: volsync restic unlock normal event failed (RBAC?)",
			"source", targetKey, "error", evErr)
	}
}

func (c *volsyncDRRPOGuardCheck) auditMoverJobs(
	ctx context.Context,
	sc *probefw.SweepContext,
) {
	log := sc.Log
	now := sc.Now
	jobs, err := c.AllJobs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("volsync mover job list skipped (403)", "error", err)
			sc.CarryLedgerWhere("job list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] == volsyncReasonMoverStuck
			})
			return
		}
		sc.CarryLedgerWhere("job list error", func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == volsyncReasonMoverStuck
		})
		sc.Report.InfraErr(fmt.Errorf("list jobs: %w", err))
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
		sc.Emit(gk,
			[]string{j.Namespace, "Job", j.Name, volsyncReasonMoverStuck}, detail)
		probefw.EmitWarningDeduped(ctx, c.CS, log, sc.Check.EventCooldown(),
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
	sc *probefw.SweepContext,
	obj *unstructured.Unstructured,
	kind, reason, note string,
) {
	ns, name := obj.GetNamespace(), obj.GetName()
	apiVer := obj.GetAPIVersion()
	if apiVer == "" {
		apiVer = volsyncReplicationSourceGVR.Group + "/" + volsyncReplicationSourceGVR.Version
	}
	ck := probefw.SelfHealKey(CheckNameVolSyncDRRPOGuard, "ev/"+reason+"/"+kind+"/"+ns+"/"+name)
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), ck, volsyncEventCooldown, sc.Now, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("volsync-"+name, ck, sc.Now),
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
		if maxGapDays, allDays, ok := volsyncDOWMaxGapDays(dowF); ok {
			if !allDays {
				return time.Duration(maxGapDays) * 24 * time.Hour
			}
			// All 7 days active (e.g. 0-6, 1-7, */1): fall through to hour/minute interval.
		} else {
			return 7 * 24 * time.Hour
		}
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

func volsyncParseDOWToken(tok string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(tok)) {
	case "SUN":
		return 0, true
	case "MON":
		return 1, true
	case "TUE":
		return 2, true
	case "WED":
		return 3, true
	case "THU":
		return 4, true
	case "FRI":
		return 5, true
	case "SAT":
		return 6, true
	}
	n, err := strconv.Atoi(strings.TrimSpace(tok))
	if err != nil || n < 0 || n > 7 {
		return 0, false
	}
	return n, true
}

// volsyncDOWMaxGapDays parses a cron day-of-week field (e.g. "1-5", "1,3,5",
// "MON-FRI", "*/2", "0") and returns the maximum gap in days between
// consecutive scheduled days around the 7-day cycle (e.g. 3 for 1-5 Mon-Fri,
// 7 for a single weekday, allDays=true when all 7 days are active).
func volsyncDOWMaxGapDays(dowF string) (maxGap int, allDays bool, ok bool) {
	var active [7]bool
	for part := range strings.SplitSeq(dowF, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false, false
		}
		step := 1
		rangePart := part
		base, stepStr, hasStep := strings.Cut(part, "/")
		if hasStep {
			s, err := strconv.Atoi(strings.TrimSpace(stepStr))
			if err != nil || s <= 0 {
				return 0, false, false
			}
			step = s
			rangePart = strings.TrimSpace(base)
		}
		switch {
		case rangePart == "*":
			for d := 0; d < 7; d += step {
				active[d] = true
			}
		case strings.Contains(rangePart, "-"):
			loStr, hiStr, _ := strings.Cut(rangePart, "-")
			lo, lok := volsyncParseDOWToken(loStr)
			hi, hok := volsyncParseDOWToken(hiStr)
			if !lok || !hok {
				return 0, false, false
			}
			// Preserve raw hi==7 so "0-7" spans all 7 days instead of
			// collapsing to lo==hi==0; normalize lo==7 when hi!=7 (e.g. "7-3").
			if lo == 7 && hi != 7 {
				lo = 0
			}
			if lo <= hi {
				for d := lo; d <= hi; d += step {
					active[d%7] = true
				}
			} else {
				for d := lo; d <= hi+7; d += step {
					active[d%7] = true
				}
			}
		default:
			start, dok := volsyncParseDOWToken(rangePart)
			if !dok {
				return 0, false, false
			}
			start %= 7
			if hasStep {
				for d := start; d < 7; d += step {
					active[d] = true
				}
			} else {
				active[start] = true
			}
		}
	}

	var days []int
	for d := range 7 {
		if active[d] {
			days = append(days, d)
		}
	}
	if len(days) == 0 {
		return 0, false, false
	}
	if len(days) == 7 {
		return 1, true, true
	}
	maxGap = 0
	for i := range len(days) {
		next := days[(i+1)%len(days)]
		gap := next - days[i]
		if gap <= 0 {
			gap += 7
		}
		if gap > maxGap {
			maxGap = gap
		}
	}
	return maxGap, false, true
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
