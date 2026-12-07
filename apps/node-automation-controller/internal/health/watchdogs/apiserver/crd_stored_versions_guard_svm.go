// crd_stored_versions_guard_svm.go — Wave 14A.2 Kubernetes native
// StorageVersionMigration stall audit and opt-in transient failure retry for
// crd-stored-versions-guard.
//
// Presence-gated on storagemigration.k8s.io v1beta1 / v1alpha1
// StorageVersionMigration. Detects migrations that:
//   - failed (Failed=True condition),
//   - did not Succeeded within >=30m of creation, or
//   - made zero ResourceVersion progress across >=3 consecutive sweeps.
//
// Emits node_automation_storage_version_migration_stalled{name,resource,reason}
// and cooldown-deduped Warning Events (StorageVersionMigrationStalled).
// Opt-in retry (NODE_AUTOMATION_SVM_RETRY_ENABLED=false): deletes & recreates
// transiently Failed migrations after a 1h cooldown (full dry-run, HealAllowed,
// maintenance mutex, and fleet heal budget).
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	svmStallMinAge        = 30 * time.Minute
	svmUnchangedSweepsMax = 3
	svmRetryCooldown      = time.Hour
	svmEventReason        = "StorageVersionMigrationStalled"
	svmReasonFailed       = "failed"
	svmReasonTimeout      = "stalled_timeout"
	svmReasonRVStalled    = "rv_stalled"
	svmMaxRetriesPerSweep = 2
	svmMaxEventsPerSweep  = 20
)

var svmStalledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_storage_version_migration_stalled",
	Help: "1 while a storagemigration.k8s.io StorageVersionMigration is Failed, uncompleted >=30m, or unchanged across 3 sweeps.",
}, []string{"name", "resource", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(svmStalledGauge)
}

type svmRVProgress struct {
	lastRV string
	streak int
}

type svmFinding struct {
	obj       *unstructured.Unstructured
	resource  string
	reason    string
	detail    string
	permanent bool
}

func (c *crdStoredVerCheck) auditStorageVersionMigrations(
	ctx context.Context,
	sc *probefw.SweepContext,
	log logr.Logger,
	now time.Time,
	svmRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	items, activeGVR, err := kube.ListFirstGVR(ctx, k8smeta.StorageVersionMigrationGVRs, c.SafeAllUnstructured)
	if err != nil {
		switch {
		case kube.IsCRDAbsent(err):
			c.svmRVStreak = nil
		case apierrors.IsForbidden(err):
			log.V(1).Info("StorageVersionMigration list skipped (403)", "error", err)
			svmRep.CarryLedgerTo(&c.svmEmitted, "storageversionmigration list forbidden (403)", summaryRep, nil)
		default:
			svmRep.CarryLedgerTo(&c.svmEmitted, "storageversionmigration list error", summaryRep, nil)
			summaryRep.InfraErr(fmt.Errorf("list storageversionmigrations: %w", err))
		}
		return
	}
	if len(items) == 0 {
		c.svmRVStreak = nil
		return
	}
	if c.svmRVStreak == nil {
		c.svmRVStreak = map[string]svmRVProgress{}
	}

	liveNames := map[string]bool{}
	var findings []svmFinding

	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		name := u.GetName()
		liveNames[name] = true
		resLabel := svmResourceLabel(u)

		succeeded, failed, failReason, failMsg := svmStatusConditions(u)
		if succeeded {
			delete(c.svmRVStreak, name)
			continue
		}

		rv := u.GetResourceVersion()
		prev := c.svmRVStreak[name]
		if rv != "" && prev.lastRV == rv {
			prev.streak++
		} else {
			prev = svmRVProgress{lastRV: rv, streak: 1}
		}
		c.svmRVStreak[name] = prev

		createdAt := u.GetCreationTimestamp()
		switch {
		case failed:
			findings = append(findings, svmFinding{
				obj:       u,
				resource:  resLabel,
				reason:    svmReasonFailed,
				detail:    cmp.Or(failMsg, failReason, "Failed=True"),
				permanent: isPermanentSVMError(failReason, failMsg),
			})
		case !createdAt.IsZero() && now.Sub(createdAt.Time) >= svmStallMinAge:
			findings = append(findings, svmFinding{
				obj:      u,
				resource: resLabel,
				reason:   svmReasonTimeout,
				detail:   fmt.Sprintf("not Succeeded after %s", now.Sub(createdAt.Time).Truncate(time.Second)),
			})
		case prev.streak >= svmUnchangedSweepsMax:
			findings = append(findings, svmFinding{
				obj:      u,
				resource: resLabel,
				reason:   svmReasonRVStalled,
				detail:   fmt.Sprintf("resourceVersion %q unchanged for %d sweeps", rv, prev.streak),
			})
		}
	}

	for name := range c.svmRVStreak {
		if !liveNames[name] {
			delete(c.svmRVStreak, name)
		}
	}

	slices.SortFunc(findings, func(a, b svmFinding) int {
		return cmp.Compare(a.obj.GetName(), b.obj.GetName())
	})

	em := k8sevents.NewEventEmitter(c.CS, log, sc.Check.EventCooldown(), crdStoredVerEventCooldown, svmMaxEventsPerSweep, sc.Check.CheckName(), now)
	for _, f := range findings {
		tupleKey := f.obj.GetName() + "/" + f.resource + "/" + f.reason
		svmRep.Flag(svmStalledGauge, tupleKey, []string{f.obj.GetName(), f.resource, f.reason})
		summaryRep.Find(fmt.Sprintf("svm:%s(resource=%s,reason=%s)", f.obj.GetName(), f.resource, f.reason))
		if !em.Capped() {
			cdKey := "svm." + f.obj.GetName() + "." + f.reason
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: activeGVR.GroupVersion().String(),
					Kind:       "StorageVersionMigration",
					Name:       f.obj.GetName(),
					UID:        f.obj.GetUID(),
				},
				Reason: svmEventReason,
				Note:   fmt.Sprintf("StorageVersionMigration %s (resource=%s) stalled (%s): %s", f.obj.GetName(), f.resource, f.reason, f.detail),
			})
		}
	}

	if c.svmRetryEnabled && len(findings) > 0 {
		c.maybeRetryFailedSVMs(ctx, log, now, activeGVR, findings)
	}
}

func svmResourceLabel(u *unstructured.Unstructured) string {
	group, _ := k8smeta.NestedString(u.Object, "spec", "resource", "group")
	res, _ := k8smeta.NestedString(u.Object, "spec", "resource", "resource")
	if res == "" {
		return "unknown"
	}
	if group != "" {
		return group + "/" + res
	}
	return res
}

func svmStatusConditions(u *unstructured.Unstructured) (succeeded, failed bool, failReason, failMsg string) {
	rawConds, ok := k8smeta.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return false, false, "", ""
	}
	for _, rc := range rawConds {
		cm, ok := rc.(map[string]any)
		if !ok {
			continue
		}
		t, _ := k8smeta.NestedString(cm, "type")
		st, _ := k8smeta.NestedString(cm, "status")
		if t == "Succeeded" && strings.EqualFold(st, "True") {
			succeeded = true
		}
		if t == "Failed" && strings.EqualFold(st, "True") {
			failed = true
			failReason, _ = k8smeta.NestedString(cm, "reason")
			failMsg, _ = k8smeta.NestedString(cm, "message")
		}
	}
	return succeeded, failed, failReason, failMsg
}

func isPermanentSVMError(reason, msg string) bool {
	combined := strings.ToLower(reason + " " + msg)
	return strings.Contains(combined, "forbidden") ||
		strings.Contains(combined, "invalid") ||
		strings.Contains(combined, "notfound") ||
		strings.Contains(combined, "not found")
}

func (c *crdStoredVerCheck) maybeRetryFailedSVMs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gvr schema.GroupVersionResource,
	findings []svmFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCRDStoredVersionsGuard)
	retried := 0
	for _, f := range findings {
		if retried >= svmMaxRetriesPerSweep {
			break
		}
		if f.reason != svmReasonFailed || f.permanent {
			continue
		}
		name := f.obj.GetName()
		ck := probefw.SelfHealKey(CheckNameCRDStoredVersionsGuard, "svm/"+name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.svmRetryCooldown, Key: ck, Cooldown: svmRetryCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		delOpts := kube.UIDDeleteOptions(f.obj.GetUID(), "")
		delOK, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           f.obj,
			Action:        "delete-failed-storageversionmigration",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.Policy,
		}, func(dctx context.Context) error {
			return c.Dyn.Resource(gvr).Delete(dctx, name, delOpts)
		})
		if derr != nil {
			if !apierrors.IsNotFound(derr) && !apierrors.IsConflict(derr) && !apierrors.IsForbidden(derr) {
				c.IncError(ctx)
				log.Error(derr, "delete failed StorageVersionMigration failed", "svm", name)
			}
			continue
		}
		if !delOK {
			continue
		}

		recreate := rebuildCleanSVM(f.obj, gvr)
		created, cerr := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    recreate,
			Action: "recreate-storageversionmigration",
			Now:    now,
			Policy: c.Policy,
		}, func(cctx context.Context) error {
			_, err := c.Dyn.Resource(gvr).Create(cctx, recreate, metav1.CreateOptions{})
			return err
		})
		if cerr != nil {
			c.InvalidateUnstructuredGVR(ctx, gvr)
			if !apierrors.IsAlreadyExists(cerr) && !apierrors.IsForbidden(cerr) {
				c.IncError(ctx)
				log.Error(cerr, "recreate StorageVersionMigration failed", "svm", name)
			}
			continue
		}
		if !created {
			c.InvalidateUnstructuredGVR(ctx, gvr)
			continue
		}
		c.svmRetryCooldown.Stamp(ck, now)
		c.InvalidateUnstructuredGVR(ctx, gvr)
		retried++
		log.Info("RETRY: deleted and recreated transiently Failed StorageVersionMigration",
			"svm", name, "resource", f.resource)
	}
}

func rebuildCleanSVM(orig *unstructured.Unstructured, gvr schema.GroupVersionResource) *unstructured.Unstructured {
	specCopy, _ := orig.Object["spec"].(map[string]any)
	clonedSpec := runtime.DeepCopyJSON(specCopy)
	metaMap := map[string]any{
		"name": orig.GetName(),
	}
	if labels := orig.GetLabels(); len(labels) > 0 {
		lcopy := make(map[string]any, len(labels))
		for k, v := range labels {
			lcopy[k] = v
		}
		metaMap["labels"] = lcopy
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": gvr.GroupVersion().String(),
			"kind":       "StorageVersionMigration",
			"metadata":   metaMap,
			"spec":       clonedSpec,
		},
	}
}
