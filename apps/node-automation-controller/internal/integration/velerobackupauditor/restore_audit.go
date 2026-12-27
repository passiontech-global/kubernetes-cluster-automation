// restore_audit.go — R6-K9a Velero Restore stuck-InProgress audit and
// wedged velero server pod bounce: detects velero.io/v1 Restore CRs
// held in status.phase == "InProgress" past veleroStuckMaxAge (6h),
// emits node_automation_velero_restore_stuck{namespace,restore}, a
// 1h-cooldown-deduped Warning Event (VeleroRestoreStuck), and bounces
// the oldest wedged velero server pod via heal.EvictPodV (explicitly
// excluding node-agent / DaemonSet pods).
package velerobackupauditor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	veleroRestoreEventCooldown      = time.Hour
	veleroRestoreHealCooldown       = time.Hour
	veleroRestoreEventReason        = "VeleroRestoreStuck"
	veleroRestoreDrillMaxAge        = 30 * 24 * time.Hour
	veleroRestoreDrillEventCooldown = 24 * time.Hour
	veleroRestoreDrillEventReason   = "VeleroRestoreDrillStale"
)

var veleroRestoreDrillStaleGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_velero_restore_drill_stale",
	Help: "1 when prior Velero Restore CRs exist in a namespace but the newest Completed Restore is older than 30d (or none succeeded).",
}, []string{"namespace"})

func init() {
	ctrlmetrics.Registry.MustRegister(veleroRestoreDrillStaleGauge)
}

var veleroRestoreGVR = k8smeta.GVVeleroRestore

func (a *veleroBackupAuditor) auditRestores(ctx context.Context) error {
	a.seenStuckRestore.Begin()
	a.seenRestoreStale.Begin()
	log := logf.FromContext(ctx)
	now := a.now.Now()
	em := k8sevents.NewEventEmitter(a.cs, log, &a.restoreEventSent, veleroRestoreEventCooldown, 0, cmp.Or(a.queue, "velero-backup-auditor"), now)
	drillEm := k8sevents.NewEventEmitter(a.cs, log, &a.restoreDrillEvCD, veleroRestoreDrillEventCooldown, 0, cmp.Or(a.queue, "velero-backup-auditor"), now)
	a.restoreHealed.PruneExpired(now, veleroRestoreHealCooldown)
	a.restoreDrillEvCD.PruneExpired(now, veleroRestoreDrillEventCooldown)

	stuckCount := 0
	var earliestStart time.Time
	restoresByNS := map[string]int{}
	newestCompletedByNS := map[string]time.Time{}
	hasFinishedOrAgedByNS := map[string]bool{}

	err := a.veleroListEach(ctx, veleroRestoreGVR, func() {
		a.seenStuckRestore.Begin()
		a.seenRestoreStale.Begin()
		stuckCount = 0
		earliestStart = time.Time{}
		clear(restoresByNS)
		clear(newestCompletedByNS)
		clear(hasFinishedOrAgedByNS)
	}, func(page []unstructured.Unstructured) error {
		for i := range page {
			r := &page[i]
			ns, name := r.GetNamespace(), r.GetName()
			phase, _ := k8smeta.NestedString(r.Object, "status", "phase")
			restoresByNS[ns]++
			doneAt := veleroRestoreCompletedAt(r)
			if phase == "Completed" {
				if prev, ok := newestCompletedByNS[ns]; !ok || doneAt.After(prev) {
					newestCompletedByNS[ns] = doneAt
				}
			} else if phase == "Failed" || phase == "PartiallyFailed" || phase == "FailedValidation" ||
				(!doneAt.IsZero() && now.Sub(doneAt) > veleroRestoreDrillMaxAge) {
				hasFinishedOrAgedByNS[ns] = true
			}
			if phase == "Failed" || phase == "PartiallyFailed" {
				log.Info("WARN: velero restore failed",
					"restore", ns+"/"+name, "phase", phase)
				continue
			}
			if veleroStuckPhases[phase] != "stuck" || phase == "Deleting" {
				continue
			}
			since := inFlightSince(r)
			if since.IsZero() || now.Sub(since) <= veleroStuckMaxAge {
				continue
			}
			k := pausedKey{ns, name}
			a.seenStuckRestore.Set(metrics.VeleroRestoreStuck, 1, k, ns, name)
			stuckCount++
			if earliestStart.IsZero() || since.Before(earliestStart) {
				earliestStart = since
			}
			log.Info("ALERT: velero restore stuck InProgress >6h",
				"restore", ns+"/"+name, "startedAt", since)

			if a.cs == nil {
				continue
			}
			evKey := ns + "/" + name
			em.Emit(ctx, evKey, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("velero-restore-stuck."+name, evKey, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "velero.io/v1",
					Kind:       "Restore",
					Namespace:  ns,
					Name:       name,
					UID:        r.GetUID(),
				},
				Reason: veleroRestoreEventReason,
				Note:   fmt.Sprintf("Velero Restore %s/%s stuck InProgress since %s (>%s)", ns, name, since.UTC().Format(time.RFC3339), veleroStuckMaxAge),
			})
		}
		return nil
	})
	if kube.IsCRDAbsent(err) {
		a.seenStuckRestore.Prune(metrics.VeleroRestoreStuck.DeleteLabelValues)
		a.seenRestoreStale.Prune(veleroRestoreDrillStaleGauge.DeleteLabelValues)
		return nil
	}
	if err != nil {
		return fmt.Errorf("list velero restores: %w", err)
	}
	a.seenStuckRestore.Prune(metrics.VeleroRestoreStuck.DeleteLabelValues)

	for ns, count := range restoresByNS {
		if count == 0 {
			continue
		}
		newest, hasCompleted := newestCompletedByNS[ns]
		var note string
		if hasCompleted {
			if now.Sub(newest) <= veleroRestoreDrillMaxAge {
				continue
			}
			note = fmt.Sprintf("Velero restore drill in namespace %s is stale: newest Completed Restore was %s ago (>%s)",
				ns, now.Sub(newest).Truncate(time.Hour), veleroRestoreDrillMaxAge)
		} else {
			if !hasFinishedOrAgedByNS[ns] {
				continue
			}
			note = fmt.Sprintf("Velero restore drill in namespace %s is stale: %d Restore CR(s) present but none Completed",
				ns, count)
		}
		a.seenRestoreStale.Set(veleroRestoreDrillStaleGauge, 1, ns, ns)
		log.Info("WARN: velero restore drill stale", "namespace", ns, "note", note)
		if a.cs != nil {
			drillEm.Emit(ctx, "restore-drill/"+ns, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("velero-restore-drill-stale."+ns, ns, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       ns,
				},
				Reason: veleroRestoreDrillEventReason,
				Note:   note,
			})
		}
	}
	a.seenRestoreStale.Prune(veleroRestoreDrillStaleGauge.DeleteLabelValues)

	if stuckCount > 0 && a.cs != nil {
		a.bounceWedgedVeleroServer(ctx, log, earliestStart, stuckCount, now)
	} else if stuckCount == 0 && a.restoreTargetKey != "" {
		heal.ResolvePolicy(ctx, nil).RecordTargetHealthy(a.queue, a.restoreTargetKey)
		a.restoreTargetKey = ""
	}
	return nil
}

func veleroRestoreCompletedAt(r *unstructured.Unstructured) time.Time {
	if t, ok := k8smeta.NestedTime(r.Object, "status", "completionTimestamp"); ok {
		return t
	}
	if t, ok := k8smeta.NestedTime(r.Object, "status", "startTimestamp"); ok {
		return t
	}
	return r.GetCreationTimestamp().Time
}

func (a *veleroBackupAuditor) bounceWedgedVeleroServer(ctx context.Context,
	log logr.Logger, earliestStart time.Time, stuckCount int, now time.Time) {

	var pods []corev1.Pod
	var err error
	if warmPods, warm := a.census.WarmPods(); warm {
		veleroNS := a.veleroInstallNS()
		for i := range warmPods {
			if warmPods[i].Namespace == veleroNS {
				pods = append(pods, warmPods[i])
			}
		}
	} else {
		pods, err = kube.ListAll(ctx, metav1.ListOptions{
			Limit: kube.DefaultListPageSize,
		}, kube.Pods(a.cs, a.veleroInstallNS()))
	}
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(a.queue)
		}
		log.Error(err, "velero server pod list failed — bounce skipped",
			"namespace", a.veleroInstallNS(), "stuckRestores", stuckCount)
		return
	}
	target := pickWedgedVeleroServerPod(pods, earliestStart)
	if target == nil {
		// Only auditRestores (when stuckCount == 0) may call heal.RecordTargetHealthy;
		// bounceWedgedVeleroServer only runs when stuckCount > 0.
		return
	}
	key := "velero-server/" + kube.PodControllerKey(target)
	if a.restoreHealed.CooledDown(key, veleroRestoreHealCooldown, now) {
		return
	}
	if allowed, reason := heal.ResolvePolicy(ctx, nil).TryAcquireTarget(a.queue, key, now); !allowed {
		log.Info("DEFER: velero server target breaker open",
			"key", key, "reason", reason)
		return
	}
	a.restoreTargetKey = key
	proceed, unverifiable, evicted, refused, err := heal.EvictPodV(
		ctx, log, a.verdict, a.cs, a.dyn, &a.restoreHealed, key,
		veleroRestoreHealCooldown, target, now)
	if !proceed || refused || (!evicted && err == nil) {
		heal.ResolvePolicy(ctx, nil).RefundTarget(a.queue, key, now)
	}
	if !proceed {
		if unverifiable {
			metrics.IncError(a.queue)
		}
		return
	}
	if refused {
		log.Info("DEFER: velero server pod eviction refused",
			"pod", target.Namespace+"/"+target.Name, "stuckRestores", stuckCount)
		return
	}
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(a.queue)
		}
		log.Error(err, "velero server pod eviction failed",
			"pod", target.Namespace+"/"+target.Name)
		return
	}
	if evicted {
		a.census.MarkPodDeleted(target.UID)
		metrics.VeleroWedgedObjectsCleanedTotal.
			WithLabelValues(a.veleroInstallNS(), "pod_restarted").Inc()
		log.Info("ACTION: evicted wedged velero server pod",
			"pod", target.Namespace+"/"+target.Name, "stuckRestores", stuckCount)
	}
}

func isVeleroServerPod(p *corev1.Pod) bool {
	if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
		return false
	}
	ref := metav1.GetControllerOf(p)
	if ref == nil || ref.Kind == "DaemonSet" {
		return false
	}
	if p.Labels["name"] == "node-agent" ||
		p.Labels["component"] == "node-agent" ||
		strings.HasPrefix(p.Name, "node-agent-") {
		return false
	}
	return p.Labels["name"] == "velero" ||
		p.Labels["app.kubernetes.io/name"] == "velero" ||
		strings.HasPrefix(p.Name, "velero-")
}

func veleroServerPodWedged(earliestStuckStart time.Time, p *corev1.Pod) bool {
	if !kube.PodReadyCond(p) {
		return true
	}
	podStart := p.CreationTimestamp.Time
	if p.Status.StartTime != nil && !p.Status.StartTime.IsZero() {
		podStart = p.Status.StartTime.Time
	}
	if podStart.IsZero() {
		return false
	}
	return !podStart.After(earliestStuckStart)
}

func pickWedgedVeleroServerPod(pods []corev1.Pod, earliestStuckStart time.Time) *corev1.Pod {
	var oldest *corev1.Pod
	for i := range pods {
		p := &pods[i]
		if !isVeleroServerPod(p) || !veleroServerPodWedged(earliestStuckStart, p) {
			continue
		}
		if oldest == nil || p.CreationTimestamp.Before(&oldest.CreationTimestamp) ||
			(p.CreationTimestamp.Equal(&oldest.CreationTimestamp) && p.Name < oldest.Name) {
			oldest = p
		}
	}
	return oldest
}
