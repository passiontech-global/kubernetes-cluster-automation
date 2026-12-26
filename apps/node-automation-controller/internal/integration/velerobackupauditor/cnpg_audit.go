// cnpg_audit.go — cnpg-backup-audit of velero-backup-auditor: the CloudNativePG
// backup audit. CNPG ScheduledBackups drive a spec.clusterName's
// Backup objects (matched on spec.clusterName in the same namespace);
// the schedule's posture is judged for the failed / stuck / stale /
// missing postures exported on DBBackupUnhealthy{
// namespace,cluster,reason}. Clusters without the CNPG CRDs no-op
// quietly, same contract as the Velero and Everest halves.
// The sweep skeleton (list/404/index/skip/zero-backup/emit/prune)
// lives in db_backup_audit.go — this file is the CNPG row of that
// table plus the product-specific reason functions.
package velerobackupauditor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// cnpg-backup-audit — CloudNativePG backup auditor
// ---------------------------------------------------------------------------

// cnpg-backup-audit — CNPG backup health thresholds: a backup still "running"
// after 6h lost the thread (same window as the Velero in-flight and
// Everest stuck checks), and the newest "completed" backup older than
// 36h means the schedule stopped producing restorable points (same
// horizon as the Everest stale check and the zero-backup threshold).
const (
	cnpgBackupStuckMaxAge = 6 * time.Hour
	cnpgBackupStaleMaxAge = 36 * time.Hour

	cnpgPITRReasonMissingFirstPoint = "missing_first_recoverability_point"
	cnpgPITRReasonWALContinuityGap  = "wal_continuity_gap"
)

var cnpgPITRContinuityGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cnpg_pitr_continuity_issue",
	Help: "1 while a CloudNativePG Cluster with continuous archiving enabled has a missing firstRecoverabilityPoint or a WAL continuity gap against lastSuccessfulBackup.",
}, []string{"namespace", "cluster", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(cnpgPITRContinuityGauge)
}

// cnpgDBBackupAudit is the cnpg-backup-audit CNPG row of the
// db_backup_audit.go table: the ScheduledBackup/Backup GVR pair, the
// list-only-when-schedules-exist gating, the spec.clusterName owner
// field, the bound-and-not-suspended skip predicate and the
// status.phase reasons functions.
var cnpgDBBackupAudit = dbBackupAudit{
	primaryGVR:     cnpgScheduledBackupGVR,
	backupGVR:      cnpgBackupGVR,
	primaryListErr: "list cnpg scheduledbackups",
	backupListErr:  "list cnpg backups",
	listBackups: func(primaryCount int) bool {
		// No schedules — skip the Backup read entirely.
		return primaryCount > 0
	},
	ownerPath:    []string{"spec", "cluster", "name"},
	altOwnerPath: []string{"spec", "clusterName"},
	identity: func(sb *unstructured.Unstructured) (string, string, bool) {
		ns := sb.GetNamespace()
		cluster, _ := k8smeta.NestedString(sb.Object, "spec", "cluster", "name")
		if cluster == "" {
			cluster, _ = k8smeta.NestedString(sb.Object, "spec", "clusterName")
		}
		if cluster == "" {
			return ns, "", true // schedule not bound to a cluster — nothing to judge
		}
		// A suspended schedule's stale backups are deliberate, not
		// rot — same posture as a paused Velero Schedule / paused
		// Everest DatabaseCluster.
		suspend, _ := k8smeta.NestedBool(sb.Object, "spec", "suspend")
		return ns, cluster, suspend
	},
	reasons: cnpgBackupReasons,
	infrequent: func(sb *unstructured.Unstructured) bool {
		cron, _ := k8smeta.NestedString(sb.Object, "spec", "schedule")
		return cronRunsWeeklyOrMonthly(cron)
	},
	hasGood:      cnpgHasCompleted,
	unhealthyMsg: "cnpg cluster backup unhealthy",
}

// auditCNPGBackups evaluates every non-suspended ScheduledBackup
// against its cluster's Backup objects (matched on spec.clusterName
// in the same namespace) and marks unhealthy postures on
// metrics.DBBackupUnhealthy{namespace,cluster,reason}:
//
//	failed  — the LATEST backup's status.phase is "failed";
//	stuck   — ANY backup sits in "running" for >6h;
//	stale   — the newest "completed" backup is older than 36h;
//	missing — the schedule is older than 36h and its cluster has
//	          produced ZERO Backup objects.
//
// Multiple reasons can co-flag (a stuck run beside a stale success is
// both signals at once); a schedule with none emits nothing and the
// seen-set prune clears whatever it used to flag. Clusters without
// the CNPG CRDs 404/NoMatch on the list — a quiet no-op, same
// contract as the Velero and Everest halves of this module.
func (a *veleroBackupAuditor) auditCNPGBackups(ctx context.Context) error {
	dbErr := a.auditDBBackups(ctx, &a.seenCNPG, cnpgDBBackupAudit)
	pitrErr := a.auditCNPGClustersPITR(ctx)
	return errors.Join(dbErr, pitrErr)
}

// auditCNPGClustersPITR inspects CloudNativePG Clusters where continuous
// archiving is enabled, verifying status.firstRecoverabilityPoint presence and
// continuity against status.lastSuccessfulBackup (observe-only). Also supports
// barman-cloud plugin clusters where legacy status fields remain unset:
// reads *ByMethod status maps and falls back to completed method=plugin
// Backup CRs. Clusters without the CNPG Cluster CRD (or 403 Forbidden) no-op
// cleanly.
func (a *veleroBackupAuditor) auditCNPGClustersPITR(ctx context.Context) error {
	a.seenCNPGPITR.Begin()
	log := logf.FromContext(ctx)
	now := a.now.Now()

	var pluginBackupsLoaded bool
	var pluginBackupsErr error
	pluginCompleted := map[string]bool{}
	loadPluginBackups := func() (map[string]bool, error) {
		if pluginBackupsLoaded {
			return pluginCompleted, pluginBackupsErr
		}
		pluginBackupsLoaded = true
		berr := a.veleroListEach(ctx, cnpgBackupGVR, func() {
			clear(pluginCompleted)
		}, func(page []unstructured.Unstructured) error {
			for i := range page {
				b := &page[i]
				phase, _ := k8smeta.NestedString(b.Object, "status", "phase")
				if !strings.EqualFold(phase, "completed") {
					continue
				}
				method, _ := k8smeta.NestedString(b.Object, "spec", "method")
				if method == "" {
					method, _ = k8smeta.NestedString(b.Object, "status", "method")
				}
				if method != "plugin" {
					continue
				}
				doneAt := cnpgBackupDone(b)
				if doneAt.IsZero() || now.Sub(doneAt) > cnpgBackupStaleMaxAge {
					continue
				}
				owner, _ := k8smeta.NestedString(b.Object, "spec", "cluster", "name")
				if owner == "" {
					owner, _ = k8smeta.NestedString(b.Object, "spec", "clusterName")
				}
				if owner != "" {
					pluginCompleted[b.GetNamespace()+"/"+owner] = true
				}
			}
			return nil
		})
		if kube.IsCRDAbsent(berr) || apierrors.IsForbidden(berr) {
			return pluginCompleted, nil
		}
		pluginBackupsErr = berr
		return pluginCompleted, pluginBackupsErr
	}

	err := a.veleroListEach(ctx, k8smeta.GVRCNPGCluster, func() {
		a.seenCNPGPITR.Begin()
	}, func(page []unstructured.Unstructured) error {
		for i := range page {
			cl := &page[i]
			if cl.GetDeletionTimestamp() != nil {
				continue
			}
			if !cnpgContinuousArchivingEnabled(cl.Object) {
				continue
			}
			ns, name := cl.GetNamespace(), cl.GetName()
			firstPoint, hasFirst := cnpgEarliestStatusTime(cl.Object, "firstRecoverabilityPoint", "firstRecoverabilityPointByMethod")
			lastSuccess, hasLastSuccess := cnpgLatestStatusTime(cl.Object, "lastSuccessfulBackup", "lastSuccessfulBackupByMethod")

			// Missing firstRecoverabilityPoint on an aged cluster or one that
			// already completed a base backup means PITR cannot recover —
			// except when the cluster uses the barman-cloud plugin (which
			// does not populate legacy firstRecoverabilityPoint fields) and
			// has at least one completed method=plugin Backup CR.
			if !hasFirst {
				if cnpgUsesBarmanPlugin(cl.Object) {
					completedMap, berr := loadPluginBackups()
					if berr != nil {
						return fmt.Errorf("list cnpg plugin backups for PITR audit: %w", berr)
					}
					if completedMap[ns+"/"+name] {
						continue
					}
				}
				ct := cl.GetCreationTimestamp()
				aged := !ct.IsZero() && now.Sub(ct.Time) > cnpgBackupStaleMaxAge
				if aged || hasLastSuccess {
					k := dbBackupKey{ns, name, cnpgPITRReasonMissingFirstPoint}
					a.seenCNPGPITR.Set(cnpgPITRContinuityGauge, 1, k, ns, name, cnpgPITRReasonMissingFirstPoint)
					log.Info("WARN: CNPG cluster with continuous archiving missing status.firstRecoverabilityPoint",
						"cluster", ns+"/"+name)
				}
				continue
			}

			// WAL continuity gap: firstRecoverabilityPoint strictly after
			// lastSuccessfulBackup means WAL segments bridging the base backup
			// were lost or purged, breaking PITR from that backup.
			if hasLastSuccess && firstPoint.After(lastSuccess) {
				k := dbBackupKey{ns, name, cnpgPITRReasonWALContinuityGap}
				a.seenCNPGPITR.Set(cnpgPITRContinuityGauge, 1, k, ns, name, cnpgPITRReasonWALContinuityGap)
				log.Info("WARN: CNPG PITR WAL continuity gap (firstRecoverabilityPoint > lastSuccessfulBackup)",
					"cluster", ns+"/"+name,
					"firstRecoverabilityPoint", firstPoint.UTC().Format(time.RFC3339),
					"lastSuccessfulBackup", lastSuccess.UTC().Format(time.RFC3339))
			}
		}
		return nil
	})
	switch {
	case kube.IsCRDAbsent(err) || apierrors.IsForbidden(err):
		a.seenCNPGPITR.Prune(cnpgPITRContinuityGauge.DeleteLabelValues)
		return nil
	case err != nil:
		return fmt.Errorf("list cnpg clusters for PITR audit: %w", err)
	}
	a.seenCNPGPITR.Prune(cnpgPITRContinuityGauge.DeleteLabelValues)
	return nil
}

func cnpgUsesBarmanPlugin(obj map[string]any) bool {
	plugins, ok := k8smeta.NestedSlice(obj, "spec", "plugins")
	if !ok {
		return false
	}
	for _, raw := range plugins {
		pm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if enabled, hasEnabled := k8smeta.NestedBool(pm, "enabled"); hasEnabled && !enabled {
			continue
		}
		name, _ := k8smeta.NestedString(pm, "name")
		isWAL, _ := k8smeta.NestedBool(pm, "isWALArchiver")
		if isWAL || strings.Contains(name, "barman-cloud") {
			return true
		}
	}
	return false
}

func cnpgEarliestStatusTime(obj map[string]any, legacyField, byMethodField string) (time.Time, bool) {
	var best time.Time
	var found bool
	consider := func(raw string) {
		t, ok := parseCNPGStatusTime(raw)
		if !ok {
			return
		}
		if !found || t.Before(best) {
			best, found = t, true
		}
	}
	if raw, ok := k8smeta.NestedString(obj, "status", legacyField); ok {
		consider(raw)
	}
	if m, ok := k8smeta.NestedMap(obj, "status", byMethodField); ok {
		for _, v := range m {
			if s, ok := v.(string); ok {
				consider(s)
			}
		}
	}
	return best, found
}

func cnpgLatestStatusTime(obj map[string]any, legacyField, byMethodField string) (time.Time, bool) {
	var best time.Time
	var found bool
	consider := func(raw string) {
		t, ok := parseCNPGStatusTime(raw)
		if !ok {
			return
		}
		if !found || t.After(best) {
			best, found = t, true
		}
	}
	if raw, ok := k8smeta.NestedString(obj, "status", legacyField); ok {
		consider(raw)
	}
	if m, ok := k8smeta.NestedMap(obj, "status", byMethodField); ok {
		for _, v := range m {
			if s, ok := v.(string); ok {
				consider(s)
			}
		}
	}
	return best, found
}

func cnpgContinuousArchivingEnabled(obj map[string]any) bool {
	if m, ok := k8smeta.NestedMap(obj, "spec", "backup", "barmanObjectStore"); ok && len(m) > 0 {
		return true
	}
	if plugins, ok := k8smeta.NestedSlice(obj, "spec", "plugins"); ok {
		for _, raw := range plugins {
			pm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if enabled, hasEnabled := k8smeta.NestedBool(pm, "enabled"); hasEnabled && !enabled {
				continue
			}
			if isWAL, _ := k8smeta.NestedBool(pm, "isWALArchiver"); isWAL {
				return true
			}
		}
	}
	if cond, ok := k8smeta.ConditionOf(obj, "ContinuousArchiving"); ok && strings.EqualFold(cond.Status, "True") {
		return true
	}
	return false
}

func parseCNPGStatusTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// cnpgBackupReasons evaluates one cluster's CNPG backup list and
// returns the unhealthy reasons that apply (possibly several,
// possibly none). Backup ordering is by creationTimestamp — the same
// "latest" convention everestBackupReasons uses. CNPG Backup
// status.phase values are lowercase ("running", "completed",
// "failed"); ages read status.startedAt / status.stoppedAt
// (RFC3339) when present, else creationTimestamp.
func cnpgBackupReasons(backups []*unstructured.Unstructured,
	now time.Time) []string {
	if len(backups) == 0 {
		return nil // never produced a backup — can't judge, not rot
	}
	// Newest first by creationTimestamp.
	sorted := slices.Clone(backups)
	slices.SortFunc(sorted, func(x, y *unstructured.Unstructured) int {
		return y.GetCreationTimestamp().Compare(x.GetCreationTimestamp().Time)
	})
	var reasons []string

	// failed — the LATEST backup ended failed.
	if phase, _ := k8smeta.NestedString(
		sorted[0].Object, "status", "phase"); phase == "failed" {
		reasons = append(reasons, "failed")
	}

	// stuck — ANY backup wedged in an active/non-terminal phase past 6h.
	for _, b := range sorted {
		phase, _ := k8smeta.NestedString(b.Object, "status", "phase")
		switch phase {
		case "running", "pending", "started", "finalizing":
		default:
			continue
		}
		if now.Sub(cnpgBackupStart(b)) > cnpgBackupStuckMaxAge {
			reasons = append(reasons, "stuck")
			break
		}
	}

	// stale — the newest completed backup is older than 36h. Age is
	// measured from status.stoppedAt when present (the moment the
	// restorable point actually landed), else startedAt, else
	// creationTimestamp — same convention as the Everest stale check.
	// The same pass judges the newest completed backup's restore
	// metadata (selfheal-alert-coverage empty_metadata — a "green shell, red heart"
	// backup that cannot PITR/restore).
	for _, b := range sorted {
		phase, _ := k8smeta.NestedString(b.Object, "status", "phase")
		if phase != "completed" {
			continue
		}
		if now.Sub(cnpgBackupDone(b)) > cnpgBackupStaleMaxAge {
			reasons = append(reasons, "stale")
		}
		if cnpgBackupEmptyMetadata(b) {
			reasons = append(reasons, "empty_metadata")
		}
		break // newest completed decides — older ones are history
	}
	return reasons
}

// cnpgHasCompleted reports whether any backup in the cluster's
// history reached phase=completed — the zero-completed-history half
// of the selfheal-alert-coverage stale check (caller-side: it needs the schedule's age).
func cnpgHasCompleted(backups []*unstructured.Unstructured) bool {
	for _, b := range backups {
		if phase, _ := k8smeta.NestedString(
			b.Object, "status", "phase"); phase == "completed" {
			return true
		}
	}
	return false
}

// cnpgBackupEmptyMetadata reports whether a completed CNPG backup
// carries no usable restore metadata — the "xanh vỏ đỏ lòng" (green
// shell, red heart) signature: phase=completed but the object
// cannot actually restore. Two shapes flag:
//
//   - status.error non-empty — CNPG recorded a completion-time
//     error on the backup;
//   - Barman-method backups (status.method != "volumeSnapshot")
//     with BOTH status.backupId and status.beginWal empty — no WAL
//     range was ever registered, so PITR has nothing to replay.
//     volumeSnapshot backups restore from the snapshot itself and
//     legitimately carry neither field.
func cnpgBackupEmptyMetadata(b *unstructured.Unstructured) bool {
	if e, _ := k8smeta.NestedString(b.Object, "status", "error"); e != "" {
		return true
	}
	method, _ := k8smeta.NestedString(b.Object, "status", "method")
	if method == "volumeSnapshot" {
		return false
	}
	backupID, _ := k8smeta.NestedString(b.Object, "status", "backupId")
	beginWal, _ := k8smeta.NestedString(b.Object, "status", "beginWal")
	return backupID == "" && beginWal == ""
}

// cnpgBackupStart is the running-age clock: status.startedAt when
// parseable, else creationTimestamp.
func cnpgBackupStart(b *unstructured.Unstructured) time.Time {
	return cnpgBackupTime(b, "startedAt")
}

// cnpgBackupDone is the completed-age clock: status.stoppedAt, then
// status.startedAt, then creationTimestamp.
func cnpgBackupDone(b *unstructured.Unstructured) time.Time {
	if t, ok := k8smeta.NestedString(b.Object, "status", "stoppedAt"); ok {
		if tt, ok := parseCNPGStatusTime(t); ok {
			return tt
		}
	}
	return cnpgBackupTime(b, "startedAt")
}

func cnpgBackupTime(b *unstructured.Unstructured, field string) time.Time {
	if t, ok := k8smeta.NestedString(b.Object, "status", field); ok {
		if tt, ok := parseCNPGStatusTime(t); ok {
			return tt
		}
	}
	return b.GetCreationTimestamp().Time
}
