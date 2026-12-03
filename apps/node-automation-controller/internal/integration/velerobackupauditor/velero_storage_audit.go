// velero_storage_audit.go — the storage-side audits of
// velero-backup-auditor: auditBSLs (velero-bsl-audit — a
// BackupStorageLocation not phase=Available means backups run to an
// unreachable bucket) and auditBackupRepositories (backup-health —
// the restic/kopia repo every snapshot lands in, plus the velero-repo-reinit-heal
// re-init heal for repos wedged NotReady >=30m).
package velerobackupauditor

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// auditBSLs flags every BackupStorageLocation whose status.phase is
// not Available on VeleroBSLUnavailable{namespace,name} — a BSL not
// Available means backups run to an unreachable bucket and the next
// restore has nothing to read. A missing CRD is a quiet no-op.
func (a *veleroBackupAuditor) auditBSLs(ctx context.Context,
	log logr.Logger) error {
	err := a.veleroListEach(ctx, veleroBSLGVR,
		func(page []unstructured.Unstructured) error {
			for i := range page {
				bsl := &page[i]
				ns, name := bsl.GetNamespace(), bsl.GetName()
				phase, _ := k8smeta.NestedString(bsl.Object, "status", "phase")
				if phase == "Available" {
					continue
				}
				k := pausedKey{ns, name}
				a.seenBSL.Set(metrics.VeleroBSLUnavailable, 1, k, ns, name)
				log.Info("velero BSL unavailable — backups/restore at risk",
					"bsl", ns+"/"+name, "phase", phase)
			}
			return nil
		})
	switch {
	case kube.IsCRDAbsent(err):
		// CRD absent — nothing to audit.
	case err != nil:
		return fmt.Errorf("list velero backupstoragelocations: %w", err)
	}
	a.seenBSL.Prune(metrics.VeleroBSLUnavailable.DeleteLabelValues)
	return nil
}

// auditBackupRepositories is the backup-health repo audit: the
// restic/kopia repo every snapshot lands in. A repo whose phase is
// not Ready cannot be opened at all, and a lastMaintenanceTime
// older than 7d means the scheduled maintenance (prune/repack)
// stopped — both leave "successful" backups unrestorable.
// reason=phase_not_ready | maintenance_stale. A repo held at
// phase=NotReady for the full veleroRepoNotReadyMinAge window gets
// re-initialized via reinitStaleRepo (velero-repo-reinit-heal).
func (a *veleroBackupAuditor) auditBackupRepositories(ctx context.Context,
	log logr.Logger) error {
	repoNotReadyNow := map[string]bool{}
	err := a.veleroListEach(ctx, veleroRepoGVR,
		func(page []unstructured.Unstructured) error {
			for i := range page {
				repo := &page[i]
				ns, name := repo.GetNamespace(), repo.GetName()
				if phase, ok := k8smeta.NestedString(
					repo.Object, "status", "phase"); ok && phase != "Ready" {
					a.seenRepo.Set(metrics.VeleroRepoUnhealthy, 1,
						repoKey{ns, name, "phase_not_ready"},
						ns, name, "phase_not_ready")
					log.Info("velero backup repository not Ready — repo cannot be opened",
						"repo", ns+"/"+name, "phase", phase)
					// velero-repo-reinit-heal — a repo wedged NotReady >=30m gets
					// deleted so Velero re-initializes the Kopia/
					// Restic connection (heal-gated + cooled down).
					if phase == "NotReady" {
						lk := ns + "/" + name
						repoNotReadyNow[lk] = true
						first, _ := a.firstSeenRepoNotReady.Observe(
							lk, a.now.Now())
						if a.now.Now().Sub(first) >= veleroRepoNotReadyMinAge {
							a.reinitStaleRepo(ctx, repo, ns, name)
						}
					}
				}
				t, ok := k8smeta.NestedTime(repo.Object, "status", "lastMaintenanceTime")
				if !ok || a.now.Now().Sub(t) <= veleroRepoMaintenanceMaxAge {
					continue
				}
				a.seenRepo.Set(metrics.VeleroRepoUnhealthy, 1,
					repoKey{ns, name, "maintenance_stale"},
					ns, name, "maintenance_stale")
				lmt, _ := k8smeta.NestedString(repo.Object, "status", "lastMaintenanceTime")
				log.Info("velero backup repository maintenance stale — prune/repack loop stopped",
					"repo", ns+"/"+name, "lastMaintenanceTime", lmt,
					"age", a.now.Now().Sub(t).Truncate(time.Hour))
			}
			return nil
		})
	switch {
	case kube.IsCRDAbsent(err):
		// CRD absent (older Velero without the repo API) — nothing
		// to audit.
	case err != nil:
		return fmt.Errorf("list velero backuprepositories: %w", err)
	default:
		a.firstSeenRepoNotReady.Prune(
			func(k string) bool { return repoNotReadyNow[k] })
	}
	a.seenRepo.Prune(metrics.VeleroRepoUnhealthy.DeleteLabelValues)
	return nil
}

// reinitStaleRepo deletes a BackupRepository that has reported
// phase=NotReady for the full persistence window — Velero's repo
// controller recreates the CR and re-initializes the Kopia/Restic
// connection, the only recovery a wedged repo handshake has. The
// delete is destructive on a live object, so it gates on
// heal.AllowedV (per-repo cooldown + maintenance mutex, fail closed
// on unverifiable) and is UID-preconditioned; the cooldown stamps
// only after the delete is delivered.
func (a *veleroBackupAuditor) reinitStaleRepo(ctx context.Context,
	repo *unstructured.Unstructured, ns, name string) {

	log := logf.FromContext(ctx)
	now := a.now.Now()
	key := "backuprepository/" + ns + "/" + name
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Verdict: a.verdict, CS: a.cs, Dyn: a.dyn, Heals: &a.repoHealed, Key: key, Cooldown: veleroRepoHealedCooldown, Now: now})
	switch {
	case unverifiable:
		metrics.IncError(a.queue)
		return
	case !proceed:
		return // cooldown or maintenance — detection already flagged
	}
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           repo,
		Action:        "reinit-velero-backup-repo",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		return a.dyn.Resource(veleroRepoGVR).Namespace(ns).Delete(ctx,
			name, kube.UIDDeleteOptions(repo.GetUID(), ""))
	})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return
		}
		log.Error(err, "stale backup repository delete failed",
			"repo", ns+"/"+name)
		metrics.IncError(a.queue)
		return
	}
	if !executed {
		return
	}
	a.repoHealed.Stamp(key, now)
	metrics.VeleroWedgedObjectsCleanedTotal.
		WithLabelValues(ns, "repo_reinitialized").Inc()
	log.Info("ACTION: deleted stale BackupRepository — velero will re-init the repo",
		"repo", ns+"/"+name)
}
