// db_backup_audit.go — the shared backup-posture-audit core behind
// everest_audit.go and cnpg_audit.go: ONE table-driven sweep skeleton
// parameterized by dbBackupAudit. The skeleton is identical for both
// products — Begin the series ledger, list the primary CRDs with a
// quiet 404/NoMatch (operator not installed → empty current so the
// prune still clears stale series), gate the backup-CRD list off the
// primary result, index backups by owning cluster, run each subject
// through its skip predicate + reasons function + the zero-backup /
// no-good fallback decision, emit DBBackupUnhealthy + the ACTION log,
// and prune the ledger. What differs lives in the config table: the
// two GVRs, the list-gating rule, the backup owner field, the subject
// identity + skip predicate, the product reasons function (status.state
// vs status.phase and their age clocks) and the good-terminal-state
// predicate behind the Schrödinger's-backup stale fallback.
package velerobackupauditor

import (
	"context"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// dbBackupAudit is the config table one product audit hands the
// shared core — every axis the everest and cnpg sweeps differ in.
type dbBackupAudit struct {
	// primaryGVR / backupGVR are the two CRD lists: the audit's
	// subjects (DatabaseCluster / ScheduledBackup) and the per-subject
	// backup history judged against them (DatabaseClusterBackup /
	// Backup).
	primaryGVR schema.GroupVersionResource
	backupGVR  schema.GroupVersionResource
	// primaryListErr / backupListErr are the error-wrap prefixes for
	// the non-benign list failures (anything but 404/NoMatch, which
	// is the operator-not-installed quiet no-op).
	primaryListErr string
	backupListErr  string
	// listBackups gates the second list on the primary count: cnpg
	// skips the Backup read entirely when no schedule exists, everest
	// always reads DatabaseClusterBackups.
	listBackups func(primaryCount int) bool
	// ownerPath locates the owning cluster on a backup object
	// (spec.dbClusterName / spec.cluster.name) for the "ns/name" index;
	// altOwnerPath is an optional fallback for legacy schemas.
	ownerPath    []string
	altOwnerPath []string
	// identity resolves one primary object to the audited cluster
	// identity (namespace, cluster) plus the skip predicate — an
	// opt-in/pause gate for everest, the bound-cluster/suspend gate
	// for cnpg.
	identity func(obj *unstructured.Unstructured) (ns, cluster string, skip bool)
	// reasons judges one subject's backup history and returns the
	// unhealthy reasons that apply (product postures, possibly
	// several).
	reasons func(backups []*unstructured.Unstructured, now time.Time) []string
	// infrequent reports whether the subject's backup schedule is
	// weekly/monthly/@every>36h, exempting it from the 36h stale check.
	infrequent func(obj *unstructured.Unstructured) bool
	// hasGood reports whether any backup in the history ever reached
	// the product's good terminal state (state=Succeeded /
	// phase=completed) — the zero-good-history half of the stale
	// fallback below.
	hasGood func(backups []*unstructured.Unstructured) bool
	// unhealthyMsg is the log line emitted per flagged reason.
	unhealthyMsg string
}

// auditDBBackups runs the shared skeleton for one product audit; seen
// is that product's DBBackupUnhealthy series ledger (own ledger per
// audit so one sweep's prune never deletes the other's series).
func (a *veleroBackupAuditor) auditDBBackups(ctx context.Context,
	seen *state.GaugeLedger[dbBackupKey], cfg dbBackupAudit) error {
	seen.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)

	// Stream the primary census, keeping only the pointers the
	// subject loop needs (page bodies die with their page).
	primary := []*unstructured.Unstructured{}
	err := a.veleroListEach(ctx, cfg.primaryGVR,
		func() {
			primary = primary[:0]
		},
		func(page []unstructured.Unstructured) error {
			for i := range page {
				primary = append(primary, page[i].DeepCopy())
			}
			return nil
		})
	switch {
	case err == nil:
		// proceed below
	case kube.IsCRDAbsent(err):
		// Operator not installed — primary stays empty so the
		// prune below still clears any stale series.
	default:
		return fmt.Errorf("%s: %w", cfg.primaryListErr, err)
	}

	// Index backups by owning cluster ("ns/name") once — each
	// subject then judges only its own history. The backup census is
	// streamed too; only the per-cluster history pointers survive.
	byCluster := map[string][]*unstructured.Unstructured{}
	if cfg.listBackups(len(primary)) {
		err = a.veleroListEach(ctx, cfg.backupGVR,
			func() {
				clear(byCluster)
			},
			func(page []unstructured.Unstructured) error {
				for i := range page {
					b := &page[i]
					owner, _ := k8smeta.NestedString(b.Object, cfg.ownerPath...)
					if owner == "" && len(cfg.altOwnerPath) > 0 {
						owner, _ = k8smeta.NestedString(b.Object, cfg.altOwnerPath...)
					}
					if owner == "" {
						continue
					}
					key := b.GetNamespace() + "/" + owner
					byCluster[key] = append(byCluster[key], b.DeepCopy())
				}
				return nil
			})
		switch {
		case err == nil:
			// proceed
		case kube.IsCRDAbsent(err):
			// backup CRD absent — subjects audit as "no backups"
		default:
			return fmt.Errorf("%s: %w", cfg.backupListErr, err)
		}
	}

	now := a.now.Now()
	for _, obj := range primary {
		ns, cluster, skip := cfg.identity(obj)
		if skip {
			continue
		}
		if cfg.primaryGVR == cnpgScheduledBackupGVR {
			if a.cnpgCoveredClusters == nil {
				a.cnpgCoveredClusters = map[string]bool{}
			}
			a.cnpgCoveredClusters[ns+"/"+cluster] = true
		}
		clusterBackups := byCluster[ns+"/"+cluster]
		infreq := cfg.infrequent != nil && cfg.infrequent(obj)
		reasons := cfg.reasons(clusterBackups, now)
		if infreq {
			reasons = slices.DeleteFunc(reasons, func(r string) bool { return r == "stale" })
		}
		// zero-backup-guard — same zero-backup blind spot as the
		// Velero Schedule check: a subject older than 36h whose
		// cluster produced ZERO backups is silently unprotected.
		// Caller-side because the age clock belongs to the subject,
		// not the (empty) backup list.
		if len(clusterBackups) == 0 {
			created := obj.GetCreationTimestamp()
			if !created.IsZero() &&
				now.Sub(created.Time) > veleroMissingBackupMaxAge {
				reasons = append(reasons, "missing")
			}
		} else if !infreq && !cfg.hasGood(clusterBackups) {
			// selfheal-alert-coverage Schrödinger's-backup: backup
			// objects EXIST but none ever reached the good terminal
			// state — every attempt failed (or is wedged in
			// running) and the in-list stale check, which keys on
			// the newest GOOD backup, sees nothing. Past the 36h
			// horizon the subject is effectively unprotected.
			created := obj.GetCreationTimestamp()
			if !created.IsZero() &&
				now.Sub(created.Time) > veleroMissingBackupMaxAge {
				reasons = append(reasons, "stale")
			}
		}
		for _, reason := range reasons {
			k := dbBackupKey{ns, cluster, reason}
			seen.Set(metrics.DBBackupUnhealthy, 1, k, ns, cluster, reason)
			log.Info(cfg.unhealthyMsg,
				"cluster", ns+"/"+cluster, "reason", reason,
				"backups", len(clusterBackups))
		}
	}

	seen.Prune(metrics.DBBackupUnhealthy.DeleteLabelValues)
	return nil
}
