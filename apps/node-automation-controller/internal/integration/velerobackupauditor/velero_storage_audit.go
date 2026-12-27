// velero_storage_audit.go — the storage-side audits of
// velero-backup-auditor: auditBSLs (velero-bsl-audit — a
// BackupStorageLocation not phase=Available means backups run to an
// unreachable bucket) and auditBackupRepositories (backup-health —
// the restic/kopia repo every snapshot lands in, plus the velero-repo-reinit-heal
// re-init heal for repos wedged NotReady >=30m).
package velerobackupauditor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	veleroBSLCredReasonMissingSecret = "missing_secret"
	veleroBSLCredReasonEmptyKey      = "empty_or_missing_key"
)

var veleroBSLCredentialIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_velero_bsl_credential_issue",
	Help: "1 while a Velero BackupStorageLocation references a missing Secret or an empty/missing credential key (key existence check only; secret values are never logged).",
}, []string{"namespace", "bsl", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(veleroBSLCredentialIssueGauge)
}

// auditBSLs flags every BackupStorageLocation whose status.phase is
// not Available on VeleroBSLUnavailable{namespace,name} — a BSL not
// Available means backups run to an unreachable bucket and the next
// restore has nothing to read. A missing CRD is a quiet no-op.
func (a *veleroBackupAuditor) auditBSLs(ctx context.Context,
	log logr.Logger) (map[string]bool, error) {
	avail := map[string]bool{}
	defaultBSL := map[string]string{}
	type bslSecretEntry struct {
		sec          *corev1.Secret
		notFound     bool
		forbidden    bool
		transientErr bool
	}
	secretCache := map[string]bslSecretEntry{}
	err := a.veleroListEach(ctx, veleroBSLGVR,
		func() {
			clear(avail)
			clear(defaultBSL)
			clear(secretCache)
			a.seenBSL.Begin()
			a.seenBSLCred.Begin()
		},
		func(page []unstructured.Unstructured) error {
			for i := range page {
				bsl := &page[i]
				ns, name := bsl.GetNamespace(), bsl.GetName()
				if credName, _ := k8smeta.NestedString(bsl.Object, "spec", "credential", "name"); credName != "" && a.cs != nil {
					credKey, _ := k8smeta.NestedString(bsl.Object, "spec", "credential", "key")
					sk := ns + "/" + credName
					ent, cached := secretCache[sk]
					if !cached {
						sec, serr := a.cs.CoreV1().Secrets(ns).Get(ctx, credName, metav1.GetOptions{})
						switch {
						case serr == nil:
							ent = bslSecretEntry{sec: sec}
						case apierrors.IsNotFound(serr):
							ent = bslSecretEntry{notFound: true}
						case apierrors.IsForbidden(serr):
							ent = bslSecretEntry{forbidden: true}
							log.V(1).Info("velero BSL credential secret read skipped (403)",
								"bsl", ns+"/"+name, "secret", sk)
						default:
							ent = bslSecretEntry{transientErr: true}
							if ctx.Err() == nil && !errors.Is(serr, context.Canceled) {
								metrics.IncError(a.queue)
							}
							log.Error(serr, "velero BSL credential secret read failed — carrying prior gauge",
								"bsl", ns+"/"+name, "secret", sk)
						}
						secretCache[sk] = ent
					}
					switch {
					case ent.forbidden:
						// Graceful skip on RBAC 403.
					case ent.transientErr:
						// Carry forward previously-emitted credential issue series for
						// this BSL so a transient Secret GET failure does not silently
						// drop an active alert.
						for k, lv := range a.seenBSLCred.Last() {
							if k.namespace == ns && k.name == name {
								a.seenBSLCred.Emit(k, lv...)
							}
						}
					case ent.notFound:
						a.seenBSLCred.Set(veleroBSLCredentialIssueGauge, 1,
							repoKey{ns, name, veleroBSLCredReasonMissingSecret},
							ns, name, veleroBSLCredReasonMissingSecret)
						log.Info("WARN: velero BSL references missing credential Secret",
							"bsl", ns+"/"+name, "secret", credName)
					case ent.sec != nil:
						if credKey != "" {
							val, exists := ent.sec.Data[credKey]
							if !exists || len(bytes.TrimSpace(val)) == 0 {
								a.seenBSLCred.Set(veleroBSLCredentialIssueGauge, 1,
									repoKey{ns, name, veleroBSLCredReasonEmptyKey},
									ns, name, veleroBSLCredReasonEmptyKey)
								log.Info("WARN: velero BSL credential Secret missing or empty key",
									"bsl", ns+"/"+name, "secret", credName, "key", credKey)
							}
						} else if len(ent.sec.Data) == 0 {
							a.seenBSLCred.Set(veleroBSLCredentialIssueGauge, 1,
								repoKey{ns, name, veleroBSLCredReasonEmptyKey},
								ns, name, veleroBSLCredReasonEmptyKey)
							log.Info("WARN: velero BSL credential Secret has no data keys",
								"bsl", ns+"/"+name, "secret", credName)
						}
					}
				}
				phase, _ := k8smeta.NestedString(bsl.Object, "status", "phase")
				isDefault, _ := k8smeta.NestedBool(bsl.Object, "spec", "default")
				if isDefault {
					if prev, exists := defaultBSL[ns]; !exists || (phase == "Available" && !avail[ns+"/"+prev]) {
						defaultBSL[ns] = name
					}
				}
				if phase == "Available" {
					avail[ns+"/"+name] = true
					continue
				}
				avail[ns+"/"+name] = false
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
		return nil, fmt.Errorf("list velero backupstoragelocations: %w", err)
	}
	a.defaultBSLByNS = defaultBSL
	a.seenBSL.Prune(metrics.VeleroBSLUnavailable.DeleteLabelValues)
	a.seenBSLCred.Prune(veleroBSLCredentialIssueGauge.DeleteLabelValues)
	return avail, nil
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
		func() {
			clear(repoNotReadyNow)
			a.seenRepo.Begin()
		},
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
	live, delOpts, ok := a.reverifyDeleteTarget(ctx, veleroRepoGVR, repo, "NotReady", "BackupRepository", now)
	if !ok {
		return
	}
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           live,
		Action:        "reinit-velero-backup-repo",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		return a.dyn.Resource(veleroRepoGVR).Namespace(ns).Delete(ctx,
			name, delOpts)
	})
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			return
		}
		log.Error(err, "stale backup repository delete failed",
			"repo", ns+"/"+name)
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(a.queue)
		}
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

// reverifyDeleteTarget performs a live consistent Get before deleting a
// Velero BackupRepository or transfer object, confirming UID match and expected
// status.phase and attaching both UID and ResourceVersion preconditions. On any
// mismatch, transition, NotFound, or API error it refunds the already-granted
// fleet heal budget token at now and returns ok=false.
func (a *veleroBackupAuditor) reverifyDeleteTarget(ctx context.Context,
	gvr schema.GroupVersionResource, obj *unstructured.Unstructured,
	wantPhase, kind string, now time.Time) (*unstructured.Unstructured, metav1.DeleteOptions, bool) {

	log := logf.FromContext(ctx)
	ns, name := obj.GetNamespace(), obj.GetName()
	live, err := a.dyn.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "velero-storage-heal", now)
		if apierrors.IsNotFound(err) {
			return nil, metav1.DeleteOptions{}, false
		}
		log.Error(err, "live re-get before delete failed — skipping",
			"kind", kind, "object", ns+"/"+name)
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(a.queue)
		}
		return nil, metav1.DeleteOptions{}, false
	}
	if live.GetUID() != obj.GetUID() {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "velero-storage-heal", now)
		log.Info("skip: live UID changed before delete",
			"kind", kind, "object", ns+"/"+name, "wantUID", obj.GetUID(), "liveUID", live.GetUID())
		return nil, metav1.DeleteOptions{}, false
	}
	livePhase, _ := k8smeta.NestedString(live.Object, "status", "phase")
	if livePhase != wantPhase {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "velero-storage-heal", now)
		log.Info("skip: live phase transitioned before delete",
			"kind", kind, "object", ns+"/"+name, "wantPhase", wantPhase, "livePhase", livePhase)
		return nil, metav1.DeleteOptions{}, false
	}
	delOpts := kube.UIDDeleteOptions(live.GetUID(), "")
	if rv := live.GetResourceVersion(); rv != "" {
		delOpts.Preconditions.ResourceVersion = &rv
	}
	return live, delOpts, true
}
