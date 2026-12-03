// crd_stored_versions_guard_migrate.go — CRD storage-version migration and
// Warning Event emission for crd-stored-versions-guard.
package apiserver

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func (c *crdStoredVerCheck) crdStoredVerRunMigration(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []crdStoredVerFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCRDStoredVersionsGuard)
	migratedCRDs := 0
	for _, cand := range candidates {
		if migratedCRDs >= crdStoredVerMaxCRDsPerSweep {
			log.V(1).Info("SKIP rest: CRD storage-version migration per-sweep CRD cap reached",
				"cap", crdStoredVerMaxCRDsPerSweep)
			break
		}
		if c.migrateCooldown.CooledDown(cand.name, crdStoredVerMigrateCooldown, now) {
			continue
		}

		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.migrateCooldown, Key: cand.name, Cooldown: crdStoredVerMigrateCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			break
		}
		if !proceed {
			continue
		}

		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now); !allowed {
			c.RefundGrant(ctx, now)
			log.Info("DEFER: CRD migration target circuit open",
				"crd", cand.name, "reason", reason)
			continue
		}

		crGVR := schema.GroupVersionResource{
			Group:    cand.group,
			Version:  cand.storageVer,
			Resource: cand.plural,
		}
		list, err := kube.ListAllUnstructured(ctx, c.Dyn.Resource(crGVR), metav1.ListOptions{
			Limit:           kube.DefaultListPageSize,
			ResourceVersion: "",
		})
		if err != nil {
			c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
			c.RefundGrant(ctx, now)
			if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
				log.V(1).Info("CRD storage migration CR list skipped",
					"crd", cand.name, "gvr", crGVR.String(), "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "CRD storage migration CR list failed",
				"crd", cand.name, "gvr", crGVR.String())
			continue
		}

		items := list.Items
		slices.SortFunc(items, func(a, b unstructured.Unstructured) int {
			if c := cmp.Compare(a.GetNamespace(), b.GetNamespace()); c != 0 {
				return c
			}
			return cmp.Compare(a.GetName(), b.GetName())
		})

		explicitOptIn := kube.EffectiveAnno(ctx, &cand.meta, crdStoredVerAnnoAutoMigrate) == "true"
		patchPayload, err := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					crdStoredVerAnnoMigratedVersion: cand.storageVer,
				},
			},
		})
		if err != nil {
			c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
			c.RefundGrant(ctx, now)
			c.IncError(ctx)
			continue
		}

		patchedCount := 0
		allMigrated := true
		forbidden := false
		hadPatchErr := false
		for i := range items {
			cr := &items[i]
			if cr.GetAnnotations()[crdStoredVerAnnoMigratedVersion] == cand.storageVer {
				continue
			}
			if cr.GetDeletionTimestamp() != nil {
				// Terminating CR still in etcd without migrated annotation: do not prune storedVersions yet.
				allMigrated = false
				continue
			}
			if patchedCount >= crdStoredVerMaxCRsPerSweep {
				allMigrated = false
				log.Info("CRD storage migration capped — deferring /status update until next sweep",
					"crd", cand.name, "cap", crdStoredVerMaxCRsPerSweep)
				break
			}

			crKey := cand.name + "/" + cr.GetName()
			if cr.GetNamespace() != "" {
				crKey = cand.name + "/" + cr.GetNamespace() + "/" + cr.GetName()
			}
			if heal.ResolvePolicy(ctx, c.Policy).CheckDryRunAt(ctx, c.CS, cr, "migrate-cr-stored-version", now) {
				allMigrated = false
				continue
			}
			if !explicitOptIn && !c.FluxPatchGate(ctx, strings.ToLower(cand.kind), cr, crKey, now) {
				allMigrated = false
				log.Info("DEFER: FluxPatchGate blocked CR storage migration annotation patch",
					"crd", cand.name, "cr", crKey)
				continue
			}

			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    cr,
				Action: "migrate-cr-stored-version",
				Now:    now,
				Policy: c.Policy,
			}, func(pctx context.Context) error {
				var ri interface {
					Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error)
				}
				if cr.GetNamespace() != "" {
					ri = c.Dyn.Resource(crGVR).Namespace(cr.GetNamespace())
				} else {
					ri = c.Dyn.Resource(crGVR)
				}
				_, err := ri.Patch(pctx, cr.GetName(), types.MergePatchType, patchPayload, metav1.PatchOptions{})
				return err
			})
			if perr != nil {
				allMigrated = false
				if apierrors.IsForbidden(perr) {
					forbidden = true
					log.V(1).Info("CRD storage migration CR patch skipped (403)",
						"crd", cand.name, "cr", crKey, "error", perr)
					break
				}
				hadPatchErr = true
				c.IncError(ctx)
				log.Error(perr, "CRD storage migration CR patch failed",
					"crd", cand.name, "cr", crKey)
				break
			}
			if !executed {
				allMigrated = false
				continue
			}
			patchedCount++
		}

		if !allMigrated {
			if patchedCount == 0 {
				if forbidden || !hadPatchErr {
					// Refund target & grant only on clean skips (403 or FluxPatchGate / terminating CR),
					// never when an attempted CR patch failed with a real error.
					c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
					c.RefundGrant(ctx, now)
				}
			} else {
				c.migrateCooldown.Stamp(cand.name, now)
				migratedCRDs++
			}
			continue
		}

		statusPayload, err := json.Marshal(map[string]any{
			"status": map[string]any{
				"storedVersions": []string{cand.storageVer},
			},
		})
		if err != nil {
			c.IncError(ctx)
			continue
		}
		statusExecuted, serr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    &cand.meta,
			Action: "prune-crd-stored-versions",
			Now:    now,
		}, func(pctx context.Context) error {
			_, err := c.Dyn.Resource(k8smeta.GVRCustomResourceDefinition).Patch(
				pctx, cand.name, types.MergePatchType, statusPayload, metav1.PatchOptions{}, "status",
			)
			return err
		})
		if serr != nil {
			if apierrors.IsForbidden(serr) || apierrors.IsNotFound(serr) || apierrors.IsConflict(serr) {
				log.V(1).Info("CRD /status storedVersions patch skipped",
					"crd", cand.name, "error", serr)
				if patchedCount == 0 {
					c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
					c.RefundGrant(ctx, now)
				} else {
					c.migrateCooldown.Stamp(cand.name, now)
					migratedCRDs++
				}
				continue
			}
			c.IncError(ctx)
			log.Error(serr, "CRD /status storedVersions patch failed", "crd", cand.name)
			c.migrateCooldown.Stamp(cand.name, now)
			migratedCRDs++
			continue
		}
		if !statusExecuted {
			if patchedCount == 0 {
				c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
				c.RefundGrant(ctx, now)
			} else {
				c.migrateCooldown.Stamp(cand.name, now)
				migratedCRDs++
			}
			continue
		}

		c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRCustomResourceDefinition)
		c.migrateCooldown.Stamp(cand.name, now)
		c.RecordTargetHealthy(ctx, CheckNameCRDStoredVersionsGuard, cand.name)
		migratedCRDs++
		log.Info("MIGRATE: CRD storedVersions converged to active storage version",
			"crd", cand.name, "storageVersion", cand.storageVer, "migratedCRs", patchedCount)
	}
}

func (c *crdStoredVerCheck) crdStoredVerEmitEvent(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	crd metav1.Object,
	finding crdStoredVerFinding,
) {
	cooldownKey := "crd.storedversions." + finding.name
	note := fmt.Sprintf("CRD %s has status.storedVersions=%v (%s); migrate CRs and prune unserved/stale storedVersions before Kubernetes upgrade",
		finding.name, finding.stored, strings.Join(finding.reasons, ", "))
	em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
		Namespace: "default",
		Regarding: corev1.ObjectReference{
			APIVersion: "apiextensions.k8s.io/v1",
			Kind:       "CustomResourceDefinition",
			Name:       crd.GetName(),
			UID:        crd.GetUID(),
		},
		Reason: crdStoredVerEventReason,
		Note:   note,
	})
}
