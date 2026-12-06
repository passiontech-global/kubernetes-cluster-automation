// crd_stored_versions_guard_migrate.go — CRD storage-version migration and
// Warning Event emission for crd-stored-versions-guard.
package apiserver

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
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
		preScan, err := c.scanCRDMigrationCandidates(ctx, crGVR, cand.storageVer, crdStoredVerMaxCRsPerSweep)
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
		allMigrated := !preScan.hasTerminating && !preScan.hasExcess
		forbidden := false
		hadPatchErr := false
		for _, ref := range preScan.refs {
			var ri interface {
				Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error)
				Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error)
			}
			if ref.ns != "" {
				ri = c.Dyn.Resource(crGVR).Namespace(ref.ns)
			} else {
				ri = c.Dyn.Resource(crGVR)
			}
			cr, gerr := ri.Get(ctx, ref.name, metav1.GetOptions{})
			if apierrors.IsNotFound(gerr) {
				continue
			}
			if gerr != nil {
				allMigrated = false
				crKey := crdStoredVerCRKey(cand.name, ref.ns, ref.name)
				if apierrors.IsForbidden(gerr) {
					forbidden = true
					log.V(1).Info("CRD storage migration CR get skipped (403)",
						"crd", cand.name, "cr", crKey, "error", gerr)
					break
				}
				hadPatchErr = true
				c.IncError(ctx)
				log.Error(gerr, "CRD storage migration CR get failed",
					"crd", cand.name, "cr", crKey)
				break
			}
			if cr.GetAnnotations()[crdStoredVerAnnoMigratedVersion] == cand.storageVer {
				continue
			}
			if cr.GetDeletionTimestamp() != nil {
				// Terminating CR still in etcd without migrated annotation: do not prune storedVersions yet.
				allMigrated = false
				continue
			}

			crKey := crdStoredVerCRKey(cand.name, ref.ns, ref.name)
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
				_, err := ri.Patch(pctx, ref.name, types.MergePatchType, patchPayload, metav1.PatchOptions{})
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
		if preScan.hasExcess {
			log.Info("CRD storage migration capped — deferring /status update until next sweep",
				"crd", cand.name, "cap", crdStoredVerMaxCRsPerSweep)
		}
		if allMigrated {
			confirmed, verr := c.confirmNoUnmigratedCRs(ctx, crGVR, cand.storageVer)
			if verr != nil {
				if patchedCount == 0 {
					c.RefundTarget(ctx, CheckNameCRDStoredVersionsGuard, cand.name, now)
					c.RefundGrant(ctx, now)
				} else {
					c.migrateCooldown.Stamp(cand.name, now)
					migratedCRDs++
				}
				if apierrors.IsForbidden(verr) || kube.IsCRDAbsent(verr) {
					log.V(1).Info("CRD storage migration CR consistent confirm skipped",
						"crd", cand.name, "gvr", crGVR.String(), "error", verr)
				} else {
					c.IncError(ctx)
					log.Error(verr, "CRD storage migration CR consistent confirm failed",
						"crd", cand.name, "gvr", crGVR.String())
				}
				continue
			}
			allMigrated = confirmed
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
			Policy: c.Policy,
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

var errCRDUnmigratedCRFound = errors.New("unmigrated CR found")

type crdStoredVerCRRef struct {
	ns   string
	name string
}

type crdStoredVerScanResult struct {
	refs           []crdStoredVerCRRef
	hasTerminating bool
	hasExcess      bool
}

func crdStoredVerCRKey(crdName, ns, name string) string {
	if ns != "" {
		return crdName + "/" + ns + "/" + name
	}
	return crdName + "/" + name
}

func cmpCRDStoredVerCRRef(a, b crdStoredVerCRRef) int {
	if c := cmp.Compare(a.ns, b.ns); c != 0 {
		return c
	}
	return cmp.Compare(a.name, b.name)
}

func insertCRDCRRefBounded(refs []crdStoredVerCRRef, ref crdStoredVerCRRef, limit int) ([]crdStoredVerCRRef, bool) {
	idx, found := slices.BinarySearchFunc(refs, ref, cmpCRDStoredVerCRRef)
	if found {
		return refs, false
	}
	if len(refs) < limit {
		return slices.Insert(refs, idx, ref), false
	}
	if idx < len(refs) {
		refs = slices.Insert(refs, idx, ref)
		refs = refs[:limit]
	}
	return refs, true
}

func (c *crdStoredVerCheck) scanCRDMigrationCandidates(
	ctx context.Context,
	crGVR schema.GroupVersionResource,
	storageVer string,
	limit int,
) (crdStoredVerScanResult, error) {
	var out crdStoredVerScanResult
	err := kube.ListEach(ctx, metav1.ListOptions{
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	}, kube.DynamicPage(c.Dyn.Resource(crGVR)), func(page []unstructured.Unstructured) error {
		for i := range page {
			cr := &page[i]
			if cr.GetAnnotations()[crdStoredVerAnnoMigratedVersion] == storageVer {
				continue
			}
			if cr.GetDeletionTimestamp() != nil {
				out.hasTerminating = true
				continue
			}
			var overflow bool
			out.refs, overflow = insertCRDCRRefBounded(out.refs, crdStoredVerCRRef{
				ns:   cr.GetNamespace(),
				name: cr.GetName(),
			}, limit)
			if overflow {
				out.hasExcess = true
			}
		}
		return nil
	})
	return out, err
}

func (c *crdStoredVerCheck) confirmNoUnmigratedCRs(
	ctx context.Context,
	crGVR schema.GroupVersionResource,
	storageVer string,
) (bool, error) {
	err := kube.ListEach(ctx, metav1.ListOptions{
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "",
	}, kube.DynamicPage(c.Dyn.Resource(crGVR)), func(page []unstructured.Unstructured) error {
		for i := range page {
			if page[i].GetAnnotations()[crdStoredVerAnnoMigratedVersion] != storageVer {
				return errCRDUnmigratedCRFound
			}
		}
		return nil
	})
	if errors.Is(err, errCRDUnmigratedCRFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
