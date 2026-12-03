// crd_stored_versions_guard.go — health check "crd-stored-versions-guard":
// detects CustomResourceDefinitions carrying multi-version storage debt
// (len(status.storedVersions) > 1) or unserved storedVersions entries
// (critical Kubernetes upgrade blocker) and emits Prometheus metrics +
// cooldown-deduped Warning Events.
//
// When opt-in migration is enabled (NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED=true
// or CRD annotation passiontech.dev/crd-auto-migrate: "true", unless explicitly
// opted out with "false"), safely migrates up to 1 CRD and 50 CR instances per
// sweep across a 30m per-CRD cooldown, respecting heal.AllowedV, maintenance
// holds, fleet Budget + RefundGrant, TargetBreaker, and FluxPatchGate. Only when
// ALL CR instances of that CRD are visited and migrated with zero errors and no
// cap truncation does the migrator patch CRD /status to [storageVer].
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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCRDStoredVersionsGuard is the registry check name for CRD storedVersions drift & migration.
	CheckNameCRDStoredVersionsGuard = "crd-stored-versions-guard"

	crdStoredVerEventReason         = "CRDStoredVersionsDrift"
	crdStoredVerAnnoAutoMigrate     = "passiontech.dev/crd-auto-migrate"
	crdStoredVerAnnoMigratedVersion = "passiontech.dev/storage-migrated-version"
	crdStoredVerMigrateCooldown     = 30 * time.Minute
	crdStoredVerEventCooldown       = 6 * time.Hour
	crdStoredVerMaxCRDsPerSweep     = 1
	crdStoredVerMaxCRsPerSweep      = 50
	crdStoredVerReasonMulti         = "multi_stored_versions"
	crdStoredVerReasonUnserved      = "unserved_stored_version"
)

var crdStoredVerDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_crd_stored_versions_drift",
	Help: "1 while a CustomResourceDefinition has >1 status.storedVersions or an unserved storedVersion.",
}, []string{"crd", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(crdStoredVerDriftGauge)
}

type crdStoredVerCheck struct {
	*probefw.Deps

	migrateEnabled  bool
	svmRetryEnabled bool

	emitted           state.GaugeLedger[string]
	svmEmitted        state.GaugeLedger[string]
	termEmitted       state.GaugeLedger[string]
	eventCooldown     state.CooldownSet
	termEventCooldown state.CooldownSet
	migrateCooldown   state.CooldownSet
	svmRetryCooldown  state.CooldownSet
	svmRVStreak       map[string]svmRVProgress
}

// NewCRDStoredVersionsGuardCheck constructs the crd-stored-versions-guard check.
func NewCRDStoredVersionsGuardCheck(d *probefw.Deps) probefw.Check {
	return &crdStoredVerCheck{
		Deps:            d,
		migrateEnabled:  envx.Gate("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", false),
		svmRetryEnabled: envx.Gate("NODE_AUTOMATION_SVM_RETRY_ENABLED", false),
	}
}

type crdStoredVerSpecVersion struct {
	name    string
	served  bool
	storage bool
}

type crdStoredVerSummary struct {
	meta           metav1.PartialObjectMetadata
	group          string
	plural         string
	kind           string
	versions       []crdStoredVerSpecVersion
	storedVersions []string
}

type crdStoredVerFinding struct {
	meta       metav1.PartialObjectMetadata
	name       string
	group      string
	plural     string
	kind       string
	storageVer string
	canMigrate bool
	reasons    []string
	stored     []string
}

func (c *crdStoredVerCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, crdStoredVerEventCooldown, 20, c.Name, now)
	c.migrateCooldown.PruneExpired(now, crdStoredVerMigrateCooldown)
	c.svmRetryCooldown.PruneExpired(now, svmRetryCooldown)
	c.termEventCooldown.PruneExpired(now, crdTermEventCooldown)

	var rep, svmRep, termRep, summaryRep probefw.SweepReport
	if c.Dyn == nil {
		return probefw.Result{Infra: fmt.Errorf("no dynamic client — %s unverifiable", CheckNameCRDStoredVersionsGuard)}
	}

	crds, err := c.collectCRDStoredVerSummaries(ctx, log)
	switch {
	case err == nil:
		var candidates []crdStoredVerFinding
		for i := range crds {
			summary := &crds[i]
			finding, drifted := crdStoredVerInspect(summary)
			if !drifted {
				continue
			}
			for _, reason := range finding.reasons {
				tupleKey := finding.name + "/" + reason
				rep.Flag(crdStoredVerDriftGauge, tupleKey, []string{finding.name, reason})
			}
			summaryRep.Find(fmt.Sprintf("%s(%s; stored=%s)",
				finding.name, strings.Join(finding.reasons, "+"), strings.Join(finding.stored, ",")))

			c.crdStoredVerEmitEvent(ctx, em, &summary.meta, finding)

			if finding.canMigrate && c.crdStoredVerShouldMigrate(ctx, &summary.meta) {
				candidates = append(candidates, finding)
			}
		}

		if len(candidates) > 0 {
			slices.SortFunc(candidates, func(a, b crdStoredVerFinding) int {
				return cmp.Compare(a.name, b.name)
			})
			c.crdStoredVerRunMigration(ctx, log, now, candidates)
		}
	case apierrors.IsForbidden(err) || kube.IsCRDAbsent(err):
		log.V(1).Info("CustomResourceDefinition list skipped", "error", err)
	default:
		rep.CarryLedgerTo(&c.emitted, "crd list error", &summaryRep, nil)
		summaryRep.InfraErr(fmt.Errorf("list crds: %w", err))
	}

	c.auditStorageVersionMigrations(ctx, log, now, &svmRep, &summaryRep)
	c.auditTerminatingCRDs(ctx, log, now, &termRep, &summaryRep)

	rep.Close(&c.emitted, crdStoredVerDriftGauge.DeleteLabelValues)
	svmRep.Close(&c.svmEmitted, svmStalledGauge.DeleteLabelValues)
	termRep.Close(&c.termEmitted, crdTerminatingWedgedGauge.DeleteLabelValues)
	return summaryRep.Verdict("crd storedVersions drift: ", ", ")
}

func (c *crdStoredVerCheck) collectCRDStoredVerSummaries(
	ctx context.Context,
	_ logr.Logger,
) ([]crdStoredVerSummary, error) {
	crds, err := c.AllCRDs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]crdStoredVerSummary, 0, len(crds))
	for i := range crds {
		crd := &crds[i]
		if crd.DeletionTimestamp != nil || len(crd.Status.StoredVersions) == 0 {
			continue
		}
		versions := make([]crdStoredVerSpecVersion, 0, len(crd.Spec.Versions))
		for _, v := range crd.Spec.Versions {
			if v.Name == "" {
				continue
			}
			versions = append(versions, crdStoredVerSpecVersion{
				name:    v.Name,
				served:  v.Served,
				storage: v.Storage,
			})
		}
		out = append(out, crdStoredVerSummary{
			meta: metav1.PartialObjectMetadata{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "apiextensions.k8s.io/v1",
					Kind:       "CustomResourceDefinition",
				},
				ObjectMeta: crd.ObjectMeta,
			},
			group:          crd.Spec.Group,
			plural:         crd.Spec.Names.Plural,
			kind:           crd.Spec.Names.Kind,
			versions:       versions,
			storedVersions: slices.Clone(crd.Status.StoredVersions),
		})
	}
	return out, nil
}

func crdStoredVerInspect(crd *crdStoredVerSummary) (crdStoredVerFinding, bool) {
	stored := crd.storedVersions
	if len(stored) == 0 {
		return crdStoredVerFinding{}, false
	}

	served := map[string]bool{}
	var storageServed []string
	var storageTotal int

	for _, v := range crd.versions {
		if v.name == "" {
			continue
		}
		if v.served {
			served[v.name] = true
		}
		if v.storage {
			storageTotal++
			if v.served {
				storageServed = append(storageServed, v.name)
			}
		}
	}

	var reasons []string
	if len(stored) > 1 {
		reasons = append(reasons, crdStoredVerReasonMulti)
	}
	for _, sv := range stored {
		if !served[sv] {
			reasons = append(reasons, crdStoredVerReasonUnserved)
			break
		}
	}
	if len(reasons) == 0 {
		return crdStoredVerFinding{}, false
	}

	kind := crd.kind
	if kind == "" {
		kind = crd.plural
	}

	var storageVer string
	canMigrate := false
	if storageTotal == 1 && len(storageServed) == 1 && crd.group != "" && crd.plural != "" {
		storageVer = storageServed[0]
		canMigrate = true
	}

	return crdStoredVerFinding{
		meta:       crd.meta,
		name:       crd.meta.Name,
		group:      crd.group,
		plural:     crd.plural,
		kind:       kind,
		storageVer: storageVer,
		canMigrate: canMigrate,
		reasons:    reasons,
		stored:     stored,
	}, true
}

func (c *crdStoredVerCheck) crdStoredVerShouldMigrate(ctx context.Context, meta metav1.Object) bool {
	annos := kube.EffectiveAnnos(ctx, meta)
	if val, ok := annos[crdStoredVerAnnoAutoMigrate]; ok {
		switch val {
		case "false":
			return false
		case "true":
			return true
		}
	}
	return c.migrateEnabled
}
