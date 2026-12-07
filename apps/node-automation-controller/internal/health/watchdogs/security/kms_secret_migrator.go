// kms_secret_migrator.go — health check "kms-secret-migrator":
// heavy-cadence (30m via probefw.HeavyCadence) audit of Secrets pending KMSv2
// KEK rotation when NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID (or namespace
// annotation passiontech.dev/kms-key-generation) is configured.
//
// Reads Secrets via metadata-only ListPartialOrFallback (no Secret .data
// payloads loaded), emits node_automation_kms_secret_migration_progress{target_key}
// and node_automation_kms_secrets_unmigrated{namespace,target_key} gauges plus
// cooldown-deduped Warning Events (KMSSecretMigrationPending).
//
// Opt-in heal (NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED=true): performs a
// throttled metadata annotation patch (passiontech.dev/kms-key-generation=<target>,
// cap 10 Secrets/pass) via heal.PatchObject so kube-apiserver re-encrypts
// Secrets under the active KMSv2 KEK while honoring maintenance mutex and dry-run.
//
// SYMBOL HYGIENE: every package-private symbol uses the kmsMig* prefix.
package security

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
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKMSSecretMigrator is the registry check name for kms-secret-migrator.
	CheckNameKMSSecretMigrator = "kms-secret-migrator"

	kmsMigMaxPatchesPerPass = 10
	kmsMigEventCooldown     = time.Hour
	kmsMigMaxEventsPerSweep = 10
	kmsMigEventReason       = "KMSSecretMigrationPending"
)

var (
	kmsMigProgressGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kms_secret_migration_progress",
		Help: "Ratio (0..1) of Secrets annotated with the active KMSv2 target key generation.",
	}, []string{"target_key"})

	kmsMigUnmigratedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kms_secrets_unmigrated",
		Help: "Count of Secrets per namespace pending KMSv2 KEK re-encryption.",
	}, []string{"namespace", "target_key"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		kmsMigProgressGauge,
		kmsMigUnmigratedGauge,
	)
}

type kmsSecretMigratorCheck struct {
	*probefw.Deps

	targetKeyID string
	healEnabled bool

	cadence       probefw.HeavyCadence
	progressEmit  state.GaugeLedger[string]
	pendingEmit   state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewKMSSecretMigrator constructs the kms-secret-migrator check, resolving
// NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID and
// NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED once at construction.
func NewKMSSecretMigrator(d *probefw.Deps) probefw.Check {
	return &kmsSecretMigratorCheck{
		Deps:        d,
		targetKeyID: strings.TrimSpace(envx.Getenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "")),
		healEnabled: envx.Gate("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", false),
		cadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameKMSSecretMigrator,
		},
	}
}

type kmsMigPendingSecret struct {
	meta      metav1.PartialObjectMetadata
	targetKey string
}

func (c *kmsSecretMigratorCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, kmsMigEventCooldown, kmsMigMaxEventsPerSweep, cmp.Or(c.Name, CheckNameKMSSecretMigrator), now)
	if c.cadence.Interval <= 0 && c.cadence.Cycles == 0 {
		c.cadence.Interval = probefw.HeavyScanInterval
	}
	if c.cadence.StaggerKey == "" {
		c.cadence.StaggerKey = CheckNameKMSSecretMigrator
	}

	return c.cadence.RunIn(ctx, now, func() probefw.Result {
		return c.runScan(ctx, log, now, em)
	})
}

func (c *kmsSecretMigratorCheck) runScan(ctx context.Context, log logr.Logger, now time.Time, em *k8sevents.EventEmitter) probefw.Result {
	var progressRep, pendingRep, summaryRep probefw.SweepReport

	nsTargets := map[string]string{}
	nsForbidden := false
	if nss, err := c.AllNamespaces(ctx); err == nil {
		for i := range nss {
			if tk := strings.TrimSpace(kube.EffectiveAnno(ctx, &nss[i], kube.AnnoKMSKeyGeneration)); tk != "" {
				nsTargets[nss[i].Name] = tk
			}
		}
	} else if apierrors.IsForbidden(err) {
		nsForbidden = true
		log.V(1).Info("kms-secret-migrator namespace list skipped (403)", "error", err)
	} else {
		progressRep.CarryLedgerWhere(&c.progressEmit, "", nil)
		pendingRep.CarryLedgerTo(&c.pendingEmit, "namespace list error", &summaryRep, nil)
		progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
		pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
		return probefw.Result{Infra: fmt.Errorf("list namespaces: %w", err)}
	}

	if c.targetKeyID == "" && len(nsTargets) == 0 {
		if nsForbidden {
			progressRep.CarryLedgerWhere(&c.progressEmit, "", nil)
			pendingRep.CarryLedgerTo(&c.pendingEmit, "namespace list forbidden (403)", &summaryRep, nil)
			progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
			pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
			return summaryRep.Verdict("kms secret migration pending: ", ", ")
		}
		progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
		pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
		return probefw.Result{Pass: true}
	}

	secrets, err := c.AllSecretMeta(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("kms-secret-migrator skipped (403 Secrets list)", "error", err)
			progressRep.CarryLedgerWhere(&c.progressEmit, "", nil)
			pendingRep.CarryLedgerTo(&c.pendingEmit, "secrets list forbidden (403)", &summaryRep, nil)
			progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
			pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
			return summaryRep.Verdict("kms secret migration pending: ", ", ")
		}
		progressRep.CarryLedgerWhere(&c.progressEmit, "", nil)
		pendingRep.CarryLedgerTo(&c.pendingEmit, "secrets list error", &summaryRep, nil)
		progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
		pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
		return probefw.Result{Infra: fmt.Errorf("list secrets metadata: %w", err)}
	}

	type keyTotals struct {
		total    int
		migrated int
	}
	totalsByKey := map[string]*keyTotals{}
	pendingByNSTarget := map[string]int{}
	pendingNSOrder := map[string][2]string{}
	var pending []kmsMigPendingSecret

	for i := range secrets {
		sec := secrets[i]
		if sec.DeletionTimestamp != nil {
			continue
		}
		target := c.targetKeyID
		if nsTarget := nsTargets[sec.Namespace]; nsTarget != "" {
			target = nsTarget
		}
		if target == "" {
			continue
		}
		// Ensure TypeMeta is populated for dry-run Event emission.
		if sec.Kind == "" {
			sec.Kind = "Secret"
		}
		if sec.APIVersion == "" {
			sec.APIVersion = "v1"
		}

		kt := totalsByKey[target]
		if kt == nil {
			kt = &keyTotals{}
			totalsByKey[target] = kt
		}
		kt.total++

		cur := strings.TrimSpace(kube.EffectiveAnno(ctx, &sec, kube.AnnoKMSKeyGeneration))
		if cur == target {
			kt.migrated++
			continue
		}
		pending = append(pending, kmsMigPendingSecret{meta: sec, targetKey: target})
		nsKey := sec.Namespace + "\x00" + target
		pendingByNSTarget[nsKey]++
		pendingNSOrder[nsKey] = [2]string{sec.Namespace, target}
	}

	targetKeys := make([]string, 0, len(totalsByKey))
	for tk := range totalsByKey {
		targetKeys = append(targetKeys, tk)
	}
	slices.Sort(targetKeys)
	for _, tk := range targetKeys {
		kt := totalsByKey[tk]
		ratio := 1.0
		if kt.total > 0 {
			ratio = float64(kt.migrated) / float64(kt.total)
		}
		progressRep.Set(kmsMigProgressGauge, ratio, tk, []string{tk})
	}

	if nsForbidden {
		progressRep.CarryLedgerWhere(&c.progressEmit, "", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] != c.targetKeyID
		})
		pendingRep.CarryLedgerTo(&c.pendingEmit, "namespace list forbidden (403)", &summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] != c.targetKeyID
		})
	}
	if len(pending) == 0 {
		progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
		pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
		if nsForbidden {
			return summaryRep.Verdict("kms secret migration pending: ", ", ")
		}
		return probefw.Result{Pass: true}
	}

	slices.SortFunc(pending, func(a, b kmsMigPendingSecret) int {
		if d := cmp.Compare(a.meta.Namespace, b.meta.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.meta.Name, b.meta.Name)
	})

	nsKeys := make([]string, 0, len(pendingByNSTarget))
	for k := range pendingByNSTarget {
		nsKeys = append(nsKeys, k)
	}
	slices.Sort(nsKeys)
	for _, k := range nsKeys {
		pair := pendingNSOrder[k]
		cnt := pendingByNSTarget[k]
		pendingRep.Set(kmsMigUnmigratedGauge, float64(cnt), pair[0]+"/"+pair[1], []string{pair[0], pair[1]})
		summaryRep.Find(fmt.Sprintf("%s (%d unmigrated for key=%s)", pair[0], cnt, pair[1]))
	}

	c.emitPendingEvents(ctx, em, pending)

	if c.healEnabled {
		c.reencryptBatch(ctx, log, now, pending)
	}

	progressRep.Close(&c.progressEmit, kmsMigProgressGauge.DeleteLabelValues)
	pendingRep.Close(&c.pendingEmit, kmsMigUnmigratedGauge.DeleteLabelValues)
	return summaryRep.Verdict("kms secret migration pending: ", ", ")
}

func (c *kmsSecretMigratorCheck) emitPendingEvents(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	pending []kmsMigPendingSecret,
) {
	emittedNS := map[string]bool{}
	for i := range pending {
		if em.Capped() {
			break
		}
		sec := &pending[i].meta
		if emittedNS[sec.Namespace] {
			continue
		}
		emittedNS[sec.Namespace] = true
		cdKey := "kmsmig." + sec.Namespace + "." + pending[i].targetKey
		em.Emit(ctx, cdKey, k8sevents.WarningEvent{
			Namespace: sec.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Secret",
				Namespace:  sec.Namespace,
				Name:       sec.Name,
				UID:        sec.UID,
			},
			Reason: kmsMigEventReason,
			Note:   fmt.Sprintf("Namespace %s has Secrets pending KMSv2 KEK re-encryption for key %q (first=%s)", sec.Namespace, pending[i].targetKey, sec.Name),
		})
	}
}

func (c *kmsSecretMigratorCheck) reencryptBatch(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pending []kmsMigPendingSecret,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameKMSSecretMigrator)
	healKey := probefw.SelfHealKey(CheckNameKMSSecretMigrator, "batch")
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: healKey, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	patched := 0
	attempted := 0
	hadErr := false
	for i := 0; i < len(pending) && attempted < kmsMigMaxPatchesPerPass; i++ {
		item := &pending[i]
		sec := &item.meta
		payload, err := kube.MergePatchAnnos(map[string]any{
			kube.AnnoKMSKeyGeneration: item.targetKey,
		})
		if err != nil {
			c.IncError(ctx)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    sec,
			Action: "kms-reencrypt-secret",
			Now:    now,
			Policy: c.Policy,
		}, func(pctx context.Context) error {
			_, err := c.CS.CoreV1().Secrets(sec.Namespace).Patch(
				pctx, sec.Name, types.MergePatchType, payload, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("kms secret re-encrypt patch forbidden (RBAC) — stopping pass",
					"secret", sec.Namespace+"/"+sec.Name, "error", perr)
				break
			}
			if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				attempted++
				hadErr = true
				c.IncError(ctx)
				log.Error(perr, "kms secret re-encrypt patch failed",
					"secret", sec.Namespace+"/"+sec.Name)
			}
			continue
		}
		if executed {
			attempted++
			patched++
			kube.RecordAnnoPatch(ctx, sec, payload)
		} else if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(ctx) ||
			heal.ObjectSelfHealMode(ctx, sec) == heal.SelfHealModeAudit {
			attempted++
		}
	}
	if patched == 0 && !hadErr {
		c.RefundGrant(ctx, now)
		return
	}
	if patched > 0 {
		log.Info("ACTION: re-encrypted Secrets under active KMSv2 key",
			"patched", patched, "pendingRemaining", len(pending)-patched)
	}
}
