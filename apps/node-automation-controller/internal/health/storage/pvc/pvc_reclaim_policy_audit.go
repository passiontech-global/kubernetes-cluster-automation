// pvc_reclaim_policy_audit.go — Wave 19 #2 observe-only HeavyCadence audit
// inside pvc-lifecycle-guard: joins AllPVCs + AllPVs + StatefulSet / DB
// operator ownership (CNPG, Percona, Scylla, Kafka/Strimzi, RabbitMQ, NATS)
// and flags any Bound PersistentVolume with persistentVolumeReclaimPolicy ==
// Delete backing a stateful/DB PVC (honoring opt-out annotation
// passiontech.dev/reclaim-delete-exempt="true" on PVC, owning StatefulSet, or
// Namespace). Emits node_automation_stateful_pv_reclaim_delete{namespace,pvc,
// pv,storageclass}, a 6h-deduped Warning Event, and a 24h-deduped
// heal.Escalate alert. Strictly zero PV/PVC mutation.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	annoReclaimDeleteExempt       = "passiontech.dev/reclaim-delete-exempt"
	pvcReclaimDeleteEventReason   = "StatefulPVReclaimPolicyDelete"
	pvcReclaimDeleteEscalateCool  = 24 * time.Hour
	pvcReclaimDeleteGuardrailName = "stateful_pv_reclaim_delete"
)

type reclaimDeleteFinding struct {
	ns           string
	pvc          string
	pv           string
	storageClass string
	owner        string
	uid          types.UID
	note         string
}

func (f reclaimDeleteFinding) key() string {
	return f.ns + "/" + f.pvc + "/" + f.pv
}

func (c *pvcLifecycleGuardCheck) auditStatefulPVReclaimDelete(
	ctx context.Context,
	log logr.Logger,
	reclaimRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) (findings []reclaimDeleteFinding, skipped, infraErr bool) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PVC list skipped for reclaimPolicy audit (403)", "error", err)
			reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "pvc list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list pvcs for reclaimPolicy audit: %w", err))
		reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "pvc list error", summaryRep, nil)
		return nil, false, true
	}

	pvs, err := c.AllPersistentVolumes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PV list skipped for reclaimPolicy audit (403)", "error", err)
			reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "pv list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list pvs for reclaimPolicy audit: %w", err))
		reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "pv list error", summaryRep, nil)
		return nil, false, true
	}

	stss, stsErr := c.AllStatefulSets(ctx)
	if stsErr != nil {
		if apierrors.IsForbidden(stsErr) || kube.IsCRDAbsent(stsErr) {
			log.V(1).Info("StatefulSet list skipped for reclaimPolicy audit", "error", stsErr)
			reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "statefulset list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list statefulsets for reclaimPolicy audit: %w", stsErr))
		reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "statefulset list error", summaryRep, nil)
		return nil, false, true
	}

	nsExempt := map[string]bool{}
	nss, nsErr := c.AllNamespaces(ctx)
	if nsErr != nil {
		if apierrors.IsForbidden(nsErr) {
			log.V(1).Info("Namespace list skipped for reclaimPolicy audit (403)", "error", nsErr)
			reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "namespace list skipped", summaryRep, nil)
			return nil, true, false
		}
		summaryRep.InfraErr(fmt.Errorf("list namespaces for reclaimPolicy audit: %w", nsErr))
		reclaimRep.CarryLedgerTo(&c.reclaimDeleteEmitted, "namespace list error", summaryRep, nil)
		return nil, false, true
	}
	for i := range nss {
		annos := kube.EffectiveAnnos(ctx, &nss[i])
		if strings.EqualFold(strings.TrimSpace(annos[annoReclaimDeleteExempt]), "true") {
			nsExempt[nss[i].Name] = true
		}
	}

	pvByName := make(map[string]*corev1.PersistentVolume, len(pvs))
	for i := range pvs {
		pvByName[pvs[i].Name] = &pvs[i]
	}

	stsByNS := map[string][]*appsv1.StatefulSet{}
	stsMountedClaimsByNS := map[string]map[string]*appsv1.StatefulSet{}
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil {
			continue
		}
		stsByNS[sts.Namespace] = append(stsByNS[sts.Namespace], sts)
		for _, claim := range podSpecClaimNames(sts.Spec.Template.Spec) {
			if stsMountedClaimsByNS[sts.Namespace] == nil {
				stsMountedClaimsByNS[sts.Namespace] = map[string]*appsv1.StatefulSet{}
			}
			stsMountedClaimsByNS[sts.Namespace][claim] = sts
		}
	}

	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName == "" {
			continue
		}
		if nsExempt[pvc.Namespace] {
			continue
		}
		pvcAnnos := kube.EffectiveAnnos(ctx, pvc)
		if strings.EqualFold(strings.TrimSpace(pvcAnnos[annoReclaimDeleteExempt]), "true") {
			continue
		}

		pv := pvByName[pvc.Spec.VolumeName]
		if pv == nil || pv.DeletionTimestamp != nil {
			continue
		}
		if pv.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimDelete {
			continue
		}

		owner, owningSTS := classifyStatefulDBPVC(pvc, stsByNS[pvc.Namespace], stsMountedClaimsByNS[pvc.Namespace])
		if owner == "" {
			continue
		}
		if owningSTS != nil {
			stsAnnos := kube.EffectiveAnnos(ctx, owningSTS)
			if strings.EqualFold(strings.TrimSpace(stsAnnos[annoReclaimDeleteExempt]), "true") {
				continue
			}
		}

		sc := pv.Spec.StorageClassName
		if sc == "" && pvc.Spec.StorageClassName != nil {
			sc = *pvc.Spec.StorageClassName
		}
		if sc == "" {
			sc = "none"
		}
		findings = append(findings, reclaimDeleteFinding{
			ns:           pvc.Namespace,
			pvc:          pvc.Name,
			pv:           pv.Name,
			storageClass: sc,
			owner:        owner,
			uid:          pvc.UID,
			note: fmt.Sprintf("Stateful/DB PVC %s/%s (owner=%s) is bound to PV %s (storageClass=%s) with reclaimPolicy=Delete — accidental namespace/workload deletion will permanently destroy data",
				pvc.Namespace, pvc.Name, owner, pv.Name, sc),
		})
	}

	slices.SortFunc(findings, func(a, b reclaimDeleteFinding) int {
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.pvc, b.pvc); d != 0 {
			return d
		}
		return cmp.Compare(a.pv, b.pv)
	})
	return findings, false, false
}

func (c *pvcLifecycleGuardCheck) emitReclaimDeleteFindings(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []reclaimDeleteFinding,
	reclaimRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	c.g9EscalateCooldown.PruneExpired(now, pvcReclaimDeleteEscalateCool)
	policy := heal.ResolvePolicy(ctx, c.Policy)
	for _, f := range findings {
		reclaimRep.Flag(statefulPVReclaimDeleteGauge, f.key(), []string{f.ns, f.pvc, f.pv, f.storageClass})
		summaryRep.Find(fmt.Sprintf("%s/%s (pv=%s sc=%s reclaimPolicy=Delete)", f.ns, f.pvc, f.pv, f.storageClass))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.postureEventCooldown, "reclaim-delete/"+f.key(),
			pvcPostureEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("pv-reclaim-delete."+f.pvc, f.key(), now),
				Namespace: f.ns,
				Reason:    pvcReclaimDeleteEventReason,
				Note:      f.note,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  f.ns,
					Name:       f.pvc,
					UID:        f.uid,
				},
				ReportingInstance: cmp.Or(c.Name, CheckNamePVCLifecycleGuard),
			})
		escKey := "reclaim-delete-esc/" + f.key()
		if !c.g9EscalateCooldown.CooledDown(escKey, pvcReclaimDeleteEscalateCool, now) {
			c.g9EscalateCooldown.Stamp(escKey, now)
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNamePVCLifecycleGuard,
				Severity:          "warning",
				GuardrailReason:   pvcReclaimDeleteGuardrailName,
				TargetKind:        "PersistentVolumeClaim",
				TargetNamespace:   f.ns,
				TargetName:        f.pvc,
				EvidenceSummary:   f.note,
				ManualRunbookHint: fmt.Sprintf("Patch PV %s spec.persistentVolumeReclaimPolicy=Retain (and use a Retain StorageClass) or annotate PVC/StatefulSet/Namespace %s=true if ephemeral data loss is acceptable.", f.pv, annoReclaimDeleteExempt),
			})
		}
	}
}

// classifyStatefulDBPVC returns a non-empty owner descriptor when pvc belongs to
// a StatefulSet or a recognized database/messaging operator (CNPG, Percona,
// Scylla, Kafka/Strimzi, RabbitMQ, NATS).
func classifyStatefulDBPVC(
	pvc *corev1.PersistentVolumeClaim,
	nsSTSs []*appsv1.StatefulSet,
	mountedBySTS map[string]*appsv1.StatefulSet,
) (string, *appsv1.StatefulSet) {
	// Resolve backing StatefulSet (if any) first so operator-labeled PVCs
	// backed by a StatefulSet still honor StatefulSet-level opt-out annotations.
	var backingSTS *appsv1.StatefulSet
	for _, ref := range pvc.OwnerReferences {
		if strings.EqualFold(ref.Kind, "StatefulSet") {
			for _, sts := range nsSTSs {
				if sts.Name == ref.Name {
					backingSTS = sts
					break
				}
			}
		}
	}
	if backingSTS == nil {
		backingSTS = mountedBySTS[pvc.Name]
	}
	if backingSTS == nil {
		if prefix, _, ok := parseOrphanSTSPVCName(pvc.Name); ok {
			for _, sts := range nsSTSs {
				if stsMatchesPVCPrefix(sts, prefix) {
					backingSTS = sts
					break
				}
			}
		}
	}

	// 1. Explicit database/messaging operator ownerReferences or labels.
	for _, ref := range pvc.OwnerReferences {
		apiLow := strings.ToLower(ref.APIVersion)
		kindLow := strings.ToLower(ref.Kind)
		switch {
		case strings.Contains(apiLow, "cnpg.io"):
			return "cnpg/" + ref.Name, backingSTS
		case strings.Contains(apiLow, "percona.com"):
			return "percona/" + ref.Name, backingSTS
		case strings.Contains(apiLow, "scylla.scylladb.com"):
			return "scylla/" + ref.Name, backingSTS
		case strings.Contains(apiLow, "kafka.strimzi.io"):
			return "kafka/" + ref.Name, backingSTS
		case strings.Contains(apiLow, "rabbitmq.com"):
			return "rabbitmq/" + ref.Name, backingSTS
		case strings.Contains(apiLow, "nats.io"):
			return "nats/" + ref.Name, backingSTS
		case kindLow == "statefulset":
			return "statefulset/" + ref.Name, backingSTS
		}
	}

	labels := pvc.Labels
	switch {
	case labels["cnpg.io/cluster"] != "":
		return "cnpg/" + labels["cnpg.io/cluster"], backingSTS
	case labels["app.kubernetes.io/managed-by"] == "percona-server-mongodb-operator" ||
		labels["app.kubernetes.io/managed-by"] == "percona-xtradb-cluster-operator" ||
		labels["app.kubernetes.io/managed-by"] == "percona-postgresql-operator" ||
		labels["postgres-operator.crunchydata.com/cluster"] != "" ||
		labels["app.kubernetes.io/part-of"] == "percona-xtradb-cluster":
		name := cmp.Or(labels["app.kubernetes.io/instance"], labels["postgres-operator.crunchydata.com/cluster"], pvc.Name)
		return "percona/" + name, backingSTS
	case labels["scylla/cluster"] != "":
		return "scylla/" + labels["scylla/cluster"], backingSTS
	case labels["strimzi.io/cluster"] != "":
		return "kafka/" + labels["strimzi.io/cluster"], backingSTS
	case labels["app.kubernetes.io/part-of"] == "rabbitmq" ||
		labels["app.kubernetes.io/component"] == "rabbitmq" ||
		labels["rabbitmq.com/cluster"] != "":
		name := cmp.Or(labels["app.kubernetes.io/name"], labels["rabbitmq.com/cluster"], pvc.Name)
		return "rabbitmq/" + name, backingSTS
	case labels["app.kubernetes.io/name"] == "nats" || labels["app.kubernetes.io/component"] == "nats":
		name := cmp.Or(labels["app.kubernetes.io/instance"], "nats")
		return "nats/" + name, backingSTS
	}

	// 2. Direct mount or VolumeClaimTemplate ownership by an active StatefulSet.
	if backingSTS != nil {
		return "statefulset/" + backingSTS.Name, backingSTS
	}
	return "", nil
}
