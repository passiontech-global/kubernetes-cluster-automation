// k8s_upgrade_gang_guard_kueue.go — Kueue ClusterQueue / LocalQueue scanning
// (v1beta2 -> v1beta1) for k8s-upgrade-gang-guard:
//   - ClusterQueue Active=False ("kueue_clusterqueue_inactive")
//   - LocalQueue referencing a missing spec.clusterQueue ("kueue_localqueue_missing_clusterqueue")
//   - ClusterQueue cohort starvation: PendingWorkloads > 0 && AdmittedWorkloads == 0
//     sustained >= 30m ("kueue_cohort_starvation")
package resources

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	kueueCohortStarveMinAge         = 30 * time.Minute
	reasonKueueClusterQueueInactive = "kueue_clusterqueue_inactive"
	reasonKueueLocalQueueMissingCQ  = "kueue_localqueue_missing_clusterqueue"
	reasonKueueCohortStarvation     = "kueue_cohort_starvation"
)

var (
	gvrKueueClusterQueueV1Beta2 = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "clusterqueues"}
	gvrKueueClusterQueueV1Beta1 = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta1", Resource: "clusterqueues"}
	kueueClusterQueueGVRs       = []schema.GroupVersionResource{gvrKueueClusterQueueV1Beta2, gvrKueueClusterQueueV1Beta1}

	gvrKueueLocalQueueV1Beta2 = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "localqueues"}
	gvrKueueLocalQueueV1Beta1 = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta1", Resource: "localqueues"}
	kueueLocalQueueGVRs       = []schema.GroupVersionResource{gvrKueueLocalQueueV1Beta2, gvrKueueLocalQueueV1Beta1}
)

func (c *k8sUpgradeGangGuardCheck) scanKueueQueues(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveFirstSeen map[string]bool,
) ([]upgradeGangFinding, bool, error) {
	var out []upgradeGangFinding
	liveCQs := map[string]bool{}
	cqKnown := false
	forbidden := false

	cqs, cqGVR, cqErr := kube.ListFirstGVR(ctx, kueueClusterQueueGVRs, c.SafeAllUnstructured)
	switch {
	case cqErr == nil:
		cqKnown = true
		cqAPIVer := cqGVR.Group + "/" + cqGVR.Version
		for i := range cqs {
			cq := &cqs[i]
			if cq.GetDeletionTimestamp() != nil {
				continue
			}
			name := cq.GetName()
			liveCQs[name] = true

			if isKueueClusterQueueInactive(cq) {
				out = append(out, upgradeGangFinding{
					apiVersion: cqAPIVer,
					kind:       "ClusterQueue",
					name:       name,
					uid:        cq.GetUID(),
					reason:     reasonKueueClusterQueueInactive,
					detail:     fmt.Sprintf("Kueue ClusterQueue %s Active=False", name),
				})
			}

			pending, _ := k8smeta.NestedInt64(cq.Object, "status", "pendingWorkloads")
			admitted, _ := k8smeta.NestedInt64(cq.Object, "status", "admittedWorkloads")
			if pending > 0 && admitted == 0 {
				fsKey := "kueue-cohort/" + name
				liveFirstSeen[fsKey] = true
				if probefw.Persisted(&c.firstSeen, fsKey, now, kueueCohortStarveMinAge, log) {
					cohort, _ := k8smeta.NestedString(cq.Object, "spec", "cohort")
					out = append(out, upgradeGangFinding{
						apiVersion: cqAPIVer,
						kind:       "ClusterQueue",
						name:       name,
						uid:        cq.GetUID(),
						reason:     reasonKueueCohortStarvation,
						detail: fmt.Sprintf("Kueue ClusterQueue %s (cohort=%q) starved >=%s (pendingWorkloads=%d, admittedWorkloads=0)",
							name, cohort, kueueCohortStarveMinAge, pending),
					})
				}
			}
		}
	case kube.IsCRDAbsent(cqErr):
		cqKnown = true
	case apierrors.IsForbidden(cqErr):
		forbidden = true
		log.V(1).Info("Kueue ClusterQueue list skipped (403)", "error", cqErr)
	default:
		return nil, false, fmt.Errorf("list kueue clusterqueues: %w", cqErr)
	}

	lqs, lqGVR, lqErr := kube.ListFirstGVR(ctx, kueueLocalQueueGVRs, c.SafeAllUnstructured)
	switch {
	case lqErr == nil:
		if !cqKnown {
			return out, forbidden, nil
		}
		lqAPIVer := lqGVR.Group + "/" + lqGVR.Version
		for i := range lqs {
			lq := &lqs[i]
			if lq.GetDeletionTimestamp() != nil {
				continue
			}
			refCQ, _ := k8smeta.NestedString(lq.Object, "spec", "clusterQueue")
			if refCQ != "" && !liveCQs[refCQ] {
				out = append(out, upgradeGangFinding{
					apiVersion: lqAPIVer,
					kind:       "LocalQueue",
					ns:         lq.GetNamespace(),
					name:       lq.GetName(),
					uid:        lq.GetUID(),
					reason:     reasonKueueLocalQueueMissingCQ,
					detail: fmt.Sprintf("Kueue LocalQueue %s/%s references missing ClusterQueue %q",
						lq.GetNamespace(), lq.GetName(), refCQ),
				})
			}
		}
	case kube.IsCRDAbsent(lqErr):
		log.V(1).Info("Kueue LocalQueue CRD absent, skipping", "error", lqErr)
	case apierrors.IsForbidden(lqErr):
		forbidden = true
		log.V(1).Info("Kueue LocalQueue list skipped (403)", "error", lqErr)
	default:
		return out, forbidden, fmt.Errorf("list kueue localqueues: %w", lqErr)
	}

	return out, forbidden, nil
}

func isKueueClusterQueueInactive(cq *unstructured.Unstructured) bool {
	inactive := false
	k8smeta.ForEachCondition(cq.Object, func(cond k8smeta.Condition) bool {
		if cond.Type == "Active" && strings.EqualFold(cond.Status, "False") {
			inactive = true
			return false
		}
		return true
	}, "status", "conditions")
	return inactive
}
