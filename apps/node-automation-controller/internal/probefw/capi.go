// capi.go — shared Cluster API paused-cluster loader memoized per sweep via
// SweepDerived (shared by k0smotron-hcp-guardian and operator-workqueue-watchdog).
package probefw

import (
	"context"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

type capiPausedClustersKey struct{}

// LoadPausedCAPIClusters returns the set of "<namespace>/<name>" CAPI Cluster
// keys paused via spec.paused=true or cluster.x-k8s.io/paused="true",
// memoized per sweep through SweepDerived. Absent CRDs and 403-Forbidden GVRs
// are skipped gracefully so clusters without CAPI or cluster-list RBAC fall
// back to per-object paused annotations only.
func (d *Deps) LoadPausedCAPIClusters(ctx context.Context, log logr.Logger) (map[string]bool, error) {
	return SweepDerived(ctx, capiPausedClustersKey{}, func(lctx context.Context) (map[string]bool, error) {
		paused := map[string]bool{}
		if d == nil || d.Dyn == nil {
			return paused, nil
		}
		for _, gvr := range k8smeta.CAPIClusterGVRs {
			items, err := d.SafeAllUnstructured(lctx, gvr)
			if err != nil {
				if kube.IsCRDAbsent(err) {
					continue
				}
				if apierrors.IsForbidden(err) {
					log.V(1).Info("CAPI Cluster list skipped (403) — using per-object paused annotations only",
						"gvr", gvr.String(), "error", err)
					continue
				}
				return nil, err
			}
			for i := range items {
				cl := &items[i]
				if kube.CAPIClusterPaused(lctx, cl) {
					paused[cl.GetNamespace()+"/"+cl.GetName()] = true
				}
			}
			if len(items) > 0 {
				break
			}
		}
		return paused, nil
	})
}
