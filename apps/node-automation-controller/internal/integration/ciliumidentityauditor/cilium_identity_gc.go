// GC delete path for the cilium identity auditor: the four stacked
// v2 gates (gcEnabled handled by the caller, grace period, min age,
// node storm-gate — Ready, remediation/fence taint and explicit
// NetworkPartitioned) and the capped, UID-preconditioned deletes.
// split from cilium_identity_auditor.go (see its header for the module contract).
package ciliumidentityauditor

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)

// gcOrphans is the v2 delete path: only orphans that satisfy BOTH the
// grace-period (orphaned across ≥2 sweeps) and min-age (object itself
// old enough to have had a fair chance at an endpoint) gates are
// eligible, and even then deletion only proceeds while every node is
// Ready — capped at ciliumGCMaxDelete per sweep.
func (a *ciliumIdentityAuditor) gcOrphans(ctx context.Context,
	orphans []string, idCreated map[string]time.Time,
	idObjs map[string]*metav1.PartialObjectMetadata, now time.Time) error {
	log := logf.FromContext(ctx)

	var eligible []string
	for _, name := range orphans {
		orphanedFor, _ := a.orphanFirstSeen.Seen(name, now)
		if orphanedFor < ciliumOrphanGracePeriod {
			continue // first seen this sweep or still inside grace
		}
		if created, ok := idCreated[name]; !ok || now.Sub(created) < ciliumOrphanMinAge {
			continue // too young — endpoint may not exist yet
		}
		eligible = append(eligible, name)
	}
	if len(eligible) == 0 {
		log.Info("GC: no orphans past grace+age gates yet",
			"orphans", len(orphans))
		return nil
	}

	// Storm gate: a NotReady (or absent) node can still be running
	// pods whose CiliumEndpoints are unsynced — deleting "orphans"
	// underneath them strips live workloads of network policy. No
	// nodes at all means the cluster is too broken to judge, so an
	// empty list aborts too rather than vacuously passing "all
	// Ready".
	nodes, err := kube.ListNodesCached(ctx, a.nodeReader, a.cs)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err) // propagates to run()'s return — wrapper IncErrors
	}
	if len(nodes) == 0 {
		log.Info("GC SKIP: no nodes listed — cannot verify cluster health",
			"eligible", len(eligible))
		return nil
	}
	for i := range nodes {
		n := &nodes[i]
		if !kube.NodeReady(n) {
			log.Info("GC SKIP: node not Ready — identities may still be live on it",
				"node", n.Name, "eligible", len(eligible))
			return nil
		}
		// A fenced/remediating node can still report Ready=True while
		// its kubelet is wedged and CiliumEndpoints are unsynced —
		// deleting "orphans" underneath it strips live workloads of
		// network policy (wave3.2/gc-storm-gate). Same for an explicit
		// NetworkPartitioned condition: the API view is stale, so
		// the orphan census cannot be trusted.
		if kube.HasRemediationOrOutOfServiceTaint(n) {
			log.Info("GC SKIP: node carries remediation/out-of-service taint — identities may still be live",
				"node", n.Name, "eligible", len(eligible))
			return nil
		}
		for _, c := range n.Status.Conditions {
			if c.Type == "NetworkPartitioned" && c.Status == corev1.ConditionTrue {
				log.Info("GC SKIP: node reports NetworkPartitioned — identities may still be live",
					"node", n.Name, "eligible", len(eligible))
				return nil
			}
		}
	}

	// The cap bounds delete ATTEMPTS (failed deletes churn the
	// apiserver the same way) — leftover identities drain next sweep.
	deleted, failed, capped := reap.Sweep(ctx, log, eligible,
		reap.Options[string]{
			Cap: ciliumGCMaxDelete,
			LogTarget: func(log logr.Logger, name string) {
				orphanedFor, _ := a.orphanFirstSeen.Seen(name, now)
				log.Info("ACTION: GC orphaned CiliumIdentity",
					"identity", name,
					"orphanedFor", orphanedFor.Truncate(time.Minute))
			},
			Delete: func(ctx context.Context, name string) error {
				// UID precondition closes the list→delete TOCTOU: a
				// same-named identity recreated between the List above
				// and this Delete is not the orphan this sweep vetted
				// — the apiserver rejects it with a Conflict, reported
				// through OnError like the NotFound race below.
				obj := idObjs[name]
				var uid types.UID
				if obj != nil {
					uid = obj.UID
				}
				executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
					CS:     a.cs,
					Obj:    obj,
					Action: "delete-orphan-cilium-identity",
					Now:    now,
				}, func(ctx context.Context) error {
					return a.dyn.Resource(ciliumIdentityGVR).
						Delete(ctx, name, kube.UIDDeleteOptions(uid, ""))
				})
				if err != nil {
					return err
				}
				if !executed {
					return reap.ErrSuppressed
				}
				metrics.CiliumIdentitiesCollectedTotal.Inc()
				return nil
			},
			OnError: reap.DeleteErrorHandler("identity", func(name string) string { return name },
				func() { metrics.IncError(a.queue) }),
		})
	if capped {
		log.Info("GC capped — remaining orphans drain next sweep",
			"cap", ciliumGCMaxDelete,
			"remaining", len(eligible)-deleted-failed)
	}
	log.Info("GC done", "eligible", len(eligible), "deleted", deleted)
	return nil
}
