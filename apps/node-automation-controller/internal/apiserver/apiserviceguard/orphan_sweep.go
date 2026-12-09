// orphan_sweep.go — duty (a) of apiservice-guard: the fail-closed
// orphan-APIService cleanup. An aggregated APIService whose
// spec.service.namespace no longer exists keeps wedging the
// namespace-terminating controller and the garbage collector —
// the object is reaped only after the apiserver itself confirms
// the namespace NotFound. The sweep is stateless — every cluster
// input arrives through the shared apiServiceSnapshot and the
// guard's clients are reached via snap.g.
package apiserviceguard

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// orphanSweep owns the orphan-APIService sweep — embedded in
// apiServiceGuard so the facade's method set (and every in-package
// test fixture built on it) is unchanged by the split. The sweep
// keeps no per-run state: every cluster input arrives through the
// shared apiServiceSnapshot and the guard's clients are reached via
// snap.g.
type orphanSweep struct{}

// sweepOrphans consumes the shared per-run APIService snapshot — a
// list error is delivered via snap.err (recorded by run, not returned
// there) so this pass can still abort itself while the watchdog
// reports its own verdict on the same failure.
func (o *orphanSweep) sweepOrphans(ctx context.Context, snap *apiServiceSnapshot) error {
	g := snap.g
	log := logf.FromContext(ctx)

	// Namespace snapshot — the ONLY source of "deleted" truth, listed
	// once per run on the shared snapshot (the unblock pass consumes
	// the same census). An error aborts the whole pass; an EMPTY
	// list means the apiserver/RBAC lied (every APIService would look
	// orphaned), so the pass skips itself without failing the run —
	// the availability watchdog still evaluates.
	nss, err := snap.nss, snap.nsErr
	if err != nil {
		return fmt.Errorf("list namespaces (API flap) — abort orphan pass: %w", err)
	}
	if len(nss) == 0 {
		log.Info("WARN: empty namespace list (API flap) — orphan pass skipped")
		return nil
	}
	namespaces := make(map[string]bool, len(nss))
	// Terminating census: a namespace still present but already
	// DeletionTimestamp'd can linger indefinitely on finalizers —
	// including the very APIService wedge this sweep exists to
	// break — while its backend Service is already gone. Those
	// APIservices are orphaned NOW, not whenever the namespace
	// finally finishes terminating, so they get their own confirm
	// path keyed on the Service's absence instead of the
	// namespace's.
	terminating := make(map[string]bool)
	for _, ns := range nss {
		namespaces[ns.Name] = true
		if ns.DeletionTimestamp != nil {
			terminating[ns.Name] = true
		}
	}
	if snap.err != nil {
		return fmt.Errorf("list apiservices — abort orphan pass: %w", snap.err)
	}

	deleted := 0
	for i := range snap.svcs.Items {
		svc := &snap.svcs.Items[i]
		svcNs, svcName, ok := apiServiceBackend(svc)
		if !ok {
			continue // no Service backend — nothing to orphan-check
		}
		if namespaces[svcNs] {
			if !terminating[svcNs] {
				continue
			}
			// Terminating namespace: the APIService is cluster-scoped
			// so namespace GC will never reap it — once its backend
			// Service is confirmed gone it is orphaned immediately.
			// A Service that still exists means the backend may
			// still be serving; keep it (next cycle re-checks, and
			// the namespace-gone path below takes over once the
			// namespace object finally disappears).
			_, svcErr := g.cs.CoreV1().Services(svcNs).Get(ctx, svcName, metav1.GetOptions{})
			svcGone, err := kube.ConfirmAbsent(svcErr)
			if err != nil {
				log.Info("WARN: backend service confirm failed — APIService kept (fail closed)",
					"apiservice", svc.GetName(), "service", svcNs+"/"+svcName, "error", err)
				metrics.IncError(g.queue)
				continue
			}
			if !svcGone {
				continue
			}
		} else {
			// The snapshot says the namespace is gone — but a List can be
			// stale where a Get is fresh, so the delete only fires after
			// the apiserver itself confirms NotFound (fail closed).
			_, getErr := g.cs.CoreV1().Namespaces().Get(ctx, svcNs, metav1.GetOptions{})
			gone, err := kube.ConfirmAbsent(getErr)
			if err != nil {
				log.Info("WARN: namespace confirm failed — APIService kept (fail closed)",
					"apiservice", svc.GetName(), "namespace", svcNs, "error", err)
				metrics.IncError(g.queue)
				continue
			}
			if !gone {
				// Namespace actually exists — the snapshot was stale.
				continue
			}
		}
		// Live re-confirm before deleting: an RV="0" snapshot can lag an
		// in-place spec.service update (same UID, new ResourceVersion) that
		// migrated the APIService onto a healthy Service, or a recreation
		// with a new UID.
		live, getErr := g.dyn.Resource(apiServiceGVR).Get(ctx, svc.GetName(), metav1.GetOptions{})
		if getErr != nil {
			if apierrors.IsNotFound(getErr) {
				continue
			}
			log.Error(getErr, "live apiservice confirm failed — keeping",
				"apiservice", svc.GetName())
			metrics.IncError(g.queue)
			continue
		}
		if uid := svc.GetUID(); uid != "" && live.GetUID() != uid {
			log.Info("skip orphan delete: APIService recreated with new UID",
				"apiservice", svc.GetName())
			continue
		}
		liveNs, liveName, liveOK := apiServiceBackend(live)
		if !liveOK || liveNs != svcNs || liveName != svcName {
			log.Info("skip orphan delete: APIService spec.service changed since snapshot",
				"apiservice", svc.GetName(), "was", svcNs+"/"+svcName, "now", liveNs+"/"+liveName)
			continue
		}
		log.Info("DELETE: orphan APIService (backend namespace gone)",
			"apiservice", svc.GetName(), "service", svcNs+"/"+svcName)
		// UID + ResourceVersion preconditions close the TOCTOU window between
		// the live confirm and the delete — an in-place spec.service update
		// or same-named recreation in between is rejected with 409 Conflict.
		delOpts := kube.UIDDeleteOptions(live.GetUID(), "")
		if rv := live.GetResourceVersion(); rv != "" {
			delOpts.Preconditions.ResourceVersion = &rv
		}
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     g.cs,
			Obj:    live,
			Action: "delete-orphan-apiservice",
			Now:    g.now.Now(),
		}, func(ctx context.Context) error {
			return g.dyn.Resource(apiServiceGVR).
				Delete(ctx, svc.GetName(), delOpts)
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				// Raced with another reaper or recreated with a new UID — resolved.
				continue
			}
			log.Error(err, "orphan apiservice delete failed",
				"apiservice", svc.GetName())
			metrics.IncError(g.queue)
			continue
		}
		if !executed {
			continue
		}
		deleted++
	}
	log.Info("orphan pass done", "deleted", deleted, "apiservices", len(snap.svcs.Items))
	return nil
}
