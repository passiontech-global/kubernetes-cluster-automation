// cilium_endpoint_gc.go — Orphan CiliumEndpoint CR Reaper (P12a):
// alongside CiliumIdentity GC, identifies CiliumEndpoint CRs whose owning Pod
// is absent or UID-mismatched across >=2 sweeps (>=10m), confirms live quorum
// Pods.Get absent/UID-mismatched, and issues UID-preconditioned deletes capped
// at 30/sweep behind the node storm gate, heal.Gate, and dry-run/self-heal.
package ciliumidentityauditor

import (
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)

const (
	ciliumEndpointOrphanGrace = 10 * time.Minute
	ciliumEndpointGCMaxDelete = 30
)

var ciliumEndpointsCollectedTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_cilium_endpoints_collected_total",
	Help: "Total orphaned CiliumEndpoint CRs garbage-collected after live Pod absence/UID-mismatch confirmation.",
})

func init() {
	ctrlmetrics.Registry.MustRegister(ciliumEndpointsCollectedTotal)
}

type cepOrphanCandidate struct {
	ns       string
	name     string
	uid      types.UID
	created  time.Time
	selfHeal string
	podName  string
	ownerUID types.UID
}

func (c cepOrphanCandidate) key() string {
	return c.ns + "/" + c.name
}

func inspectCiliumEndpointOrphan(ep *unstructured.Unstructured, podUIDByKey map[string]types.UID) (cepOrphanCandidate, bool) {
	if ep == nil || ep.GetDeletionTimestamp() != nil {
		return cepOrphanCandidate{}, false
	}
	ns := ep.GetNamespace()
	name := ep.GetName()
	if ns == "" || name == "" {
		return cepOrphanCandidate{}, false
	}

	podName := name
	var ownerUID types.UID
	hasPodOwner := false
	owners := ep.GetOwnerReferences()
	for _, ref := range owners {
		if ref.Kind == "Pod" {
			hasPodOwner = true
			if ref.Name != "" {
				podName = ref.Name
			}
			ownerUID = ref.UID
			break
		}
	}
	if len(owners) > 0 && !hasPodOwner {
		return cepOrphanCandidate{}, false
	}

	liveUID, exists := podUIDByKey[ns+"/"+podName]
	if exists && (ownerUID == "" || liveUID == ownerUID) {
		return cepOrphanCandidate{}, false
	}

	return cepOrphanCandidate{
		ns:       ns,
		name:     name,
		uid:      ep.GetUID(),
		created:  ep.GetCreationTimestamp().Time,
		selfHeal: ep.GetAnnotations()[kube.AnnoSelfHeal],
		podName:  podName,
		ownerUID: ownerUID,
	}, true
}

func (a *ciliumIdentityAuditor) gcOrphanCiliumEndpoints(ctx context.Context, candidates []cepOrphanCandidate, now time.Time) error {
	log := logf.FromContext(ctx)

	var eligible []cepOrphanCandidate
	for _, c := range candidates {
		orphanedFor, _ := a.cepOrphanFirstSeen.Seen(c.key(), now)
		if orphanedFor < ciliumEndpointOrphanGrace {
			continue
		}
		eligible = append(eligible, c)
	}
	if len(eligible) == 0 {
		return nil
	}

	clean, err := a.clusterNodesStormClean(ctx, log, len(eligible), "ciliumendpoints")
	if err != nil || !clean {
		return err
	}

	verdict := a.maintenance
	if verdict == nil {
		verdict = &a.verdictFallback
	}
	ctx = heal.WithModuleIfUnset(ctx, a.queue)
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
		Verdict:    verdict,
		CS:         a.cs,
		Dyn:        a.dyn,
		Now:        now,
		SkipBudget: true,
	})
	if unverifiable {
		metrics.IncError(a.queue)
		return nil
	}
	if !proceed {
		return nil
	}

	deleted, failed, capped := reap.Sweep(ctx, log, eligible, reap.Options[cepOrphanCandidate]{
		Cap: ciliumEndpointGCMaxDelete,
		Less: func(x, y cepOrphanCandidate) bool {
			if x.ns != y.ns {
				return strings.Compare(x.ns, y.ns) < 0
			}
			return strings.Compare(x.name, y.name) < 0
		},
		Confirm: func(cctx context.Context, c cepOrphanCandidate) (bool, error) {
			pod, perr := a.cs.CoreV1().Pods(c.ns).Get(cctx, c.podName, metav1.GetOptions{})
			if apierrors.IsNotFound(perr) {
				return true, nil
			}
			if perr != nil {
				return false, perr
			}
			if c.ownerUID != "" && pod.UID != c.ownerUID {
				return true, nil
			}
			return false, nil
		},
		Delete: func(dctx context.Context, c cepOrphanCandidate) error {
			var annos map[string]string
			if c.selfHeal != "" {
				annos = map[string]string{kube.AnnoSelfHeal: c.selfHeal}
			}
			obj := &metav1.PartialObjectMetadata{
				TypeMeta: metav1.TypeMeta{
					APIVersion: ciliumEndpointGVR.GroupVersion().String(),
					Kind:       "CiliumEndpoint",
				},
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         c.ns,
					Name:              c.name,
					UID:               c.uid,
					CreationTimestamp: metav1.NewTime(c.created),
					Annotations:       annos,
				},
			}
			if err := reap.DeleteObjectAdapter(dctx, heal.MutationOpts{
				CS:     a.cs,
				Obj:    obj,
				Action: "delete-orphan-cilium-endpoint",
				Now:    now,
			}, func(actx context.Context) error {
				return a.dyn.Resource(ciliumEndpointGVR).Namespace(c.ns).Delete(
					actx, c.name, kube.UIDDeleteOptions(c.uid, ""))
			}); err != nil {
				return err
			}
			ciliumEndpointsCollectedTotal.Inc()
			return nil
		},
		LogTarget: func(log logr.Logger, c cepOrphanCandidate) {
			orphanedFor, _ := a.cepOrphanFirstSeen.Seen(c.key(), now)
			log.Info("ACTION: GC orphaned CiliumEndpoint",
				"cep", c.key(), "pod", c.ns+"/"+c.podName, "orphanedFor", orphanedFor.Truncate(time.Minute))
		},
		OnError: reap.DeleteErrorHandler("ciliumendpoint",
			func(c cepOrphanCandidate) string { return c.key() },
			func() { metrics.IncError(a.queue) }),
	})
	if capped {
		log.Info("CEP GC capped — remaining orphan CiliumEndpoints drain next sweep",
			"cap", ciliumEndpointGCMaxDelete, "remaining", len(eligible)-deleted-failed)
	}
	if deleted > 0 || failed > 0 {
		log.Info("CEP GC done", "eligible", len(eligible), "deleted", deleted, "failed", failed)
	}
	return nil
}
