// cilium-identity-auditor — v2 sweep for leaked Cilium identities:
// detect (v1 behavior) PLUS a two-pass safe GC.
//
// CiliumIdentity objects are the cluster-scoped backing store for
// security identities; the allocator normally garbage-collects them
// when the last endpoint using one disappears. When GC leaks (seen
// during agent churn/upgrades), identities accumulate toward the 65k
// identity range exhaustion — new pods then get no identity and lose
// all network policy.
//
// An identity is orphaned when no CiliumEndpoint references its
// numeric ID (status.identity.id), no CiliumEndpointSlice endpoint
// records it (.spec.endpoints[].identity.id — on CES-enabled clusters
// the agent stops writing CEPs entirely, so without the CES read
// every live identity would read orphaned), and no pod carries the
// cilium.io/identity annotation with it. Reserved-range identities
// (numeric name <=255, or a `reserved:` security label) are skipped
// before orphan accounting — upstream GC exempts them too. A failed
// usage-source list (CEP, CES, or pods) aborts the sweep: usage is
// indeterminate, so nothing is flagged or collected on partial data.
//
// v1 was detect-only because an in-flight endpoint create momentarily
// looks orphaned. v2 makes deletion safe with FOUR stacked gates —
// all must pass before any Delete is issued:
//
//  1. gcEnabled (CILIUM_IDENTITY_GC_ENABLED, default on): clusters
//     can opt the write path out entirely and keep detect-only.
//  2. gracePeriod: the identity must be observed orphaned for >15m —
//     at least two consecutive 15m scan cycles — so a transient gap
//     between pod start and endpoint publication can never look
//     collectible.
//  3. minAge: the identity object itself must be >30m old; a freshly
//     allocated ID whose first endpoint has not landed yet is left
//     alone no matter how long the sweep thinks it has been orphaned.
//  4. Node storm-gate: deletes run ONLY while every node in the
//     cluster is Ready=True. A NotReady node still runs pods whose
//     CiliumEndpoints may be unsynced/gone from the API — collecting
//     "orphans" mid-partition would strip live workloads of their
//     identity and network policy.
//
// Deletes are additionally capped at maxDelete (50) per cycle so a
// pathological mass-orphan event drains gradually instead of one
// burst hammering the apiserver. Each delete bumps
// metrics.CiliumIdentitiesCollectedTotal; orphans above
// ciliumOrphanMax still IncError on the legacy alert path.
//
// The sweep also exports node_automation_cilium_active_identities —
// the total identity-table occupancy from the same list the orphan
// audit already makes. Past ciliumActiveIdentityWarn the count alone
// does not say WHY the table is full, so the sweep profiles
// .spec.security-labels across the identities and logs the top-3
// label keys by distinct-value cardinality: each unique label SET
// mints an identity, so the high-cardinality key is the workload
// attribute inflating the eBPF identity table.
//
// File layout: this file holds the module contract, the auditor struct,
// Setup and the run sweep pipeline; cilium_identity_gc.go the v2 GC
// delete path, cilium_identity_usage.go the CEP/CES usage extraction
// and reserved-range exemption, cilium_identity_labels.go the
// security-label cardinality profiling.
package ciliumidentityauditor

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	ciliumIDAnnotation  = "cilium.io/identity"
	ciliumOrphanMax     = 100 // above this the leak is real, not noise — alert
	ciliumOrphanSamples = 5   // sample names in the warn log

	// ciliumOrphanMinAge: an identity younger than this is never
	// collected, however orphaned it looks — its first endpoint may
	// simply not exist yet.
	ciliumOrphanMinAge = 30 * time.Minute
	// ciliumOrphanGracePeriod: an identity must stay continuously
	// orphaned this long before GC touches it. At the 15m scan
	// interval that means at least two consecutive sweeps saw it
	// orphaned — a single-sweep sighting is never enough.
	ciliumOrphanGracePeriod = 15 * time.Minute
	// ciliumGCMaxDelete caps deletions per sweep: gradual drain beats
	// a burst of cluster-scoped Deletes hammering the apiserver when
	// a mass-orphan event finally converges.
	ciliumGCMaxDelete = 50
	// ciliumReservedIDMax is the top of Cilium's reserved identity
	// range (1–255: host, world, health, ingress, ...) — upstream GC
	// exempts it, so orphan accounting must too.
	ciliumReservedIDMax = 255
	// ciliumActiveIdentityWarn — total CiliumIdentity objects past
	// which the table-occupancy count alone is not enough signal:
	// the sweep then profiles security-label cardinality and names
	// the keys inflating the table (65k range exhaustion risk).
	ciliumActiveIdentityWarn = 10000
)

var (
	ciliumIdentityGVR = k8smeta.GVRCiliumIdentity
	ciliumEndpointGVR = k8smeta.GVRCiliumEndpoint
	// ciliumEndpointSliceGVR is the v2alpha1 CiliumEndpointSlice —
	// on CES-enabled clusters the agent stops writing CiliumEndpoints
	// entirely and records identity usage here instead.
	ciliumEndpointSliceGVR = k8smeta.GVRCiliumEndpointSlice
)

type ciliumIdentityAuditor struct {
	cs         kubernetes.Interface
	meta       metadata.Interface
	nodeReader kube.CachedNodeReader
	census     *kube.SharedCensus
	dyn        dynamic.Interface
	// gcEnabled arms the v2 delete path (CILIUM_IDENTITY_GC_ENABLED
	// != "false"); false keeps the module detect-only (v1 behavior).
	gcEnabled bool
	// orphanFirstSeen: identity name → first sweep that saw it
	// orphaned. The gracePeriod gate measures from this stamp, not
	// from object age — an identity must LOOK orphaned across ≥2
	// consecutive sweeps. Pruned when the identity is referenced
	// again or vanishes; a restart re-arms it, biasing conservative.
	orphanFirstSeen    state.FirstSeenLedger
	cepOrphanFirstSeen state.FirstSeenLedger
	maintenance        *maintenance.Verdict
	verdictFallback    maintenance.Verdict
	// now is the clock seam — tests pin it so the grace/minAge
	// windows are deterministic.
	now shared.Clock
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name, the registration log and
	// every IncError label come from one place.
	queue string
}

// Setup registers the 15m sweep. Disabled on
// clusters without the cilium component (Calico/cicd — the CRDs do
// not exist there; CILIUM_IDENTITY_AUDITOR_ENABLED is opt-in and
// resolved by setupModules into Deps.Disabled).
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, gcEnabledFromEnv, func(gcEnabled bool) error {
		a := &ciliumIdentityAuditor{
			cs:          d.CS,
			meta:        d.Meta,
			nodeReader:  d.CachedClient(),
			census:      d.Census,
			dyn:         d.Dyn,
			gcEnabled:   gcEnabled,
			maintenance: d.Maintenance,
			now:         shared.SystemClock,
			queue:       d.Name,
		}
		logf.Log.WithName(a.queue).Info("registered", "gcEnabled", a.gcEnabled)
		return shared.AddPeriodic(d.Mgr, a.queue, 15*time.Minute, a.run)
	})
}

// gcEnabledFromEnv resolves the GC sub-feature gate. SetupWithConfig
// runs it before the Deps.Disabled check — see corednspatcher: an
// unparseable CILIUM_IDENTITY_GC_ENABLED must warn even on a
// gated-off cluster.
func gcEnabledFromEnv() bool {
	return envx.Gate("CILIUM_IDENTITY_GC_ENABLED", true)
}

func (a *ciliumIdentityAuditor) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	now := a.now.Now()

	// Stream CiliumIdentity pages via ListEach: only totalIDs and flat
	// (created, uid, selfHeal) metadata for non-reserved identities are retained
	// on pass 1. When totalIDs > ciliumActiveIdentityWarn, a targeted streaming
	// second pass populates securityLabelProfiler so top-3 is exact while healthy
	// sweeps skip profiler hashing/allocations entirely (Wave 2.1).
	var totalIDs int
	idMeta := map[string]identitySummary{}
	err := kube.ListEach(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize},
		kube.DynamicPage(a.dyn.Resource(ciliumIdentityGVR)),
		func(page []unstructured.Unstructured) error {
			for i := range page {
				id := &page[i]
				totalIDs++
				if reservedIdentity(id) {
					continue
				}
				idMeta[id.GetName()] = identitySummary{
					created:  id.GetCreationTimestamp().Time,
					uid:      id.GetUID(),
					selfHeal: id.GetAnnotations()[kube.AnnoSelfHeal],
				}
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("list ciliumidentities: %w", err) // wrapper IncErrors — a returned error must not count itself
	}
	metrics.CiliumActiveIdentities.Set(float64(totalIDs))
	if totalIDs > ciliumActiveIdentityWarn {
		var profiler securityLabelProfiler
		if perr := kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.DynamicPage(a.dyn.Resource(ciliumIdentityGVR)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					profiler.observe(&page[i])
				}
				return nil
			}); perr != nil {
			log.V(1).Info("cilium identity label profiler re-pass failed", "error", perr)
		} else {
			log.Info("CiliumIdentity count above warn threshold — top "+
				"security-label keys by distinct values",
				"total", totalIDs, "threshold", ciliumActiveIdentityWarn,
				"topLabelKeys", profiler.top(3))
		}
	}

	used := map[string]struct{}{}
	podUIDByKey := map[string]types.UID{}

	// Pods FIRST, CEP/CES after — the TOCTOU order matters: cilium-
	// agent writes CiliumEndpoints/CiliumEndpointSlices
	// asynchronously AFTER pod creation, so a pod that exists at
	// pod-list time may not have its endpoint object yet. Listing
	// pods first captures the freshest pod set, and the endpoint
	// lists that follow still see endpoints materialized during
	// the pod read — an identity referenced by either side of the
	// window stays "used". The reverse order leaves a gap where a
	// new pod's endpoint exists in neither snapshot and its live
	// identity reads orphaned.
	//
	// Metadata-only pod read: the audit consumes ONE annotation per
	// pod, so ListPartialOrFallback serves PartialObjectMetadata —
	// the full Pod objects (status, spec, managedFields) never
	// cross the wire. The phase filter stays server-side: metadata
	// items carry no Status to re-check client-side, and counting a
	// terminal pod's annotation as "used" is the conservative
	// direction anyway (it can only delay a delete, never cause
	// one). Fake clientsets ignore the field selector — harmless:
	// fixtures carry no terminal pods with the annotation.
	if pods, warm := a.census.WarmPods(); warm {
		for i := range pods {
			p := &pods[i]
			podUIDByKey[p.Namespace+"/"+p.Name] = p.UID
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if v := strings.TrimSpace(
				p.Annotations[ciliumIDAnnotation]); v != "" {
				used[v] = struct{}{}
			}
		}
	} else {
		podOpts := metav1.ListOptions{
			FieldSelector: "status.phase!=Succeeded,status.phase!=Failed",
			Limit:         kube.DefaultListPageSize,
		}
		pods, err := k8smeta.ListPartialOrFallback(ctx, a.meta, a.cs, a.dyn,
			corev1.SchemeGroupVersion.WithResource("pods"),
			metav1.NamespaceAll, podOpts)
		if err != nil {
			return fmt.Errorf("list pods: %w", err) // wrapper IncErrors — a returned error must not count itself
		}
		for i := range pods {
			podUIDByKey[pods[i].Namespace+"/"+pods[i].Name] = pods[i].UID
			if v := strings.TrimSpace(
				pods[i].Annotations[ciliumIDAnnotation]); v != "" {
				used[v] = struct{}{}
			}
		}
	}

	// CiliumEndpoints are the FIRST API-side usage source. Streamed
	// pages: only the identity-ID strings survive into the used set —
	// CEP bodies (per-endpoint networking state, the fattest objects
	// this sweep reads) die with their page instead of materializing
	// as one cluster-wide unstructured slice. The spec-path read keeps
	// the list full-object; metadata lists cannot see
	// .spec.endpoints[].identity-id.
	cepOrphanSet := map[string]bool{}
	var cepCandidates []cepOrphanCandidate
	err = kube.ListEach(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize},
		kube.DynamicPage(a.dyn.Resource(ciliumEndpointGVR).Namespace(metav1.NamespaceAll)),
		func(page []unstructured.Unstructured) error {
			for i := range page {
				ep := &page[i]
				if id := endpointIdentityID(ep); id != "" {
					used[id] = struct{}{}
				}
				if cand, ok := inspectCiliumEndpointOrphan(ep, podUIDByKey); ok {
					cepKey := cand.key()
					cepOrphanSet[cepKey] = true
					a.cepOrphanFirstSeen.Observe(cepKey, now)
					cepCandidates = append(cepCandidates, cand)
				}
			}
			return nil
		})
	a.cepOrphanFirstSeen.Prune(func(k string) bool { return cepOrphanSet[k] })
	if err != nil {
		return fmt.Errorf("list ciliumendpoints: %w", err) // wrapper IncErrors — a returned error must not count itself
	}

	// CiliumEndpointSlice is cluster-scoped in upstream cilium.io/v2alpha1:
	// list without .Namespace(...) and read top-level endpoints[].id (C1).
	var cesTotalEndpoints, cesReferenced int
	err = kube.ListEach(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize},
		kube.DynamicPage(a.dyn.Resource(ciliumEndpointSliceGVR)),
		func(page []unstructured.Unstructured) error {
			for i := range page {
				ids, epCount := sliceIdentityIDsWithCount(&page[i])
				cesTotalEndpoints += epCount
				for _, id := range ids {
					used[id] = struct{}{}
					cesReferenced++
				}
			}
			return nil
		})
	switch {
	case err == nil:
	case kube.IsCRDAbsent(err):
		// CES CRD absent or API version not served — CEP-only
		// cluster, nothing to merge.
	default:
		return fmt.Errorf("list ciliumendpointslices: %w", err) // wrapper IncErrors — a returned error must not count itself
	}
	if cesTotalEndpoints > 0 && cesReferenced == 0 {
		return fmt.Errorf("ciliumendpointslices unreadable: extracted 0 identity IDs across %d endpoints", cesTotalEndpoints)
	}

	// orphanSet doubles as the prune filter: entries whose identity is
	// referenced again (an endpoint/pod reappeared) or whose object
	// vanished entirely drop out of orphanFirstSeen so the map does
	// not grow forever and a re-orphaned identity re-arms the full
	// grace window from scratch.
	orphanSet := map[string]bool{}
	var orphans []string
	for name := range idMeta {
		if _, ok := used[name]; ok {
			continue
		}
		orphanSet[name] = true
		orphans = append(orphans, name)
		a.orphanFirstSeen.Observe(name, now)
	}
	a.orphanFirstSeen.Prune(func(name string) bool { return orphanSet[name] })

	if len(orphans) == 0 {
		log.Info("sweep done: identities clean", "total", len(idMeta))
	} else {
		slices.Sort(orphans)
		sample := orphans
		if len(sample) > ciliumOrphanSamples {
			sample = sample[:ciliumOrphanSamples]
		}
		if len(orphans) > ciliumOrphanMax {
			// Real leak — surface through the existing alert path.
			metrics.IncError(a.queue)
			log.Info("ORPHANED cilium identities above threshold — identity "+
				"leak, 65k range exhaustion risk",
				"orphans", len(orphans), "total", len(idMeta),
				"threshold", ciliumOrphanMax, "sample", sample,
				"gcEnabled", a.gcEnabled)
		} else {
			log.Info("orphaned cilium identities detected — below threshold",
				"orphans", len(orphans), "total", len(idMeta),
				"sample", sample, "gcEnabled", a.gcEnabled)
		}
	}

	if !a.gcEnabled {
		// Detect-only mode: the orphan ledger above still accrues
		// first-seen stamps, so flipping GC on later does not make
		// long-orphaned identities instantly collectible — they get
		// deleted on the very next sweep, which is the intended
		// behavior (they have been orphaned for days, not seconds).
		return nil
	}
	if len(orphans) > 0 {
		if err := a.gcOrphans(ctx, orphans, idMeta, now); err != nil {
			return err
		}
	}
	if len(cepCandidates) > 0 {
		return a.gcOrphanCiliumEndpoints(ctx, cepCandidates, now)
	}
	return nil
}
