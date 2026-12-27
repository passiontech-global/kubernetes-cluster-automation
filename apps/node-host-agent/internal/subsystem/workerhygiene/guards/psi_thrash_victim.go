// psi_thrash_victim.go — psi-memory-thrash victim selection: the
// eviction-floor const, the disqualification rails (evictablePodOnNode)
// and the tiered highest-RSS pick (highestRSSPod). Split out of
// psi_thrash.go — the guard itself keeps the PSI/memory evidence
// probes; this file owns "which pod, if any, takes the eviction".

package guards

import (
	"cmp"
	"slices"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// MinEvictMemBytes is the victim floor — below 512 MiB of pod
// cgroup memory.current a pod is not worth an eviction: the API
// churn + PDB slot buys back almost nothing while the thrash
// persists.
const MinEvictMemBytes = 512 * 1024 * 1024

// evictablePodOnNode applies the psi-thrash-victim-selection safety
// rails that disqualify a pod outright: terminating pods, excluded
// namespaces, critical priority classes — and, as an INDEPENDENT
// gate, any pod carrying database/quorum labels. wdeps.CarriesDBQuorumLabel
// does not depend on the owner kind: a CNPG/Percona pod is never a
// victim and never "preferred" no matter which CRD owns it, because
// quorum loss costs far more than the memory an eviction frees.
func evictablePodOnNode(p *corev1.Pod) bool {
	return wdeps.CanEvictPod(p, wdeps.EvictPolicy{
		AllowStatefulOwner: true,
		RejectMirror:       true,
		RequireController:  true,
	})
}

// highestRSSPod returns the eviction victim for the
// psi-memory-thrash guard: the eligible non-system pod on this node
// whose pod-cgroup memory.current is largest, subject to the psi-thrash-victim-selection safety
// rails —
//
//   - MinEvictMemBytes floor: no candidate >= 512 MiB memory.current
//     → no eviction at all (victim=nil).
//   - psiEvictExcludedNamespaces + critical priority classes are
//     never candidates.
//   - Pods carrying database/quorum labels are never candidates —
//     wdeps.CarriesDBQuorumLabel is an independent gate inside
//     evictablePodOnNode, not tied to the owner kind (quorum loss >>
//     memory freed).
//   - Tiered pick: BestEffort/Burstable pods NOT owned by a
//     StatefulSet are preferred; Guaranteed pods and other
//     StatefulSet pods are the fallback tier — evicting them is
//     still better than letting the kernel OOM killer choose.
//
// Pids are attributed to pods via the same /proc/<pid>/cgroup uid
// extraction the zombie check uses.
type psiCandidate struct {
	pod       *corev1.Pod
	mem       int64
	preferred bool // Burstable/BestEffort && !StatefulSet-owned
}

// rankedRSSPods returns all eligible eviction candidates >= MinEvictMemBytes
// ordered with preferred (non-Guaranteed, non-StatefulSet) pods first, then
// descending by pod cgroup memory.current, tie-broken by namespace/name.
// Ranking allows callers to skip a PDB-blocked (HTTP 429) #1 candidate and
// evict #2 without starving the node.
func rankedRSSPods(d *wdeps.Deps, pods []corev1.Pod, pids []int) []psiCandidate {
	byUID := map[string]*psiCandidate{}
	for i := range pods {
		p := &pods[i]
		if !evictablePodOnNode(p) {
			continue
		}
		byUID[string(p.UID)] = &psiCandidate{
			pod: p,
			// Guaranteed QoS (or empty — the API always sets the
			// class on real pods; empty only shows in tests) is
			// never "preferred" — empty stays preferred because a
			// fake/legacy pod without the class is not provably
			// Guaranteed.
			preferred: p.Status.QOSClass != corev1.PodQOSGuaranteed &&
				!wdeps.OwnedByStatefulSet(p),
		}
	}
	if len(byUID) == 0 || len(pids) == 0 {
		return nil
	}
	// One pod cgroup read per pod — memory.current already accounts
	// every container in the pod, so per-pid reads would only repeat
	// the same number. First-seen cgroup rel wins; every pid of a pod
	// resolves to the same pod<uid> component.
	relByUID := map[string]string{}
	for _, pid := range pids {
		uid := podUIDForPID(d, pid)
		if uid == "unknown" {
			continue
		}
		if _, ok := byUID[uid]; !ok {
			continue
		}
		if relByUID[uid] == "" {
			if rel := podCgroupRel(d, pid, uid); rel != "" {
				relByUID[uid] = rel
				if len(relByUID) == len(byUID) {
					break
				}
			}
		}
	}
	var ranked []psiCandidate
	for uid, rel := range relByUID {
		if c, ok := byUID[uid]; ok {
			c.mem = podMemoryCurrent(d, rel)
			if c.mem >= MinEvictMemBytes {
				ranked = append(ranked, *c)
			}
		}
	}
	slices.SortFunc(ranked, func(a, b psiCandidate) int {
		if a.preferred != b.preferred {
			if a.preferred {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.mem, a.mem); c != 0 {
			return c
		}
		if c := cmp.Compare(a.pod.Namespace, b.pod.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})
	return ranked
}

func highestRSSPod(d *wdeps.Deps, pods []corev1.Pod, pids []int) (victim *corev1.Pod, mem int64) {
	ranked := rankedRSSPods(d, pods, pids)
	if len(ranked) == 0 {
		return nil, 0
	}
	return ranked[0].pod, ranked[0].mem
}
