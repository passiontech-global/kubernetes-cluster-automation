// ghost_endpoints.go — Track 2 of orphan-endpointslice-cleaner:
// ghost Pod UID detection & remediation on live-Service EndpointSlices.
// Split from orphan_endpointslice_cleaner.go.
package orphanendpointslicecleaner

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)

type ghostCandidate struct {
	podNS, podName, key string
	podUID              types.UID
}

type ghostPlan struct {
	live        *discoveryv1.EndpointSlice
	remaining   []discoveryv1.Endpoint
	removedKeys []string
	deleteWhole bool
}

type ghostTarget struct {
	ns, name   string
	uid        types.UID
	candidates []ghostCandidate
	plan       *ghostPlan
}

type ghostPodSlice struct {
	ns                string
	name              string
	uid               types.UID
	creationTimestamp time.Time
	podRefs           []corev1.ObjectReference
}

func isPodTargetRef(ref *corev1.ObjectReference) bool {
	return ref != nil && ref.Kind == "Pod" && ref.Name != "" && ref.UID != ""
}

func extractGhostPodSlice(s *discoveryv1.EndpointSlice) (ghostPodSlice, bool) {
	// Skip third-party / mirrored slices (e.g. Liqo, EndpointSliceMirroring):
	// their Pod TargetRefs can live in a remote cluster absent from local Pod UIDs.
	if managedBy := s.Labels[discoveryv1.LabelManagedBy]; managedBy != "" &&
		managedBy != "endpointslice-controller.k8s.io" {
		return ghostPodSlice{}, false
	}
	var refs []corev1.ObjectReference
	for i := range s.Endpoints {
		ref := s.Endpoints[i].TargetRef
		if !isPodTargetRef(ref) {
			continue
		}
		refs = append(refs, *ref)
	}
	if len(refs) == 0 {
		return ghostPodSlice{}, false
	}
	return ghostPodSlice{
		ns:                s.Namespace,
		name:              s.Name,
		uid:               s.UID,
		creationTimestamp: s.CreationTimestamp.Time,
		podRefs:           refs,
	}, true
}

func (c *orphanEndpointSliceCleaner) listPodUIDs(ctx context.Context) (map[string]types.UID, error) {
	podUIDByKey := map[string]types.UID{}
	if pods, warm := c.census.WarmPods(); warm {
		for i := range pods {
			podUIDByKey[pods[i].Namespace+"/"+pods[i].Name] = pods[i].UID
		}
		return podUIDByKey, nil
	}
	opts := metav1.ListOptions{
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	}
	if c.meta != nil {
		pods, err := k8smeta.ListPartialOrFallback(ctx, c.meta, c.cs, c.dyn,
			corev1.SchemeGroupVersion.WithResource("pods"),
			metav1.NamespaceAll,
			opts)
		if err != nil {
			return nil, err
		}
		for i := range pods {
			podUIDByKey[pods[i].Namespace+"/"+pods[i].Name] = pods[i].UID
		}
		return podUIDByKey, nil
	}
	err := kube.ListEach(ctx, opts, kube.Pods(c.cs, metav1.NamespaceAll),
		func(page []corev1.Pod) error {
			for i := range page {
				podUIDByKey[page[i].Namespace+"/"+page[i].Name] = page[i].UID
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	return podUIDByKey, nil
}

func (c *orphanEndpointSliceCleaner) sweepGhostPodEndpoints(ctx context.Context,
	log logr.Logger, now time.Time, podSlices []ghostPodSlice) (int, error) {
	if len(podSlices) == 0 {
		c.ghostStreak.Prune(func(string) bool { return false })
		return 0, nil
	}

	podUIDByKey, err := c.listPodUIDs(ctx)
	if err != nil {
		// Fail closed without pruning ghostStreak so transient API flaps
		// preserve accumulated streaks (Track 1 already completed above).
		return 0, fmt.Errorf("list pods (API flap): %w", err)
	}
	if len(podUIDByKey) == 0 {
		// Empty cluster-wide pod list indicates an apiserver/RBAC flap;
		// fail closed without pruning ghostStreak.
		return 0, errors.New("empty pod list (API flap) — abort")
	}

	ghostNow := map[string]bool{}
	var ghostTargets []ghostTarget
	for _, s := range podSlices {
		seenInSlice := map[string]bool{}
		var candidates []ghostCandidate
		for j := range s.podRefs {
			ref := &s.podRefs[j]
			refNS := ref.Namespace
			if refNS == "" {
				refNS = s.ns
			}
			if liveUID, ok := podUIDByKey[refNS+"/"+ref.Name]; ok && liveUID == ref.UID {
				continue
			}
			gkey := "ghost:" + s.ns + "/" + s.name + "/" + string(s.uid) + "/" + string(ref.UID)
			if seenInSlice[gkey] {
				continue
			}
			seenInSlice[gkey] = true
			ghostNow[gkey] = true
			streak := c.ghostStreak.Hit(gkey)
			if streak < orphanEndpointSliceStreak {
				log.Info("ghost endpoint candidate: Pod UID missing — tracking",
					"endpointslice", s.ns+"/"+s.name,
					"pod", refNS+"/"+ref.Name,
					"podUID", string(ref.UID),
					"streak", streak)
				continue
			}
			if now.Sub(s.creationTimestamp) < orphanEndpointSliceMinAge {
				continue // too fresh — pod/slice propagation may still be landing
			}
			candidates = append(candidates, ghostCandidate{
				podNS:   refNS,
				podName: ref.Name,
				podUID:  ref.UID,
				key:     gkey,
			})
		}
		if len(candidates) > 0 {
			ghostTargets = append(ghostTargets, ghostTarget{
				ns:         s.ns,
				name:       s.name,
				uid:        s.uid,
				candidates: candidates,
				plan:       &ghostPlan{},
			})
		}
	}

	onSliceConfirmErr := reap.ConfirmErrorHandler("endpointslice", func() { metrics.IncError(c.queue) })
	onPodConfirmErr := reap.ConfirmErrorHandler("ghost pod", func() { metrics.IncError(c.queue) })
	remediated, _, _ := reap.Sweep(ctx, log, ghostTargets, reap.Options[ghostTarget]{
		Less: func(a, b ghostTarget) bool {
			if a.ns != b.ns {
				return a.ns < b.ns
			}
			return a.name < b.name
		},
		Cap: orphanEndpointSliceDeleteCap,
		Confirm: func(ctx context.Context, t ghostTarget) (bool, error) {
			live, getErr := c.cs.DiscoveryV1().EndpointSlices(t.ns).
				Get(ctx, t.name, metav1.GetOptions{})
			if apierrors.IsNotFound(getErr) {
				for _, cand := range t.candidates {
					c.ghostStreak.Reset(cand.key)
					delete(ghostNow, cand.key)
				}
				return false, nil
			}
			if getErr != nil {
				onSliceConfirmErr(log, t.ns+"/"+t.name, getErr)
				return false, nil
			}
			if live.UID != t.uid || live.DeletionTimestamp != nil {
				for _, cand := range t.candidates {
					c.ghostStreak.Reset(cand.key)
					delete(ghostNow, cand.key)
				}
				return false, nil
			}

			type podLookupResult struct {
				pod *corev1.Pod
				err error
			}
			podCache := make(map[string]podLookupResult, len(t.candidates))
			confirmedGhostUIDs := make(map[types.UID]string, len(t.candidates))
			for _, cand := range t.candidates {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				podKey := cand.podNS + "/" + cand.podName
				res, cached := podCache[podKey]
				if !cached {
					p, pErr := c.cs.CoreV1().Pods(cand.podNS).
						Get(ctx, cand.podName, metav1.GetOptions{})
					res = podLookupResult{pod: p, err: pErr}
					podCache[podKey] = res
				}
				gone, confirmErr := kube.ConfirmAbsent(res.err)
				switch {
				case gone:
					confirmedGhostUIDs[cand.podUID] = cand.key
				case confirmErr != nil:
					if ctx.Err() != nil {
						return false, ctx.Err()
					}
					if !cached {
						onPodConfirmErr(log, podKey, confirmErr)
					}
				default:
					if res.pod.UID == cand.podUID {
						c.ghostStreak.Reset(cand.key)
						ghostNow[cand.key] = false
					} else {
						confirmedGhostUIDs[cand.podUID] = cand.key
					}
				}
			}
			if len(confirmedGhostUIDs) == 0 {
				return false, nil
			}

			remaining := make([]discoveryv1.Endpoint, 0, len(live.Endpoints))
			removedSet := make(map[string]bool, len(confirmedGhostUIDs))
			var removedKeys []string
			for i := range live.Endpoints {
				ep := &live.Endpoints[i]
				if isPodTargetRef(ep.TargetRef) {
					if gkey, isGhost := confirmedGhostUIDs[ep.TargetRef.UID]; isGhost {
						if !removedSet[gkey] {
							removedSet[gkey] = true
							removedKeys = append(removedKeys, gkey)
						}
						continue
					}
				}
				remaining = append(remaining, *ep)
			}
			if len(removedKeys) == 0 {
				return false, nil
			}
			*t.plan = ghostPlan{
				live:        live,
				remaining:   remaining,
				removedKeys: removedKeys,
				deleteWhole: len(remaining) == 0,
			}
			return true, nil
		},
		LogTarget: func(log logr.Logger, t ghostTarget) {
			if t.plan.deleteWhole {
				log.Info("DELETE: ghost-only EndpointSlice (all Pod UIDs gone)",
					"endpointslice", t.ns+"/"+t.name,
					"removed", len(t.plan.removedKeys))
				return
			}
			log.Info("PATCH: stripped ghost Pod endpoints from EndpointSlice",
				"endpointslice", t.ns+"/"+t.name,
				"removed", len(t.plan.removedKeys),
				"remaining", len(t.plan.remaining))
		},
		Delete: func(ctx context.Context, t ghostTarget) error {
			if t.plan.deleteWhole {
				delOpts := kube.UIDDeleteOptions(t.plan.live.UID, "")
				delOpts.Preconditions.ResourceVersion = &t.plan.live.ResourceVersion
				err := reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
					CS:     c.cs,
					Obj:    t.plan.live,
					Action: "delete-ghost-endpointslice",
					Now:    now,
				}, func(ctx context.Context) error {
					return c.cs.DiscoveryV1().EndpointSlices(t.ns).
						Delete(ctx, t.name, delOpts)
				})
				if err != nil {
					return err
				}
				for _, k := range t.plan.removedKeys {
					c.ghostStreak.Reset(k)
					delete(ghostNow, k)
				}
				metrics.OrphanEndpointSlicesCleanedTotal.WithLabelValues(t.ns).Inc()
				return nil
			}
			payload, err := json.Marshal(map[string]any{
				"metadata": map[string]any{
					"resourceVersion": t.plan.live.ResourceVersion,
				},
				"endpoints": t.plan.remaining,
			})
			if err != nil {
				return err
			}
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     c.cs,
				Obj:    t.plan.live,
				Action: "strip-ghost-endpointslice-endpoints",
				Now:    now,
			}, func(ctx context.Context) error {
				_, perr := c.cs.DiscoveryV1().EndpointSlices(t.ns).Patch(
					ctx, t.name, types.MergePatchType, payload, metav1.PatchOptions{})
				return perr
			})
			if err != nil {
				return err
			}
			if !executed {
				return reap.ErrSuppressed
			}
			for _, k := range t.plan.removedKeys {
				c.ghostStreak.Reset(k)
				delete(ghostNow, k)
			}
			return nil
		},
		OnError: reap.DeleteErrorHandler("endpointslice",
			func(t ghostTarget) string { return t.ns + "/" + t.name },
			func() { metrics.IncError(c.queue) }),
	})

	c.ghostStreak.Prune(func(k string) bool { return ghostNow[k] })
	return remediated, nil
}
