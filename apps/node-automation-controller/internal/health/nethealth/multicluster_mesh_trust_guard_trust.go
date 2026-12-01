// multicluster_mesh_trust_guard_trust.go — ClusterMesh pod bounce, trust-manager Bundles, ClusterSPIFFEIDs, and SPIRE PromQL checks.
// Split from multicluster_mesh_trust_guard.go.
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func (c *multiClusterMeshTrustGuardCheck) maybeBounceClusterMeshPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	meshPods []*corev1.Pod,
) {
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — clustermesh pod bounce skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	var candidates []*corev1.Pod
	for _, p := range meshPods {
		if p.DeletionTimestamp != nil {
			continue
		}
		if metav1.GetControllerOf(p) == nil {
			log.V(1).Info("skip clustermesh bounce: unowned pod", "pod", p.Namespace+"/"+p.Name)
			continue
		}
		if p.Spec.NodeName == "" {
			continue
		}
		n := nodeByName[p.Spec.NodeName]
		if n == nil || !kube.NodeReady(n) {
			log.V(1).Info("skip clustermesh bounce: pod not on Ready node",
				"pod", p.Namespace+"/"+p.Name, "node", p.Spec.NodeName)
			continue
		}
		candidates = append(candidates, p)
	}
	if len(candidates) == 0 {
		return
	}

	// Oldest controller-owned pod first.
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if c := a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameMultiClusterMeshTrustGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, mcTrustHealCooldown, now) {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameMultiClusterMeshTrustGuard, targetKey, now); !allowed {
			log.Info("DEFER: clustermesh bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}

		deleted := c.DeletePodHeal(ctx, log, CheckNameMultiClusterMeshTrustGuard, targetKey, pod, mcTrustHealCooldown, now)
		if !deleted {
			heal.RefundTarget(CheckNameMultiClusterMeshTrustGuard, targetKey, now)
			if heal.IsDryRunContext(ctx) {
				return
			}
			continue
		}
		return
	}
}

func (c *multiClusterMeshTrustGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				items = nil
				err = apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
				return
			}
			panic(r)
		}
	}()
	return c.AllUnstructured(ctx, gvr)
}

func (c *multiClusterMeshTrustGuardCheck) scanTrustBundles(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveTrustFS map[string]bool,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) bool {
	if c.Dyn == nil {
		return false
	}
	bundles, err := c.safeAllUnstructured(ctx, mcTrustGVRTrustBundle)
	switch {
	case kube.IsCRDAbsent(err):
		return false
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: trust-manager Bundle list skipped (403)", "error", err)
		trustRep.CarryLedgerTo(&c.trustEmitted, "bundle list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Bundle"
		})
		return true
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list trust bundles: %w", err))
		trustRep.CarryLedgerTo(&c.trustEmitted, "bundle list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Bundle"
		})
		return true
	}

	slices.SortFunc(bundles, func(a, b unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	for i := range bundles {
		b := &bundles[i]
		if b.GetDeletionTimestamp() != nil {
			continue
		}
		cond, found := kube.FindConditionAt(b.Object, "Synced", "status", "conditions")
		if !found || cond.Status != "False" {
			continue
		}
		fsKey := "Bundle/" + b.GetName()
		if !probefw.ConditionAgeOrPersisted(&c.trustFirstSeen, fsKey, cond.LastTransitionTime, now, mcTrustSustainMinAge, liveTrustFS, log) {
			continue
		}
		tupleKey := "Bundle/" + b.GetName() + "/" + mcTrustReasonBundleNotSynced
		trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"Bundle", b.GetName(), mcTrustReasonBundleNotSynced})
		summaryRep.Find(fmt.Sprintf("trust Bundle/%s Synced=False >=%s (%s)", b.GetName(), mcTrustSustainMinAge, cond.Reason))

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.bundle." + b.GetName()
			note := fmt.Sprintf("trust-manager Bundle %s Synced=False for >=%s (reason=%s: %s)",
				b.GetName(), mcTrustSustainMinAge, cond.Reason, cond.Message)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: mcTrustGVRTrustBundle.GroupVersion().String(),
					Kind:       "Bundle",
					Name:       b.GetName(),
					UID:        b.GetUID(),
				},
				Reason:            mcTrustEventBundle,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
	return false
}

func (c *multiClusterMeshTrustGuardCheck) scanClusterSPIFFEIDs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveTrustFS map[string]bool,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) (crdPresent, scanFailed bool) {
	if c.Dyn == nil {
		return false, false
	}
	ids, err := c.safeAllUnstructured(ctx, mcTrustGVRClusterSPIFFEID)
	switch {
	case kube.IsCRDAbsent(err):
		return false, false
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: ClusterSPIFFEID list skipped (403)", "error", err)
		trustRep.CarryLedgerTo(&c.trustEmitted, "clusterspiffeid list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ClusterSPIFFEID"
		})
		return true, true
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list clusterspiffeids: %w", err))
		trustRep.CarryLedgerTo(&c.trustEmitted, "clusterspiffeid list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ClusterSPIFFEID"
		})
		return true, true
	}

	slices.SortFunc(ids, func(a, b unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	for i := range ids {
		sp := &ids[i]
		if sp.GetDeletionTimestamp() != nil {
			continue
		}
		unhealthy, since, detail := mcTrustClusterSPIFFEIDUnhealthy(sp)
		if !unhealthy {
			continue
		}
		fsKey := "ClusterSPIFFEID/" + sp.GetName()
		if !probefw.ConditionAgeOrPersisted(&c.trustFirstSeen, fsKey, since, now, mcTrustSustainMinAge, liveTrustFS, log) {
			continue
		}
		tupleKey := "ClusterSPIFFEID/" + sp.GetName() + "/" + mcTrustReasonSPIFFEIDUnhealthy
		trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"ClusterSPIFFEID", sp.GetName(), mcTrustReasonSPIFFEIDUnhealthy})
		summaryRep.Find(fmt.Sprintf("ClusterSPIFFEID/%s unhealthy (%s)", sp.GetName(), detail))

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.spiffeid." + sp.GetName()
			note := fmt.Sprintf("SPIRE ClusterSPIFFEID %s unhealthy for >=%s (%s)", sp.GetName(), mcTrustSustainMinAge, detail)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: mcTrustGVRClusterSPIFFEID.GroupVersion().String(),
					Kind:       "ClusterSPIFFEID",
					Name:       sp.GetName(),
					UID:        sp.GetUID(),
				},
				Reason:            mcTrustEventBundle,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
	return true, false
}

func mcTrustClusterSPIFFEIDUnhealthy(sp *unstructured.Unstructured) (bool, time.Time, string) {
	for _, condType := range []string{"Ready", "Synced", "Valid"} {
		cond, found := kube.FindConditionAt(sp.Object, condType, "status", "conditions")
		if found && cond.Status == "False" {
			return true, cond.LastTransitionTime, fmt.Sprintf("%s=False:%s", condType, cmp.Or(cond.Reason, cond.Message))
		}
	}
	if failures, ok := kube.NestedNumber(sp.Object, "status", "stats", "entryFailures"); ok && failures > 0 {
		return true, time.Time{}, fmt.Sprintf("entryFailures=%d", failures)
	}
	return false, time.Time{}, ""
}

func (c *multiClusterMeshTrustGuardCheck) evaluateSPIREProm(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	spirePresent bool,
	promConfigured bool,
	attestSamples []promq.Sample,
	attestErr error,
	upSamples []promq.Sample,
	upErr error,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) {
	type spireQuery struct {
		samples []promq.Sample
		err     error
		reason  string
		match   func(promq.Sample) bool
		detail  func(string, float64) string
	}
	queries := []spireQuery{
		{
			samples: attestSamples,
			err:     attestErr,
			reason:  mcTrustReasonSPIREAttestFail,
			match:   func(s promq.Sample) bool { return s.Value > 0 },
			detail: func(name string, v float64) string {
				return fmt.Sprintf("SPIRE %s attestation failures (%.0f in 10m)", name, v)
			},
		},
		{
			samples: upSamples,
			err:     upErr,
			reason:  mcTrustReasonSPIREServerDown,
			match:   func(s promq.Sample) bool { return s.Value == 0 },
			detail: func(name string, _ float64) string {
				return fmt.Sprintf("SPIRE server %s unhealthy (up=0)", name)
			},
		},
	}

	for _, q := range queries {
		if q.err != nil {
			if !spirePresent || !promConfigured {
				continue
			}
			summaryRep.InfraErr(fmt.Errorf("promql %s: %w", q.reason, q.err))
			trustRep.CarryLedgerTo(&c.trustEmitted, "promql error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == "SPIRE" && lv[2] == q.reason
			})
			continue
		}

		matched := map[string]float64{}
		for _, s := range q.samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !q.match(s) {
				continue
			}
			target := cmp.Or(s.Label("namespace", "job", "cluster", "instance"), "spire-server")
			if prev, ok := matched[target]; !ok || s.Value > prev {
				matched[target] = s.Value
			}
		}
		if len(matched) == 0 {
			continue
		}
		names := make([]string, 0, len(matched))
		for n := range matched {
			names = append(names, n)
		}
		slices.Sort(names)

		for _, name := range names {
			tupleKey := "SPIRE/" + name + "/" + q.reason
			trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"SPIRE", name, q.reason})
			msg := q.detail(name, matched[name])
			summaryRep.Find(msg)

			if *eventsEmitted < mcTrustMaxEvents {
				cdKey := "mctrust.spire." + name + "." + q.reason
				if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
					Namespace: "default",
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Namespace",
						Name:       "spire",
					},
					Reason:            mcTrustEventBundle,
					Note:              msg,
					ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
				}) {
					*eventsEmitted++
				}
			}
		}
	}
}
