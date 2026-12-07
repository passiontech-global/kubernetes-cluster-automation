// dra_claim_wedge_guard_slice.go — DRA resource.k8s.io/v1 ResourceSlice stale
// & driver-pod health audit + bounded remediation for dra-claim-wedge-guard
// (Wave 14A.2).
//
// Presence-gated on resource.k8s.io/v1 ResourceSlice. Detects slices whose:
//   - spec.nodeName is missing from the cluster >= 15m (node_missing);
//   - spec.nodeName carries taint node.kubernetes.io/out-of-service >= 15m
//     (node_out_of_service);
//   - live node has a DRA driver DaemonSet pod unready >= 15m
//     (driver_pod_not_ready).
//
// Emits node_automation_dra_resourceslice_stale{driver,node,reason} +
// cooldown-deduped Warning Events (DRAResourceSliceStale).
// Default-ON remediation (NODE_AUTOMATION_DRA_SLICE_REMEDIATE_ENABLED=true):
//   - After 2 consecutive sweeps + live Nodes.Get confirmation of missing or
//     out-of-service node, UID-deletes the orphaned ResourceSlice (cap 2/sweep,
//     full dry-run / HealAllowed / maintenance / budget via heal.DeleteObject).
//   - On live nodes with an unready DRA driver DaemonSet pod, bounces at most
//     1 driver pod via DeletePodHealOnNode (shared sweep cap 2/sweep).
package autoscaler

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	resourcev1 "k8s.io/api/resource/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	draSliceEventReason       = "DRAResourceSliceStale"
	draSliceConfirmSweeps     = 2
	draSliceMaxDeletesSweep   = 2
	draSliceReasonNodeMissing = "node_missing"
	draSliceReasonOutOfSvc    = "node_out_of_service"
	draSliceReasonDriverPod   = "driver_pod_not_ready"
)

var draResourceSliceStaleGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_dra_resourceslice_stale",
	Help: "1 while a DRA ResourceSlice targets a missing or out-of-service node >=15m or has an unready DRA driver pod.",
}, []string{"driver", "node", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(draResourceSliceStaleGauge)
}

type draSliceFinding struct {
	slice  resourcev1.ResourceSlice
	driver string
	node   string
	reason string
	pod    *corev1.Pod
}

func (c *draClaimWedgeGuardCheck) scanDRAResourceSlices(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	minAge time.Duration,
	sliceRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	rawSlices, avail, blocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRResourceSlice, probefw.OptionalCRDOpts{
		Kind:       "ResourceSlice",
		Rep:        sliceRep,
		SummaryRep: summaryRep,
		Ledger:     &c.sliceEmitted,
	})
	if blocked {
		return
	}
	if !avail || len(rawSlices) == 0 {
		c.sliceFirstSeen.Prune(func(string) bool { return false })
		c.sliceStreak.Prune(func(string) bool { return false })
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list nodes for resourceslice: %w", err))
		}
		sliceRep.CarryLedgerTo(&c.sliceEmitted, "node list error", summaryRep, nil)
		return
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list pods for resourceslice: %w", err))
		}
		sliceRep.CarryLedgerTo(&c.sliceEmitted, "pod list error", summaryRep, nil)
		return
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}
	podsByNode := make(map[string][]*corev1.Pod)
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != "" {
			podsByNode[p.Spec.NodeName] = append(podsByNode[p.Spec.NodeName], p)
		}
	}

	liveFS := map[string]bool{}
	liveStreaks := map[string]bool{}
	var findings []draSliceFinding

	for i := range rawSlices {
		var rs resourcev1.ResourceSlice
		if derr := runtime.DefaultUnstructuredConverter.FromUnstructured(rawSlices[i].Object, &rs); derr != nil {
			log.Error(derr, "decode ResourceSlice failed", "name", rawSlices[i].GetName())
			continue
		}
		if rs.DeletionTimestamp != nil || rs.Spec.NodeName == nil || *rs.Spec.NodeName == "" {
			continue
		}
		nodeName := *rs.Spec.NodeName
		driver := cmp.Or(rs.Spec.Driver, "unknown")
		node := nodeByName[nodeName]

		var reason string
		var wedgedPod *corev1.Pod
		switch {
		case node == nil:
			fsKey := "slice-missing/" + rs.Name + "/" + nodeName
			liveFS[fsKey] = true
			if probefw.Persisted(&c.sliceFirstSeen, fsKey, now, minAge, log) {
				reason = draSliceReasonNodeMissing
			}
		case nodeOutOfServicePastAge(node, now, minAge, &c.sliceFirstSeen, liveFS, log):
			reason = draSliceReasonOutOfSvc
		default:
			if p := oldestUnreadyDRADriverPod(podsByNode[nodeName], now, minAge); p != nil {
				reason = draSliceReasonDriverPod
				wedgedPod = p
			}
		}
		if reason == "" {
			continue
		}
		findings = append(findings, draSliceFinding{
			slice:  rs,
			driver: driver,
			node:   nodeName,
			reason: reason,
			pod:    wedgedPod,
		})
	}

	slices.SortFunc(findings, func(a, b draSliceFinding) int {
		return cmp.Compare(a.slice.Name, b.slice.Name)
	})

	var deleteCands []draSliceFinding
	var bounceCands []draSliceFinding
	for _, f := range findings {
		tupleKey := f.driver + "/" + f.node + "/" + f.reason
		sliceRep.Flag(draResourceSliceStaleGauge, tupleKey, []string{f.driver, f.node, f.reason})
		summaryRep.Find(fmt.Sprintf("resourceslice:%s(driver=%s,node=%s,reason=%s)",
			f.slice.Name, f.driver, f.node, f.reason))
		c.emitDRASliceEvent(ctx, log, now, &f)

		if f.reason == draSliceReasonDriverPod {
			bounceCands = append(bounceCands, f)
			continue
		}
		sk := f.slice.Name + "/" + f.reason
		liveStreaks[sk] = true
		if c.sliceStreak.Hit(sk) >= draSliceConfirmSweeps {
			deleteCands = append(deleteCands, f)
		}
	}

	c.sliceFirstSeen.Prune(func(k string) bool { return liveFS[k] })
	c.sliceStreak.Prune(func(k string) bool { return liveStreaks[k] })

	if !c.sliceRemediateEnabled {
		return
	}
	c.remediateStaleResourceSlices(ctx, log, now, deleteCands, bounceCands)
}

func nodeOutOfServicePastAge(
	node *corev1.Node,
	now time.Time,
	minAge time.Duration,
	fs *state.FirstSeenLedger,
	liveFS map[string]bool,
	log logr.Logger,
) bool {
	for _, t := range node.Spec.Taints {
		if t.Key != corev1.TaintNodeOutOfService {
			continue
		}
		if t.TimeAdded != nil && !t.TimeAdded.IsZero() {
			return now.Sub(t.TimeAdded.Time) >= minAge
		}
		fsKey := "slice-oos/" + node.Name
		liveFS[fsKey] = true
		return probefw.Persisted(fs, fsKey, now, minAge, log)
	}
	return false
}

func oldestUnreadyDRADriverPod(pods []*corev1.Pod, now time.Time, minAge time.Duration) *corev1.Pod {
	var oldest *corev1.Pod
	for _, p := range pods {
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		if !isDRADriverDaemonSetPod(p) || kube.PodReadyCond(p) {
			continue
		}
		since, ok := probefw.PodUnreadySince(p)
		if !ok || since.IsZero() || now.Sub(since) < minAge {
			continue
		}
		if oldest == nil || p.CreationTimestamp.Before(&oldest.CreationTimestamp) {
			oldest = p
		}
	}
	return oldest
}

func (c *draClaimWedgeGuardCheck) emitDRASliceEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f *draSliceFinding,
) {
	cdKey := "draslice." + f.slice.Name + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, draClaimEventCooldown, now, k8sevents.WarningEvent{
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "resource.k8s.io/v1",
			Kind:       "ResourceSlice",
			Name:       f.slice.Name,
			UID:        f.slice.UID,
		},
		Reason: draSliceEventReason,
		Note: fmt.Sprintf("DRA ResourceSlice %s (driver=%s node=%s) is stale: %s",
			f.slice.Name, f.driver, f.node, f.reason),
		ReportingInstance: cmp.Or(c.Name, CheckNameDRAClaimWedgeGuard),
	})
}

func (c *draClaimWedgeGuardCheck) remediateStaleResourceSlices(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	deleteCands []draSliceFinding,
	bounceCands []draSliceFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameDRAClaimWedgeGuard)
	deleted := 0
	for _, f := range deleteCands {
		if deleted >= draSliceMaxDeletesSweep {
			break
		}
		ck := probefw.SelfHealKey(CheckNameDRAClaimWedgeGuard, "slice-delete/"+f.slice.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.sliceHeals, Key: ck, Cooldown: draClaimHealCooldown, Now: now})
		if unverifiable {
			if deleted > 0 {
				c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRResourceSlice)
			}
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if !c.confirmSliceNodeStillStale(ctx, log, f.node, f.reason) {
			c.RefundGrant(ctx, now)
			continue
		}
		sliceObj := f.slice
		delOpts := kube.UIDDeleteOptions(sliceObj.UID, "")
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           &sliceObj,
			Action:        "delete-stale-resourceslice",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.Policy,
		}, func(dctx context.Context) error {
			return c.Dyn.Resource(k8smeta.GVRResourceSlice).Delete(dctx, sliceObj.Name, delOpts)
		})
		if derr != nil {
			if !apierrors.IsNotFound(derr) && !apierrors.IsConflict(derr) && !apierrors.IsForbidden(derr) {
				c.IncError(ctx)
				log.Error(derr, "delete stale ResourceSlice failed", "slice", sliceObj.Name)
			}
			continue
		}
		if !executed {
			continue
		}
		c.sliceHeals.Stamp(ck, now)
		draClaimHealsTotal.WithLabelValues("delete_stale_slice").Inc()
		deleted++
		log.Info("DELETE: removed stale DRA ResourceSlice",
			"slice", sliceObj.Name, "driver", f.driver, "node", f.node, "reason", f.reason)
	}
	if deleted > 0 {
		c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRResourceSlice)
	}

	bouncedNodes := map[string]bool{}
	bounces := 0
	for _, f := range bounceCands {
		if bounces >= draSliceMaxDeletesSweep {
			break
		}
		if f.pod == nil || bouncedNodes[f.node] {
			continue
		}
		ctrl := metav1.GetControllerOf(f.pod)
		if ctrl == nil {
			continue
		}
		targetKey := "slice-driver/" + f.pod.Namespace + "/" + ctrl.Name + "/" + f.node
		if c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameDRAClaimWedgeGuard, TargetKey: targetKey, Pod: f.pod, Cooldown: draClaimHealCooldown, Now: now, Scope: heal.ScopeNode}) {
			bouncedNodes[f.node] = true
			bounces++
		}
	}
}

func (c *draClaimWedgeGuardCheck) confirmSliceNodeStillStale(
	ctx context.Context,
	log logr.Logger,
	nodeName, reason string,
) bool {
	liveNode, err := c.CS.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if reason == draSliceReasonNodeMissing {
		if apierrors.IsNotFound(err) {
			return true
		}
		log.Info("ABORT: ResourceSlice node still exists or unreadable on live Get",
			"node", nodeName, "error", err)
		return false
	}
	if err != nil {
		log.Info("ABORT: live node Get failed during out-of-service confirmation",
			"node", nodeName, "error", err)
		return false
	}
	for _, t := range liveNode.Spec.Taints {
		if t.Key == corev1.TaintNodeOutOfService {
			return true
		}
	}
	return false
}
