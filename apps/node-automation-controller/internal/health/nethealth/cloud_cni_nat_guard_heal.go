// cloud_cni_nat_guard_heal.go — remediation helpers for cloud-cni-nat-guard:
// wedged aws-node pod bounce (DeletePodHealOnNode), terminal pod IPAM reap,
// and opt-in subnet-exhaustion PreferNoSchedule taint + unconditional untaint.
package nethealth

import (
	"context"
	"slices"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *cloudCNINATGuardCheck) maybeBounceAWSNode(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	awsPodsByNode map[string]*corev1.Pod,
	bounceNodes map[string]bool,
) {
	if len(bounceNodes) == 0 {
		return
	}
	candidates := make([]string, 0, len(bounceNodes))
	for nodeName := range bounceNodes {
		candidates = append(candidates, nodeName)
	}
	slices.Sort(candidates)
	for _, nodeName := range candidates {
		node := nodeByName[nodeName]
		pod := awsPodsByNode[nodeName]
		if node == nil || !kube.NodeReady(node) || pod == nil || pod.DeletionTimestamp != nil {
			continue
		}
		targetKey := nodeName + "/" + pod.Namespace + "/" + pod.Name
		selfHealKey := probefw.SelfHealKey(CheckNameCloudCNINATGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, cloudCNIHealCooldown, now) {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameCloudCNINATGuard, targetKey, now); !allowed {
			log.Info("DEFER: aws-node bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName, "reason", reason)
			continue
		}
		if c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCloudCNINATGuard, TargetKey: targetKey, Pod: pod, Cooldown: cloudCNIHealCooldown, Now: now, Scope: heal.ScopeNode}) {
			return
		}
		heal.RefundTarget(CheckNameCloudCNINATGuard, targetKey, now)
		if heal.IsDryRunContext(heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)) {
			return
		}
	}
}

func (c *cloudCNINATGuardCheck) reapTerminalPodsOnIPAMNodes(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ipamNodes map[string]bool,
) {
	if len(ipamNodes) == 0 {
		return
	}
	nodeNames := make([]string, 0, len(ipamNodes))
	for n := range ipamNodes {
		nodeNames = append(nodeNames, n)
	}
	slices.Sort(nodeNames)
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)
	for _, node := range nodeNames {
		key := probefw.SelfHealKey(CheckNameCloudCNINATGuard, "reap/"+node)
		if c.Heals.CooledDown(key, cloudCNIHealCooldown, now) {
			continue
		}
		pods, err := c.PodsOnNode(ctx, node)
		if err != nil {
			c.IncError(ctx)
			log.Info("WARN: list pods failed — aws-cni terminal reap deferred", "node", node, "error", err)
			continue
		}
		reaped := 0
		for _, pod := range pods {
			if pod.DeletionTimestamp != nil ||
				(pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed) {
				continue
			}
			if reaped >= cloudCNIMaxReaps {
				break
			}
			var rawErr error
			executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    pod,
				Action: "reap-terminal-pod",
				Now:    now,
			}, func(dctx context.Context) error {
				rawErr = c.CS.CoreV1().Pods(pod.Namespace).Delete(dctx, pod.Name,
					kube.UIDDeleteOptions(pod.UID, ""))
				return rawErr
			})
			switch {
			case apierrors.IsNotFound(rawErr), apierrors.IsConflict(rawErr):
				kube.MarkPodDeleted(ctx, pod.UID)
			case derr != nil:
				c.IncError(ctx)
				log.Error(derr, "terminal pod reap failed", "pod", pod.Namespace+"/"+pod.Name)
			case executed:
				kube.MarkPodDeleted(ctx, pod.UID)
				reaped++
			}
		}
		if reaped > 0 {
			c.Heals.Stamp(key, now)
			log.Info("REAP: deleted terminal pods on aws-cni IP-exhausted node", "node", node, "count", reaped)
		}
	}
}

func (c *cloudCNINATGuardCheck) reconcileSubnetTaints(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	subnetNodes map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCloudCNINATGuard)
	untainted := false
	tainted := false

	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		hasTaint := kube.HasTaint(n.Spec.Taints, cloudCNITaintKey)
		if subnetNodes[n.Name] {
			if !c.taintEnabled || hasTaint {
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameCloudCNINATGuard, "taint/"+n.Name)
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeNode, NodeName: n.Name, Heals: &c.Heals, Key: healKey, Cooldown: cloudCNITaintCooldown, Now: now})
			if unverifiable {
				c.IncError(ctx)
				return
			}
			if !proceed {
				continue
			}
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           n,
				Action:        "taint-aws-cni-ipam-exhausted",
				Now:           now,
				BudgetGranted: true,
			}, func(pctx context.Context) error {
				return kube.TaintNode(pctx, c.CS, n.Name, cloudCNITaintKey, cloudCNITaintValue, corev1.TaintEffectPreferNoSchedule)
			})
			if err != nil {
				c.IncError(ctx)
				log.Error(err, "aws-cni subnet taint failed", "node", n.Name)
				continue
			}
			if executed {
				c.Heals.Stamp(healKey, now)
				tainted = true
				log.Info("TAINT: applied aws-cni subnet exhaustion PreferNoSchedule taint", "node", n.Name)
			}
		} else if hasTaint {
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    n,
				Action: "untaint-aws-cni-ipam-exhausted",
				Now:    now,
			}, func(pctx context.Context) error {
				return kube.UntaintNode(pctx, c.CS, n.Name, cloudCNITaintKey)
			})
			if err != nil {
				c.IncError(ctx)
				log.Error(err, "aws-cni subnet untaint failed", "node", n.Name)
				continue
			}
			if executed {
				c.Heals.Forget(probefw.SelfHealKey(CheckNameCloudCNINATGuard, "taint/"+n.Name))
				untainted = true
				log.Info("UNTAINT: removed aws-cni subnet exhaustion taint", "node", n.Name)
			}
		}
	}
	if tainted || untainted {
		c.InvalidateNodes(ctx)
	}
}
