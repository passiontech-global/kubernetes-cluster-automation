// csi_stale_volume_inuse_guard_heal.go — CSI node-plugin pod bounce executor
// and matching helpers split from csi_stale_volume_inuse_guard.go.
package pvc

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *csiStaleVolumeInUseGuardCheck) maybeBounceCSINodePlugins(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	findings []csiStaleVolumeFinding,
) {
	healed := 0
	attemptedTargets := map[string]bool{}
	var dsByKey map[string]*appsv1.DaemonSet
	dsLoaded := false
	lookupOwnerDS := func(pod *corev1.Pod) metav1.Object {
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind != "DaemonSet" {
			return nil
		}
		if !dsLoaded {
			dsLoaded = true
			if dss, err := c.AllDaemonSets(ctx); err == nil {
				dsByKey = make(map[string]*appsv1.DaemonSet, len(dss))
				for i := range dss {
					dsByKey[dss[i].Namespace+"/"+dss[i].Name] = &dss[i]
				}
			}
		}
		if ds := dsByKey[pod.Namespace+"/"+ctrl.Name]; ds != nil {
			return ds
		}
		return nil
	}
	for _, f := range findings {
		if healed >= csiStaleVolumeMaxHealsPerSweep {
			log.Info("SKIP rest: csi-stale-volume-inuse-guard heal cap reached",
				"cap", csiStaleVolumeMaxHealsPerSweep)
			break
		}
		if f.driver == "" || f.driver == "local-volume" || f.driver == "unknown" {
			continue
		}
		// Bouncing the node-plugin only clears kubelet VolumesInUse; skip
		// controller-attach-only, attached, or unknown (list error/403) VA states (H38a).
		if !f.inUse || f.vaState == "attached" || f.vaState == "unknown" {
			continue
		}
		targetKey := f.node.Name + "/" + f.driver
		if attemptedTargets[targetKey] {
			continue
		}
		attemptedTargets[targetKey] = true

		csiPod := findCSINodePluginPod(ctx, pods, f.node.Name, f.driver)
		if csiPod == nil {
			log.V(1).Info("no matching CSI node-plugin pod found on node for stale volume bounce",
				"node", f.node.Name, "driver", f.driver)
			continue
		}

		ck := probefw.SelfHealKey(CheckNameCSIStaleVolumeInUseGuard, targetKey)
		outcome := c.DeletePodHealOutcome(ctx, log, probefw.PodHealOpts{
			Check:             CheckNameCSIStaleVolumeInUseGuard,
			HealKey:           ck,
			TargetKey:         targetKey,
			Pod:               csiPod,
			OwnerObj:          lookupOwnerDS(csiPod),
			Cooldown:          csiStaleVolumeHealCooldown,
			Now:               now,
			Scope:             heal.ScopeNode,
			UseTargetBreaker:  true,
			RefundOnForbidden: true,
		})
		if outcome == probefw.DeleteUnverifiable {
			return
		}
		if outcome != probefw.DeleteApplied {
			continue
		}

		if c.healedTargets == nil {
			c.healedTargets = map[string]bool{}
		}
		c.healedTargets[targetKey] = true
		healed++
		log.Info("ACTION: bounced CSI node-plugin pod for stale volume in-use",
			"pod", csiPod.Namespace+"/"+csiPod.Name,
			"node", f.node.Name, "driver", f.driver, "volume", f.volume,
			"l1CSIStaleMount", f.l1CSIStaleMount, "l1TeardownWedged", f.l1TeardownWedge)
	}
}

func findCSINodePluginPod(ctx context.Context, pods []corev1.Pod, nodeName, driver string) *corev1.Pod {
	driverLower := strings.ToLower(driver)
	driverToken := primaryCSIDriverToken(driverLower)

	var candidates []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != nodeName || p.Status.Phase != corev1.PodRunning ||
			p.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, p.UID) {
			continue
		}
		if podMatchesCSIDriver(p, driverLower, driverToken) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		aDS := isDaemonSetPod(a)
		bDS := isDaemonSetPod(b)
		if aDS != bDS {
			if aDS {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return candidates[0]
}

func isDaemonSetPod(p *corev1.Pod) bool {
	ctrl := metav1.GetControllerOf(p)
	return ctrl != nil && ctrl.Kind == "DaemonSet"
}

func primaryCSIDriverToken(driverLower string) string {
	for part := range strings.SplitSeq(driverLower, ".") {
		switch part {
		case "", "csi", "driver", "io", "com", "org", "net", "dev", "cloud", "k8s":
			continue
		default:
			return part
		}
	}
	return ""
}

func podMatchesCSIDriver(p *corev1.Pod, driverLower, driverToken string) bool {
	if !isDaemonSetPod(p) {
		return false
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil && strings.Contains(strings.ToLower(v.HostPath.Path), driverLower) {
			return true
		}
	}
	for i := range p.Spec.Containers {
		ct := &p.Spec.Containers[i]
		for _, a := range ct.Args {
			if strings.Contains(strings.ToLower(a), driverLower) {
				return true
			}
		}
		for _, e := range ct.Env {
			if strings.Contains(strings.ToLower(e.Value), driverLower) {
				return true
			}
		}
	}
	nameLower := strings.ToLower(p.Name)
	if strings.Contains(nameLower, driverLower) {
		return true
	}
	if driverToken != "" && strings.Contains(nameLower, "csi") && strings.Contains(nameLower, driverToken) {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
		val := strings.ToLower(p.Labels[k])
		if strings.Contains(val, driverLower) || (driverToken != "" && strings.Contains(val, "csi") && strings.Contains(val, driverToken)) {
			return true
		}
	}
	return false
}
