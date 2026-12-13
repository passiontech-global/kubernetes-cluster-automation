// oom_inplace_resize_guard.go — health check "oom-inplace-resize-guard":
// scans Running pods for containers with LastTerminationState.Terminated.Reason
// == "OOMKilled" and >=3 OOM restarts within a 15m window (tracking per-pod/
// container restart baselines cleanly across sweeps). Always emits a Warning
// Event (OOMResizeBurst) + finding. When opt-in enabled
// (NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED=true on curated infra
// allowlist, or per-pod annotation passiontech.dev/oom-inplace-resize="true"),
// bumps container memory.limits by +25% (min +64Mi) up to 2x original limit
// via the K8s 1.33+ pod /resize subresource after checking node Allocatable
// memory headroom, gracefully skipping 403/404/422 with budget refund.
//
// SYMBOL HYGIENE: every package-private symbol in this file uses the
// oomResize* prefix to prevent collisions in package watchdogs.
package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameOOMInplaceResizeGuard is the registry check name for oom-inplace-resize-guard.
	CheckNameOOMInplaceResizeGuard = "oom-inplace-resize-guard"

	oomResizeWindow           = 15 * time.Minute
	oomResizeMinRestarts      = int32(3)
	oomResizeCooldown         = time.Hour
	oomResizeEventCooldown    = 30 * time.Minute
	oomResizeMinBumpBytes     = int64(64 * 1024 * 1024)
	oomResizeOneMiB           = int64(1024 * 1024)
	oomResizeMaxMultiplier    = int64(2)
	oomResizeMaxSkewTolerance = time.Minute

	oomResizeAnnoOptIn     = "passiontech.dev/oom-inplace-resize"
	oomResizeAnnoOrigLimit = "passiontech.dev/oom-resize-orig-limit"
	oomResizeEventReason   = "OOMResizeBurst"
)

var oomResizeBurstGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_oom_inplace_resize_burst",
	Help: "1 while a Running pod container hit >=3 OOMKilled restarts within 15m.",
}, []string{"namespace", "pod", "container"})

func init() {
	ctrlmetrics.Registry.MustRegister(oomResizeBurstGauge)
}

var oomResizeInfraAllowlist = []string{
	"coredns",
	"linkerd-proxy",
	"cilium-operator",
	"cert-manager",
	"flux-system",
}

type oomResizeCandidate struct {
	pod       *corev1.Pod
	container string
	oomCount  int32
}

type oomResizeGuardCheck struct {
	healEnabled       bool
	baselines         map[string]*probefw.ContainerTerminationBaseline
	origLimits        map[string]resource.Quantity
	heapAuditCadence  probefw.HeavyCadence
	heapAuditEmitted  state.GaugeLedger[string]
	heapLastFindings  []oomHeapFinding
	heapEventCooldown state.CooldownSet
}

// NewOOMInplaceResizeGuardCheck constructs the oom-inplace-resize-guard check,
// resolving NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED once at startup.
func NewOOMInplaceResizeGuardCheck(d *probefw.Deps) probefw.Check {
	c := &oomResizeGuardCheck{
		healEnabled: envx.Gate("NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED", false),
		baselines:   map[string]*probefw.ContainerTerminationBaseline{},
		origLimits:  map[string]resource.Quantity{},
		heapAuditCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameOOMInplaceResizeGuard + "-heap-audit",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameOOMInplaceResizeGuard,
		Gauge:         oomResizeBurstGauge,
		WhyPrefix:     "oom restart burst: ",
		JoinSep:       ", ",
		EventCooldown: oomResizeEventCooldown,
		Run:           c.run,
	})
}

func (c *oomResizeGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}
	liveBaselines := map[string]bool{}
	var candidates []oomResizeCandidate

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, cs := range pod.Status.ContainerStatuses {
			bKey := oomResizeBaselineKey(pod, cs.Name)
			liveBaselines[bKey] = true

			count := probefw.RecentContainerTerminations(c.baselines, pod, cs, bKey, sc.Now, probefw.TerminationWindowOpts{
				Window:        oomResizeWindow,
				SkewTolerance: oomResizeMaxSkewTolerance,
				Reason:        "OOMKilled",
			})
			if count < oomResizeMinRestarts {
				continue
			}

			tupleKey := pod.Namespace + "/" + pod.Name + "/" + cs.Name
			sc.Emit(tupleKey,
				[]string{pod.Namespace, pod.Name, cs.Name},
				fmt.Sprintf("%s/%s[%s] (oom=%d/15m)", pod.Namespace, pod.Name, cs.Name, count))

			c.emitOOMWarningEvent(ctx, sc, pod, cs.Name, count)
			candidates = append(candidates, oomResizeCandidate{
				pod:       pod,
				container: cs.Name,
				oomCount:  count,
			})
		}
	}

	probefw.PruneTerminationBaselines(c.baselines, liveBaselines)
	for k := range c.origLimits {
		if !liveBaselines[k] {
			delete(c.origLimits, k)
		}
	}

	if len(candidates) > 0 {
		c.applyResizeRelief(ctx, sc, pods, candidates)
	}

	c.runHeapLimitAuditDue(ctx, sc, pods)

	return sc.Finish()
}

func oomResizeBaselineKey(pod *corev1.Pod, container string) string {
	return pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + container
}

func (c *oomResizeGuardCheck) emitOOMWarningEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	pod *corev1.Pod,
	container string,
	oomCount int32,
) {
	if sc.Events == nil {
		return
	}
	cdKey := "oomresize." + pod.Namespace + "." + pod.Name + "." + container
	note := fmt.Sprintf("Container %s in Pod %s/%s hit %d OOMKilled restarts inside %s",
		container, pod.Namespace, pod.Name, oomCount, oomResizeWindow)
	if sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason: oomResizeEventReason,
		Note:   note,
	}) {
		sc.Log.Info("EVENT: OOMResizeBurst",
			"pod", pod.Namespace+"/"+pod.Name, "container", container, "ooms", oomCount)
	}
}
