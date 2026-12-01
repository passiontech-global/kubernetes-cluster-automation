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

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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

type oomResizeHit struct {
	at    time.Time
	count int32
}

type oomResizeBaseline struct {
	prevRestartCount int32
	hits             []oomResizeHit
}

type oomResizeCandidate struct {
	pod       *corev1.Pod
	container string
	oomCount  int32
}

type oomResizeGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	baselines     map[string]*oomResizeBaseline
	origLimits    map[string]resource.Quantity
}

// NewOOMInplaceResizeGuardCheck constructs the oom-inplace-resize-guard check,
// resolving NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED once at startup.
func NewOOMInplaceResizeGuardCheck(d *probefw.Deps) probefw.Check {
	return &oomResizeGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED", false),
		baselines:   map[string]*oomResizeBaseline{},
		origLimits:  map[string]resource.Quantity{},
	}
}

func (c *oomResizeGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, oomResizeEventCooldown)

	var rep probefw.SweepReport
	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryAsInfra(&c.emitted, "pod list error", fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, oomResizeBurstGauge.DeleteLabelValues,
			"oom restart burst: ", ", ")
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

			count := c.observeContainerOOM(pod, cs, bKey, now)
			if count < oomResizeMinRestarts {
				continue
			}

			tupleKey := pod.Namespace + "/" + pod.Name + "/" + cs.Name
			rep.Emit(oomResizeBurstGauge, tupleKey,
				[]string{pod.Namespace, pod.Name, cs.Name},
				fmt.Sprintf("%s/%s[%s] (oom=%d/15m)", pod.Namespace, pod.Name, cs.Name, count))

			c.emitOOMWarningEvent(ctx, log, pod, cs.Name, count, now)
			candidates = append(candidates, oomResizeCandidate{
				pod:       pod,
				container: cs.Name,
				oomCount:  count,
			})
		}
	}

	for k := range c.baselines {
		if !liveBaselines[k] {
			delete(c.baselines, k)
		}
	}
	for k := range c.origLimits {
		if !liveBaselines[k] {
			delete(c.origLimits, k)
		}
	}

	if len(candidates) > 0 {
		c.applyResizeRelief(ctx, log, pods, candidates, now)
	}

	return rep.Result(&c.emitted, oomResizeBurstGauge.DeleteLabelValues,
		"oom restart burst: ", ", ")
}

func oomResizeBaselineKey(pod *corev1.Pod, container string) string {
	return pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + container
}

func oomResizeIsRecentOOM(cs corev1.ContainerStatus, now time.Time) (time.Time, bool) {
	term := cs.LastTerminationState.Terminated
	if term == nil || term.Reason != "OOMKilled" {
		return time.Time{}, false
	}
	finished := term.FinishedAt.Time
	if finished.IsZero() {
		return time.Time{}, false
	}
	if finished.Sub(now) > oomResizeMaxSkewTolerance {
		return time.Time{}, false
	}
	if kube.AgeAtLeast(finished, now, oomResizeWindow) {
		return time.Time{}, false
	}
	return finished, true
}

func (c *oomResizeGuardCheck) observeContainerOOM(
	pod *corev1.Pod,
	cs corev1.ContainerStatus,
	bKey string,
	now time.Time,
) int32 {
	st, exists := c.baselines[bKey]
	finishedAt, recentOOM := oomResizeIsRecentOOM(cs, now)
	isOOMTerm := cs.LastTerminationState.Terminated != nil &&
		cs.LastTerminationState.Terminated.Reason == "OOMKilled"

	if !exists {
		st = &oomResizeBaseline{prevRestartCount: cs.RestartCount}
		if recentOOM && cs.RestartCount > 0 {
			// If pod itself is younger than 15m (non-zero CreationTimestamp),
			// all RestartCount restarts occurred inside the 15m window.
			if !pod.CreationTimestamp.IsZero() &&
				!kube.AgeAtLeast(pod.CreationTimestamp.Time, now, oomResizeWindow) {
				st.hits = append(st.hits, oomResizeHit{at: finishedAt, count: cs.RestartCount})
			} else {
				st.hits = append(st.hits, oomResizeHit{at: finishedAt, count: 1})
			}
		}
		c.baselines[bKey] = st
	} else {
		delta := cs.RestartCount - st.prevRestartCount
		if delta < 0 {
			st.hits = nil
			st.prevRestartCount = cs.RestartCount
		} else if delta > 0 {
			st.prevRestartCount = cs.RestartCount
			if isOOMTerm {
				term := cs.LastTerminationState.Terminated
				if term.FinishedAt.IsZero() {
					st.hits = append(st.hits, oomResizeHit{at: now, count: delta})
				} else if recentOOM {
					st.hits = append(st.hits, oomResizeHit{at: finishedAt, count: delta})
				}
			}
		}
	}

	// Prune hits that aged out of the 15m sliding window.
	kept := st.hits[:0]
	var total int32
	for _, h := range st.hits {
		if kube.AgeAtLeast(h.at, now, oomResizeWindow) {
			continue
		}
		kept = append(kept, h)
		total += h.count
	}
	st.hits = kept
	if !isOOMTerm {
		return 0
	}
	return total
}

func (c *oomResizeGuardCheck) emitOOMWarningEvent(
	ctx context.Context,
	log logr.Logger,
	pod *corev1.Pod,
	container string,
	oomCount int32,
	now time.Time,
) {
	cdKey := "oomresize." + pod.Namespace + "." + pod.Name + "." + container
	note := fmt.Sprintf("Container %s in Pod %s/%s hit %d OOMKilled restarts inside %s",
		container, pod.Namespace, pod.Name, oomCount, oomResizeWindow)
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, oomResizeEventCooldown, now, kube.WarningEvent{
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason:            oomResizeEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
	log.Info("EVENT: OOMResizeBurst",
		"pod", pod.Namespace+"/"+pod.Name, "container", container, "ooms", oomCount)
}
