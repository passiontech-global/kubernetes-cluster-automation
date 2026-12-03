// cpu_cfs_throttle_guard.go — health check "cpu-cfs-throttle-guard":
// queries Prometheus for containers with >50% CPU CFS throttling
// (rate(container_cpu_cfs_throttled_periods_total[5m]) /
// rate(container_cpu_cfs_periods_total[5m]) > 0.5) sustained >= 15m on critical
// namespaces (kube-system, linkerd, cilium, gateway, cert-manager, flux-system)
// or explicitly opted-in pods/workloads.
//
// Emits node_automation_cpu_cfs_throttled{namespace,workload,container} and
// cooldown-deduped Warning Events (CPUCFSThrottleSustained).
//
// Opt-in heal (NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED=true or pod/workload
// annotation passiontech.dev/cpu-cfs-resize="true", unless "false"): performs
// K8s 1.33+ In-Place Pod /resize CPU limit bump (+25%, min +25m, capped at
// 2x original baseline and node Allocatable CPU headroom) via heal.PatchObject,
// mirroring oom_inplace_resize_guard.go.
//
// SYMBOL HYGIENE: every package-private symbol uses the cpuCFS* prefix.
package resources

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCPUCFSThrottleGuard is the registry check name for cpu-cfs-throttle-guard.
	CheckNameCPUCFSThrottleGuard = "cpu-cfs-throttle-guard"

	cpuCFSThrottlePromQL = `rate(container_cpu_cfs_throttled_periods_total[5m]) / rate(container_cpu_cfs_periods_total[5m]) > 0.5`

	cpuCFSMinRatio       = 0.5
	cpuCFSSustainMinAge  = 15 * time.Minute
	cpuCFSResizeCooldown = time.Hour
	cpuCFSEventCooldown  = 30 * time.Minute
	cpuCFSMinBumpMilli   = int64(25)
	cpuCFSRoundStepMilli = int64(10)
	cpuCFSMaxMultiplier  = int64(2)
	cpuCFSEventReason    = "CPUCFSThrottleSustained"
)

var cpuCFSCriticalNamespaces = map[string]bool{
	"kube-system":  true,
	"linkerd":      true,
	"cilium":       true,
	"gateway":      true,
	"cert-manager": true,
	"flux-system":  true,
}

var cpuCFSThrottledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cpu_cfs_throttled",
	Help: "1 while a critical-namespace or opted-in workload container sustains >50% CPU CFS throttling >=15m.",
}, []string{"namespace", "workload", "container"})

func init() {
	ctrlmetrics.Registry.MustRegister(cpuCFSThrottledGauge)
}

type cpuCFSGuardCheck struct {
	*probefw.Deps

	resizeEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	origLimits    map[string]resource.Quantity
}

// NewCPUCFSThrottleGuard constructs the cpu-cfs-throttle-guard check,
// resolving NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED once at construction.
func NewCPUCFSThrottleGuard(d *probefw.Deps) probefw.Check {
	return &cpuCFSGuardCheck{
		Deps:          d,
		resizeEnabled: envx.Gate("NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED", false),
		origLimits:    map[string]resource.Quantity{},
	}
}

type cpuCFSSample struct {
	ns        string
	podName   string
	container string
	ratio     float64
}

type cpuCFSCandidate struct {
	pod       *corev1.Pod
	workload  string
	container string
	ratio     float64
}

func (c *cpuCFSGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, cpuCFSEventCooldown)

	var rep probefw.SweepReport
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "cfs_throttle", Query: cpuCFSThrottlePromQL}},
	})
	if sw.Skipped() {
		log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus endpoint unavailable", "error", sw.Err)
		rep.CarryLedger(&c.emitted, "prometheus unavailable")
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}
	if !sw.OK() {
		log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus query failed", "error", sw.Err)
		rep.CarryAsInfra(&c.emitted, "prometheus query failed", sw.Err)
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}

	var hits []cpuCFSSample
	for _, s := range sw.At(0).Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= cpuCFSMinRatio {
			continue
		}
		ns := s.Namespace()
		podName := s.Pod()
		container := s.Container()
		if ns == "" || podName == "" || container == "" || container == "POD" {
			continue
		}
		hits = append(hits, cpuCFSSample{
			ns:        ns,
			podName:   podName,
			container: container,
			ratio:     s.Value,
		})
	}

	if len(hits) == 0 {
		c.firstSeen.Prune(func(string) bool { return false })
		if len(c.origLimits) > 0 {
			pods, perr := c.AllPods(ctx)
			if perr != nil {
				rep.CarryAsInfra(&c.emitted, "pod list error", fmt.Errorf("list pods: %w", perr))
				return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
					"cpu cfs throttling sustained: ", ", ")
			}
			liveOrigKeys := make(map[string]bool, len(pods))
			for i := range pods {
				p := &pods[i]
				for _, ct := range p.Spec.Containers {
					liveOrigKeys[cpuCFSOrigLimitKey(p, ct.Name)] = true
				}
			}
			for k := range c.origLimits {
				if !liveOrigKeys[k] {
					delete(c.origLimits, k)
				}
			}
		}
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
			"cpu cfs throttling sustained: ", ", ")
	}
	podByKey := make(map[string]*corev1.Pod, len(pods))
	liveOrigKeys := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		podByKey[p.Namespace+"/"+p.Name] = p
		for _, ct := range p.Spec.Containers {
			liveOrigKeys[cpuCFSOrigLimitKey(p, ct.Name)] = true
		}
	}
	for k := range c.origLimits {
		if !liveOrigKeys[k] {
			delete(c.origLimits, k)
		}
	}

	rsOwner := c.cpuCFSReplicaSetOwners(ctx)
	workloadAnnos := c.cpuCFSWorkloadAnnotations(ctx)

	liveFirstSeen := map[string]bool{}
	var resizeCandidates []cpuCFSCandidate

	for _, h := range hits {
		pod := podByKey[h.ns+"/"+h.podName]
		workload := h.podName
		var wObj metav1.Object
		if pod != nil {
			workload, wObj = cpuCFSResolveWorkload(pod, rsOwner, workloadAnnos)
		}
		inScope := cpuCFSCriticalNamespaces[h.ns] ||
			(pod != nil && cpuCFSHasOptInAnno(ctx, pod, wObj))
		if !inScope {
			continue
		}

		fsKey := h.ns + "/" + h.podName + "/" + h.container
		liveFirstSeen[fsKey] = true
		if !probefw.Persisted(&c.firstSeen, fsKey, now, cpuCFSSustainMinAge, log) {
			continue
		}

		tupleKey := h.ns + "/" + workload + "/" + h.container
		rep.Emit(cpuCFSThrottledGauge, tupleKey,
			[]string{h.ns, workload, h.container},
			fmt.Sprintf("%s/%s[%s] (%.0f%% throttled >=15m)", h.ns, workload, h.container, h.ratio*100))

		c.emitWarning(ctx, log, now, h, workload, pod)

		if pod != nil && pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning {
			if c.cpuCFSPodEligible(ctx, pod, wObj) {
				resizeCandidates = append(resizeCandidates, cpuCFSCandidate{
					pod:       pod,
					workload:  workload,
					container: h.container,
					ratio:     h.ratio,
				})
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	if len(resizeCandidates) > 0 {
		c.applyResizeRelief(ctx, log, pods, resizeCandidates, now)
	}

	return rep.Result(&c.emitted, cpuCFSThrottledGauge.DeleteLabelValues,
		"cpu cfs throttling sustained: ", ", ")
}

func (c *cpuCFSGuardCheck) cpuCFSReplicaSetOwners(ctx context.Context) map[string]string {
	out := map[string]string{}
	rss, err := c.AllReplicaSets(ctx)
	if err != nil {
		return out
	}
	for i := range rss {
		for _, ref := range rss[i].OwnerReferences {
			if ref.Kind == "Deployment" {
				out[rss[i].Namespace+"/"+rss[i].Name] = ref.Name
				break
			}
		}
	}
	return out
}

func (c *cpuCFSGuardCheck) cpuCFSWorkloadAnnotations(ctx context.Context) map[string]metav1.Object {
	out := map[string]metav1.Object{}
	if deps, err := c.AllDeployments(ctx); err == nil {
		for i := range deps {
			out["Deployment/"+deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
		}
	}
	if stss, err := c.AllStatefulSets(ctx); err == nil {
		for i := range stss {
			out["StatefulSet/"+stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
		}
	}
	if dss, err := c.AllDaemonSets(ctx); err == nil {
		for i := range dss {
			out["DaemonSet/"+dss[i].Namespace+"/"+dss[i].Name] = &dss[i]
		}
	}
	return out
}

func cpuCFSResolveWorkload(pod *corev1.Pod, rsOwner map[string]string, wObjs map[string]metav1.Object) (string, metav1.Object) {
	for _, ref := range pod.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet":
			if depName := rsOwner[pod.Namespace+"/"+ref.Name]; depName != "" {
				return depName, wObjs["Deployment/"+pod.Namespace+"/"+depName]
			}
			return ref.Name, nil
		case "StatefulSet":
			return ref.Name, wObjs["StatefulSet/"+pod.Namespace+"/"+ref.Name]
		case "DaemonSet":
			return ref.Name, wObjs["DaemonSet/"+pod.Namespace+"/"+ref.Name]
		default:
			return ref.Name, nil
		}
	}
	return pod.Name, nil
}

func cpuCFSHasOptInAnno(ctx context.Context, pod *corev1.Pod, wObj metav1.Object) bool {
	if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOptIn)), "true") {
		return true
	}
	if wObj != nil && strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, wObj, kube.AnnoCPUCFSResizeOptIn)), "true") {
		return true
	}
	return false
}

func (c *cpuCFSGuardCheck) cpuCFSPodEligible(ctx context.Context, pod *corev1.Pod, wObj metav1.Object) bool {
	podVal := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoCPUCFSResizeOptIn))
	if strings.EqualFold(podVal, "false") {
		return false
	}
	wVal := ""
	if wObj != nil {
		wVal = strings.TrimSpace(kube.EffectiveAnno(ctx, wObj, kube.AnnoCPUCFSResizeOptIn))
	}
	if strings.EqualFold(wVal, "false") {
		return false
	}
	if strings.EqualFold(podVal, "true") || strings.EqualFold(wVal, "true") {
		return true
	}
	return c.resizeEnabled && cpuCFSCriticalNamespaces[pod.Namespace]
}

func (c *cpuCFSGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	h cpuCFSSample,
	workload string,
	pod *corev1.Pod,
) {
	cdKey := "cpucfs." + h.ns + "." + workload + "." + h.container
	reg := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Namespace:  h.ns,
		Name:       h.podName,
	}
	if pod != nil {
		reg.UID = pod.UID
	}
	note := fmt.Sprintf("Container %s in %s/%s (%s) sustained %.0f%% CPU CFS throttling >=15m",
		h.container, h.ns, h.podName, workload, h.ratio*100)
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, cpuCFSEventCooldown, now, k8sevents.WarningEvent{
		Namespace:         h.ns,
		Regarding:         reg,
		Reason:            cpuCFSEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}
