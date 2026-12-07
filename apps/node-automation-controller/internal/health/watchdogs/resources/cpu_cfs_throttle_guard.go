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

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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
	resizeEnabled bool
	origLimits    map[string]resource.Quantity
}

// NewCPUCFSThrottleGuard constructs the cpu-cfs-throttle-guard check,
// resolving NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED once at construction.
func NewCPUCFSThrottleGuard(d *probefw.Deps) probefw.Check {
	c := &cpuCFSGuardCheck{
		resizeEnabled: envx.Gate("NODE_AUTOMATION_CPU_CFS_RESIZE_ENABLED", false),
		origLimits:    map[string]resource.Quantity{},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameCPUCFSThrottleGuard,
		Gauge:           cpuCFSThrottledGauge,
		WhyPrefix:       "cpu cfs throttling sustained: ",
		JoinSep:         ", ",
		EventCooldown:   cpuCFSEventCooldown,
		FirstSeenMinAge: cpuCFSSustainMinAge,
		Run:             c.run,
	})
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

func (c *cpuCFSGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "cfs_throttle", Query: cpuCFSThrottlePromQL}},
	})
	if sw.Skipped() {
		sc.Log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus endpoint unavailable", "error", sw.Err)
		return sc.CarryFinish("prometheus unavailable")
	}
	if !sw.OK() {
		sc.Log.V(1).Info("cpu-cfs-throttle-guard skipped: prometheus query failed", "error", sw.Err)
		return sc.CarryInfraFinish("prometheus query failed", sw.Err)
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
		if len(c.origLimits) > 0 {
			pods, perr := sc.Deps.AllPods(ctx)
			if perr != nil {
				return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", perr))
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
		return sc.Finish()
	}

	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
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

	var rsOwners map[string]metav1.OwnerReference
	if rss, rerr := sc.Deps.AllReplicaSets(ctx); rerr == nil {
		rsOwners = probefw.IndexReplicaSetOwners(rss)
	}
	workloadAnnos := cpuCFSWorkloadAnnotations(ctx, sc.Deps)

	var resizeCandidates []cpuCFSCandidate

	for _, h := range hits {
		pod := podByKey[h.ns+"/"+h.podName]
		workload := h.podName
		var wObj metav1.Object
		if pod != nil {
			workload, wObj = cpuCFSResolveWorkload(pod, rsOwners, workloadAnnos)
		}
		inScope := cpuCFSCriticalNamespaces[h.ns] ||
			(pod != nil && cpuCFSHasOptInAnno(ctx, pod, wObj))
		if !inScope {
			continue
		}

		fsKey := h.ns + "/" + h.podName + "/" + h.container
		if !sc.Persisted(fsKey) {
			continue
		}

		tupleKey := h.ns + "/" + workload + "/" + h.container
		sc.Emit(tupleKey,
			[]string{h.ns, workload, h.container},
			fmt.Sprintf("%s/%s[%s] (%.0f%% throttled >=15m)", h.ns, workload, h.container, h.ratio*100))

		c.emitWarning(ctx, sc, h, workload, pod)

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

	if len(resizeCandidates) > 0 {
		c.applyResizeRelief(ctx, sc, pods, resizeCandidates)
	}

	return sc.Finish()
}

func cpuCFSWorkloadAnnotations(ctx context.Context, d *probefw.Deps) map[string]metav1.Object {
	out := map[string]metav1.Object{}
	if deps, err := d.AllDeployments(ctx); err == nil {
		for i := range deps {
			out["Deployment/"+deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
		}
	}
	if stss, err := d.AllStatefulSets(ctx); err == nil {
		for i := range stss {
			out["StatefulSet/"+stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
		}
	}
	if dss, err := d.AllDaemonSets(ctx); err == nil {
		for i := range dss {
			out["DaemonSet/"+dss[i].Namespace+"/"+dss[i].Name] = &dss[i]
		}
	}
	return out
}

func cpuCFSResolveWorkload(pod *corev1.Pod, rsOwners map[string]metav1.OwnerReference, wObjs map[string]metav1.Object) (string, metav1.Object) {
	if kind, name := probefw.ResolvePodWorkloadOwner(pod, rsOwners); name != "" {
		return name, wObjs[kind+"/"+pod.Namespace+"/"+name]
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
	sc *probefw.SweepContext,
	h cpuCFSSample,
	workload string,
	pod *corev1.Pod,
) {
	if sc.Events == nil {
		return
	}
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
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: h.ns,
		Regarding: reg,
		Reason:    cpuCFSEventReason,
		Note:      note,
	})
}
