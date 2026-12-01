// native_sidecar_health_guard.go — health check "native-sidecar-health-guard":
// inspects Pods carrying K8s 1.29+ native sidecars (initContainers with
// restartPolicy: Always) for three silent failure modes:
//   - startup_wedge: native sidecar Started==false or Ready==false (or Waiting
//     in CrashLoop/ImagePull/CreateError) for >=10m blocking main containers;
//   - silent_oom_loop: native sidecar OOMKilled >=2 times within 30m while a
//     main container stays Running and Ready;
//   - termination_hang: Pod has DeletionTimestamp!=nil (or all main containers
//     Terminated) while the native sidecar stays Running >=2m.
//
// Emits node_automation_native_sidecar_unhealthy{namespace,workload,sidecar,reason}
// (workload normalized via ownerRef / DeploymentFromReplicaSetName — never raw
// ephemeral pod names) plus deduped Warning Events.
//
// Opt-in remediation (NODE_AUTOMATION_NATIVE_SIDECAR_HEAL_ENABLED, default
// false): on silent_oom_loop attempts a bounded in-place /resize memory bump
// (+25%, capped 2x) via heal.PatchObject if the Pod supports it, else (and on
// startup_wedge) bounces controller-owned non-DB-quorum Pods via DeletePodHeal
// with a 30m cooldown.
//
// SYMBOL HYGIENE: package-private symbols use the nativeSidecar* prefix.
package rollout

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameNativeSidecarHealthGuard is the registry check name for
	// native-sidecar-health-guard.
	CheckNameNativeSidecarHealthGuard = "native-sidecar-health-guard"

	nativeSidecarHealEnv = "NODE_AUTOMATION_NATIVE_SIDECAR_HEAL_ENABLED"

	nativeSidecarReasonStartupWedge    = "startup_wedge"
	nativeSidecarReasonSilentOOMLoop   = "silent_oom_loop"
	nativeSidecarReasonTerminationHang = "termination_hang"

	nativeSidecarStartupWedgeMinAge    = 10 * time.Minute
	nativeSidecarTerminationHangMinAge = 2 * time.Minute
	nativeSidecarOOMWindow             = 30 * time.Minute
	nativeSidecarOOMMinRestarts        = int32(2)
	nativeSidecarMaxSkewTolerance      = time.Minute

	nativeSidecarCooldown      = 30 * time.Minute
	nativeSidecarEventCooldown = 30 * time.Minute
	nativeSidecarMaxEvents     = 20
	nativeSidecarEventReason   = "NativeSidecarUnhealthy"

	nativeSidecarOneMiB        = int64(1024 * 1024)
	nativeSidecarMaxMultiplier = int64(2)
	nativeSidecarAnnoOrigLimit = "passiontech.dev/native-sidecar-orig-limit"
)

var nativeSidecarUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_native_sidecar_unhealthy",
	Help: "1 while a K8s 1.29+ native sidecar exhibits startup_wedge, silent_oom_loop, or termination_hang.",
}, []string{"namespace", "workload", "sidecar", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(nativeSidecarUnhealthyGauge)
}

type nativeSidecarOOMHit struct {
	at    time.Time
	count int32
}

type nativeSidecarOOMBaseline struct {
	prevRestartCount int32
	hits             []nativeSidecarOOMHit
}

type nativeSidecarFinding struct {
	pod      *corev1.Pod
	workload string
	sidecar  string
	reason   string
	detail   string
}

type nativeSidecarHealthGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	wedgeSince    state.FirstSeenLedger
	termSince     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	baselines     map[string]*nativeSidecarOOMBaseline
	origLimits    map[string]resource.Quantity
}

// NewNativeSidecarHealthGuardCheck constructs the native-sidecar-health-guard
// check, resolving NODE_AUTOMATION_NATIVE_SIDECAR_HEAL_ENABLED once at startup.
func NewNativeSidecarHealthGuardCheck(d *probefw.Deps) probefw.Check {
	return &nativeSidecarHealthGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(nativeSidecarHealEnv, false),
		baselines:   map[string]*nativeSidecarOOMBaseline{},
		origLimits:  map[string]resource.Quantity{},
	}
}

func (c *nativeSidecarHealthGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, nativeSidecarEventCooldown)

	pods, err := c.AllPods(ctx)
	if err != nil {
		var rep probefw.SweepReport
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, nativeSidecarUnhealthyGauge.DeleteLabelValues,
			"native sidecar unhealthy: ", ", ")
	}

	var rep probefw.SweepReport
	var findings []nativeSidecarFinding
	emittedTuples := map[string]bool{}
	liveBaselines := map[string]bool{}
	liveWedge := map[string]bool{}
	liveTerm := map[string]bool{}

	for i := range pods {
		pod := &pods[i]
		sidecarSpecs := nativeSidecarSpecMap(pod)
		if len(sidecarSpecs) == 0 {
			continue
		}
		workload := nativeSidecarWorkloadName(pod)
		podFindings := c.inspectPod(pod, workload, sidecarSpecs, now, liveBaselines, liveWedge, liveTerm, log)
		for _, f := range podFindings {
			findings = append(findings, f)
			tupleKey := f.pod.Namespace + "/" + f.workload + "/" + f.sidecar + "/" + f.reason
			if !emittedTuples[tupleKey] {
				emittedTuples[tupleKey] = true
				rep.Emit(nativeSidecarUnhealthyGauge, tupleKey,
					[]string{f.pod.Namespace, f.workload, f.sidecar, f.reason},
					fmt.Sprintf("%s/%s[%s] (%s: %s)", f.pod.Namespace, f.workload, f.sidecar, f.reason, f.detail))
			}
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
	c.wedgeSince.Prune(func(k string) bool { return liveWedge[k] })
	c.termSince.Prune(func(k string) bool { return liveTerm[k] })

	slices.SortFunc(findings, func(a, b nativeSidecarFinding) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pod.Name, b.pod.Name); x != 0 {
			return x
		}
		if x := cmp.Compare(a.sidecar, b.sidecar); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	eventsEmitted := 0
	for _, f := range findings {
		if eventsEmitted >= nativeSidecarMaxEvents {
			log.Info("SKIP rest: native-sidecar-health-guard event cap reached",
				"cap", nativeSidecarMaxEvents)
			break
		}
		if c.emitWarningEvent(ctx, log, now, f) {
			eventsEmitted++
		}
	}

	if c.healEnabled && len(findings) > 0 {
		c.healFindings(ctx, log, pods, findings, now)
	}

	return rep.Result(&c.emitted, nativeSidecarUnhealthyGauge.DeleteLabelValues,
		"native sidecar unhealthy: ", ", ")
}

func (c *nativeSidecarHealthGuardCheck) inspectPod(
	pod *corev1.Pod,
	workload string,
	sidecarSpecs map[string]*corev1.Container,
	now time.Time,
	liveBaselines map[string]bool,
	liveWedge map[string]bool,
	liveTerm map[string]bool,
	log logr.Logger,
) []nativeSidecarFinding {
	var out []nativeSidecarFinding
	mainBlocked := !nativeSidecarAnyMainRunningOrStarted(pod)
	mainRunningReady := nativeSidecarAnyMainRunningReady(pod)
	allMainTerminated, latestMainTermAt := nativeSidecarAllMainTerminated(pod)

	for _, st := range pod.Status.InitContainerStatuses {
		if _, isNative := sidecarSpecs[st.Name]; !isNative {
			continue
		}
		bKey := nativeSidecarBaselineKey(pod, st.Name)
		liveBaselines[bKey] = true

		// Track OOM history continuously while the pod is running.
		oomCount := int32(0)
		if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning {
			oomCount = c.observeSidecarOOM(pod, st, bKey, now)
		}

		// (a) startup_wedge: native sidecar Started==false or Ready==false (or
		// Waiting) for >=10m while blocking main containers.
		if pod.DeletionTimestamp == nil &&
			pod.Status.Phase != corev1.PodSucceeded &&
			pod.Status.Phase != corev1.PodFailed &&
			mainBlocked &&
			nativeSidecarBlockedAtStartup(pod, st) {
			since := nativeSidecarStartupSince(pod, st)
			wKey := string(pod.UID) + "/" + st.Name + "/" + nativeSidecarReasonStartupWedge
			if probefw.ConditionAgeOrPersisted(&c.wedgeSince, wKey, since, now, nativeSidecarStartupWedgeMinAge, liveWedge, log) {
				out = append(out, nativeSidecarFinding{
					pod:      pod,
					workload: workload,
					sidecar:  st.Name,
					reason:   nativeSidecarReasonStartupWedge,
					detail:   nativeSidecarStartupDetail(st),
				})
			}
		}

		// (b) silent_oom_loop: native sidecar OOMKilled >=2 in 30m while a main
		// container stays Running/Ready.
		if pod.DeletionTimestamp == nil &&
			pod.Status.Phase == corev1.PodRunning &&
			mainRunningReady &&
			oomCount >= nativeSidecarOOMMinRestarts {
			out = append(out, nativeSidecarFinding{
				pod:      pod,
				workload: workload,
				sidecar:  st.Name,
				reason:   nativeSidecarReasonSilentOOMLoop,
				detail:   fmt.Sprintf("oom=%d/30m", oomCount),
			})
		}

		// (c) termination_hang: Pod has DeletionTimestamp!=nil (or all main
		// containers Terminated) while native sidecar stays Running >=2m.
		if st.State.Running != nil && (pod.DeletionTimestamp != nil || allMainTerminated) {
			hangSince := nativeSidecarTerminationSince(pod, allMainTerminated, latestMainTermAt)
			tKey := string(pod.UID) + "/" + st.Name + "/" + nativeSidecarReasonTerminationHang
			if probefw.ConditionAgeOrPersisted(&c.termSince, tKey, hangSince, now, nativeSidecarTerminationHangMinAge, liveTerm, log) {
				detail := "sidecar still running >=2m after all main containers terminated"
				if pod.DeletionTimestamp != nil {
					detail = "sidecar still running >=2m after DeletionTimestamp"
				}
				out = append(out, nativeSidecarFinding{
					pod:      pod,
					workload: workload,
					sidecar:  st.Name,
					reason:   nativeSidecarReasonTerminationHang,
					detail:   detail,
				})
			}
		}
	}
	return out
}

func nativeSidecarSpecMap(pod *corev1.Pod) map[string]*corev1.Container {
	var out map[string]*corev1.Container
	for i := range pod.Spec.InitContainers {
		ic := &pod.Spec.InitContainers[i]
		if !kube.IsNativeSidecarContainer(*ic) {
			continue
		}
		if out == nil {
			out = make(map[string]*corev1.Container)
		}
		out[ic.Name] = ic
	}
	return out
}

func nativeSidecarWorkloadName(pod *corev1.Pod) string {
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
		if ref.Kind == "ReplicaSet" {
			if dep := kube.DeploymentFromReplicaSetName(ref.Name); dep != "" {
				return dep
			}
		}
		return ref.Name
	}
	if app := pod.Labels["app.kubernetes.io/name"]; app != "" {
		return app
	}
	if app := pod.Labels["app"]; app != "" {
		return app
	}
	if gen := strings.TrimSuffix(pod.GenerateName, "-"); gen != "" {
		return gen
	}
	return "standalone"
}

func nativeSidecarBaselineKey(pod *corev1.Pod, sidecar string) string {
	return pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + sidecar
}

func nativeSidecarAnyMainRunningOrStarted(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Running != nil {
			return true
		}
		if cs.Started != nil && *cs.Started {
			return true
		}
		if cs.State.Terminated != nil {
			return true
		}
	}
	return false
}

func nativeSidecarAnyMainRunningReady(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Running != nil && cs.Ready {
			return true
		}
	}
	return false
}

func nativeSidecarAllMainTerminated(pod *corev1.Pod) (bool, time.Time) {
	if len(pod.Spec.Containers) == 0 || len(pod.Status.ContainerStatuses) < len(pod.Spec.Containers) {
		return false, time.Time{}
	}
	var latest time.Time
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Running != nil || cs.State.Waiting != nil || cs.State.Terminated == nil {
			return false, time.Time{}
		}
		if !cs.State.Terminated.FinishedAt.IsZero() && cs.State.Terminated.FinishedAt.Time.After(latest) {
			latest = cs.State.Terminated.FinishedAt.Time
		}
	}
	return true, latest
}

func nativeSidecarBlockedAtStartup(pod *corev1.Pod, st corev1.ContainerStatus) bool {
	// If this sidecar is still waiting in PodInitializing because an earlier
	// regular initContainer hasn't finished yet, do not blame the sidecar.
	if w := st.State.Waiting; w != nil {
		if w.Reason == "PodInitializing" && nativeSidecarEarlierRegularInitPending(pod, st.Name) {
			return false
		}
		return true
	}
	if st.Started == nil || !*st.Started || !st.Ready {
		return true
	}
	return false
}

func nativeSidecarEarlierRegularInitPending(pod *corev1.Pod, target string) bool {
	statusByName := make(map[string]corev1.ContainerStatus, len(pod.Status.InitContainerStatuses))
	for _, st := range pod.Status.InitContainerStatuses {
		statusByName[st.Name] = st
	}
	for _, ic := range pod.Spec.InitContainers {
		if ic.Name == target {
			break
		}
		if kube.IsNativeSidecarContainer(ic) {
			continue
		}
		st, ok := statusByName[ic.Name]
		if !ok || st.State.Terminated == nil || st.State.Terminated.ExitCode != 0 {
			return true
		}
	}
	return false
}

func nativeSidecarStartupSince(pod *corev1.Pod, st corev1.ContainerStatus) time.Time {
	if st.State.Running != nil && !st.State.Running.StartedAt.IsZero() {
		return st.State.Running.StartedAt.Time
	}
	var since time.Time
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodInitialized && cond.Status == corev1.ConditionFalse && !cond.LastTransitionTime.IsZero() {
			since = cond.LastTransitionTime.Time
			break
		}
	}
	if since.IsZero() {
		if pod.Status.StartTime != nil && !pod.Status.StartTime.IsZero() {
			since = pod.Status.StartTime.Time
		} else {
			since = pod.CreationTimestamp.Time
		}
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionTrue &&
			!cond.LastTransitionTime.IsZero() && cond.LastTransitionTime.Time.After(since) {
			since = cond.LastTransitionTime.Time
		}
	}
	return since
}

func nativeSidecarStartupDetail(st corev1.ContainerStatus) string {
	if w := st.State.Waiting; w != nil && w.Reason != "" {
		return "waiting: " + w.Reason
	}
	if st.Started == nil || !*st.Started {
		return "started=false >=10m"
	}
	return "ready=false >=10m"
}

func nativeSidecarTerminationSince(pod *corev1.Pod, allMainTerm bool, latestMainTermAt time.Time) time.Time {
	var since time.Time
	if pod.DeletionTimestamp != nil && !pod.DeletionTimestamp.Time.IsZero() {
		since = pod.DeletionTimestamp.Time
	}
	if allMainTerm && !latestMainTermAt.IsZero() {
		if since.IsZero() || latestMainTermAt.Before(since) {
			since = latestMainTermAt
		}
	}
	return since
}

func nativeSidecarIsRecentOOM(st corev1.ContainerStatus, now time.Time) (time.Time, bool) {
	term := st.LastTerminationState.Terminated
	if term == nil || term.Reason != "OOMKilled" {
		return time.Time{}, false
	}
	finished := term.FinishedAt.Time
	if finished.IsZero() {
		return time.Time{}, false
	}
	if finished.Sub(now) > nativeSidecarMaxSkewTolerance {
		return time.Time{}, false
	}
	if kube.AgeAtLeast(finished, now, nativeSidecarOOMWindow) {
		return time.Time{}, false
	}
	return finished, true
}

func (c *nativeSidecarHealthGuardCheck) observeSidecarOOM(
	pod *corev1.Pod,
	st corev1.ContainerStatus,
	bKey string,
	now time.Time,
) int32 {
	b, exists := c.baselines[bKey]
	finishedAt, recentOOM := nativeSidecarIsRecentOOM(st, now)
	isOOMTerm := st.LastTerminationState.Terminated != nil &&
		st.LastTerminationState.Terminated.Reason == "OOMKilled"

	if !exists {
		b = &nativeSidecarOOMBaseline{prevRestartCount: st.RestartCount}
		if isOOMTerm && st.RestartCount > 0 {
			podYoung := !pod.CreationTimestamp.IsZero() &&
				!kube.AgeAtLeast(pod.CreationTimestamp.Time, now, nativeSidecarOOMWindow)
			if recentOOM {
				if podYoung {
					b.hits = append(b.hits, nativeSidecarOOMHit{at: finishedAt, count: st.RestartCount})
				} else {
					b.hits = append(b.hits, nativeSidecarOOMHit{at: finishedAt, count: 1})
				}
			} else if podYoung && st.LastTerminationState.Terminated.FinishedAt.IsZero() {
				b.hits = append(b.hits, nativeSidecarOOMHit{at: now, count: st.RestartCount})
			}
		}
		c.baselines[bKey] = b
	} else {
		delta := st.RestartCount - b.prevRestartCount
		if delta < 0 {
			b.hits = nil
			b.prevRestartCount = st.RestartCount
		} else if delta > 0 {
			b.prevRestartCount = st.RestartCount
			if isOOMTerm {
				term := st.LastTerminationState.Terminated
				if term.FinishedAt.IsZero() {
					b.hits = append(b.hits, nativeSidecarOOMHit{at: now, count: delta})
				} else if recentOOM {
					b.hits = append(b.hits, nativeSidecarOOMHit{at: finishedAt, count: delta})
				}
			}
		}
	}

	kept := b.hits[:0]
	var total int32
	for _, h := range b.hits {
		if kube.AgeAtLeast(h.at, now, nativeSidecarOOMWindow) {
			continue
		}
		kept = append(kept, h)
		total += h.count
	}
	b.hits = kept
	if !isOOMTerm {
		return 0
	}
	return total
}

func (c *nativeSidecarHealthGuardCheck) emitWarningEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f nativeSidecarFinding,
) bool {
	cdKey := "nativesidecar." + f.pod.Namespace + "." + f.pod.Name + "." + f.sidecar + "." + f.reason
	note := fmt.Sprintf("Pod %s/%s (workload %s) native sidecar %q unhealthy (%s): %s",
		f.pod.Namespace, f.pod.Name, f.workload, f.sidecar, f.reason, f.detail)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nativeSidecarEventCooldown, now, kube.WarningEvent{
		Namespace: f.pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  f.pod.Namespace,
			Name:       f.pod.Name,
			UID:        f.pod.UID,
		},
		Reason:            nativeSidecarEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameNativeSidecarHealthGuard),
	})
}
