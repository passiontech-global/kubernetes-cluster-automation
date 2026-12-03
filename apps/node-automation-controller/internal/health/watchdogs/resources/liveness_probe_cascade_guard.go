// liveness_probe_cascade_guard.go — health check "liveness-probe-cascade-guard":
// detects correlated Warning Unhealthy ("Liveness probe failed") Events coupled
// with concurrent container restart surges across >=50% replicas (min 2) of the
// same Deployment or StatefulSet within a 5m window.
//
// Emits node_automation_liveness_probe_cascade{namespace,kind,name} and
// cooldown-deduped Warning Events (LivenessProbeCascadeDetected).
//
// Opt-in breaker (NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED=true or workload
// annotation passiontech.dev/liveness-cascade-break="true", unless "false"):
// stamps passiontech.dev/liveness-cascade-hold (and pauses Deployment rollouts
// with passiontech.dev/liveness-cascade-paused-by) via PatchWorkloadAndStamp +
// FluxPatchGate + HealAllowed, and auto-clears the hold/pause once recovered.
//
// SYMBOL HYGIENE: every package-private symbol uses the livenessCascade* prefix.
package resources

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameLivenessProbeCascadeGuard is the registry check name for liveness-probe-cascade-guard.
	CheckNameLivenessProbeCascadeGuard = "liveness-probe-cascade-guard"

	livenessCascadeWindow           = 5 * time.Minute
	livenessCascadeMinAffected      = 2
	livenessCascadeEventCooldown    = 30 * time.Minute
	livenessCascadeHealCooldown     = 30 * time.Minute
	livenessCascadeMaxSkewTolerance = time.Minute
	livenessCascadeEventReason      = "LivenessProbeCascadeDetected"
)

var livenessCascadeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_liveness_probe_cascade",
	Help: "1 while >=50% replicas (min 2) of a Deployment or StatefulSet hit Liveness probe failed events and concurrent restarts in 5m.",
}, []string{"namespace", "kind", "name"})

func init() {
	ctrlmetrics.Registry.MustRegister(livenessCascadeGauge)
}

type livenessCascadeRestartHit struct {
	at time.Time
}

type livenessCascadeBaseline struct {
	prevRestartCount int32
	hits             []livenessCascadeRestartHit
}

type livenessCascadeGuardCheck struct {
	*probefw.Deps

	breakEnabled bool

	emitted          state.GaugeLedger[string]
	eventCooldown    state.CooldownSet
	restartBaselines map[string]*livenessCascadeBaseline
}

// NewLivenessProbeCascadeGuard constructs the liveness-probe-cascade-guard check,
// resolving NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED once at construction.
func NewLivenessProbeCascadeGuard(d *probefw.Deps) probefw.Check {
	return &livenessCascadeGuardCheck{
		Deps:             d,
		breakEnabled:     envx.Gate("NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED", false),
		restartBaselines: map[string]*livenessCascadeBaseline{},
	}
}

type livenessCascadeWorkload struct {
	kind       string
	ns         string
	name       string
	uid        types.UID
	apiVersion string
	desired    int32
	ready      int32
	obj        metav1.Object
	dep        *appsv1.Deployment
	sts        *appsv1.StatefulSet
}

type livenessCascadeFinding struct {
	workload      livenessCascadeWorkload
	affectedPods  int
	totalPods     int
	containers    []string
	samplePodName string
}

func (c *livenessCascadeGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, livenessCascadeEventCooldown)

	var rep probefw.SweepReport

	events, err := c.EventsWithReason(ctx, "Unhealthy")
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("liveness-probe-cascade-guard skipped (403 events)", "error", err)
			rep.CarryLedger(&c.emitted, "events list forbidden (403)")
			return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
				"liveness probe cascade detected: ", ", ")
		}
		rep.CarryLedger(&c.emitted, "events list error")
		rep.InfraErr(fmt.Errorf("list unhealthy events: %w", err))
		return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
			"liveness probe cascade detected: ", ", ")
	}

	livenessFailPods := map[string][]string{} // podKey -> containers
	for i := range events {
		ev := &events[i]
		if ev.Type != corev1.EventTypeWarning || ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		if !strings.Contains(strings.ToLower(ev.Message), "liveness probe failed") {
			continue
		}
		evTime := livenessCascadeEventTime(ev)
		if evTime.IsZero() || evTime.Sub(now) > livenessCascadeMaxSkewTolerance || k8sevents.AgeAtLeast(evTime, now, livenessCascadeWindow) {
			continue
		}
		podKey := ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
		livenessFailPods[podKey] = append(livenessFailPods[podKey], livenessCascadeContainerFromFieldPath(ev.InvolvedObject.FieldPath))
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
			"liveness probe cascade detected: ", ", ")
	}
	deps, err := c.AllDeployments(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "deployment list error")
		rep.InfraErr(fmt.Errorf("list deployments: %w", err))
		return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
			"liveness probe cascade detected: ", ", ")
	}
	stss, err := c.AllStatefulSets(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "statefulset list error")
		rep.InfraErr(fmt.Errorf("list statefulsets: %w", err))
		return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
			"liveness probe cascade detected: ", ", ")
	}
	rss, err := c.AllReplicaSets(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "replicaset list error")
		rep.InfraErr(fmt.Errorf("list replicasets: %w", err))
		return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
			"liveness probe cascade detected: ", ", ")
	}

	workloads := livenessCascadeIndexWorkloads(deps, stss)
	rsOwner := map[string]string{}
	for i := range rss {
		for _, ref := range rss[i].OwnerReferences {
			if ref.Kind == "Deployment" {
				rsOwner[rss[i].Namespace+"/"+rss[i].Name] = rss[i].Namespace + "/" + ref.Name
				break
			}
		}
	}

	liveBaselines := map[string]bool{}
	podsByWorkload := map[string][]*corev1.Pod{}
	restartedPods := map[string]bool{}

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		for _, cs := range pod.Status.ContainerStatuses {
			bKey := podKey + "/" + string(pod.UID) + "/" + cs.Name
			liveBaselines[bKey] = true
			if c.observeRestart(pod, cs, bKey, now) {
				restartedPods[podKey] = true
			}
		}
		if wKey := livenessCascadeWorkloadForPod(pod, rsOwner); wKey != "" {
			podsByWorkload[wKey] = append(podsByWorkload[wKey], pod)
		}
	}
	for k := range c.restartBaselines {
		if !liveBaselines[k] {
			delete(c.restartBaselines, k)
		}
	}

	cascadingWorkloads := map[string]bool{}
	var findings []livenessCascadeFinding

	wKeys := make([]string, 0, len(workloads))
	for wk := range workloads {
		wKeys = append(wKeys, wk)
	}
	slices.Sort(wKeys)
	ctx = heal.WithModuleIfUnset(ctx, CheckNameLivenessProbeCascadeGuard)

	for _, wk := range wKeys {
		w := workloads[wk]
		wPods := podsByWorkload[wk]
		total := max(int(w.desired), len(wPods))
		if total < livenessCascadeMinAffected || len(wPods) < livenessCascadeMinAffected {
			continue
		}

		affected := 0
		containerSet := map[string]bool{}
		samplePod := ""
		for _, pod := range wPods {
			podKey := pod.Namespace + "/" + pod.Name
			evContainers, hasEvent := livenessFailPods[podKey]
			if !hasEvent || !restartedPods[podKey] {
				continue
			}
			affected++
			if samplePod == "" {
				samplePod = pod.Name
			}
			for _, cn := range evContainers {
				if cn != "" {
					containerSet[cn] = true
				}
			}
		}

		if affected < livenessCascadeMinAffected || affected*2 < total {
			continue
		}

		cascadingWorkloads[wk] = true
		containers := make([]string, 0, len(containerSet))
		for cn := range containerSet {
			containers = append(containers, cn)
		}
		slices.Sort(containers)

		tupleKey := w.ns + "/" + w.kind + "/" + w.name
		rep.Emit(livenessCascadeGauge, tupleKey,
			[]string{w.ns, w.kind, w.name},
			fmt.Sprintf("%s/%s %s (%d/%d pods)", w.ns, w.kind, w.name, affected, total))

		f := livenessCascadeFinding{
			workload:      w,
			affectedPods:  affected,
			totalPods:     total,
			containers:    containers,
			samplePodName: samplePod,
		}
		findings = append(findings, f)
		c.emitWarning(ctx, log, now, f)
	}

	// Auto-clear storm hold / pause on workloads that have recovered.
	c.maybeClearRecoveredHolds(ctx, log, now, workloads, cascadingWorkloads, podsByWorkload, livenessFailPods)

	// Apply opt-in storm hold / rollout pause on cascading workloads.
	for _, f := range findings {
		if c.shouldBreakWorkload(ctx, f.workload.ns, f.workload.obj) {
			c.applyCascadeBreak(ctx, log, now, f)
		}
	}

	return rep.Result(&c.emitted, livenessCascadeGauge.DeleteLabelValues,
		"liveness probe cascade detected: ", ", ")
}

func (c *livenessCascadeGuardCheck) observeRestart(
	pod *corev1.Pod,
	cs corev1.ContainerStatus,
	bKey string,
	now time.Time,
) bool {
	st, exists := c.restartBaselines[bKey]
	recentTerm := livenessCascadeRecentTermination(cs, now)
	if !exists {
		st = &livenessCascadeBaseline{prevRestartCount: cs.RestartCount}
		if recentTerm && cs.RestartCount > 0 {
			st.hits = append(st.hits, livenessCascadeRestartHit{at: cs.LastTerminationState.Terminated.FinishedAt.Time})
		}
		c.restartBaselines[bKey] = st
	} else {
		delta := cs.RestartCount - st.prevRestartCount
		if delta < 0 {
			st.hits = nil
			st.prevRestartCount = cs.RestartCount
		} else if delta > 0 {
			st.prevRestartCount = cs.RestartCount
			at := now
			if recentTerm {
				at = cs.LastTerminationState.Terminated.FinishedAt.Time
			}
			st.hits = append(st.hits, livenessCascadeRestartHit{at: at})
		}
	}

	kept := st.hits[:0]
	for _, h := range st.hits {
		if k8sevents.AgeAtLeast(h.at, now, livenessCascadeWindow) {
			continue
		}
		kept = append(kept, h)
	}
	st.hits = kept
	if len(st.hits) > 0 {
		return true
	}
	if recentTerm && cs.RestartCount > 0 {
		return true
	}
	// Fresh pod (<5m) already carrying restarts inside the window.
	return cs.RestartCount > 0 && !pod.CreationTimestamp.IsZero() &&
		!k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, now, livenessCascadeWindow)
}

func livenessCascadeRecentTermination(cs corev1.ContainerStatus, now time.Time) bool {
	term := cs.LastTerminationState.Terminated
	if term == nil || term.FinishedAt.IsZero() {
		return false
	}
	fin := term.FinishedAt.Time
	return fin.Sub(now) <= livenessCascadeMaxSkewTolerance && !k8sevents.AgeAtLeast(fin, now, livenessCascadeWindow)
}

func livenessCascadeEventTime(ev *corev1.Event) time.Time {
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}

func livenessCascadeContainerFromFieldPath(fp string) string {
	const prefix = "spec.containers{"
	idx := strings.Index(fp, prefix)
	if idx < 0 {
		return ""
	}
	rest := fp[idx+len(prefix):]
	end := strings.IndexByte(rest, '}')
	if end <= 0 {
		return ""
	}
	return rest[:end]
}

func livenessCascadeIndexWorkloads(deps []appsv1.Deployment, stss []appsv1.StatefulSet) map[string]livenessCascadeWorkload {
	out := make(map[string]livenessCascadeWorkload, len(deps)+len(stss))
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil {
			continue
		}
		k := "Deployment/" + d.Namespace + "/" + d.Name
		out[k] = livenessCascadeWorkload{
			kind:       "Deployment",
			ns:         d.Namespace,
			name:       d.Name,
			uid:        d.UID,
			apiVersion: "apps/v1",
			desired:    ptr.Deref(d.Spec.Replicas, 1),
			ready:      d.Status.ReadyReplicas,
			obj:        d,
			dep:        d,
		}
	}
	for i := range stss {
		s := &stss[i]
		if s.DeletionTimestamp != nil {
			continue
		}
		k := "StatefulSet/" + s.Namespace + "/" + s.Name
		out[k] = livenessCascadeWorkload{
			kind:       "StatefulSet",
			ns:         s.Namespace,
			name:       s.Name,
			uid:        s.UID,
			apiVersion: "apps/v1",
			desired:    ptr.Deref(s.Spec.Replicas, 1),
			ready:      s.Status.ReadyReplicas,
			obj:        s,
			sts:        s,
		}
	}
	return out
}

func livenessCascadeWorkloadForPod(pod *corev1.Pod, rsOwner map[string]string) string {
	for _, ref := range pod.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet":
			if depKey := rsOwner[pod.Namespace+"/"+ref.Name]; depKey != "" {
				return "Deployment/" + depKey
			}
		case "StatefulSet":
			return "StatefulSet/" + pod.Namespace + "/" + ref.Name
		}
	}
	return ""
}
