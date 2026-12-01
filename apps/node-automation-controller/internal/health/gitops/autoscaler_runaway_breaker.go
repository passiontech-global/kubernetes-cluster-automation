// autoscaler_runaway_breaker.go — health check "autoscaler-runaway-breaker":
// detects HPA (autoscaling/v2) or KEDA ScaledObject targets (Deployment or
// StatefulSet) whose desired replicas surged >=2x AND >=6 replicas within 10m
// (tracked in check state) while Ready ratio collapsed <30% with a majority of
// live pods in CrashLoopBackOff, OOMKilled, or Pending.
//
// Emits node_automation_autoscaler_runaway{namespace,kind,name,scaler} and
// cooldown-deduped Warning Events (AutoscalerRunawayDetected).
//
// Opt-in heal (NODE_AUTOMATION_AUTOSCALER_RUNAWAY_BREAK_ENABLED=true or
// workload annotation passiontech.dev/autoscaler-runaway-break="true"): for
// Deployments, sets spec.paused=true + stamps
// passiontech.dev/autoscaler-runaway-paused-by (gated by heal.FluxPatchGate,
// HealAllowed maintenance mutex + budget + 30m cooldown, and cap 2/sweep), and
// auto-unpauses stamped Deployments when pods recover (checking maintenance
// mutex on restore too).
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameAutoscalerRunawayBreaker is the registry check name for autoscaler-runaway-breaker.
	CheckNameAutoscalerRunawayBreaker = "autoscaler-runaway-breaker"

	autoscalerSurgeWindow        = 10 * time.Minute
	autoscalerPendingMinAge      = 5 * time.Minute
	autoscalerMinReplicas        = int32(6)
	autoscalerEventCooldown      = 30 * time.Minute
	autoscalerHealCooldown       = 30 * time.Minute
	autoscalerMaxEventsPerSweep  = 20
	autoscalerMaxBreaksPerSweep  = 2
	autoscalerEventReason        = "AutoscalerRunawayDetected"
	annoAutoscalerRunawayPaused  = "passiontech.dev/autoscaler-runaway-paused-by"
	annoAutoscalerRunawayOptIn   = "passiontech.dev/autoscaler-runaway-break"
	annoAutoscalerRunawayExempt  = "passiontech.dev/autoscaler-runaway-exempt"
	autoscalerRunawayRestoreMode = "deployment"
)

var autoscalerRunawayGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_autoscaler_runaway",
	Help: "1 while an HPA or KEDA ScaledObject target surges >=2x and >=6 replicas within 10m with Ready <30% and majority failing pods.",
}, []string{"namespace", "kind", "name", "scaler"})

func init() {
	ctrlmetrics.Registry.MustRegister(autoscalerRunawayGauge)
}

type replicaSample struct {
	at      time.Time
	desired int32
}

type autoscalerRunawayBreakerCheck struct {
	*probefw.Deps

	breakEnabled bool

	replicaHistory map[string][]replicaSample
	pendingSeen    state.FirstSeenLedger
	emitted        state.GaugeLedger[string]
	eventCooldown  state.CooldownSet
}

// NewAutoscalerRunawayBreaker constructs the autoscaler-runaway-breaker check,
// resolving NODE_AUTOMATION_AUTOSCALER_RUNAWAY_BREAK_ENABLED once at construction.
func NewAutoscalerRunawayBreaker(d *probefw.Deps) probefw.Check {
	return &autoscalerRunawayBreakerCheck{
		Deps:         d,
		breakEnabled: envx.Gate("NODE_AUTOMATION_AUTOSCALER_RUNAWAY_BREAK_ENABLED", false),
	}
}

type autoscalerTargetRef struct {
	ns     string
	kind   string
	name   string
	scaler string
}

type autoscalerRunawayFinding struct {
	ref         autoscalerTargetRef
	dep         *appsv1.Deployment
	sts         *appsv1.StatefulSet
	uid         types.UID
	apiVersion  string
	minDesired  int32
	desired     int32
	readyPods   int
	totalPods   int
	failingPods int
}

func (c *autoscalerRunawayBreakerCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, autoscalerEventCooldown)

	var rep probefw.SweepReport

	deps, err := c.AllDeployments(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "deployment list error")
		rep.InfraErr(fmt.Errorf("list deployments: %w", err))
		return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
			"autoscaler runaway detected: ", ", ")
	}
	stss, err := c.AllStatefulSets(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "statefulset list error")
		rep.InfraErr(fmt.Errorf("list statefulsets: %w", err))
		return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
			"autoscaler runaway detected: ", ", ")
	}
	rss, err := c.AllReplicaSets(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "replicaset list error")
		rep.InfraErr(fmt.Errorf("list replicasets: %w", err))
		return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
			"autoscaler runaway detected: ", ", ")
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
			"autoscaler runaway detected: ", ", ")
	}

	depByKey := make(map[string]*appsv1.Deployment, len(deps))
	for i := range deps {
		if deps[i].DeletionTimestamp == nil {
			depByKey[deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
		}
	}
	stsByKey := make(map[string]*appsv1.StatefulSet, len(stss))
	for i := range stss {
		if stss[i].DeletionTimestamp == nil {
			stsByKey[stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
		}
	}
	depPods, stsPods := groupWorkloadPods(ctx, pods, rss)
	pendingLive := map[string]bool{}

	// Restore first: auto-unpause any Deployment we paused once pods recover.
	c.maybeAutoUnpauseDeployments(ctx, log, now, deps, depPods, pendingLive)

	targets, targetErr := c.collectScalerTargets(ctx, log, &rep)
	if len(targets) == 0 && targetErr {
		c.pendingSeen.Prune(func(k string) bool { return pendingLive[k] })
		rep.CarryLedger(&c.emitted, "autoscaler census error")
		return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
			"autoscaler runaway detected: ", ", ")
	}

	liveHistoryKeys := make(map[string]bool, len(targets))
	var findings []autoscalerRunawayFinding

	for _, t := range targets {
		wKey := t.ns + "/" + t.kind + "/" + t.name
		var desired int32
		var dep *appsv1.Deployment
		var sts *appsv1.StatefulSet
		var wPods []*corev1.Pod
		var uid types.UID

		switch t.kind {
		case "Deployment":
			dep = depByKey[t.ns+"/"+t.name]
			if dep == nil {
				continue
			}
			desired = ptr.Deref(dep.Spec.Replicas, 1)
			wPods = depPods[t.ns+"/"+t.name]
			uid = dep.UID
		case "StatefulSet":
			sts = stsByKey[t.ns+"/"+t.name]
			if sts == nil {
				continue
			}
			desired = ptr.Deref(sts.Spec.Replicas, 1)
			wPods = stsPods[t.ns+"/"+t.name]
			uid = sts.UID
		default:
			continue
		}

		liveHistoryKeys[wKey] = true
		minDesired := c.recordAndMinDesired(wKey, desired, now)
		if desired < autoscalerMinReplicas || desired < 2*minDesired {
			continue
		}

		readyCount, failingCount := c.countReadyAndFailingPods(wPods, now, pendingLive)
		if len(wPods) == 0 {
			continue
		}
		// Ready ratio strictly < 30% of desired AND strict majority of pods in CrashLoop/OOMKilled/Pending.
		if readyCount*100 >= 30*int(desired) || failingCount*2 <= len(wPods) {
			continue
		}

		findings = append(findings, autoscalerRunawayFinding{
			ref:         t,
			dep:         dep,
			sts:         sts,
			uid:         uid,
			apiVersion:  "apps/v1",
			minDesired:  minDesired,
			desired:     desired,
			readyPods:   readyCount,
			totalPods:   len(wPods),
			failingPods: failingCount,
		})
	}

	for k := range c.replicaHistory {
		if !liveHistoryKeys[k] {
			delete(c.replicaHistory, k)
		}
	}
	c.pendingSeen.Prune(func(k string) bool { return pendingLive[k] })

	slices.SortFunc(findings, func(a, b autoscalerRunawayFinding) int {
		if x := cmp.Compare(a.ref.ns, b.ref.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ref.kind, b.ref.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.ref.name, b.ref.name)
	})

	for _, f := range findings {
		tupleKey := f.ref.ns + "/" + f.ref.kind + "/" + f.ref.name + "/" + f.ref.scaler
		rep.Emit(autoscalerRunawayGauge, tupleKey,
			[]string{f.ref.ns, f.ref.kind, f.ref.name, f.ref.scaler},
			fmt.Sprintf("%s/%s/%s(scaler=%s,desired=%d->%d,ready=%d/%d,failing=%d/%d)",
				f.ref.ns, f.ref.kind, f.ref.name, f.ref.scaler,
				f.minDesired, f.desired, f.readyPods, f.desired, f.failingPods, f.totalPods))
	}

	c.emitRunawayEvents(ctx, log, now, findings)
	c.maybePauseRunawayDeployments(ctx, log, now, findings)

	return rep.Result(&c.emitted, autoscalerRunawayGauge.DeleteLabelValues,
		"autoscaler runaway detected: ", ", ")
}

func (c *autoscalerRunawayBreakerCheck) collectScalerTargets(
	ctx context.Context,
	log logr.Logger,
	rep *probefw.SweepReport,
) ([]autoscalerTargetRef, bool) {
	byTarget := map[string]autoscalerTargetRef{}
	hadErr := false

	hpas, hpaErr := c.AllHPAs(ctx)
	switch {
	case hpaErr == nil:
		for i := range hpas {
			hpa := &hpas[i]
			if hpa.DeletionTimestamp != nil {
				continue
			}
			ref := hpa.Spec.ScaleTargetRef
			if (ref.Kind != "Deployment" && ref.Kind != "StatefulSet") || ref.Name == "" {
				continue
			}
			scaler := "hpa"
			if isKEDAManagedHPA(hpa) {
				scaler = "keda"
			}
			tk := hpa.Namespace + "/" + ref.Kind + "/" + ref.Name
			if _, exists := byTarget[tk]; !exists || scaler == "keda" {
				byTarget[tk] = autoscalerTargetRef{
					ns: hpa.Namespace, kind: ref.Kind, name: ref.Name, scaler: scaler,
				}
			}
		}
	case kube.IsCRDAbsent(hpaErr) || apierrors.IsForbidden(hpaErr):
		log.V(1).Info("HPA list skipped", "error", hpaErr)
	default:
		rep.InfraErr(fmt.Errorf("list hpas: %w", hpaErr))
		hadErr = true
	}

	if c.Dyn != nil {
		sos, soErr := c.AllUnstructured(ctx, kube.GVRKedaScaledObject)
		switch {
		case soErr == nil:
			for i := range sos {
				so := &sos[i]
				if so.GetDeletionTimestamp() != nil {
					continue
				}
				name, ok := kube.NestedString(so.Object, "spec", "scaleTargetRef", "name")
				if !ok || name == "" {
					continue
				}
				kind, _ := kube.NestedString(so.Object, "spec", "scaleTargetRef", "kind")
				if kind == "" {
					kind = "Deployment"
				}
				if kind != "Deployment" && kind != "StatefulSet" {
					continue
				}
				tk := so.GetNamespace() + "/" + kind + "/" + name
				byTarget[tk] = autoscalerTargetRef{
					ns: so.GetNamespace(), kind: kind, name: name, scaler: "keda",
				}
			}
		case kube.IsCRDAbsent(soErr) || apierrors.IsForbidden(soErr):
			log.V(1).Info("KEDA ScaledObject list skipped", "error", soErr)
		default:
			rep.InfraErr(fmt.Errorf("list keda scaledobjects: %w", soErr))
			hadErr = true
		}
	}

	out := make([]autoscalerTargetRef, 0, len(byTarget))
	for _, t := range byTarget {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b autoscalerTargetRef) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.name, b.name)
	})
	return out, hadErr
}

func (c *autoscalerRunawayBreakerCheck) recordAndMinDesired(key string, desired int32, now time.Time) int32 {
	if c.replicaHistory == nil {
		c.replicaHistory = map[string][]replicaSample{}
	}
	cutoff := now.Add(-autoscalerSurgeWindow)
	prev := c.replicaHistory[key]
	kept := make([]replicaSample, 0, len(prev)+1)
	minDesired := desired
	for _, s := range prev {
		if s.at.Before(cutoff) {
			continue
		}
		kept = append(kept, s)
		if s.desired < minDesired {
			minDesired = s.desired
		}
	}
	kept = append(kept, replicaSample{at: now, desired: desired})
	c.replicaHistory[key] = kept
	return minDesired
}

func groupWorkloadPods(
	ctx context.Context,
	pods []corev1.Pod,
	rss []metav1.PartialObjectMetadata,
) (depPods, stsPods map[string][]*corev1.Pod) {
	rsToDep := make(map[string]string, len(rss))
	for i := range rss {
		rs := &rss[i]
		for _, ref := range rs.OwnerReferences {
			if ref.Kind == "Deployment" && ref.Name != "" {
				rsToDep[rs.Namespace+"/"+rs.Name] = rs.Namespace + "/" + ref.Name
				break
			}
		}
	}

	depPods = map[string][]*corev1.Pod{}
	stsPods = map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, p.UID) || p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		ctrl := metav1.GetControllerOf(p)
		if ctrl == nil {
			continue
		}
		switch ctrl.Kind {
		case "ReplicaSet":
			if dk := rsToDep[p.Namespace+"/"+ctrl.Name]; dk != "" {
				depPods[dk] = append(depPods[dk], p)
			}
		case "StatefulSet":
			sk := p.Namespace + "/" + ctrl.Name
			stsPods[sk] = append(stsPods[sk], p)
		}
	}
	return depPods, stsPods
}

func (c *autoscalerRunawayBreakerCheck) countReadyAndFailingPods(
	pods []*corev1.Pod,
	now time.Time,
	pendingLive map[string]bool,
) (ready, failing int) {
	for _, p := range pods {
		if kube.PodReadyCond(p) {
			ready++
			continue
		}
		if c.podIsRunawayFailing(p, now, pendingLive) {
			failing++
		}
	}
	return ready, failing
}

func (c *autoscalerRunawayBreakerCheck) podIsRunawayFailing(
	p *corev1.Pod,
	now time.Time,
	pendingLive map[string]bool,
) bool {
	if p.Status.Phase == corev1.PodPending {
		if !p.CreationTimestamp.IsZero() {
			return now.Sub(p.CreationTimestamp.Time) >= autoscalerPendingMinAge
		}
		key := p.Namespace + "/" + p.Name
		if pendingLive != nil {
			pendingLive[key] = true
		}
		return probefw.Persisted(&c.pendingSeen, key, now, autoscalerPendingMinAge, logr.Discard())
	}
	for _, cs := range p.Status.InitContainerStatuses {
		if containerStatusIsCrashOrOOM(cs) {
			return true
		}
	}
	for _, cs := range p.Status.ContainerStatuses {
		if containerStatusIsCrashOrOOM(cs) {
			return true
		}
	}
	return false
}

func containerStatusIsCrashOrOOM(cs corev1.ContainerStatus) bool {
	if w := cs.State.Waiting; w != nil && (w.Reason == "CrashLoopBackOff" || w.Reason == "OOMKilled") {
		return true
	}
	if t := cs.State.Terminated; t != nil && t.Reason == "OOMKilled" {
		return true
	}
	if t := cs.LastTerminationState.Terminated; t != nil && t.Reason == "OOMKilled" {
		return true
	}
	return false
}

func (c *autoscalerRunawayBreakerCheck) emitRunawayEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []autoscalerRunawayFinding,
) {
	emitted := 0
	for _, f := range findings {
		if emitted >= autoscalerMaxEventsPerSweep {
			log.Info("SKIP rest: autoscaler-runaway-breaker event cap reached",
				"cap", autoscalerMaxEventsPerSweep)
			break
		}
		cooldownKey := "runaway." + f.ref.ns + "." + f.ref.kind + "." + f.ref.name
		note := fmt.Sprintf(
			"%s %s/%s (%s) surged %d->%d replicas within %s while Ready=%d/%d (<30%%) and %d/%d pods in CrashLoopBackOff/OOMKilled/Pending",
			f.ref.kind, f.ref.ns, f.ref.name, f.ref.scaler,
			f.minDesired, f.desired, autoscalerSurgeWindow,
			f.readyPods, f.desired, f.failingPods, f.totalPods)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, autoscalerEventCooldown, now, kube.WarningEvent{
			Namespace: f.ref.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.ref.kind,
				Namespace:  f.ref.ns,
				Name:       f.ref.name,
				UID:        f.uid,
			},
			Reason:            autoscalerEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerRunawayBreaker),
		}) {
			emitted++
		}
	}
}

func (c *autoscalerRunawayBreakerCheck) maybePauseRunawayDeployments(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []autoscalerRunawayFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)
	paused := 0
	dirty := false
	for _, f := range findings {
		if paused >= autoscalerMaxBreaksPerSweep {
			log.Info("SKIP rest: autoscaler-runaway-breaker pause cap reached",
				"cap", autoscalerMaxBreaksPerSweep)
			break
		}
		if f.dep == nil || f.dep.Spec.Paused {
			continue
		}
		if kube.EffectiveAnno(ctx, f.dep, annoAutoscalerRunawayExempt) == "true" {
			continue
		}
		optIn := strings.EqualFold(kube.EffectiveAnno(ctx, f.dep, annoAutoscalerRunawayOptIn), "true")
		if !c.breakEnabled && !optIn {
			continue
		}
		if probefw.IsProtectedSystemNamespace(f.dep.Namespace) || probefw.IsDBQuorumWorkload(f.dep.Spec.Template.Labels) {
			log.Info("skip autoscaler runaway pause on protected/DB workload",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, f.dep.Namespace+"/"+f.dep.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, ck, autoscalerHealCooldown, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
			return
		case !proceed:
			continue
		}

		if !heal.FluxPatchGate(autoscalerRunawayRestoreMode, f.dep, "deployment/"+f.dep.Namespace+"/"+f.dep.Name, now) {
			heal.RefundGrant(now)
			log.Info("DEFER: FluxPatchGate denied runaway pause patch",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoAutoscalerRunawayPaused: now.UTC().Format(time.RFC3339)},
			map[string]any{"spec": map[string]any{"paused": true}},
		)
		if err != nil {
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           f.dep,
			Action:        "pause-runaway-deployment",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.AppsV1().Deployments(f.dep.Namespace).Patch(
				pctx, f.dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("WARN: Deployment runaway pause patch forbidden",
					"deployment", f.dep.Namespace+"/"+f.dep.Name, "error", perr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(perr, "Deployment runaway pause patch failed",
				"deployment", f.dep.Namespace+"/"+f.dep.Name)
			continue
		}
		if !executed {
			continue
		}

		c.Heals.Stamp(ck, now)
		kube.RecordAnnoPatch(ctx, f.dep, patch)
		dirty = true
		paused++
		log.Info("ACTION: paused runaway autoscaled Deployment",
			"deployment", f.dep.Namespace+"/"+f.dep.Name,
			"scaler", f.ref.scaler, "desired", f.desired)
	}
	if dirty {
		c.InvalidateDeployments(ctx)
	}
}

func (c *autoscalerRunawayBreakerCheck) maybeAutoUnpauseDeployments(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	deps []appsv1.Deployment,
	depPods map[string][]*corev1.Pod,
	pendingLive map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerRunawayBreaker)
	dirty := false
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil || !dep.Spec.Paused {
			continue
		}
		if kube.EffectiveAnno(ctx, dep, annoAutoscalerRunawayPaused) == "" {
			continue
		}

		desired := ptr.Deref(dep.Spec.Replicas, 1)
		wPods := depPods[dep.Namespace+"/"+dep.Name]
		readyCount, failingCount := c.countReadyAndFailingPods(wPods, now, pendingLive)
		recovered := desired <= 0 || (len(wPods) > 0 && readyCount*2 >= int(desired) && failingCount == 0)
		if !recovered {
			continue
		}

		ck := probefw.SelfHealKey(CheckNameAutoscalerRunawayBreaker, "restore/"+dep.Namespace+"/"+dep.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, nil, ck, 0, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
			return
		case !proceed:
			continue
		}

		if !heal.FluxPatchGate(autoscalerRunawayRestoreMode, dep, "deployment/"+dep.Namespace+"/"+dep.Name, now) {
			heal.RefundGrant(now)
			log.Info("DEFER: FluxPatchGate denied runaway restore unpause patch",
				"deployment", dep.Namespace+"/"+dep.Name)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{annoAutoscalerRunawayPaused: nil},
			map[string]any{"spec": map[string]any{"paused": false}},
		)
		if err != nil {
			heal.RefundGrant(now)
			metrics.IncError(c.Name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           dep,
			Action:        "unpause-recovered-deployment",
			Now:           now,
			BudgetGranted: true,
		}, func(pctx context.Context) error {
			_, err := c.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.V(1).Info("WARN: Deployment runaway unpause patch forbidden",
					"deployment", dep.Namespace+"/"+dep.Name, "error", perr)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(perr, "Deployment runaway unpause patch failed",
				"deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if !executed {
			continue
		}

		kube.RecordAnnoPatch(ctx, dep, patch)
		dirty = true
		log.Info("ACTION: auto-unpaused recovered Deployment after autoscaler runaway",
			"deployment", dep.Namespace+"/"+dep.Name,
			"ready", readyCount, "desired", desired)
	}
	if dirty {
		c.InvalidateDeployments(ctx)
	}
}
