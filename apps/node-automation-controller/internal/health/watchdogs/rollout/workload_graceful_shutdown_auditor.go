// workload_graceful_shutdown_auditor.go — health check
// "workload-graceful-shutdown-auditor": HeavyCadence, observe-only audit of
// externally/traffic-exposed Deployments and StatefulSets (backing any Ingress,
// Gateway HTTPRoute/GRPCRoute, or LoadBalancer/NodePort Service) for three
// graceful-shutdown hazards:
//   - missing_prestop: container lacks Lifecycle.PreStop (supports opt-out
//     annotation passiontech.dev/graceful-shutdown-exempt: "true");
//   - prestop_exceeds_grace: parsed preStop sleep duration >=
//     terminationGracePeriodSeconds (default 30s when nil);
//   - failed_prestop_hook: recent FailedPreStopHook Warning Events on the
//     workload's pods (e.g. distroless images missing sh/sleep).
//
// Emits node_automation_workload_graceful_shutdown_hazard{namespace,workload,reason}
// and deduped Warning Events on the backing Deployment/StatefulSet.
//
// SYMBOL HYGIENE: package-private symbols use the gracefulShutdown* prefix.
package rollout

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameWorkloadGracefulShutdownAuditor is the registry check name for
	// workload-graceful-shutdown-auditor.
	CheckNameWorkloadGracefulShutdownAuditor = "workload-graceful-shutdown-auditor"

	gracefulShutdownReasonMissingPreStop      = "missing_prestop"
	gracefulShutdownReasonPreStopExceedsGrace = "prestop_exceeds_grace"
	gracefulShutdownReasonFailedPreStopHook   = "failed_prestop_hook"

	gracefulShutdownExemptAnno         = "passiontech.dev/graceful-shutdown-exempt"
	gracefulShutdownDefaultGrace       = 30 * time.Second
	gracefulShutdownFailedEventWindow  = 30 * time.Minute
	gracefulShutdownEventSkewTolerance = time.Minute
	gracefulShutdownEventCooldown      = 30 * time.Minute
	gracefulShutdownMaxEvents          = 20
	gracefulShutdownEventReason        = "GracefulShutdownHazard"
)

var gracefulShutdownHazardGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_workload_graceful_shutdown_hazard",
	Help: "1 while an externally exposed Deployment or StatefulSet has a graceful-shutdown hazard (missing_prestop, prestop_exceeds_grace, failed_prestop_hook).",
}, []string{"namespace", "workload", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(gracefulShutdownHazardGauge)
}

type gracefulShutdownWorkload struct {
	kind           string // "Deployment" or "StatefulSet"
	apiVersion     string
	ns             string
	name           string
	uid            types.UID
	exempt         bool
	podSpec        corev1.PodSpec
	templateLabels map[string]string
}

type gracefulShutdownFinding struct {
	wl     gracefulShutdownWorkload
	reason string
	detail string
}

type workloadGracefulShutdownAuditorCheck struct {
	*probefw.Deps

	cadence       probefw.HeavyCadence
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewWorkloadGracefulShutdownAuditorCheck constructs the
// workload-graceful-shutdown-auditor HeavyCadence check.
func NewWorkloadGracefulShutdownAuditorCheck(d *probefw.Deps) probefw.Check {
	return &workloadGracefulShutdownAuditorCheck{
		Deps: d,
		cadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameWorkloadGracefulShutdownAuditor,
		},
	}
}

func (c *workloadGracefulShutdownAuditorCheck) Run(ctx context.Context) probefw.Result {
	now := c.Now()
	if c.cadence.StaggerKey == "" {
		c.cadence.StaggerKey = CheckNameWorkloadGracefulShutdownAuditor
	}
	return c.cadence.RunIn(ctx, now, func() probefw.Result {
		return c.runAudit(ctx, now)
	})
}

func (c *workloadGracefulShutdownAuditorCheck) runAudit(ctx context.Context, now time.Time) probefw.Result {
	log := logf.FromContext(ctx)
	c.eventCooldown.PruneExpired(now, gracefulShutdownEventCooldown)

	var rep probefw.SweepReport

	svcs, err := c.AllServices(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "service list error")
		rep.InfraErr(fmt.Errorf("list services: %w", err))
		return rep.Result(&c.emitted, gracefulShutdownHazardGauge.DeleteLabelValues,
			"graceful shutdown hazard: ", ", ")
	}
	deps, err := c.AllDeployments(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "deployment list error")
		rep.InfraErr(fmt.Errorf("list deployments: %w", err))
		return rep.Result(&c.emitted, gracefulShutdownHazardGauge.DeleteLabelValues,
			"graceful shutdown hazard: ", ", ")
	}
	stss, err := c.AllStatefulSets(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "statefulset list error")
		rep.InfraErr(fmt.Errorf("list statefulsets: %w", err))
		return rep.Result(&c.emitted, gracefulShutdownHazardGauge.DeleteLabelValues,
			"graceful shutdown hazard: ", ", ")
	}

	exposedSvcKeys := map[string]bool{}
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil {
			continue
		}
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer || svc.Spec.Type == corev1.ServiceTypeNodePort {
			exposedSvcKeys[svc.Namespace+"/"+svc.Name] = true
		}
	}

	exposureBlocked := false
	ingresses, ingErr := c.AllIngresses(ctx)
	switch {
	case ingErr == nil:
		for i := range ingresses {
			gracefulShutdownCollectIngressServices(&ingresses[i], exposedSvcKeys)
		}
	case kube.IsCRDAbsent(ingErr) || apierrors.IsForbidden(ingErr):
	default:
		exposureBlocked = true
		rep.InfraErr(fmt.Errorf("list ingresses: %w", ingErr))
	}

	if c.Dyn != nil {
		for _, gvr := range []schema.GroupVersionResource{kube.GVRHTTPRoute, kube.GVRGRPCRoute} {
			routes, rErr := c.AllUnstructured(ctx, gvr)
			switch {
			case rErr == nil:
				for i := range routes {
					gracefulShutdownCollectRouteServices(&routes[i], exposedSvcKeys)
				}
			case kube.IsCRDAbsent(rErr) || apierrors.IsForbidden(rErr):
			default:
				exposureBlocked = true
				rep.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, rErr))
			}
		}
	}

	svcsByNS := map[string][]*corev1.Service{}
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || len(svc.Spec.Selector) == 0 {
			continue
		}
		if exposedSvcKeys[svc.Namespace+"/"+svc.Name] {
			svcsByNS[svc.Namespace] = append(svcsByNS[svc.Namespace], svc)
		}
	}

	exposedWLs := map[string]gracefulShutdownWorkload{}
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil || (dep.Spec.Replicas != nil && *dep.Spec.Replicas == 0) {
			continue
		}
		if !gracefulShutdownMatchesAnyService(svcsByNS[dep.Namespace], dep.Spec.Template.Labels) {
			continue
		}
		wlKey := "Deployment/" + dep.Namespace + "/" + dep.Name
		exposedWLs[wlKey] = gracefulShutdownWorkload{
			kind:           "Deployment",
			apiVersion:     "apps/v1",
			ns:             dep.Namespace,
			name:           dep.Name,
			uid:            dep.UID,
			exempt:         gracefulShutdownIsExempt(dep.Annotations, dep.Spec.Template.Annotations),
			podSpec:        dep.Spec.Template.Spec,
			templateLabels: dep.Spec.Template.Labels,
		}
	}
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || (sts.Spec.Replicas != nil && *sts.Spec.Replicas == 0) {
			continue
		}
		if !gracefulShutdownMatchesAnyService(svcsByNS[sts.Namespace], sts.Spec.Template.Labels) {
			continue
		}
		wlKey := "StatefulSet/" + sts.Namespace + "/" + sts.Name
		exposedWLs[wlKey] = gracefulShutdownWorkload{
			kind:           "StatefulSet",
			apiVersion:     "apps/v1",
			ns:             sts.Namespace,
			name:           sts.Name,
			uid:            sts.UID,
			exempt:         gracefulShutdownIsExempt(sts.Annotations, sts.Spec.Template.Annotations),
			podSpec:        sts.Spec.Template.Spec,
			templateLabels: sts.Spec.Template.Labels,
		}
	}

	var findings []gracefulShutdownFinding
	emittedKeys := map[string]bool{}
	recordFinding := func(wl gracefulShutdownWorkload, reason, detail string) {
		tupleKey := wl.ns + "/" + wl.name + "/" + reason
		if emittedKeys[tupleKey] {
			return
		}
		emittedKeys[tupleKey] = true
		rep.Emit(gracefulShutdownHazardGauge, tupleKey,
			[]string{wl.ns, wl.name, reason},
			fmt.Sprintf("%s/%s (%s: %s)", wl.ns, wl.name, reason, detail))
		findings = append(findings, gracefulShutdownFinding{
			wl:     wl,
			reason: reason,
			detail: detail,
		})
	}

	for _, wl := range exposedWLs {
		if !wl.exempt {
			if missingContainer, missing := gracefulShutdownMissingPreStop(wl.podSpec); missing {
				recordFinding(wl, gracefulShutdownReasonMissingPreStop,
					fmt.Sprintf("container %q lacks lifecycle.preStop", missingContainer))
			}
		}
		if ctName, sleepDur, graceDur, exceeds := gracefulShutdownPreStopExceedsGrace(wl.podSpec); exceeds {
			recordFinding(wl, gracefulShutdownReasonPreStopExceedsGrace,
				fmt.Sprintf("container %q preStop sleep %s >= terminationGracePeriodSeconds %s", ctName, sleepDur, graceDur))
		}
	}

	events, evErr := c.AllEvents(ctx)
	if evErr != nil {
		if !apierrors.IsForbidden(evErr) {
			rep.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
		// Carry any previously flagged failed_prestop_hook series on event read error.
		rep.CarryLedgerWhere(&c.emitted, "events list failed", func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == gracefulShutdownReasonFailedPreStopHook
		})
	} else if len(exposedWLs) > 0 {
		failedWLs := c.findFailedPreStopWorkloads(ctx, events, exposedWLs, now)
		for wlKey, podName := range failedWLs {
			wl := exposedWLs[wlKey]
			recordFinding(wl, gracefulShutdownReasonFailedPreStopHook,
				"recent FailedPreStopHook event on pod "+podName)
		}
	}

	if exposureBlocked {
		// Re-assert previously held tuples for workloads we could not confirm
		// unexposed because Ingress or Route listing failed transiently.
		for k, lv := range c.emitted.Last() {
			if !emittedKeys[k] {
				rep.Carry(k, lv)
			}
		}
	}

	slices.SortFunc(findings, func(a, b gracefulShutdownFinding) int {
		if x := cmp.Compare(a.wl.ns, b.wl.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.wl.name, b.wl.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	eventsEmitted := 0
	for _, f := range findings {
		if eventsEmitted >= gracefulShutdownMaxEvents {
			log.Info("SKIP rest: workload-graceful-shutdown-auditor event cap reached",
				"cap", gracefulShutdownMaxEvents)
			break
		}
		if c.emitWarningEvent(ctx, log, now, f) {
			eventsEmitted++
		}
	}

	return rep.Result(&c.emitted, gracefulShutdownHazardGauge.DeleteLabelValues,
		"graceful shutdown hazard: ", ", ")
}

func gracefulShutdownCollectIngressServices(ing *networkingv1.Ingress, out map[string]bool) {
	if ing.DeletionTimestamp != nil {
		return
	}
	if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil && ing.Spec.DefaultBackend.Service.Name != "" {
		out[ing.Namespace+"/"+ing.Spec.DefaultBackend.Service.Name] = true
	}
	for i := range ing.Spec.Rules {
		rule := &ing.Spec.Rules[i]
		if rule.HTTP == nil {
			continue
		}
		for j := range rule.HTTP.Paths {
			p := &rule.HTTP.Paths[j]
			if p.Backend.Service != nil && p.Backend.Service.Name != "" {
				out[ing.Namespace+"/"+p.Backend.Service.Name] = true
			}
		}
	}
}

func gracefulShutdownCollectRouteServices(route *unstructured.Unstructured, out map[string]bool) {
	if route.GetDeletionTimestamp() != nil {
		return
	}
	rules, ok := kube.NestedSlice(route.Object, "spec", "rules")
	if !ok {
		return
	}
	for _, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		refs, ok := kube.NestedSlice(rm, "backendRefs")
		if !ok {
			continue
		}
		for _, b := range refs {
			bm, ok := b.(map[string]any)
			if !ok {
				continue
			}
			group, _ := kube.NestedString(bm, "group")
			kind, _ := kube.NestedString(bm, "kind")
			if (group != "" && group != "core") || (kind != "" && kind != "Service") {
				continue
			}
			name, _ := kube.NestedString(bm, "name")
			if name == "" {
				continue
			}
			ns, _ := kube.NestedString(bm, "namespace")
			if ns == "" {
				ns = route.GetNamespace()
			}
			out[ns+"/"+name] = true
		}
	}
}

func gracefulShutdownMatchesAnyService(svcs []*corev1.Service, templateLabels map[string]string) bool {
	for _, svc := range svcs {
		if gracefulShutdownSelectorMatches(svc.Spec.Selector, templateLabels) {
			return true
		}
	}
	return false
}

func gracefulShutdownSelectorMatches(sel, labels map[string]string) bool {
	if len(sel) == 0 {
		return false
	}
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func gracefulShutdownIsExempt(wlAnnos, tplAnnos map[string]string) bool {
	for _, m := range []map[string]string{wlAnnos, tplAnnos} {
		if strings.EqualFold(strings.TrimSpace(m[gracefulShutdownExemptAnno]), "true") {
			return true
		}
	}
	return false
}

func gracefulShutdownMissingPreStop(spec corev1.PodSpec) (string, bool) {
	for i := range spec.Containers {
		ct := &spec.Containers[i]
		if ct.Lifecycle == nil || ct.Lifecycle.PreStop == nil {
			return ct.Name, true
		}
	}
	return "", false
}

func gracefulShutdownPreStopExceedsGrace(spec corev1.PodSpec) (container string, sleepDur, graceDur time.Duration, exceeds bool) {
	graceDur = gracefulShutdownDefaultGrace
	if spec.TerminationGracePeriodSeconds != nil {
		graceDur = time.Duration(*spec.TerminationGracePeriodSeconds) * time.Second
	}
	checkContainers := func(list []corev1.Container, onlyNative bool) (string, time.Duration, bool) {
		for i := range list {
			ct := &list[i]
			if onlyNative && !kube.IsNativeSidecarContainer(*ct) {
				continue
			}
			if ct.Lifecycle == nil || ct.Lifecycle.PreStop == nil {
				continue
			}
			dur, ok := gracefulShutdownParsePreStopSleep(ct.Lifecycle.PreStop)
			if ok && dur >= graceDur {
				return ct.Name, dur, true
			}
		}
		return "", 0, false
	}
	if name, dur, ok := checkContainers(spec.Containers, false); ok {
		return name, dur, graceDur, true
	}
	if name, dur, ok := checkContainers(spec.InitContainers, true); ok {
		return name, dur, graceDur, true
	}
	return "", 0, graceDur, false
}

func gracefulShutdownParsePreStopSleep(h *corev1.LifecycleHandler) (time.Duration, bool) {
	if h == nil {
		return 0, false
	}
	if h.Sleep != nil {
		return time.Duration(h.Sleep.Seconds) * time.Second, true
	}
	if h.Exec == nil || len(h.Exec.Command) == 0 {
		return 0, false
	}
	cmd := h.Exec.Command
	base0 := filepath.Base(cmd[0])
	if base0 == "sleep" {
		if len(cmd) >= 2 {
			if d, ok := gracefulShutdownParseDurationToken(cmd[1]); ok {
				return d, true
			}
		}
		return 0, false
	}
	// Shell wrapper (e.g. ["sh", "-c", "sleep 35"]) or arbitrary command slice.
	var total time.Duration
	found := false
	for _, arg := range cmd {
		d, ok := gracefulShutdownScanShellSleep(arg)
		if ok {
			total += d
			found = true
		}
	}
	return total, found
}

func gracefulShutdownScanShellSleep(script string) (time.Duration, bool) {
	// Split on shell command separators while keeping whitespace tokens intact.
	replaced := strings.NewReplacer(";", " ", "&&", " ", "||", " ", "|", " ", "\n", " ", "\t", " ").Replace(script)
	fields := strings.Fields(replaced)
	var total time.Duration
	found := false
	for i := 0; i < len(fields)-1; i++ {
		if filepath.Base(fields[i]) == "sleep" {
			if d, ok := gracefulShutdownParseDurationToken(fields[i+1]); ok {
				total += d
				found = true
			}
		}
	}
	return total, found
}

func gracefulShutdownParseDurationToken(tok string) (time.Duration, bool) {
	tok = strings.TrimSpace(strings.Trim(tok, `"'`))
	if tok == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(tok); err == nil && d >= 0 {
		return d, true
	}
	if secs, err := strconv.ParseFloat(tok, 64); err == nil && secs >= 0 {
		return time.Duration(secs * float64(time.Second)), true
	}
	return 0, false
}

func (c *workloadGracefulShutdownAuditorCheck) findFailedPreStopWorkloads(
	ctx context.Context,
	events []corev1.Event,
	exposedWLs map[string]gracefulShutdownWorkload,
	now time.Time,
) map[string]string {
	var (
		podsLoaded bool
		podByKey   map[string]*corev1.Pod
		rsOwner    map[string]string
	)
	out := map[string]string{}

	for i := range events {
		ev := &events[i]
		if ev.Reason != "FailedPreStopHook" {
			continue
		}
		if ev.Type != "" && ev.Type != corev1.EventTypeWarning {
			continue
		}
		if ev.InvolvedObject.Kind != "Pod" || ev.InvolvedObject.Name == "" {
			continue
		}
		evTime := kube.EventTime(ev)
		if evTime.IsZero() {
			continue
		}
		age := now.Sub(evTime)
		if age < -gracefulShutdownEventSkewTolerance || age > gracefulShutdownFailedEventWindow {
			continue
		}

		if !podsLoaded {
			podsLoaded = true
			podByKey = map[string]*corev1.Pod{}
			if pods, err := c.AllPods(ctx); err == nil {
				for j := range pods {
					podByKey[pods[j].Namespace+"/"+pods[j].Name] = &pods[j]
				}
			}
			rsOwner = map[string]string{}
			if rss, err := c.AllReplicaSets(ctx); err == nil {
				for j := range rss {
					for _, ref := range rss[j].OwnerReferences {
						if ref.Controller != nil && *ref.Controller && ref.Kind == "Deployment" {
							rsOwner[rss[j].Namespace+"/"+rss[j].Name] = ref.Name
							break
						}
					}
				}
			}
		}

		ns := cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace)
		podName := ev.InvolvedObject.Name
		wlKey := gracefulShutdownResolveEventWorkload(ns, podName, podByKey, rsOwner, exposedWLs)
		if wlKey != "" {
			if _, ok := out[wlKey]; !ok {
				out[wlKey] = podName
			}
		}
	}
	return out
}

func gracefulShutdownResolveEventWorkload(
	ns string,
	podName string,
	podByKey map[string]*corev1.Pod,
	rsOwner map[string]string,
	exposedWLs map[string]gracefulShutdownWorkload,
) string {
	if pod := podByKey[ns+"/"+podName]; pod != nil {
		if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
			switch ref.Kind {
			case "ReplicaSet":
				depName := rsOwner[ns+"/"+ref.Name]
				if depName == "" {
					depName = kube.DeploymentFromReplicaSetName(ref.Name)
				}
				if depName != "" {
					k := "Deployment/" + ns + "/" + depName
					if _, ok := exposedWLs[k]; ok {
						return k
					}
				}
			case "StatefulSet":
				k := "StatefulSet/" + ns + "/" + ref.Name
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
		}
	}
	// Fallback when pod already terminated/disappeared: match <sts>-<ordinal>
	// or Deployment pod <dep>-<rsHash>-<podHash>.
	if idx := strings.LastIndexByte(podName, '-'); idx > 0 {
		prefix := podName[:idx]
		if _, digitsErr := strconv.Atoi(podName[idx+1:]); digitsErr == nil {
			k := "StatefulSet/" + ns + "/" + prefix
			if _, ok := exposedWLs[k]; ok {
				return k
			}
		}
		if rsName := kube.DeploymentFromReplicaSetName(podName); rsName != "" {
			if depName := rsOwner[ns+"/"+rsName]; depName != "" {
				k := "Deployment/" + ns + "/" + depName
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
			if depName := kube.DeploymentFromReplicaSetName(rsName); depName != "" {
				k := "Deployment/" + ns + "/" + depName
				if _, ok := exposedWLs[k]; ok {
					return k
				}
			}
		}
	}
	return ""
}

func (c *workloadGracefulShutdownAuditorCheck) emitWarningEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f gracefulShutdownFinding,
) bool {
	cdKey := "gracefulshutdown." + f.wl.ns + "." + f.wl.name + "." + f.reason
	note := fmt.Sprintf("%s %s/%s graceful-shutdown hazard (%s): %s",
		f.wl.kind, f.wl.ns, f.wl.name, f.reason, f.detail)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, gracefulShutdownEventCooldown, now, kube.WarningEvent{
		Namespace: f.wl.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.wl.apiVersion,
			Kind:       f.wl.kind,
			Namespace:  f.wl.ns,
			Name:       f.wl.name,
			UID:        f.wl.uid,
		},
		Reason:            gracefulShutdownEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameWorkloadGracefulShutdownAuditor),
	})
}
