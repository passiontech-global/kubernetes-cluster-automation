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
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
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
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, gracefulShutdownEventCooldown, gracefulShutdownMaxEvents, cmp.Or(c.Name, CheckNameWorkloadGracefulShutdownAuditor), now)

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
		for _, gvr := range []schema.GroupVersionResource{k8smeta.GVRHTTPRoute, k8smeta.GVRGRPCRoute} {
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

	for _, f := range findings {
		if em.Capped() {
			break
		}
		c.emitWarningEvent(ctx, em, f)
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
	rules, ok := k8smeta.NestedSlice(route.Object, "spec", "rules")
	if !ok {
		return
	}
	for _, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		refs, ok := k8smeta.NestedSlice(rm, "backendRefs")
		if !ok {
			continue
		}
		for _, b := range refs {
			bm, ok := b.(map[string]any)
			if !ok {
				continue
			}
			group, _ := k8smeta.NestedString(bm, "group")
			kind, _ := k8smeta.NestedString(bm, "kind")
			if (group != "" && group != "core") || (kind != "" && kind != "Service") {
				continue
			}
			name, _ := k8smeta.NestedString(bm, "name")
			if name == "" {
				continue
			}
			ns, _ := k8smeta.NestedString(bm, "namespace")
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
