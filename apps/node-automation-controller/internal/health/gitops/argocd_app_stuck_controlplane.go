// argocd_app_stuck_controlplane.go — Wave 19 #12 strictly observe-only
// ArgoCD control-plane & webhook posture extensions for argocd-app-stuck:
//  1. HeavyCadence posture check when an argocd-server Service is externally
//     exposed (LoadBalancer, Ingress, or Gateway API route): inspects
//     argocd-secret KEY NAMES ONLY (never reads or logs secret values;
//     gracefully skips on 403) for at least one webhook.*.secret key ->
//     node_automation_argocd_webhook_unauthenticated + Warning Event.
//  2. Detects argocd-server / argocd-application-controller repeated panics
//     or OOMKilled restarts (>=3 restarts within 15m) plus Prometheus
//     workqueue depth / reconcile saturation (workqueue_depth,
//     argocd_app_reconcile_count) -> node_automation_argocd_controlplane_degraded
//     + Warning Event.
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
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	argocdWebhookEventCooldown       = 6 * time.Hour
	argocdControlPlaneEventCooldown  = 30 * time.Minute
	argocdRestartBurstWindow         = 15 * time.Minute
	argocdRestartBurstMinCount       = 3
	argocdWebhookEventReason         = "ArgoCDWebhookUnauthenticated"
	argocdControlPlaneEventReason    = "ArgoCDControlPlaneDegraded"
	argocdReasonOOMKilledLoop        = "oomkilled_loop"
	argocdReasonPanicCrashLoop       = "panic_crash_loop"
	argocdReasonWorkqueueSaturated   = "workqueue_saturated"
	argocdWorkqueueDepthQuery        = `workqueue_depth{name=~".*argocd.*|app_reconciliation_queue|app_operation_processing_queue"} >= 100`
	argocdAppReconcileRateBurstQuery = `sum by (namespace) (rate(argocd_app_reconcile_count[5m])) >= 50`
)

var (
	argoCDWebhookUnauthenticatedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_argocd_webhook_unauthenticated",
		Help: "1 while an externally exposed argocd-server Service has no webhook.*.secret key configured in argocd-secret (observe-only).",
	}, []string{"namespace", "service"})

	argoCDControlPlaneDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_argocd_controlplane_degraded",
		Help: "1 while argocd-server or argocd-application-controller exhibits repeated panics/OOMKilled restarts (>=3 in 15m) or workqueue saturation (observe-only).",
	}, []string{"namespace", "target", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		argoCDWebhookUnauthenticatedGauge,
		argoCDControlPlaneDegradedGauge,
	)
}

type argoWebhookFinding struct {
	namespace string
	service   string
	detail    string
}

type argoRestartPoint struct {
	at    time.Time
	count int32
}

func (p *argoCDAppStuckCheck) auditArgoCDControlPlaneAndWebhook(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
) string {
	p.webhookEventCooldown.PruneExpired(now, argocdWebhookEventCooldown)
	p.controlPlaneEventCooldown.PruneExpired(now, argocdControlPlaneEventCooldown)

	var whRep, cpRep probefw.SweepReport
	var notes []string

	// 1. HeavyCadence webhook authentication posture check (observe-only).
	if p.webhookCadence.Interval <= 0 {
		p.webhookCadence = probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameArgoCDAppStuck + "-webhook",
		}
	}
	carriedWebhook := false
	if due, _ := p.webhookCadence.DueIn(ctx, now); due {
		findings, ok := p.scanArgoCDWebhookPosture(ctx, log)
		if ok {
			p.lastWebhookFindings = findings
			p.webhookCadence.Record(now, probefw.Result{Pass: true})
		} else {
			carriedWebhook = true
			whRep.CarryLedger(&p.webhookEmitted, "argocd webhook posture check inconclusive")
			notes = append(notes, whRep.Findings()...)
		}
	}
	if !carriedWebhook {
		whEM := k8sevents.NewEventEmitter(p.CS, log, &p.webhookEventCooldown, argocdWebhookEventCooldown,
			10, cmp.Or(p.Name, CheckNameArgoCDAppStuck), now)
		for _, f := range p.lastWebhookFindings {
			k := f.namespace + "/" + f.service
			whRep.Emit(argoCDWebhookUnauthenticatedGauge, k, []string{f.namespace, f.service},
				fmt.Sprintf("argocd webhook unauthenticated %s/%s (%s)", f.namespace, f.service, f.detail))
			notes = append(notes, fmt.Sprintf("argocd webhook unauthenticated %s/%s (%s)", f.namespace, f.service, f.detail))
			whEM.Emit(ctx, "argocd-webhook/"+k, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("argocd-webhook."+f.service, k, now),
				Namespace: f.namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  f.namespace,
					Name:       f.service,
				},
				Reason: argocdWebhookEventReason,
				Note:   fmt.Sprintf("Externally exposed argocd-server Service %s/%s has unauthenticated /api/webhook: %s", f.namespace, f.service, f.detail),
			})
		}
	}
	whRep.Close(&p.webhookEmitted, argoCDWebhookUnauthenticatedGauge.DeleteLabelValues)

	// 2. argocd-server / argocd-application-controller panic/OOMKilled bursts + workqueue saturation.
	cpNotes := p.scanArgoCDControlPlaneHealth(ctx, log, now, &cpRep)
	notes = append(notes, cpNotes...)
	cpRep.Close(&p.controlPlaneEmitted, argoCDControlPlaneDegradedGauge.DeleteLabelValues)

	if len(notes) == 0 {
		return ""
	}
	slices.Sort(notes)
	notes = slices.Compact(notes)
	return strings.Join(notes, "; ")
}

func (p *argoCDAppStuckCheck) scanArgoCDWebhookPosture(
	ctx context.Context,
	log logr.Logger,
) ([]argoWebhookFinding, bool) {
	svcs, err := p.AllServices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return nil, true
		}
		log.V(1).Info("WARN: list services failed during argocd webhook posture audit", "error", err)
		return nil, false
	}

	var argoSvcs []*corev1.Service
	for i := range svcs {
		if isArgoCDServerService(&svcs[i]) {
			argoSvcs = append(argoSvcs, &svcs[i])
		}
	}
	if len(argoSvcs) == 0 {
		return nil, true
	}

	exposedRefs := p.collectExternallyExposedServices(ctx)
	var findings []argoWebhookFinding
	for _, svc := range argoSvcs {
		key := svc.Namespace + "/" + svc.Name
		exposed := svc.Spec.Type == corev1.ServiceTypeLoadBalancer ||
			len(svc.Status.LoadBalancer.Ingress) > 0 ||
			exposedRefs[key]
		if !exposed {
			continue
		}

		sec, serr := p.GetSecret(ctx, svc.Namespace, "argocd-secret")
		if serr != nil {
			if apierrors.IsForbidden(serr) {
				// Graceful skip on 403 — never false-alert when RBAC restricts Secret access.
				continue
			}
			if apierrors.IsNotFound(serr) {
				findings = append(findings, argoWebhookFinding{
					namespace: svc.Namespace,
					service:   svc.Name,
					detail:    "argocd-secret not found",
				})
				continue
			}
			log.V(1).Info("WARN: get argocd-secret failed during webhook posture audit",
				"namespace", svc.Namespace, "error", serr)
			return nil, false
		}
		if sec == nil {
			continue
		}
		if !hasArgoWebhookSecretKeyName(sec) {
			findings = append(findings, argoWebhookFinding{
				namespace: svc.Namespace,
				service:   svc.Name,
				detail:    "no webhook.*.secret key configured in argocd-secret",
			})
		}
	}
	return findings, true
}

func isArgoCDServerService(svc *corev1.Service) bool {
	if svc == nil || svc.DeletionTimestamp != nil {
		return false
	}
	if svc.Name == "argocd-server" {
		return true
	}
	return svc.Labels["app.kubernetes.io/name"] == "argocd-server"
}

// hasArgoWebhookSecretKeyName inspects ONLY the key names of argocd-secret
// (never reading or logging secret values) to verify at least one
// webhook.<provider>.secret key is configured.
func hasArgoWebhookSecretKeyName(sec *corev1.Secret) bool {
	for k := range sec.Data {
		if isArgoWebhookSecretKey(k) {
			return true
		}
	}
	for k := range sec.StringData {
		if isArgoWebhookSecretKey(k) {
			return true
		}
	}
	return false
}

func isArgoWebhookSecretKey(k string) bool {
	return strings.HasPrefix(k, "webhook.") &&
		strings.HasSuffix(k, ".secret") &&
		len(k) > len("webhook..secret")
}

func (p *argoCDAppStuckCheck) collectExternallyExposedServices(ctx context.Context) map[string]bool {
	exposed := map[string]bool{}
	if ings, err := p.AllIngresses(ctx); err == nil {
		for i := range ings {
			ing := &ings[i]
			if ing.DeletionTimestamp != nil {
				continue
			}
			if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil && ing.Spec.DefaultBackend.Service.Name != "" {
				exposed[ing.Namespace+"/"+ing.Spec.DefaultBackend.Service.Name] = true
			}
			for _, r := range ing.Spec.Rules {
				if r.HTTP == nil {
					continue
				}
				for _, path := range r.HTTP.Paths {
					if path.Backend.Service != nil && path.Backend.Service.Name != "" {
						exposed[ing.Namespace+"/"+path.Backend.Service.Name] = true
					}
				}
			}
		}
	}
	if p.Dyn != nil {
		for _, gvr := range []schema.GroupVersionResource{k8smeta.GVRHTTPRoute, k8smeta.GVRGRPCRoute} {
			routes, err := p.SafeAllUnstructured(ctx, gvr)
			if err != nil {
				continue
			}
			for i := range routes {
				r := &routes[i]
				if r.GetDeletionTimestamp() != nil {
					continue
				}
				rules, _ := k8smeta.NestedSlice(r.Object, "spec", "rules")
				for _, rawRule := range rules {
					rm, ok := rawRule.(map[string]any)
					if !ok {
						continue
					}
					refs, _ := k8smeta.NestedSlice(rm, "backendRefs")
					for _, rawRef := range refs {
						bm, ok := rawRef.(map[string]any)
						if !ok {
							continue
						}
						kind, _ := k8smeta.NestedString(bm, "kind")
						if kind != "" && kind != "Service" {
							continue
						}
						name, _ := k8smeta.NestedString(bm, "name")
						if name == "" {
							continue
						}
						ns, _ := k8smeta.NestedString(bm, "namespace")
						if ns == "" {
							ns = r.GetNamespace()
						}
						exposed[ns+"/"+name] = true
					}
				}
			}
		}
	}
	return exposed
}

func (p *argoCDAppStuckCheck) scanArgoCDControlPlaneHealth(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cpRep *probefw.SweepReport,
) []string {
	pods, err := p.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: pod list failed for argocd control-plane check", "error", err)
		}
		cpRep.CarryLedger(&p.controlPlaneEmitted, "pod list error")
		return cpRep.Findings()
	}

	var argoPods []*corev1.Pod
	for i := range pods {
		if isArgoCDControlPlanePod(&pods[i]) {
			argoPods = append(argoPods, &pods[i])
		}
	}
	if len(argoPods) == 0 {
		p.argoRestartHistory = nil
		return nil
	}

	if p.argoRestartHistory == nil {
		p.argoRestartHistory = map[string][]argoRestartPoint{}
	}
	em := k8sevents.NewEventEmitter(p.CS, log, &p.controlPlaneEventCooldown, argocdControlPlaneEventCooldown,
		20, cmp.Or(p.Name, CheckNameArgoCDAppStuck), now)

	var notes []string
	seenContainers := map[string]bool{}
	for _, pod := range argoPods {
		if pod.DeletionTimestamp != nil {
			continue
		}
		for i := range pod.Status.ContainerStatuses {
			cs := &pod.Status.ContainerStatuses[i]
			cKey := string(pod.UID) + "/" + cs.Name
			if pod.UID == "" {
				cKey = pod.Namespace + "/" + pod.Name + "/" + cs.Name
			}
			seenContainers[cKey] = true

			hist := append(p.argoRestartHistory[cKey], argoRestartPoint{at: now, count: cs.RestartCount})
			// Trim points older than 15m while keeping at least the oldest anchor inside/near window.
			cutoff := now.Add(-argocdRestartBurstWindow)
			keepIdx := 0
			for keepIdx+1 < len(hist) && hist[keepIdx+1].at.Before(cutoff) {
				keepIdx++
			}
			if keepIdx > 0 {
				hist = hist[keepIdx:]
			}
			p.argoRestartHistory[cKey] = hist

			reason, detail, triggered := evalArgoControlPlaneContainerBurst(pod, cs, hist, now)
			if !triggered {
				continue
			}
			k := pod.Namespace + "/" + pod.Name + "/" + reason
			msg := fmt.Sprintf("argocd control-plane %s/%s(%s: %s)", pod.Namespace, pod.Name, reason, detail)
			cpRep.Emit(argoCDControlPlaneDegradedGauge, k, []string{pod.Namespace, pod.Name, reason}, msg)
			notes = append(notes, msg)
			em.Emit(ctx, "argocd-cp/"+k, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("argocd-cp."+pod.Name, k, now),
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: argocdControlPlaneEventReason,
				Note:   fmt.Sprintf("ArgoCD control-plane pod %s/%s %s: %s", pod.Namespace, pod.Name, reason, detail),
			})
		}
	}
	for k := range p.argoRestartHistory {
		if !seenContainers[k] {
			delete(p.argoRestartHistory, k)
		}
	}

	// Optional PromQL workqueue depth / reconcile saturation check when Prometheus is configured.
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "argocd_workqueue_depth", Query: argocdWorkqueueDepthQuery, Optional: true},
			{Name: "argocd_app_reconcile_rate", Query: argocdAppReconcileRateBurstQuery, Optional: true},
		},
	})
	if sw.Skipped() {
		cpRep.CarryLedgerWhere(&p.controlPlaneEmitted, "argocd workqueue prom unavailable", func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == argocdReasonWorkqueueSaturated
		})
		return notes
	}

	if q := sw.At(0); q.Err == nil {
		for _, s := range q.Samples {
			ns := cmp.Or(s.Namespace(), s.Metric["exported_namespace"], "argocd")
			target := cmp.Or(s.Metric["name"], s.Pod(), "argocd-application-controller")
			k := ns + "/" + target + "/" + argocdReasonWorkqueueSaturated
			msg := fmt.Sprintf("argocd workqueue %s/%s depth=%.0f (>=100)", ns, target, s.Value)
			cpRep.Emit(argoCDControlPlaneDegradedGauge, k, []string{ns, target, argocdReasonWorkqueueSaturated}, msg)
			notes = append(notes, msg)
			em.Emit(ctx, "argocd-wq/"+k, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("argocd-wq."+target, k, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Namespace:  ns,
					Name:       ns,
				},
				Reason: argocdControlPlaneEventReason,
				Note:   fmt.Sprintf("ArgoCD workqueue %s in namespace %s depth=%.0f (>=100; pre-cascade saturation)", target, ns, s.Value),
			})
		}
	}
	if q := sw.At(1); q.Err == nil {
		for _, s := range q.Samples {
			ns := cmp.Or(s.Namespace(), s.Metric["exported_namespace"], "argocd")
			target := "argocd_app_reconcile_count"
			k := ns + "/" + target + "/" + argocdReasonWorkqueueSaturated
			msg := fmt.Sprintf("argocd reconcile rate %s=%.1f/s (>=50/s)", ns, s.Value)
			cpRep.Emit(argoCDControlPlaneDegradedGauge, k, []string{ns, target, argocdReasonWorkqueueSaturated}, msg)
			notes = append(notes, msg)
			em.Emit(ctx, "argocd-wq/"+k, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("argocd-rec."+ns, k, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Namespace:  ns,
					Name:       ns,
				},
				Reason: argocdControlPlaneEventReason,
				Note:   fmt.Sprintf("ArgoCD application reconcile burst in namespace %s: %.1f/s (>=50/s)", ns, s.Value),
			})
		}
	}
	return notes
}

func isArgoCDControlPlanePod(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	appName := pod.Labels["app.kubernetes.io/name"]
	if appName == "argocd-server" || appName == "argocd-application-controller" {
		return true
	}
	return strings.HasPrefix(pod.Name, "argocd-server-") ||
		strings.HasPrefix(pod.Name, "argocd-application-controller-")
}

func evalArgoControlPlaneContainerBurst(
	pod *corev1.Pod,
	cs *corev1.ContainerStatus,
	hist []argoRestartPoint,
	now time.Time,
) (reason, detail string, triggered bool) {
	if cs.RestartCount < argocdRestartBurstMinCount {
		return "", "", false
	}
	term := cs.LastTerminationState.Terminated
	if term == nil {
		return "", "", false
	}
	recentTermination := !term.FinishedAt.IsZero() && now.Sub(term.FinishedAt.Time) <= argocdRestartBurstWindow
	if !recentTermination {
		return "", "", false
	}

	burstIn15m := false
	if !pod.CreationTimestamp.IsZero() && now.Sub(pod.CreationTimestamp.Time) <= argocdRestartBurstWindow {
		burstIn15m = true
	} else if len(hist) >= 2 && cs.RestartCount-hist[0].count >= argocdRestartBurstMinCount {
		burstIn15m = true
	}
	if !burstIn15m {
		return "", "", false
	}

	switch {
	case term.Reason == "OOMKilled" || term.ExitCode == 137:
		return argocdReasonOOMKilledLoop, fmt.Sprintf("container %s OOMKilled (%d restarts in <=%s)", cs.Name, cs.RestartCount, argocdRestartBurstWindow), true
	case term.ExitCode == 2 ||
		strings.Contains(strings.ToLower(term.Message), "panic") ||
		strings.Contains(strings.ToLower(term.Reason), "error") ||
		(cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff"):
		return argocdReasonPanicCrashLoop, fmt.Sprintf("container %s panic/crash loop (reason=%q exit=%d restarts=%d in <=%s)",
			cs.Name, term.Reason, term.ExitCode, cs.RestartCount, argocdRestartBurstWindow), true
	default:
		return "", "", false
	}
}
