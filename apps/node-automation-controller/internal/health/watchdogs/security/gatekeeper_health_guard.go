// gatekeeper_health_guard.go — health check "gatekeeper-health-guard" (P1-2):
// strictly presence-gated guard for OPA Gatekeeper on templates.gatekeeper.sh/v1
// ConstraintTemplate CRD. Clean no-op when the CRD is absent.
//
// Detects:
//   - ConstraintTemplate status.created != true >= 15m
//   - Constraint status.auditTimestamp stale > 2h while gatekeeper-audit is Running
//   - gatekeeper-controller-manager CrashLoopBackOff / OOMKilled loops
//
// Emits node_automation_gatekeeper_unhealthy{kind,namespace,name,reason} and
// cooldown-deduped Warning Events (GatekeeperUnhealthy).
//
// Opt-out remediation (NODE_AUTOMATION_GATEKEEPER_HEAL_ENABLED, default true):
// bounces a degraded/wedged pod via EvictPodHeal (HealAllowed + TargetBreaker +
// EvictPodNotFound) ONLY when >= 2 Ready replicas exist under the pod's
// controller (never deletes the last Ready webhook replica).
package security

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameGatekeeperHealthGuard is the registry check name for gatekeeper-health-guard.
	CheckNameGatekeeperHealthGuard = "gatekeeper-health-guard"

	gatekeeperHealEnv          = "NODE_AUTOMATION_GATEKEEPER_HEAL_ENABLED"
	gatekeeperTemplateMinAge   = 15 * time.Minute
	gatekeeperAuditMaxStale    = 2 * time.Hour
	gatekeeperOOMWindow        = 30 * time.Minute
	gatekeeperEventCooldown    = 30 * time.Minute
	gatekeeperHealCooldown     = time.Hour
	gatekeeperMaxEventsSweep   = 20
	gatekeeperRestartThreshold = 3
	gatekeeperEventReason      = "GatekeeperUnhealthy"

	gatekeeperReasonTemplateNotCreated = "template_not_created"
	gatekeeperReasonAuditStale         = "audit_timestamp_stale"
	gatekeeperReasonCtrlCrashLoop      = "controller_crash_loop"
	gatekeeperReasonCtrlOOMLoop        = "controller_oom_loop"
)

var (
	gatekeeperGVRConstraintTemplate = schema.GroupVersionResource{
		Group: "templates.gatekeeper.sh", Version: "v1", Resource: "constrainttemplates",
	}

	gatekeeperUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gatekeeper_unhealthy",
		Help: "1 while OPA Gatekeeper has uncreated ConstraintTemplates, stale Constraint audits, or crashing controller-manager pods.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(gatekeeperUnhealthyGauge)
}

type gatekeeperHealthCheck struct {
	*probefw.Deps

	healEnabled bool

	firstSeen      state.FirstSeenLedger
	emitted        state.GaugeLedger[string]
	eventCooldown  state.CooldownSet
	oomBaselines   map[string]*probefw.ContainerTerminationBaseline
	auditCadence   probefw.HeavyCadence
	lastAuditStale bool
}

// NewGatekeeperHealthGuardCheck constructs the gatekeeper-health-guard check,
// resolving NODE_AUTOMATION_GATEKEEPER_HEAL_ENABLED once at construction.
func NewGatekeeperHealthGuardCheck(d *probefw.Deps) probefw.Check {
	return &gatekeeperHealthCheck{
		Deps:         d,
		healEnabled:  envx.Gate(gatekeeperHealEnv, true),
		auditCadence: probefw.HeavyCadence{Interval: probefw.HeavyScanInterval, StaggerKey: CheckNameGatekeeperHealthGuard},
	}
}

type gatekeeperFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

func (p *gatekeeperHealthCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, gatekeeperEventCooldown)

	var rep probefw.SweepReport
	templates, ctAvail, ctBlocked := p.ListOptionalCRD(ctx, log, gatekeeperGVRConstraintTemplate, probefw.OptionalCRDOpts{
		Kind:   "ConstraintTemplate",
		Rep:    &rep,
		Ledger: &p.emitted,
	})
	if ctBlocked {
		return rep.Result(&p.emitted, gatekeeperUnhealthyGauge.DeleteLabelValues,
			"gatekeeper unhealthy: ", ", ")
	}
	if !ctAvail {
		p.firstSeen.Prune(func(string) bool { return false })
		return rep.Result(&p.emitted, gatekeeperUnhealthyGauge.DeleteLabelValues,
			"gatekeeper unhealthy: ", ", ")
	}

	liveFirstSeen := map[string]bool{}
	var findings []gatekeeperFinding
	templateStalled := false

	var constraintTemplates []*unstructured.Unstructured
	for i := range templates {
		ct := &templates[i]
		if ct.GetDeletionTimestamp() != nil {
			continue
		}
		constraintTemplates = append(constraintTemplates, ct)
		created, found, _ := unstructured.NestedBool(ct.Object, "status", "created")
		if found && created {
			continue
		}
		fsKey := "ct/" + ct.GetName()
		if !probefw.ConditionAgeOrPersisted(&p.firstSeen, fsKey, ct.GetCreationTimestamp().Time, now, gatekeeperTemplateMinAge, liveFirstSeen, log) {
			continue
		}
		templateStalled = true
		findings = append(findings, gatekeeperFinding{
			apiVersion: "templates.gatekeeper.sh/v1",
			kind:       "ConstraintTemplate",
			ns:         "",
			name:       ct.GetName(),
			uid:        ct.GetUID(),
			reason:     gatekeeperReasonTemplateNotCreated,
			detail:     fmt.Sprintf("ConstraintTemplate %s status.created != true >=%s", ct.GetName(), gatekeeperTemplateMinAge),
		})
	}
	p.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	pods, podErr := p.AllPods(ctx)
	var ctrlPods, auditPods, crashCtrlPods []*corev1.Pod
	auditRunning := false
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			log.V(1).Info("Pod list skipped (403) — gatekeeper pod/audit checks deferred", "error", podErr)
		} else {
			rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
		rep.CarryLedgerWhere(&p.emitted, "pod list skipped", func(_ string, lv []string) bool {
			return len(lv) >= 4 && (lv[3] == gatekeeperReasonCtrlCrashLoop || lv[3] == gatekeeperReasonCtrlOOMLoop || lv[3] == gatekeeperReasonAuditStale)
		})
	} else {
		if p.oomBaselines == nil {
			p.oomBaselines = map[string]*probefw.ContainerTerminationBaseline{}
		}
		liveOOMKeys := map[string]bool{}
		for i := range pods {
			pod := &pods[i]
			if pod.DeletionTimestamp != nil {
				continue
			}
			switch {
			case isGatekeeperControllerPod(pod):
				ctrlPods = append(ctrlPods, pod)
				if reason, desc := p.podLoopReason(pod, now, liveOOMKeys); reason != "" {
					crashCtrlPods = append(crashCtrlPods, pod)
					findings = append(findings, gatekeeperFinding{
						apiVersion: "v1",
						kind:       "Pod",
						ns:         pod.Namespace,
						name:       pod.Name,
						uid:        pod.UID,
						reason:     reason,
						detail:     fmt.Sprintf("Gatekeeper controller pod %s/%s %s", pod.Namespace, pod.Name, desc),
					})
				}
			case isGatekeeperAuditPod(pod):
				auditPods = append(auditPods, pod)
				if pod.Status.Phase == corev1.PodRunning {
					auditRunning = true
				}
			}
		}
		probefw.PruneTerminationBaselines(p.oomBaselines, liveOOMKeys)
	}

	auditStale := false
	auditPred := func(_ string, lv []string) bool {
		return len(lv) >= 4 && lv[3] == gatekeeperReasonAuditStale
	}
	switch {
	case podErr != nil || !auditRunning || len(constraintTemplates) == 0:
		p.lastAuditStale = false
	default:
		due, _ := p.auditCadence.DueIn(ctx, now)
		if !due {
			auditStale = p.lastAuditStale
			rep.CarryLedgerWhere(&p.emitted, "constraint audit cadence", auditPred)
		} else {
			crdPluralByKind := map[string]string{}
			if crds, crdErr := p.AllCRDs(ctx); crdErr == nil {
				for i := range crds {
					crd := &crds[i]
					if crd.Spec.Group != "constraints.gatekeeper.sh" || crd.Spec.Names.Plural == "" {
						continue
					}
					if crd.Spec.Names.Kind != "" {
						crdPluralByKind[strings.ToLower(crd.Spec.Names.Kind)] = strings.ToLower(crd.Spec.Names.Plural)
					}
					crdPluralByKind[strings.ToLower(crd.Name)] = strings.ToLower(crd.Spec.Names.Plural)
				}
			}
			constraintResources := make([]string, 0, len(constraintTemplates))
			seenRes := map[string]bool{}
			for _, ct := range constraintTemplates {
				for _, res := range gatekeeperConstraintResources(ct, crdPluralByKind) {
					if !seenRes[res] {
						seenRes[res] = true
						constraintResources = append(constraintResources, res)
					}
				}
			}
			slices.Sort(constraintResources)
			type constraintScanSlot struct {
				resName string
				items   []unstructured.Unstructured
				err     error
			}
			slots := make([]constraintScanSlot, len(constraintResources))
			eg, ectx := errgroup.WithContext(ctx)
			eg.SetLimit(4)
			for i, resName := range constraintResources {
				eg.Go(func() error {
					gvr := schema.GroupVersionResource{
						Group:    "constraints.gatekeeper.sh",
						Version:  "v1beta1",
						Resource: resName,
					}
					items, err := p.SafeAllUnstructured(ectx, gvr)
					slots[i] = constraintScanSlot{resName: resName, items: items, err: err}
					return nil
				})
			}
			_ = eg.Wait()

			hadConstraintErr := false
			for _, slot := range slots {
				if slot.err != nil {
					if kube.IsCRDAbsent(slot.err) {
						continue
					}
					hadConstraintErr = true
					if apierrors.IsForbidden(slot.err) {
						log.V(1).Info(slot.resName+" list skipped (403)", "error", slot.err)
					} else {
						rep.InfraErr(fmt.Errorf("list %s: %w", slot.resName, slot.err))
					}
					rep.CarryLedgerWhere(&p.emitted, slot.resName+" unavailable", auditPred)
					continue
				}
				for i := range slot.items {
					c := &slot.items[i]
					if c.GetDeletionTimestamp() != nil {
						continue
					}
					tsStr, ok := k8smeta.NestedString(c.Object, "status", "auditTimestamp")
					if !ok || tsStr == "" {
						continue
					}
					ts, err := time.Parse(time.RFC3339, tsStr)
					if err != nil {
						continue
					}
					if now.Sub(ts) <= gatekeeperAuditMaxStale {
						continue
					}
					auditStale = true
					cKind := cmp.Or(c.GetKind(), "Constraint")
					findings = append(findings, gatekeeperFinding{
						apiVersion: "constraints.gatekeeper.sh/v1beta1",
						kind:       cKind,
						ns:         c.GetNamespace(),
						name:       c.GetName(),
						uid:        c.GetUID(),
						reason:     gatekeeperReasonAuditStale,
						detail: fmt.Sprintf("%s %s auditTimestamp stale (%s > %s) while gatekeeper-audit is Running",
							cKind, c.GetName(), now.Sub(ts).Truncate(time.Minute), gatekeeperAuditMaxStale),
					})
				}
			}
			p.lastAuditStale = auditStale
			if !hadConstraintErr {
				p.auditCadence.Record(now, probefw.Result{Pass: !auditStale})
			}
		}
	}

	slices.SortFunc(findings, func(a, b gatekeeperFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, gatekeeperEventCooldown, gatekeeperMaxEventsSweep, cmp.Or(p.Name, CheckNameGatekeeperHealthGuard), now)
	for _, f := range findings {
		tk := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		rep.Emit(gatekeeperUnhealthyGauge, tk, []string{f.kind, f.ns, f.name, f.reason}, f.detail)
		if !em.Capped() {
			cdKey := "gatekeeper." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: f.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVersion,
					Kind:       f.kind,
					Namespace:  f.ns,
					Name:       f.name,
					UID:        f.uid,
				},
				Reason: gatekeeperEventReason,
				Note:   f.detail,
			})
		}
	}

	if p.healEnabled && podErr == nil {
		p.remediatePods(ctx, log, now, pods, ctrlPods, crashCtrlPods, auditPods, templateStalled, auditStale)
	}

	return rep.Result(&p.emitted, gatekeeperUnhealthyGauge.DeleteLabelValues,
		"gatekeeper unhealthy: ", ", ")
}

func (p *gatekeeperHealthCheck) remediatePods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	allPods []corev1.Pod,
	ctrlPods, crashCtrlPods, auditPods []*corev1.Pod,
	templateStalled, auditStale bool,
) {
	readyByCtrl := map[string]int{}
	for i := range allPods {
		pod := &allPods[i]
		if pod.DeletionTimestamp != nil || !kube.PodReadyCond(pod) {
			continue
		}
		readyByCtrl[kube.PodControllerKey(pod)]++
	}

	bouncedCtrl := map[string]bool{}
	tryBounce := func(pod *corev1.Pod, cause string) {
		if pod == nil || metav1.GetControllerOf(pod) == nil {
			return
		}
		ctrlKey := kube.PodControllerKey(pod)
		if bouncedCtrl[ctrlKey] {
			return
		}
		readyReplicas := readyByCtrl[ctrlKey]
		if readyReplicas < 2 {
			log.Info("SKIP: gatekeeper pod bounce blocked — requires >=2 Ready replicas to protect webhook availability",
				"pod", pod.Namespace+"/"+pod.Name, "readyReplicas", readyReplicas, "cause", cause)
			return
		}
		outcome := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameGatekeeperHealthGuard,
			TargetKey:        ctrlKey,
			Pod:              pod,
			Cooldown:         gatekeeperHealCooldown,
			Now:              now,
			Scope:            heal.ScopeAny,
			UseTargetBreaker: true,
		})
		if outcome == probefw.EvictApplied {
			bouncedCtrl[ctrlKey] = true
			if kube.PodReadyCond(pod) {
				readyByCtrl[ctrlKey]--
			}
			log.Info("ACTION: evicted degraded gatekeeper pod",
				"pod", pod.Namespace+"/"+pod.Name, "cause", cause, "remainingReady", readyByCtrl[ctrlKey])
		}
	}

	for _, pod := range crashCtrlPods {
		tryBounce(pod, "controller_loop")
	}
	if templateStalled {
		if target := oldestRunningGatekeeperPod(ctrlPods); target != nil {
			tryBounce(target, gatekeeperReasonTemplateNotCreated)
		}
	}
	if auditStale {
		if target := oldestRunningGatekeeperPod(auditPods); target != nil {
			tryBounce(target, gatekeeperReasonAuditStale)
		}
	}
}

func gatekeeperConstraintResources(ct *unstructured.Unstructured, crdPluralByKind map[string]string) []string {
	if plural, ok := k8smeta.NestedString(ct.Object, "spec", "crd", "spec", "names", "plural"); ok && plural != "" {
		return []string{strings.ToLower(plural)}
	}
	base := ""
	if kind, ok := k8smeta.NestedString(ct.Object, "spec", "crd", "spec", "names", "kind"); ok && kind != "" {
		base = strings.ToLower(kind)
	} else {
		base = strings.ToLower(ct.GetName())
	}
	if base == "" {
		return nil
	}
	if len(crdPluralByKind) > 0 {
		if plural := crdPluralByKind[base]; plural != "" {
			return []string{plural}
		}
		if plural := crdPluralByKind[strings.ToLower(ct.GetName())]; plural != "" {
			return []string{plural}
		}
		if strings.HasSuffix(base, "s") {
			return []string{base}
		}
		return []string{base}
	}
	if strings.HasSuffix(base, "s") {
		return []string{base}
	}
	// Gatekeeper defaults CRD plural to metadata.name (lowercase kind), while
	// some test/custom templates pluralize with a trailing "s".
	return []string{base, base + "s"}
}

func isGatekeeperControllerPod(pod *corev1.Pod) bool {
	if strings.HasPrefix(pod.Name, "gatekeeper-controller-manager") {
		return true
	}
	return pod.Labels["gatekeeper.sh/system"] == "yes" && pod.Labels["control-plane"] == "controller-manager"
}

func isGatekeeperAuditPod(pod *corev1.Pod) bool {
	if strings.HasPrefix(pod.Name, "gatekeeper-audit") {
		return true
	}
	return pod.Labels["gatekeeper.sh/system"] == "yes" && pod.Labels["control-plane"] == "audit-controller"
}

func (p *gatekeeperHealthCheck) podLoopReason(pod *corev1.Pod, now time.Time, liveOOMKeys map[string]bool) (reason, desc string) {
	checkStatus := func(cs corev1.ContainerStatus) (string, string) {
		bKey := string(pod.UID) + "/" + cs.Name
		if pod.UID == "" {
			bKey = pod.Namespace + "/" + pod.Name + "/" + cs.Name
		}
		liveOOMKeys[bKey] = true
		oomHits := probefw.RecentContainerTerminations(p.oomBaselines, pod, cs, bKey, now, probefw.TerminationWindowOpts{
			Window: gatekeeperOOMWindow,
			Reason: "OOMKilled",
		})
		if !cs.Ready && oomHits > 0 {
			return gatekeeperReasonCtrlOOMLoop, fmt.Sprintf("container %s OOMKilled (restarts=%d)", cs.Name, cs.RestartCount)
		}
		if !cs.Ready && cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			return gatekeeperReasonCtrlOOMLoop, fmt.Sprintf("container %s OOMKilled", cs.Name)
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			return gatekeeperReasonCtrlCrashLoop, fmt.Sprintf("container %s CrashLoopBackOff (restarts=%d)", cs.Name, cs.RestartCount)
		}
		if !cs.Ready && cs.RestartCount >= gatekeeperRestartThreshold {
			return gatekeeperReasonCtrlCrashLoop, fmt.Sprintf("container %s unready with %d restarts", cs.Name, cs.RestartCount)
		}
		return "", ""
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if r, d := checkStatus(cs); r != "" && reason == "" {
			reason, desc = r, d
		}
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		if r, d := checkStatus(cs); r != "" && reason == "" {
			reason, desc = r, d
		}
	}
	return reason, desc
}

func oldestRunningGatekeeperPod(pods []*corev1.Pod) *corev1.Pod {
	var best *corev1.Pod
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning || metav1.GetControllerOf(pod) == nil {
			continue
		}
		if best == nil || pod.CreationTimestamp.Before(&best.CreationTimestamp) {
			best = pod
		}
	}
	return best
}
