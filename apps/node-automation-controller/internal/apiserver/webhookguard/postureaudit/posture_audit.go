// Package postureaudit — read-only admission webhook rolling-update posture
// auditor for webhookguard (#3).
//
// Inspects Deployments and DaemonSets backing every fail-closed
// (failurePolicy != Ignore) ValidatingWebhookConfiguration and
// MutatingWebhookConfiguration for rollout blackhole vectors:
//   - replicas < 2 (Deployments) — single-replica outage on restart/evict
//   - missing preStop lifecycle hook — apiserver/kube-proxy/Cilium race
//     causing connection refused during rolling updates
//   - missing covering PodDisruptionBudget (Deployments)
//   - missing topologySpreadConstraints or podAntiAffinity when replicas >= 2
//
// Emits GaugeLedger-managed node_automation_webhook_posture_risk
// {webhook,namespace,workload,reason} and 1h-rate-limited Warning Events
// (WebhookRolloutPostureRisk) on the backing workload.
package postureaudit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

const (
	postureEventCooldown = time.Hour

	reasonReplicasLT2     = "replicas_lt_2"
	reasonMissingPreStop  = "missing_prestop"
	reasonMissingPDB      = "missing_pdb"
	reasonMissingSpreadAA = "missing_spread_or_anti_affinity"
)

type postureKey struct {
	webhook, namespace, workload, reason string
}

// Sweeper holds the GaugeLedger, kind index, and event cooldown state
// for the webhook rolling-update posture audit across sweeps.
type Sweeper struct {
	emitted       state.GaugeLedger[postureKey]
	webhookKinds  map[string]string
	eventCooldown state.CooldownSet
}

type failClosedHook struct {
	kind    string
	webhook string
	svcNS   string
	svcName string
}

type nsWorkloads struct {
	deps         []appsv1.Deployment
	dss          []appsv1.DaemonSet
	pdbs         []policyv1.PodDisruptionBudget
	pdbSelectors []labels.Selector
	err          error
	skip         bool
}

// Sweep audits Deployments and DaemonSets backing all fail-closed
// ValidatingWebhookConfiguration and MutatingWebhookConfiguration entries.
func (s *Sweeper) Sweep(ctx context.Context, snap *guardstate.Snapshot) error {
	if snap == nil || snap.G == nil || snap.G.CS == nil {
		return nil
	}
	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()
	s.emitted.Begin()
	s.eventCooldown.PruneExpired(now, 2*postureEventCooldown)

	if snap.MWCErr != nil {
		s.carryKind(guardstate.KindMutating)
	}
	if snap.VWCErr != nil {
		s.carryKind(guardstate.KindValidating)
	}

	if s.webhookKinds == nil {
		s.webhookKinds = map[string]string{}
	}
	seenHooks := map[string]bool{}
	var hooks []failClosedHook
	snap.ForEachWebhookConfig(func(cfg guardstate.WebhookConfigView) {
		for _, h := range cfg.Hooks {
			wk := webhookKindKey(cfg.Kind, cfg.Name, h.Name)
			s.webhookKinds[wk] = cfg.Kind
			seenHooks[wk] = true
			if !guardstate.FailClosed(h.FailurePolicy) || h.Service == nil ||
				h.Service.Namespace == "" || h.Service.Name == "" {
				continue
			}
			hooks = append(hooks, failClosedHook{
				kind:    cfg.Kind,
				webhook: h.Name,
				svcNS:   h.Service.Namespace,
				svcName: h.Service.Name,
			})
		}
	})
	s.pruneWebhookKinds(snap, seenHooks)
	s.auditReinvocationIfNeededOverlaps(ctx, g, snap, now)

	if len(hooks) == 0 {
		pruned := s.emitted.Prune(metrics.WebhookPostureRisk.DeleteLabelValues)
		if pruned > 0 {
			log.V(1).Info("pruned resolved webhook posture risk gauges", "count", pruned)
		}
		return nil
	}

	svcByKey := make(map[string]*corev1.Service, len(snap.Services))
	for i := range snap.Services {
		svc := &snap.Services[i]
		svcByKey[svc.Namespace+"/"+svc.Name] = svc
	}

	var errs []error
	svcErrNS := map[string]bool{}
	seenSvc := map[string]bool{}
	targetNS := map[string]bool{}
	for _, h := range hooks {
		sk := h.svcNS + "/" + h.svcName
		if !seenSvc[sk] {
			seenSvc[sk] = true
			if _, ok := svcByKey[sk]; !ok {
				if snap.ServiceGetErrs != nil {
					if err, failed := snap.ServiceGetErrs[sk]; failed {
						svcErrNS[h.svcNS] = true
						// Ensure namespaces whose sole webhook Service failed
						// Get still enter nsList and carry their series forward (M17).
						targetNS[h.svcNS] = true
						if !apierrors.IsForbidden(err) {
							if snap.CountServicesErrOnce() {
								errs = append(errs, fmt.Errorf("get webhook service %s: %w", sk, err))
							} else {
								log.Error(err, "get webhook service failed — posture check skipped", "service", sk)
							}
						}
					}
				} else {
					svc, err := g.CS.CoreV1().Services(h.svcNS).Get(ctx, h.svcName, metav1.GetOptions{})
					if err != nil {
						if !apierrors.IsNotFound(err) {
							svcErrNS[h.svcNS] = true
							targetNS[h.svcNS] = true
							if !apierrors.IsForbidden(err) {
								errs = append(errs, fmt.Errorf("get webhook service %s: %w", sk, err))
							}
						}
					} else {
						svcByKey[sk] = svc
					}
				}
			}
		}
		if svc := svcByKey[sk]; svc != nil && len(svc.Spec.Selector) > 0 {
			targetNS[h.svcNS] = true
		}
	}

	nsList := make([]string, 0, len(targetNS))
	for ns := range targetNS {
		nsList = append(nsList, ns)
	}
	slices.Sort(nsList)

	opts := metav1.ListOptions{ResourceVersion: "0", Limit: kube.DefaultListPageSize}
	workloadsByNS := make(map[string]nsWorkloads, len(nsList))
	for _, ns := range nsList {
		if svcErrNS[ns] {
			s.carryNamespace(ns)
			continue
		}
		var nw nsWorkloads
		deps, err := kube.ListAll(ctx, opts, kube.Deployments(g.CS, ns))
		if err != nil {
			nw = handleListErr(ns, "deployments", err)
			if nw.err != nil {
				errs = append(errs, nw.err)
			}
			s.carryNamespace(ns)
			workloadsByNS[ns] = nw
			continue
		}
		dss, err := kube.ListAll(ctx, opts, kube.DaemonSets(g.CS, ns))
		if err != nil {
			nw = handleListErr(ns, "daemonsets", err)
			if nw.err != nil {
				errs = append(errs, nw.err)
			}
			s.carryNamespace(ns)
			workloadsByNS[ns] = nw
			continue
		}
		pdbs, err := kube.ListAll(ctx, opts, kube.PodDisruptionBudgets(g.CS, ns))
		if err != nil {
			nw = handleListErr(ns, "poddisruptionbudgets", err)
			if nw.err != nil {
				errs = append(errs, nw.err)
			}
			s.carryNamespace(ns)
			workloadsByNS[ns] = nw
			continue
		}
		nw.deps = deps
		nw.dss = dss
		nw.pdbs = pdbs
		nw.pdbSelectors = compilePDBSelectors(pdbs)
		workloadsByNS[ns] = nw
	}

	for _, h := range hooks {
		sk := h.svcNS + "/" + h.svcName
		svc := svcByKey[sk]
		if svc == nil || len(svc.Spec.Selector) == 0 {
			continue
		}
		nw, ok := workloadsByNS[h.svcNS]
		if !ok || nw.skip || nw.err != nil {
			continue
		}
		sel := labels.SelectorFromSet(svc.Spec.Selector)

		for i := range nw.deps {
			dep := &nw.deps[i]
			if dep.DeletionTimestamp != nil || !sel.Matches(labels.Set(dep.Spec.Template.Labels)) {
				continue
			}
			reasons := deploymentPostureRisks(dep, nw.pdbSelectors)
			s.recordRisks(ctx, g, now, h.webhook, dep.Namespace, "Deployment", dep.Name, dep.UID, reasons)
		}
		for i := range nw.dss {
			ds := &nw.dss[i]
			if ds.DeletionTimestamp != nil || !sel.Matches(labels.Set(ds.Spec.Template.Labels)) {
				continue
			}
			reasons := daemonSetPostureRisks(ds)
			s.recordRisks(ctx, g, now, h.webhook, ds.Namespace, "DaemonSet", ds.Name, ds.UID, reasons)
		}
	}

	pruned := s.emitted.Prune(metrics.WebhookPostureRisk.DeleteLabelValues)
	if pruned > 0 {
		log.V(1).Info("pruned resolved webhook posture risk gauges", "count", pruned)
	}
	return errors.Join(errs...)
}

func handleListErr(ns, resource string, err error) nsWorkloads {
	if apierrors.IsForbidden(err) {
		return nsWorkloads{skip: true}
	}
	return nsWorkloads{skip: true, err: fmt.Errorf("list %s in %s: %w", resource, ns, err)}
}

func webhookKindKey(kind, cfgName, hookName string) string {
	return kind + "/" + cfgName + "/" + hookName
}

func (s *Sweeper) hasWebhookOfKind(hookName, wantKind string) bool {
	for wk, kind := range s.webhookKinds {
		if kind != wantKind {
			continue
		}
		_, rest, ok := strings.Cut(wk, "/")
		if !ok {
			continue
		}
		_, name, ok := strings.Cut(rest, "/")
		if ok && name == hookName {
			return true
		}
	}
	return false
}

func (s *Sweeper) carryKind(kind string) {
	for k, lv := range s.emitted.Last() {
		if s.hasWebhookOfKind(k.webhook, kind) {
			s.emitted.Emit(k, lv...)
		}
	}
}

func (s *Sweeper) pruneWebhookKinds(snap *guardstate.Snapshot, seen map[string]bool) {
	for wk, kind := range s.webhookKinds {
		if seen[wk] {
			continue
		}
		if kind == guardstate.KindMutating && snap.MWCErr != nil {
			continue
		}
		if kind == guardstate.KindValidating && snap.VWCErr != nil {
			continue
		}
		delete(s.webhookKinds, wk)
	}
}

func (s *Sweeper) carryNamespace(ns string) {
	for k, lv := range s.emitted.Last() {
		if k.namespace == ns {
			s.emitted.Emit(k, lv...)
		}
	}
}

func (s *Sweeper) recordRisks(ctx context.Context, g *guardstate.Guard, now time.Time,
	webhook, ns, kind, name string, uid types.UID, reasons []string) {
	if len(reasons) == 0 {
		return
	}
	log := logf.FromContext(ctx)
	workload := kind + "/" + name
	for _, r := range reasons {
		pk := postureKey{webhook: webhook, namespace: ns, workload: workload, reason: r}
		s.emitted.Set(metrics.WebhookPostureRisk, 1, pk, webhook, ns, workload, r)
	}
	cdKey := "posture/" + webhook + "/" + ns + "/" + workload
	if s.eventCooldown.CooledDown(cdKey, postureEventCooldown, now) {
		return
	}
	note := fmt.Sprintf("Fail-closed admission webhook %q backed by %s/%s has rolling-update posture risk(s): %s",
		webhook, ns, workload, strings.Join(reasons, ", "))
	if err := k8sevents.EmitWarningEvent(ctx, g.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("webhook-posture."+name, cdKey, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:            "WebhookRolloutPostureRisk",
		Note:              note,
		ReportingInstance: g.Queue,
		Now:               now,
	}); err != nil {
		log.V(1).Info("webhook posture Warning Event emit failed",
			"webhook", webhook, "workload", ns+"/"+workload, "error", err)
		return
	}
	s.eventCooldown.Stamp(cdKey, now)
	log.Info("EVENT: WebhookRolloutPostureRisk", "webhook", webhook, "workload", ns+"/"+workload, "reasons", reasons)
}

func deploymentPostureRisks(dep *appsv1.Deployment, pdbSelectors []labels.Selector) []string {
	var reasons []string
	replicas := int32(1)
	if dep.Spec.Replicas != nil {
		replicas = *dep.Spec.Replicas
	}
	if replicas < 2 {
		reasons = append(reasons, reasonReplicasLT2)
	}
	if !hasWebhookPreStop(dep.Spec.Template.Spec) {
		reasons = append(reasons, reasonMissingPreStop)
	}
	if !hasCoveringPDB(dep.Spec.Template.Labels, pdbSelectors) {
		reasons = append(reasons, reasonMissingPDB)
	}
	if replicas >= 2 && !hasSpreadOrAntiAffinity(dep.Spec.Template.Spec) {
		reasons = append(reasons, reasonMissingSpreadAA)
	}
	return reasons
}

func daemonSetPostureRisks(ds *appsv1.DaemonSet) []string {
	if !hasWebhookPreStop(ds.Spec.Template.Spec) {
		return []string{reasonMissingPreStop}
	}
	return nil
}

func hasWebhookPreStop(spec corev1.PodSpec) bool {
	appCount := 0
	for i := range spec.Containers {
		c := &spec.Containers[i]
		if c.Name == "linkerd-proxy" || c.Name == "istio-proxy" {
			continue
		}
		appCount++
		if c.Lifecycle != nil && c.Lifecycle.PreStop != nil {
			return true
		}
	}
	if appCount > 0 {
		return false
	}
	for i := range spec.Containers {
		c := &spec.Containers[i]
		if c.Lifecycle != nil && c.Lifecycle.PreStop != nil {
			return true
		}
	}
	return false
}

func compilePDBSelectors(pdbs []policyv1.PodDisruptionBudget) []labels.Selector {
	var selectors []labels.Selector
	for i := range pdbs {
		pdb := &pdbs[i]
		if pdb.DeletionTimestamp != nil || pdb.Spec.Selector == nil {
			continue
		}
		if sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector); err == nil {
			selectors = append(selectors, sel)
		}
	}
	return selectors
}

func hasCoveringPDB(podLabels map[string]string, selectors []labels.Selector) bool {
	if len(selectors) == 0 {
		return false
	}
	lset := labels.Set(podLabels)
	for _, sel := range selectors {
		if sel.Matches(lset) {
			return true
		}
	}
	return false
}

func hasSpreadOrAntiAffinity(spec corev1.PodSpec) bool {
	if len(spec.TopologySpreadConstraints) > 0 {
		return true
	}
	if spec.Affinity == nil || spec.Affinity.PodAntiAffinity == nil {
		return false
	}
	aa := spec.Affinity.PodAntiAffinity
	return len(aa.RequiredDuringSchedulingIgnoredDuringExecution) > 0 ||
		len(aa.PreferredDuringSchedulingIgnoredDuringExecution) > 0
}
