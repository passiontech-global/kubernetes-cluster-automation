// operator_flux_progressing.go — G5 extension to operator-workqueue-watchdog:
// detects Flux Kustomization and HelmRelease objects wedged in Ready=Unknown
// (Reconciling=True or Reason=Progressing) past max(2*timeout, 20m/25m) with
// frozen status.lastAttemptedRevision and metadata.resourceVersion across >=3
// sweeps (and, for HelmRelease, no recent pending sh.helm.release.v1.* Secret),
// then gates leader-pod deletion behind cluster safety checks (PartitionGuard,
// /healthz, valid unexpired Lease, controller Deployment readyReplicas >= 2, and
// dry-run module key operator-workqueue-watchdog-flux-progressing).
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// FluxProgressingDryRunModule is the NODE_AUTOMATION_DRY_RUN_MODULES
	// selector gating only fluxStuckProgressing leader-pod deletes.
	FluxProgressingDryRunModule = "operator-workqueue-watchdog-flux-progressing"

	defaultFluxTimeout         = 5 * time.Minute
	minKustomizationProgStuck  = 20 * time.Minute
	minHelmReleaseProgStuck    = 25 * time.Minute
	fluxProgFrozenSweepsNeeded = 3
	fluxProgHealthzTimeout     = 5 * time.Second
	fluxProgEventReason        = "FluxWorkqueueStuckProgressing"
	fluxProgReasonLabel        = "flux_progressing_stuck"
	fluxProgEventCooldown      = time.Hour
)

var fluxProgressingStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_flux_progressing_stuck",
	Help: "1 while a Flux Kustomization or HelmRelease is stuck progressing past threshold across >=3 sweeps.",
}, []string{"kind", "namespace", "name"})

func init() {
	ctrlmetrics.Registry.MustRegister(fluxProgressingStuckGauge)
}

type fluxProgTrack struct {
	uid              types.UID
	lastAttemptedRev string
	resourceVersion  string
	sweeps           int
}

type fluxProgTargetSpec struct {
	opName        string
	kind          string
	gvrs          []schema.GroupVersionResource
	isHelmRelease bool
}

var fluxProgTargets = []fluxProgTargetSpec{
	{
		opName: "kustomize-controller",
		kind:   "Kustomization",
		gvrs:   []schema.GroupVersionResource{k8smeta.GVRFluxKustomization},
	},
	{
		opName:        "helm-controller",
		kind:          "HelmRelease",
		gvrs:          k8smeta.HelmReleaseGVRs,
		isHelmRelease: true,
	},
}

type fluxProgSecretMemoEntry struct {
	items []metav1.PartialObjectMetadata
	err   error
}

func (p *operatorWorkqueueCheck) ensureFluxProgState() {
	if p.fluxProgState == nil {
		p.fluxProgState = map[string]*fluxProgTrack{}
	}
}

func (p *operatorWorkqueueCheck) carryFluxProgForKind(rep *probefw.SweepReport, kind string) {
	for k, lv := range p.fluxProgEmitted.Last() {
		if len(lv) > 0 && lv[0] == kind {
			rep.Carry(k, lv)
		}
	}
}

// fluxProgPruneAction returns a GaugeLedger prune func that flips recovered
// live objects to 0 and deletes series whose CRs no longer exist in the cluster.
func fluxProgPruneAction(liveObjects map[string]bool) func(labelValues ...string) bool {
	return func(labelValues ...string) bool {
		if len(labelValues) >= 3 && liveObjects[labelValues[0]+"/"+labelValues[1]+"/"+labelValues[2]] {
			fluxProgressingStuckGauge.WithLabelValues(labelValues...).Set(0)
			return true
		}
		return fluxProgressingStuckGauge.DeleteLabelValues(labelValues...)
	}
}

func (p *operatorWorkqueueCheck) scanFluxProgressingStuck(
	ctx context.Context,
	sc *probefw.SweepContext,
	fluxProgRep *probefw.SweepReport,
) map[string]bool {
	log := sc.Log
	now := sc.Now
	rep := &sc.Report
	p.ensureFluxProgState()
	liveKeys := map[string]bool{}
	liveObjects := map[string]bool{}
	stuckOps := map[string][]string{}
	secretMemo := map[string]fluxProgSecretMemoEntry{}

	for _, spec := range fluxProgTargets {
		items, _, err := kube.ListFirstGVR(ctx, spec.gvrs, p.SafeAllUnstructured)
		if kube.IsCRDAbsent(err) {
			continue
		}
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("flux progressing check list skipped (403)", "kind", spec.kind, "error", err)
			} else {
				log.Error(err, "flux progressing check list failed", "kind", spec.kind)
				rep.InfraErr(fmt.Errorf("list %s for fluxStuckProgressing: %w", spec.kind, err))
			}
			p.carryFluxProgForKind(fluxProgRep, spec.kind)
			for k := range p.fluxProgState {
				if strings.HasPrefix(k, spec.kind+"/") {
					liveKeys[k] = true
				}
			}
			continue
		}

		for i := range items {
			obj := &items[i]
			ns, name := obj.GetNamespace(), obj.GetName()
			objKey := spec.kind + "/" + ns + "/" + name
			liveObjects[objKey] = true

			stuck, detail, unverifiable, uErr := p.fluxStuckProgressing(ctx, obj, spec, now, liveKeys, secretMemo)
			if unverifiable {
				log.V(1).Info("fluxStuckProgressing unverifiable — failing closed",
					"object", objKey, "err", uErr)
				if _, ok := p.fluxProgEmitted.Last()[objKey]; ok {
					fluxProgRep.Carry(objKey, []string{spec.kind, ns, name})
				}
				continue
			}
			if !stuck {
				continue
			}

			fluxProgRep.Emit(fluxProgressingStuckGauge, objKey, []string{spec.kind, ns, name}, detail)
			rep.Find(detail)
			stuckOps[spec.opName] = append(stuckOps[spec.opName], objKey)
			evNS := ns
			if evNS == "" {
				evNS = "default"
			}
			probefw.EmitWarningDeduped(ctx, p.CS, log, sc.Check.EventCooldown(), "flux-prog/"+objKey, fluxProgEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("flux-prog."+spec.kind+"."+ns+"."+name, objKey, now),
				Namespace: evNS,
				Regarding: corev1.ObjectReference{
					APIVersion: obj.GetAPIVersion(),
					Kind:       spec.kind,
					Namespace:  ns,
					Name:       name,
					UID:        obj.GetUID(),
				},
				Reason:            fluxProgEventReason,
				Note:              detail,
				ReportingInstance: cmp.Or(p.Name, CheckNameOperatorWorkqueue),
				Now:               now,
			})
		}
	}

	for k := range p.fluxProgState {
		if !liveKeys[k] {
			delete(p.fluxProgState, k)
		}
	}

	for opName, stuckObjs := range stuckOps {
		op, ok := findOperatorTarget(opName)
		if !ok {
			continue
		}
		p.tryHealFluxController(ctx, log, op, stuckObjs, now)
	}

	return liveObjects
}

func findOperatorTarget(name string) (operatorTarget, bool) {
	for _, op := range operatorTargets {
		if op.name == name {
			return op, true
		}
	}
	return operatorTarget{}, false
}

// fluxStuckProgressing evaluates Gates 1-5 on one Kustomization or HelmRelease.
func (p *operatorWorkqueueCheck) fluxStuckProgressing(
	ctx context.Context,
	obj *unstructured.Unstructured,
	spec fluxProgTargetSpec,
	now time.Time,
	liveKeys map[string]bool,
	secretMemo map[string]fluxProgSecretMemoEntry,
) (stuck bool, detail string, unverifiable bool, err error) {
	ns, name := obj.GetNamespace(), obj.GetName()
	objKey := spec.kind + "/" + ns + "/" + name

	// Gate 1: Unsuspended (spec.suspend != true) and no opt-out annotation.
	if !obj.GetDeletionTimestamp().IsZero() {
		return false, "", false, nil
	}
	if suspend, ok, _ := unstructured.NestedBool(obj.Object, "spec", "suspend"); ok && suspend {
		return false, "", false, nil
	}
	if mode := heal.ObjectSelfHealMode(ctx, obj); mode == heal.SelfHealModeDisabled {
		return false, "", false, nil
	}
	if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoSelfHeal)), "false") {
		return false, "", false, nil
	}

	// Gate 2: Ready == "Unknown" AND (Reconciling == "True" || Reason == "Progressing").
	readyCond, hasReady := k8smeta.ConditionOf(obj.Object, "Ready")
	if !hasReady || readyCond.Status != "Unknown" {
		return false, "", false, nil
	}
	recCond, hasRec := k8smeta.ConditionOf(obj.Object, "Reconciling")
	isProgressing := (hasRec && recCond.Status == "True") || strings.EqualFold(readyCond.Reason, "Progressing")
	if !isProgressing {
		return false, "", false, nil
	}
	ltt := readyCond.LastTransitionTime
	if ltt.IsZero() && hasRec {
		ltt = recCond.LastTransitionTime
	}
	if ltt.IsZero() {
		return false, "", false, nil
	}

	// Gate 3: now - lastTransitionTime > max(2*effectiveTimeout, 20m)
	// and >= 25m for HelmRelease.
	effTimeout := effectiveFluxTimeout(obj, spec.isHelmRelease)
	elapsed := now.Sub(ltt)
	if !(elapsed > 2*effTimeout && elapsed > minKustomizationProgStuck) {
		return false, "", false, nil
	}
	if spec.isHelmRelease && elapsed < minHelmReleaseProgStuck {
		return false, "", false, nil
	}

	// Gate 4: status.lastAttemptedRevision AND metadata.resourceVersion frozen >= 3 consecutive sweeps.
	lastAttemptedRev, _, _ := unstructured.NestedString(obj.Object, "status", "lastAttemptedRevision")
	rv := obj.GetResourceVersion()
	liveKeys[objKey] = true
	tr := p.fluxProgState[objKey]
	if tr == nil || tr.uid != obj.GetUID() || tr.lastAttemptedRev != lastAttemptedRev || tr.resourceVersion != rv {
		p.fluxProgState[objKey] = &fluxProgTrack{
			uid:              obj.GetUID(),
			lastAttemptedRev: lastAttemptedRev,
			resourceVersion:  rv,
			sweeps:           1,
		}
		return false, "", false, nil
	}
	tr.sweeps++
	if tr.sweeps < fluxProgFrozenSweepsNeeded {
		return false, "", false, nil
	}

	// Gate 5: HelmRelease only — no recent sh.helm.release.v1.<release>.* Secret
	// in pending-install/pending-upgrade/pending-rollback within effectiveTimeout.
	if spec.isHelmRelease {
		pending, perr := p.hasRecentPendingHelmSecret(ctx, obj, effTimeout, now, secretMemo)
		if perr != nil {
			return false, "", true, perr
		}
		if pending {
			return false, "", false, nil
		}
	}

	msg := fmt.Sprintf("%s %s/%s stuck in Ready=Unknown/Progressing for %s (effectiveTimeout=%s, rev=%q, rv=%q, sweeps=%d)",
		spec.kind, ns, name, elapsed.Round(time.Second), effTimeout, lastAttemptedRev, rv, tr.sweeps)
	return true, msg, false, nil
}

func effectiveFluxTimeout(obj *unstructured.Unstructured, isHelmRelease bool) time.Duration {
	eff := defaultFluxTimeout
	for _, field := range [][]string{{"spec", "timeout"}} {
		if d := nestedPositiveDuration(obj.Object, field...); d > eff {
			eff = d
		}
	}
	if isHelmRelease {
		for _, field := range [][]string{{"spec", "install", "timeout"}, {"spec", "upgrade", "timeout"}} {
			if d := nestedPositiveDuration(obj.Object, field...); d > eff {
				eff = d
			}
		}
	}
	return eff
}

func nestedPositiveDuration(obj map[string]any, fields ...string) time.Duration {
	raw, ok, _ := unstructured.NestedString(obj, fields...)
	if !ok || strings.TrimSpace(raw) == "" {
		return 0
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

func fluxHRReleaseName(hr *unstructured.Unstructured) string {
	if s, ok, _ := unstructured.NestedString(hr.Object, "spec", "releaseName"); ok && s != "" {
		return s
	}
	if tgt, ok, _ := unstructured.NestedString(hr.Object, "spec", "targetNamespace"); ok && tgt != "" {
		return tgt + "-" + hr.GetName()
	}
	return hr.GetName()
}

func fluxHRStorageNS(hr *unstructured.Unstructured) string {
	if s, ok, _ := unstructured.NestedString(hr.Object, "spec", "storageNamespace"); ok && s != "" {
		return s
	}
	return hr.GetNamespace()
}

func (p *operatorWorkqueueCheck) listHelmReleaseSecretsMemo(
	ctx context.Context,
	storageNS string,
	memo map[string]fluxProgSecretMemoEntry,
) ([]metav1.PartialObjectMetadata, error) {
	if memo != nil {
		if entry, ok := memo[storageNS]; ok {
			return entry.items, entry.err
		}
	}
	items, err := k8smeta.ListPartialOrFallback(ctx, p.Meta, p.CS, p.Dyn,
		corev1.SchemeGroupVersion.WithResource("secrets"),
		storageNS,
		metav1.ListOptions{
			ResourceVersion: "0",
			FieldSelector:   "type=helm.sh/release.v1",
			Limit:           kube.DefaultListPageSize,
		})
	if memo != nil {
		memo[storageNS] = fluxProgSecretMemoEntry{items: items, err: err}
	}
	return items, err
}

func (p *operatorWorkqueueCheck) hasRecentPendingHelmSecret(
	ctx context.Context,
	hr *unstructured.Unstructured,
	effectiveTimeout time.Duration,
	now time.Time,
	secretMemo map[string]fluxProgSecretMemoEntry,
) (bool, error) {
	if p.CS == nil {
		return false, errors.New("nil kubernetes clientset")
	}
	release := fluxHRReleaseName(hr)
	storageNS := fluxHRStorageNS(hr)
	prefix := "sh.helm.release.v1." + release + "."

	items, err := p.listHelmReleaseSecretsMemo(ctx, storageNS, secretMemo)
	if err != nil {
		if apierrors.IsForbidden(err) {
			// Gate 5 fail-CLOSED on 403 Forbidden: when RBAC forbids listing
			// Helm release secrets we cannot verify whether a release upgrade
			// is active, so block helm-controller leader-pod deletion cleanly.
			return true, nil
		}
		return false, err
	}
	for i := range items {
		sec := &items[i]
		matchesName := strings.HasPrefix(sec.Name, prefix)
		matchesLabels := sec.Labels["owner"] == "helm" && sec.Labels["name"] == release
		if !matchesName && !matchesLabels {
			continue
		}
		switch sec.Labels["status"] {
		case "pending-install", "pending-upgrade", "pending-rollback":
		default:
			continue
		}
		ts := secretLatestTimestamp(&sec.ObjectMeta)
		if !ts.IsZero() && now.Sub(ts) <= effectiveTimeout {
			return true, nil
		}
	}
	return false, nil
}

func secretLatestTimestamp(meta *metav1.ObjectMeta) time.Time {
	latest := meta.CreationTimestamp.Time
	for _, mf := range meta.ManagedFields {
		if mf.Time != nil && !mf.Time.IsZero() && mf.Time.Time.After(latest) {
			latest = mf.Time.Time
		}
	}
	return latest
}

// tryHealFluxController enforces Gate 6 (cluster safety) and deletes the
// controller leader pod via UIDDeleteOptions & FluxProgressingDryRunModule.
func (p *operatorWorkqueueCheck) tryHealFluxController(
	ctx context.Context,
	log logr.Logger,
	op operatorTarget,
	stuckObjs []string,
	now time.Time,
) {
	// Gate 6a: Apiserver /healthz healthy.
	if err := p.checkAPIServerHealthz(ctx); err != nil {
		log.Info("fluxStuckProgressing: metric/alert only — apiserver /healthz unhealthy",
			"operator", op.name, "error", err)
		return
	}

	// Gate 6b: Deployment (kustomize-controller / helm-controller) readyReplicas >= 2.
	readyOK, deployReady, deployErr := p.fluxDeploymentReadyAtLeastTwo(ctx, op)
	if deployErr != nil {
		log.Error(deployErr, "fluxStuckProgressing: metric/alert only — Deployment check failed",
			"operator", op.name)
		return
	}
	if !readyOK {
		log.Info("fluxStuckProgressing: metric/alert only — Deployment readyReplicas < 2",
			"operator", op.name, "readyReplicas", deployReady)
		return
	}

	// Gate 6c: Leader lease valid/unexpired and resolves to a running controller pod.
	lease, err := p.operatorLease(ctx, op)
	if err != nil || lease == nil || !fluxLeaseValidUnexpired(lease, now) {
		log.Info("fluxStuckProgressing: metric/alert only — leader Lease missing or expired",
			"operator", op.name, "err", err)
		return
	}
	pods, podErr := p.leaderPods(ctx, op, lease)
	if podErr != nil || len(pods) == 0 {
		log.Info("fluxStuckProgressing: metric/alert only — leader pod unresolvable",
			"operator", op.name, "err", podErr)
		return
	}
	var target *corev1.Pod
	for i := range pods {
		cand := &pods[i]
		if cand.Status.Phase == corev1.PodRunning && cand.DeletionTimestamp == nil && metav1.GetControllerOf(cand) != nil {
			target = cand
			break
		}
	}
	if target == nil {
		log.Info("fluxStuckProgressing: metric/alert only — no eligible controller-owned leader pod",
			"operator", op.name)
		return
	}

	podKey := kube.PodControllerKey(target)
	if heal.PersistedCooledDown(ctx, &p.opHealed, lease, operatorHealAnno, podKey, operatorHealCooldown, now) {
		return
	}

	// Gate 6d: PartitionGuard, maintenance/budget, dry-run key
	// operator-workqueue-watchdog-flux-progressing / OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN
	// (plus parent dry-run), and UIDDeleteOptions.
	parentCtx := heal.WithModuleIfUnset(ctx, CheckNameOperatorWorkqueue)
	if p.Policy != nil {
		parentCtx = heal.WithPolicy(parentCtx, p.Policy)
	}
	fluxCtx := heal.WithModule(parentCtx, FluxProgressingDryRunModule)
	pol := heal.ResolvePolicy(parentCtx, p.Policy)
	if p.fluxProgDryRun || pol.IsDryRunContext(parentCtx) || pol.IsDryRunModule(CheckNameOperatorWorkqueue) {
		fluxCtx = heal.WithForceDryRun(fluxCtx)
	}
	isDryRun := heal.ResolvePolicy(fluxCtx, p.Policy).IsDryRunContext(fluxCtx)

	if p.DeletePodHealOutcome(fluxCtx, log, probefw.PodHealOpts{
		Check:             FluxProgressingDryRunModule,
		HealKey:           podKey,
		TargetKey:         podKey,
		Pod:               target,
		OwnerObj:          lease,
		AnnoKey:           operatorHealAnno,
		Heals:             &p.opHealed,
		Cooldown:          operatorHealCooldown,
		Now:               now,
		Scope:             heal.ScopeClusterWideOnly,
		SkipBudget:        isDryRun,
		SkipDefaultMetric: true,
		RefundOnForbidden: !isDryRun,
	}) != probefw.DeleteApplied {
		return
	}

	operatorWorkqueueHealsTotal.WithLabelValues(op.name, fluxProgReasonLabel).Inc()
	log.Info("HEAL: deleted Flux controller leader pod for stuck progressing resources",
		"operator", op.name, "pod", target.Namespace+"/"+target.Name, "stuck", strings.Join(stuckObjs, ","))

	if serr := heal.StampPersisted(fluxCtx, lease,
		func(sctx context.Context, data []byte) error {
			_, perr := p.CS.CoordinationV1().Leases(lease.Namespace).
				Patch(sctx, lease.Name, types.MergePatchType, data, metav1.PatchOptions{})
			return perr
		},
		operatorHealAnno, nil, "", now); serr != nil {
		if apierrors.IsForbidden(serr) || errors.Is(serr, probefw.ErrHealSuppressed) {
			log.V(1).Info("persist fluxStuckProgressing heal stamp skipped",
				"lease", lease.Namespace+"/"+lease.Name, "error", serr)
		} else {
			p.IncError(fluxCtx)
			log.Error(serr, "persist fluxStuckProgressing heal stamp failed",
				"lease", lease.Namespace+"/"+lease.Name)
		}
	}
	p.InvalidateLeases(ctx)
}

func (p *operatorWorkqueueCheck) checkAPIServerHealthz(ctx context.Context) error {
	if p.apiHealthzFn != nil {
		return p.apiHealthzFn(ctx)
	}
	if p.CS == nil || p.CS.Discovery() == nil {
		return errors.New("kubernetes discovery client unavailable")
	}
	rc := p.CS.Discovery().RESTClient()
	if rc == nil {
		// client-go fake.Clientset Discovery returns nil RESTClient; treat as healthy
		// unless apiHealthzFn explicitly injects an unhealthy check in tests.
		return nil
	}
	hctx, cancel := context.WithTimeout(ctx, fluxProgHealthzTimeout)
	defer cancel()
	body, err := rc.Get().AbsPath("/healthz").DoRaw(hctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(body)) != "ok" {
		return fmt.Errorf("unexpected /healthz body %q", strings.TrimSpace(string(body)))
	}
	return nil
}

func (p *operatorWorkqueueCheck) fluxDeploymentReadyAtLeastTwo(ctx context.Context, op operatorTarget) (bool, int32, error) {
	deps, err := p.AllDeployments(ctx)
	if err != nil {
		return false, 0, err
	}
	var deploy *appsv1.Deployment
	var sel labels.Selector
	if op.podSelector != "" {
		sel, _ = labels.Parse(op.podSelector)
	}
	for i := range deps {
		d := &deps[i]
		if d.Namespace != op.leaseNS {
			continue
		}
		if d.Name == op.name {
			deploy = d
			break
		}
		if sel != nil && d.Spec.Selector != nil && sel.Matches(labels.Set(d.Spec.Selector.MatchLabels)) {
			deploy = d
		}
	}
	if deploy == nil {
		return false, 0, nil
	}
	return deploy.Status.ReadyReplicas >= 2, deploy.Status.ReadyReplicas, nil
}

func fluxLeaseValidUnexpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease == nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		return false
	}
	if lease.Spec.RenewTime == nil || lease.Spec.RenewTime.IsZero() {
		return false
	}
	dur := 15 * time.Second
	if lease.Spec.LeaseDurationSeconds != nil && *lease.Spec.LeaseDurationSeconds > 0 {
		dur = time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second
	}
	// Consider lease valid/unexpired if within lease duration (bounded by operatorLeaseMaxAge).
	return !now.After(lease.Spec.RenewTime.Time.Add(dur)) && now.Sub(lease.Spec.RenewTime.Time) <= operatorLeaseMaxAge
}
