// kubevirt_vmi_migration_guard.go — health check "kubevirt-vmi-migration-guard"
// (Wave 13B.5): strictly presence-gated guard for KubeVirt live migrations
// and node drain blockers (kubevirt.io/v1 VirtualMachineInstance and
// VirtualMachineInstanceMigration).
//
// When both CRDs/CRs are absent, returns Pass=true immediately without calling
// AllNodes or AllPods. When present:
//   - VirtualMachineInstanceMigration stuck in Pending/Scheduling/Scheduled/
//     PreparingTarget/TargetReady/Running >30m ("migration_stuck").
//   - VMI with LiveMigratable=False running on a cordoned (Unschedulable) node
//     ("vmi_blocking_drain").
//   - virt-handler DaemonSet pod unready on a node hosting active VMIs
//     ("virt_handler_unready").
//
// Emits node_automation_kubevirt_migration_degraded{kind,namespace,name,reason}
// and cooldown-deduped Warning Events (KubeVirtMigrationDegraded).
//
// Default-on remediation (NODE_AUTOMATION_KUBEVIRT_MIGRATION_HEAL_ENABLED, default
// true; opt-out with "false"): cancels a stuck VirtualMachineInstanceMigration CR via
// heal.DeleteObject (NEVER deletes a live VirtualMachineInstance!) or evicts
// a wedged virt-handler pod via heal.EvictPodNotFound under HealAllowed +
// TargetBreaker + cooldown.
//
// SYMBOL HYGIENE: every package-private symbol uses the kubevirt* prefix.
package autoscaler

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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKubeVirtVMIMigrationGuard is the registry check name for 13B.5.
	CheckNameKubeVirtVMIMigrationGuard = "kubevirt-vmi-migration-guard"

	kubevirtHealEnv              = "NODE_AUTOMATION_KUBEVIRT_MIGRATION_HEAL_ENABLED"
	kubevirtMigrationMaxAge      = 30 * time.Minute
	kubevirtHandlerUnreadyWindow = 5 * time.Minute
	kubevirtEventCooldown        = 30 * time.Minute
	kubevirtHealCooldown         = 30 * time.Minute
	kubevirtEventReason          = "KubeVirtMigrationDegraded"

	kubevirtReasonMigrationStuck   = "migration_stuck"
	kubevirtReasonVMIBlockingDrain = "vmi_blocking_drain"
	kubevirtReasonHandlerUnready   = "virt_handler_unready"
)

var (
	kubevirtGVRVMI = schema.GroupVersionResource{
		Group: "kubevirt.io", Version: "v1", Resource: "virtualmachineinstances",
	}
	kubevirtGVRVMIMigration = schema.GroupVersionResource{
		Group: "kubevirt.io", Version: "v1", Resource: "virtualmachineinstancemigrations",
	}

	kubevirtActiveMigrationPhases = map[string]bool{
		"Pending":         true,
		"Scheduling":      true,
		"Scheduled":       true,
		"PreparingTarget": true,
		"TargetReady":     true,
		"Running":         true,
	}

	kubevirtDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kubevirt_migration_degraded",
		Help: "1 while a KubeVirt VirtualMachineInstanceMigration is stuck >30m, a non-migratable VMI blocks drain on a cordoned node, or virt-handler is unready on a VMI host node.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(kubevirtDegradedGauge)
}

type kubevirtGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewKubeVirtVMIMigrationGuardCheck constructs the kubevirt-vmi-migration-guard check.
func NewKubeVirtVMIMigrationGuardCheck(d *probefw.Deps) probefw.Check {
	return &kubevirtGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(kubevirtHealEnv, true),
	}
}

type kubevirtFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
	migObj     *unstructured.Unstructured
	handlerPod *corev1.Pod
}

func (c *kubevirtGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, kubevirtEventCooldown)

	if r := c.RequireDyn("kubevirt vmi migration guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	vmis, vmiOK := c.listCRs(ctx, log, kubevirtGVRVMI, "VirtualMachineInstance", &rep)
	migrations, migOK := c.listCRs(ctx, log, kubevirtGVRVMIMigration, "VirtualMachineInstanceMigration", &rep)

	// Strictly presence-gated: if neither VMIs nor Migrations exist, return
	// Pass=true immediately without calling AllNodes or AllPods.
	if len(vmis) == 0 && len(migrations) == 0 {
		c.firstSeen.Prune(func(k string) bool {
			return (!migOK && strings.HasPrefix(k, "mig/")) ||
				(!vmiOK && strings.HasPrefix(k, "handler/"))
		})
		return rep.Result(&c.emitted, kubevirtDegradedGauge.DeleteLabelValues,
			"kubevirt migration degraded: ", ", ")
	}

	liveFirstSeen := map[string]bool{}
	var findings []kubevirtFinding

	for i := range migrations {
		mig := &migrations[i]
		if f, ok := c.evaluateMigration(log, now, mig, liveFirstSeen); ok {
			findings = append(findings, f)
		} else {
			heal.RecordTargetHealthy(CheckNameKubeVirtVMIMigrationGuard,
				"mig/"+mig.GetNamespace()+"/"+mig.GetName())
		}
	}

	podListOK := true
	if len(vmis) > 0 {
		var vmiFindings []kubevirtFinding
		vmiFindings, podListOK = c.evaluateVMIsAndHandlers(ctx, log, now, vmis, liveFirstSeen, &rep)
		findings = append(findings, vmiFindings...)
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		return (!migOK && strings.HasPrefix(k, "mig/")) ||
			((!vmiOK || !podListOK) && strings.HasPrefix(k, "handler/"))
	})

	deduped := kubevirtDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		rep.Emit(kubevirtDegradedGauge, tk, []string{f.kind, f.ns, f.name, f.reason}, f.detail)
		c.emitWarning(ctx, log, now, f)
	}

	if c.healEnabled && len(deduped) > 0 {
		c.remediateFindings(ctx, log, now, deduped)
	}

	return rep.Result(&c.emitted, kubevirtDegradedGauge.DeleteLabelValues,
		"kubevirt migration degraded: ", ", ")
}

func (c *kubevirtGuardCheck) listCRs(
	ctx context.Context,
	log logr.Logger,
	gvr schema.GroupVersionResource,
	kind string,
	rep *probefw.SweepReport,
) ([]unstructured.Unstructured, bool) {
	items, err := c.SafeAllUnstructured(ctx, gvr)
	switch {
	case err == nil:
		out := make([]unstructured.Unstructured, 0, len(items))
		for i := range items {
			if items[i].GetDeletionTimestamp() == nil {
				out = append(out, items[i])
			}
		}
		return out, true
	case kube.IsCRDAbsent(err):
		return nil, true
	case apierrors.IsForbidden(err):
		log.V(1).Info("KubeVirt CR list skipped (403)", "kind", kind, "error", err)
		rep.CarryLedgerWhere(&c.emitted, kind+" list forbidden (403)", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == kind
		})
		return nil, false
	default:
		rep.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
		rep.CarryLedgerWhere(&c.emitted, kind+" list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == kind
		})
		return nil, false
	}
}

func (c *kubevirtGuardCheck) evaluateMigration(
	log logr.Logger,
	now time.Time,
	mig *unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) (kubevirtFinding, bool) {
	phase, _ := k8smeta.NestedString(mig.Object, "status", "phase")
	if !kubevirtActiveMigrationPhases[phase] {
		return kubevirtFinding{}, false
	}

	since := kubevirtMigrationSince(mig)
	ns, name := mig.GetNamespace(), mig.GetName()
	fsKey := "mig/" + ns + "/" + name
	stuck := false
	if !since.IsZero() {
		stuck = now.Sub(since) > kubevirtMigrationMaxAge
	} else {
		liveFirstSeen[fsKey] = true
		if first, tracked := c.firstSeen.Observe(fsKey, now); tracked && now.Sub(first) > kubevirtMigrationMaxAge {
			stuck = true
		}
		_ = log
	}
	if !stuck {
		return kubevirtFinding{}, false
	}

	vmiName, _ := k8smeta.NestedString(mig.Object, "spec", "vmiName")
	return kubevirtFinding{
		apiVersion: kubevirtGVRVMIMigration.GroupVersion().String(),
		kind:       "VirtualMachineInstanceMigration",
		ns:         ns,
		name:       name,
		uid:        mig.GetUID(),
		reason:     kubevirtReasonMigrationStuck,
		detail: fmt.Sprintf("VirtualMachineInstanceMigration %s/%s (vmi=%s) stuck in phase %s >%s",
			ns, name, vmiName, phase, kubevirtMigrationMaxAge),
		migObj: mig,
	}, true
}

func kubevirtMigrationSince(mig *unstructured.Unstructured) time.Time {
	pts, found := k8smeta.NestedSlice(mig.Object, "status", "phaseTransitionTimestamps")
	var latest time.Time
	if found {
		for _, raw := range pts {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			tsStr, _ := m["phaseTransitionTimestamp"].(string)
			if tsStr == "" {
				continue
			}
			if t, err := time.Parse(time.RFC3339, tsStr); err == nil && t.After(latest) {
				latest = t
			}
		}
	}
	if !latest.IsZero() {
		return latest
	}
	return mig.GetCreationTimestamp().Time
}

func (c *kubevirtGuardCheck) evaluateVMIsAndHandlers(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vmis []unstructured.Unstructured,
	liveFirstSeen map[string]bool,
	rep *probefw.SweepReport,
) ([]kubevirtFinding, bool) {
	var out []kubevirtFinding

	cordonedNodes := map[string]bool{}
	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil {
		if apierrors.IsForbidden(nodeErr) {
			log.V(1).Info("Node list skipped (403) in kubevirt-vmi-migration-guard", "error", nodeErr)
		} else {
			rep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
		}
		rep.CarryLedgerWhere(&c.emitted, "node list error", func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == kubevirtReasonVMIBlockingDrain
		})
	} else {
		for i := range nodes {
			if nodes[i].Spec.Unschedulable {
				cordonedNodes[nodes[i].Name] = true
			}
		}
	}

	vmiNodes := map[string]bool{}
	for i := range vmis {
		vmi := &vmis[i]
		phase, _ := k8smeta.NestedString(vmi.Object, "status", "phase")
		if strings.EqualFold(phase, "Succeeded") || strings.EqualFold(phase, "Failed") {
			continue
		}
		nodeName, _ := k8smeta.NestedString(vmi.Object, "status", "nodeName")
		if nodeName == "" {
			continue
		}
		vmiNodes[nodeName] = true

		if nodeErr == nil && cordonedNodes[nodeName] && kubevirtVMINotLiveMigratable(vmi) {
			out = append(out, kubevirtFinding{
				apiVersion: kubevirtGVRVMI.GroupVersion().String(),
				kind:       "VirtualMachineInstance",
				ns:         vmi.GetNamespace(),
				name:       vmi.GetName(),
				uid:        vmi.GetUID(),
				reason:     kubevirtReasonVMIBlockingDrain,
				detail: fmt.Sprintf("VMI %s/%s LiveMigratable=False blocking drain on cordoned node %s",
					vmi.GetNamespace(), vmi.GetName(), nodeName),
			})
		}
	}

	if len(vmiNodes) == 0 {
		return out, true
	}

	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			log.V(1).Info("Pod list skipped (403) in kubevirt-vmi-migration-guard", "error", podErr)
		} else {
			rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
		rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == kubevirtReasonHandlerUnready
		})
		return out, false
	}

	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || !kubevirtIsVirtHandlerPod(p) || p.Spec.NodeName == "" {
			continue
		}
		if !vmiNodes[p.Spec.NodeName] {
			continue
		}
		if probefw.PodRunningReady(p) {
			heal.RecordTargetHealthy(CheckNameKubeVirtVMIMigrationGuard, "handler/"+p.Namespace+"/"+p.Name)
			continue
		}
		since, _ := probefw.PodUnreadySince(p)
		fsKey := "handler/" + p.Namespace + "/" + p.Name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, kubevirtHandlerUnreadyWindow, liveFirstSeen, log) {
			continue
		}
		out = append(out, kubevirtFinding{
			apiVersion: "v1",
			kind:       "Pod",
			ns:         p.Namespace,
			name:       p.Name,
			uid:        p.UID,
			reason:     kubevirtReasonHandlerUnready,
			detail: fmt.Sprintf("virt-handler pod %s/%s unready >=%s on node %s hosting active VMI(s)",
				p.Namespace, p.Name, kubevirtHandlerUnreadyWindow, p.Spec.NodeName),
			handlerPod: p,
		})
	}
	return out, true
}

func kubevirtVMINotLiveMigratable(vmi *unstructured.Unstructured) bool {
	for _, c := range k8smeta.Conditions(vmi.Object, "status", "conditions") {
		if c.Type == "LiveMigratable" && strings.EqualFold(c.Status, "False") {
			return true
		}
	}
	return false
}

func kubevirtIsVirtHandlerPod(p *corev1.Pod) bool {
	if p.Labels["kubevirt.io"] == "virt-handler" ||
		p.Labels["app"] == "virt-handler" ||
		p.Labels["app.kubernetes.io/name"] == "virt-handler" {
		return true
	}
	return strings.HasPrefix(p.Name, "virt-handler-")
}

func kubevirtDedupAndSort(findings []kubevirtFinding) []kubevirtFinding {
	seen := map[string]bool{}
	out := make([]kubevirtFinding, 0, len(findings))
	for _, f := range findings {
		k := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b kubevirtFinding) int {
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
	return out
}

func (c *kubevirtGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f kubevirtFinding) {
	cdKey := "kubevirt." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, kubevirtEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason:            kubevirtEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameKubeVirtVMIMigrationGuard),
	})
}

func (c *kubevirtGuardCheck) remediateFindings(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []kubevirtFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameKubeVirtVMIMigrationGuard)
	for _, f := range findings {
		// Safety invariant: NEVER delete or evict a live VirtualMachineInstance.
		if f.kind == "VirtualMachineInstance" {
			continue
		}
		if f.migObj != nil {
			c.cancelStuckMigration(ctx, log, now, f.migObj)
		}
		if f.handlerPod != nil {
			c.bounceVirtHandler(ctx, log, now, f.handlerPod)
		}
	}
}

func (c *kubevirtGuardCheck) cancelStuckMigration(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	mig *unstructured.Unstructured,
) {
	if mig.GetKind() == "VirtualMachineInstance" {
		return
	}
	targetKey := "mig/" + mig.GetNamespace() + "/" + mig.GetName()
	healKey := probefw.SelfHealKey(CheckNameKubeVirtVMIMigrationGuard, targetKey)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: kubevirtHealCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	if allowed, reason := heal.TryAcquireTarget(CheckNameKubeVirtVMIMigrationGuard, targetKey, now); !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: kubevirt migration cancel target circuit open", "target", targetKey, "reason", reason)
		return
	}

	executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           mig,
		Action:        "cancel-stuck-vmi-migration",
		Now:           now,
		BudgetGranted: true,
		TargetModule:  CheckNameKubeVirtVMIMigrationGuard,
		TargetKey:     targetKey,
	}, func(dctx context.Context) error {
		return c.Dyn.Resource(kubevirtGVRVMIMigration).Namespace(mig.GetNamespace()).Delete(
			dctx, mig.GetName(), kube.UIDDeleteOptions(mig.GetUID(), ""))
	})
	if derr != nil {
		if !apierrors.IsForbidden(derr) && !apierrors.IsNotFound(derr) && !apierrors.IsConflict(derr) {
			c.IncError(ctx)
		}
		log.Error(derr, "cancel stuck VirtualMachineInstanceMigration failed", "migration", mig.GetNamespace()+"/"+mig.GetName())
		return
	}
	if executed {
		c.Heals.Stamp(healKey, now)
		c.InvalidateUnstructuredGVR(ctx, kubevirtGVRVMIMigration)
		log.Info("DELETE: cancelled stuck VirtualMachineInstanceMigration CR",
			"migration", mig.GetNamespace()+"/"+mig.GetName())
	}
}

func (c *kubevirtGuardCheck) bounceVirtHandler(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pod *corev1.Pod,
) {
	if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
		return
	}
	targetKey := "handler/" + pod.Namespace + "/" + pod.Name
	healKey := probefw.SelfHealKey(CheckNameKubeVirtVMIMigrationGuard, targetKey)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: kubevirtHealCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	if allowed, reason := heal.TryAcquireTarget(CheckNameKubeVirtVMIMigrationGuard, targetKey, now); !allowed {
		heal.RefundGrant(now)
		log.Info("DEFER: kubevirt virt-handler evict target circuit open", "target", targetKey, "reason", reason)
		return
	}

	evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
	if err != nil {
		if apierrors.IsForbidden(err) {
			kube.ReleaseWorkloadDisruption(ctx, pod)
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameKubeVirtVMIMigrationGuard, targetKey, now)
			log.Info("SKIP: virt-handler evict forbidden (403)", "pod", pod.Namespace+"/"+pod.Name, "error", err)
			return
		}
		c.IncError(ctx)
		log.Error(err, "virt-handler pod evict failed", "pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if refused {
		heal.RefundGrant(now)
		heal.RefundTarget(CheckNameKubeVirtVMIMigrationGuard, targetKey, now)
		if notFound {
			return
		}
		return
	}
	if evicted {
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameKubeVirtVMIMigrationGuard).Inc()
		log.Info("EVICT: evicted wedged virt-handler pod", "pod", pod.Namespace+"/"+pod.Name)
	}
}
