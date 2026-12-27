// dryrun.go — central dry-run and per-object self-heal suppression
// enforcement (NODE_AUTOMATION_DRY_RUN_MODULES + passiontech.dev/self-heal).
//
// When a module is listed in NODE_AUTOMATION_DRY_RUN_MODULES (or "*" /
// its @group) OR a target object carries passiontech.dev/self-heal set to
// "audit" or "disabled", mutations are suppressed before any apiserver
// write, a Normal Kubernetes Event is emitted on the target object, and the
// wired dry-run hook increments node_automation_dry_run_actions_total.
//
// Leaf-layer wiring mirrors budget.go and flux_conflict.go: platform/heal
// cannot import internal/metrics, so cmd/manager/shared wires the metric
// hook (and fallback clientset) at boot, while probefw wires the metric
// hook lazily for standalone check tests.
package heal

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// SelfHealModeAudit suppresses mutations and emits dry-run metrics/events.
	SelfHealModeAudit = "audit"
	// SelfHealModeDisabled suppresses mutations and emits dry-run metrics/events.
	SelfHealModeDisabled = "disabled"
	// EventReasonDryRun is the Kubernetes Event reason emitted when a
	// mutation is suppressed by dry-run, audit, or disabled mode.
	EventReasonDryRun = "SelfHealDryRun"
	// dryRunEventCooldown bounds dry-run Normal Event emission per
	// (module, action, target) so permanently audit/disabled objects do
	// not flood the apiserver every sweep.
	dryRunEventCooldown = 15 * time.Minute
)

type dryRunConfig struct {
	all     bool
	modules map[string]bool
}

type dryRunCtxState struct {
	module      string
	forceDryRun bool
}

type dryRunCtxKey struct{}

// DryRunSignal describes one suppressed self-healing mutation passed to
// the dry-run hook.
type DryRunSignal struct {
	Module string
	Action string
	Reason string
	Target string
	Obj    metav1.Object
}

// ConfigureDryRun installs the dry-run module allowlist on p.
func (p *Policy) ConfigureDryRun(all bool, modules map[string]bool) {
	p.dryRunEventLimiter.Prune(func(string, time.Time) bool { return false })
	if !all && len(modules) == 0 {
		p.dryRunConfig.Store(nil)
		return
	}
	p.dryRunConfig.Store(&dryRunConfig{
		all:     all,
		modules: maps.Clone(modules),
	})
}

// ConfigureDryRun installs the process-global dry-run module allowlist
// on DefaultPolicy().
func ConfigureDryRun(all bool, modules map[string]bool) {
	defaultPolicy.ConfigureDryRun(all, modules)
}

// SetDryRunHook installs the dry-run callback on p.
func (p *Policy) SetDryRunHook(fn func(DryRunSignal)) {
	if fn == nil {
		p.dryRunHook.Store(nil)
		return
	}
	p.dryRunHook.Store(&fn)
}

// SetDryRunHook installs the callback on DefaultPolicy() invoked whenever a
// mutation is suppressed by dry-run or passiontech.dev/self-heal.
func SetDryRunHook(fn func(DryRunSignal)) {
	defaultPolicy.SetDryRunHook(fn)
}

// SetDryRunHookIfUnset installs fn on p only if no dry-run hook is currently installed.
func (p *Policy) SetDryRunHookIfUnset(fn func(DryRunSignal)) {
	if fn == nil {
		return
	}
	p.dryRunHook.CompareAndSwap(nil, &fn)
}

// SetDryRunHookIfUnset installs fn on DefaultPolicy() only if no dry-run hook
// is currently installed.
func SetDryRunHookIfUnset(fn func(DryRunSignal)) {
	defaultPolicy.SetDryRunHookIfUnset(fn)
}

// SetDryRunEventCS installs the fallback Kubernetes clientset on p.
func (p *Policy) SetDryRunEventCS(cs kubernetes.Interface) {
	if cs == nil {
		p.dryRunEventCS.Store(nil)
		return
	}
	p.dryRunEventCS.Store(&cs)
}

// SetDryRunEventCS installs the fallback Kubernetes clientset on DefaultPolicy().
func SetDryRunEventCS(cs kubernetes.Interface) {
	defaultPolicy.SetDryRunEventCS(cs)
}

// WithModule attaches the active module/check name to ctx so central heal
// enforcement can evaluate NODE_AUTOMATION_DRY_RUN_MODULES and label
// metrics/events accurately.
func WithModule(ctx context.Context, module string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cur, _ := ctx.Value(dryRunCtxKey{}).(dryRunCtxState)
	cur.module = module
	return context.WithValue(ctx, dryRunCtxKey{}, cur)
}

// WithModuleIfUnset attaches module to ctx only if no module name is
// already attached.
func WithModuleIfUnset(ctx context.Context, module string) context.Context {
	if module == "" || ModuleFromContext(ctx) != "" {
		return ctx
	}
	return WithModule(ctx, module)
}

// WithForceDryRun marks ctx as dry-run regardless of the context's inner
// check name (used when cluster-health-probes itself is in dry-run mode).
func WithForceDryRun(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cur, _ := ctx.Value(dryRunCtxKey{}).(dryRunCtxState)
	cur.forceDryRun = true
	return context.WithValue(ctx, dryRunCtxKey{}, cur)
}

// ModuleFromContext returns the module/check name attached to ctx, or "".
func ModuleFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	st, _ := ctx.Value(dryRunCtxKey{}).(dryRunCtxState)
	return st.module
}

// IsDryRunModule reports whether module is covered by p's dry-run config.
func (p *Policy) IsDryRunModule(module string) bool {
	cfg := p.dryRunConfig.Load()
	if cfg == nil {
		return false
	}
	if cfg.all {
		return true
	}
	return module != "" && cfg.modules[module]
}

// IsDryRunModule reports whether module is covered by
// NODE_AUTOMATION_DRY_RUN_MODULES on DefaultPolicy().
func IsDryRunModule(module string) bool {
	return defaultPolicy.IsDryRunModule(module)
}

// IsDryRunContext reports whether ctx is executing under dry-run mode on p.
func (p *Policy) IsDryRunContext(ctx context.Context) bool {
	if ctx != nil {
		if st, ok := ctx.Value(dryRunCtxKey{}).(dryRunCtxState); ok {
			if st.forceDryRun {
				return true
			}
			return p.IsDryRunModule(st.module)
		}
	}
	cfg := p.dryRunConfig.Load()
	return cfg != nil && cfg.all
}

// IsDryRunContext reports whether ctx is executing under dry-run mode
// (using ResolvePolicy(ctx, nil)).
func IsDryRunContext(ctx context.Context) bool {
	return ResolvePolicy(ctx, nil).IsDryRunContext(ctx)
}

// isNilObject reports whether obj is nil or an interface wrapping a typed-nil
// pointer/reference so metav1.Object callers never panic on nil receivers.
func isNilObject(obj metav1.Object) bool {
	if obj == nil {
		return true
	}
	v := reflect.ValueOf(obj)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func:
		return v.IsNil()
	default:
		return false
	}
}

// ObjectSelfHealMode returns "audit" or "disabled" when obj carries
// passiontech.dev/self-heal set to one of those modes (via EffectiveAnno),
// or "" otherwise.
func ObjectSelfHealMode(ctx context.Context, obj metav1.Object) string {
	if isNilObject(obj) {
		return ""
	}
	v := strings.ToLower(strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoSelfHeal)))
	if v == SelfHealModeAudit || v == SelfHealModeDisabled {
		return v
	}
	return ""
}

// DryRunReason returns the suppression reason ("audit", "disabled", or
// "dry-run") and true under p.
func (p *Policy) DryRunReason(ctx context.Context, obj metav1.Object) (string, bool) {
	if mode := ObjectSelfHealMode(ctx, obj); mode != "" {
		return mode, true
	}
	if p.IsDryRunContext(ctx) {
		return "dry-run", true
	}
	return "", false
}

// DryRunReason returns the suppression reason ("audit", "disabled", or
// "dry-run") and true if either obj's passiontech.dev/self-heal annotation
// or ctx's dry-run module state suppresses mutations.
func DryRunReason(ctx context.Context, obj metav1.Object) (string, bool) {
	return ResolvePolicy(ctx, nil).DryRunReason(ctx, obj)
}

// CheckDryRun enforces NODE_AUTOMATION_DRY_RUN_MODULES and
// passiontech.dev/self-heal ("audit"/"disabled").
func CheckDryRun(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string) bool {
	return CheckDryRunAt(ctx, cs, obj, action, time.Now())
}

// CheckDryRunAt checks dry-run enforcement under p using now for Event
// timestamps and rate-limiting.
func (p *Policy) CheckDryRunAt(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string, now time.Time) bool {
	if isNilObject(obj) {
		obj = nil
	}
	reason, active := p.DryRunReason(ctx, obj)
	if !active {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	module := ModuleFromContext(ctx)
	if module == "" {
		module = "unknown"
	}
	if action == "" {
		action = "heal"
	}
	target := dryRunTarget(obj)
	logf.FromContext(ctx).Info("DRY-RUN: self-heal mutation suppressed",
		"module", module, "action", action, "reason", reason, "target", target)

	if fn := p.dryRunHook.Load(); fn != nil && *fn != nil {
		(*fn)(DryRunSignal{
			Module: module,
			Action: action,
			Reason: reason,
			Target: target,
			Obj:    obj,
		})
	}
	p.emitDryRunEvent(ctx, cs, obj, module, action, reason, target, now)
	return true
}

// CheckDryRunAt is CheckDryRun using an injected clock instant for
// Event timestamps and duplicate-Event rate-limiting.
func CheckDryRunAt(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string, now time.Time) bool {
	return ResolvePolicy(ctx, nil).CheckDryRunAt(ctx, cs, obj, action, now)
}

func checkDryRunAt(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string, now time.Time) bool {
	return ResolvePolicy(ctx, nil).CheckDryRunAt(ctx, cs, obj, action, now)
}

func dryRunTarget(obj metav1.Object) string {
	if isNilObject(obj) {
		return "cluster"
	}
	if ns := obj.GetNamespace(); ns != "" {
		return ns + "/" + obj.GetName()
	}
	return obj.GetName()
}

func (p *Policy) emitDryRunEvent(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, module, action, reason, target string, now time.Time) {
	if cs == nil {
		if fallback := p.dryRunEventCS.Load(); fallback != nil {
			cs = *fallback
		}
	}
	if cs == nil {
		return
	}
	p.dryRunEventLimiter.PruneExpired(now, dryRunEventCooldown)
	eventKey := module + "\x00" + action + "\x00" + target
	if p.dryRunEventLimiter.CooledDown(eventKey, dryRunEventCooldown, now) {
		return
	}
	ns := "default"
	regarding := ObjectReference(obj)
	if regarding.Namespace != "" {
		ns = regarding.Namespace
	}
	namePrefix := fmt.Sprintf("dryrun.%s.%s", module, action)
	evName := k8sevents.TruncatedEventName(namePrefix, target+"|"+module+"|"+action, now)
	note := fmt.Sprintf("[%s] module %s suppressed %s on %s", reason, module, action, target)
	if err := k8sevents.EmitNormalEvent(ctx, cs, k8sevents.WarningEvent{
		Name:              evName,
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            EventReasonDryRun,
		Note:              note,
		ReportingInstance: module,
		Now:               now,
	}); err != nil {
		logf.FromContext(ctx).V(1).Info("dry-run event emit failed",
			"module", module, "action", action, "target", target, "error", err)
		return
	}
	p.dryRunEventLimiter.Stamp(eventKey, now)
}

// ObjectReference builds a corev1.ObjectReference (Namespace, Name, UID,
// APIVersion, Kind) from obj so emitted Kubernetes Events attach cleanly to
// `kubectl describe` even when client-go stripped TypeMeta on typed objects.
func ObjectReference(obj metav1.Object) corev1.ObjectReference {
	var ref corev1.ObjectReference
	if isNilObject(obj) {
		return ref
	}
	ref.Namespace = obj.GetNamespace()
	ref.Name = obj.GetName()
	ref.UID = obj.GetUID()
	if ro, ok := obj.(runtime.Object); ok {
		gvk := ro.GetObjectKind().GroupVersionKind()
		ref.APIVersion = gvk.GroupVersion().String()
		ref.Kind = gvk.Kind
	}
	if ref.Kind == "" {
		ref.APIVersion, ref.Kind = inferTypedGVK(obj)
	}
	return ref
}

func inferTypedGVK(obj metav1.Object) (apiVersion, kind string) {
	switch obj.(type) {
	case *corev1.Pod:
		return "v1", "Pod"
	case *corev1.PersistentVolumeClaim:
		return "v1", "PersistentVolumeClaim"
	case *corev1.Node:
		return "v1", "Node"
	case *corev1.Service:
		return "v1", "Service"
	case *corev1.ConfigMap:
		return "v1", "ConfigMap"
	case *corev1.Secret:
		return "v1", "Secret"
	case *corev1.Namespace:
		return "v1", "Namespace"
	case *corev1.Endpoints: //nolint:staticcheck // SA1019: still needed for typed Endpoints dry-run Event GVK inference
		return "v1", "Endpoints"
	case *corev1.PersistentVolume:
		return "v1", "PersistentVolume"
	case *appsv1.Deployment:
		return "apps/v1", "Deployment"
	case *appsv1.StatefulSet:
		return "apps/v1", "StatefulSet"
	case *appsv1.DaemonSet:
		return "apps/v1", "DaemonSet"
	case *appsv1.ReplicaSet:
		return "apps/v1", "ReplicaSet"
	case *appsv1.ControllerRevision:
		return "apps/v1", "ControllerRevision"
	case *autoscalingv2.HorizontalPodAutoscaler:
		return "autoscaling/v2", "HorizontalPodAutoscaler"
	case *batchv1.Job:
		return "batch/v1", "Job"
	case *batchv1.CronJob:
		return "batch/v1", "CronJob"
	case *certificatesv1.CertificateSigningRequest:
		return "certificates.k8s.io/v1", "CertificateSigningRequest"
	case *policyv1.PodDisruptionBudget:
		return "policy/v1", "PodDisruptionBudget"
	case *storagev1.VolumeAttachment:
		return "storage.k8s.io/v1", "VolumeAttachment"
	case *admissionv1.ValidatingWebhookConfiguration:
		return "admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"
	case *admissionv1.MutatingWebhookConfiguration:
		return "admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration"
	case *admissionv1.ValidatingAdmissionPolicy:
		return "admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy"
	case *admissionv1.ValidatingAdmissionPolicyBinding:
		return "admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding"
	case *admissionv1.MutatingAdmissionPolicy:
		return "admissionregistration.k8s.io/v1", "MutatingAdmissionPolicy"
	case *admissionv1.MutatingAdmissionPolicyBinding:
		return "admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyBinding"
	case *discoveryv1.EndpointSlice:
		return "discovery.k8s.io/v1", "EndpointSlice"
	case *coordinationv1.Lease:
		return "coordination.k8s.io/v1", "Lease"
	case *networkingv1.Ingress:
		return "networking.k8s.io/v1", "Ingress"
	case *networkingv1.NetworkPolicy:
		return "networking.k8s.io/v1", "NetworkPolicy"
	default:
		return "", ""
	}
}
