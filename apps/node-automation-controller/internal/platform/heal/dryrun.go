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
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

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

var (
	defaultDryRunConfig atomic.Pointer[dryRunConfig]
	dryRunHook          atomic.Pointer[func(DryRunSignal)]
	dryRunEventCS       atomic.Pointer[kubernetes.Interface]
)

// ConfigureDryRun installs the process-global dry-run module allowlist
// resolved from NODE_AUTOMATION_DRY_RUN_MODULES. Passing all=false and an
// empty modules map clears dry-run mode.
func ConfigureDryRun(all bool, modules map[string]bool) {
	if !all && len(modules) == 0 {
		defaultDryRunConfig.Store(nil)
		return
	}
	defaultDryRunConfig.Store(&dryRunConfig{
		all:     all,
		modules: maps.Clone(modules),
	})
}

// SetDryRunHook installs the callback invoked whenever a mutation is
// suppressed by dry-run or passiontech.dev/self-heal (metrics counter).
func SetDryRunHook(fn func(DryRunSignal)) {
	if fn == nil {
		dryRunHook.Store(nil)
		return
	}
	dryRunHook.Store(&fn)
}

// SetDryRunHookIfUnset installs fn only if no dry-run hook is currently
// installed, allowing probefw to wire metrics in unit tests without
// clobbering boot-time wiring.
func SetDryRunHookIfUnset(fn func(DryRunSignal)) {
	if fn == nil {
		return
	}
	dryRunHook.CompareAndSwap(nil, &fn)
}

// SetDryRunEventCS installs the fallback Kubernetes clientset used to
// emit dry-run Events when a caller does not pass cs directly (e.g.
// StampPersisted patch closures).
func SetDryRunEventCS(cs kubernetes.Interface) {
	if cs == nil {
		dryRunEventCS.Store(nil)
		return
	}
	dryRunEventCS.Store(&cs)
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

// IsDryRunModule reports whether module is covered by
// NODE_AUTOMATION_DRY_RUN_MODULES.
func IsDryRunModule(module string) bool {
	cfg := defaultDryRunConfig.Load()
	if cfg == nil {
		return false
	}
	if cfg.all {
		return true
	}
	return module != "" && cfg.modules[module]
}

// IsDryRunContext reports whether ctx is executing under dry-run mode
// (either forced by a parent sweep or matching the context's module).
func IsDryRunContext(ctx context.Context) bool {
	if ctx != nil {
		if st, ok := ctx.Value(dryRunCtxKey{}).(dryRunCtxState); ok {
			if st.forceDryRun {
				return true
			}
			if st.module != "" && IsDryRunModule(st.module) {
				return true
			}
			return false
		}
	}
	cfg := defaultDryRunConfig.Load()
	return cfg != nil && cfg.all
}

// ObjectSelfHealMode returns "audit" or "disabled" when obj carries
// passiontech.dev/self-heal set to one of those modes (via EffectiveAnno),
// or "" otherwise.
func ObjectSelfHealMode(ctx context.Context, obj metav1.Object) string {
	if obj == nil {
		return ""
	}
	v := strings.ToLower(strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoSelfHeal)))
	if v == SelfHealModeAudit || v == SelfHealModeDisabled {
		return v
	}
	return ""
}

// DryRunReason returns the suppression reason ("audit", "disabled", or
// "dry-run") and true if either obj's passiontech.dev/self-heal annotation
// or ctx's dry-run module state suppresses mutations.
func DryRunReason(ctx context.Context, obj metav1.Object) (string, bool) {
	if mode := ObjectSelfHealMode(ctx, obj); mode != "" {
		return mode, true
	}
	if IsDryRunContext(ctx) {
		return "dry-run", true
	}
	return "", false
}

// CheckDryRun enforces NODE_AUTOMATION_DRY_RUN_MODULES and
// passiontech.dev/self-heal ("audit"/"disabled"). When active, it logs the
// suppressed action, invokes the dry-run metric hook, emits a Normal k8s
// Event via cs (falling back to SetDryRunEventCS if cs is nil), and
// returns true so the caller skips the mutation.
func CheckDryRun(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string) bool {
	return checkDryRunAt(ctx, cs, obj, action, time.Now())
}

func checkDryRunAt(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, action string, now time.Time) bool {
	reason, active := DryRunReason(ctx, obj)
	if !active {
		return false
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

	if fn := dryRunHook.Load(); fn != nil && *fn != nil {
		(*fn)(DryRunSignal{
			Module: module,
			Action: action,
			Reason: reason,
			Target: target,
			Obj:    obj,
		})
	}
	emitDryRunEvent(ctx, cs, obj, module, action, reason, target, now)
	return true
}

func dryRunTarget(obj metav1.Object) string {
	if obj == nil {
		return "cluster"
	}
	if ns := obj.GetNamespace(); ns != "" {
		return ns + "/" + obj.GetName()
	}
	return obj.GetName()
}

func emitDryRunEvent(ctx context.Context, cs kubernetes.Interface,
	obj metav1.Object, module, action, reason, target string, now time.Time) {
	if cs == nil {
		if p := dryRunEventCS.Load(); p != nil {
			cs = *p
		}
	}
	if cs == nil {
		return
	}
	ns := "default"
	var regarding corev1.ObjectReference
	if obj != nil {
		if objNS := obj.GetNamespace(); objNS != "" {
			ns = objNS
		}
		regarding.Namespace = obj.GetNamespace()
		regarding.Name = obj.GetName()
		regarding.UID = obj.GetUID()
		if ro, ok := obj.(runtime.Object); ok {
			gvk := ro.GetObjectKind().GroupVersionKind()
			regarding.APIVersion = gvk.GroupVersion().String()
			regarding.Kind = gvk.Kind
		}
		if regarding.Kind == "" {
			switch obj.(type) {
			case *corev1.Pod:
				regarding.APIVersion = "v1"
				regarding.Kind = "Pod"
			case *corev1.PersistentVolumeClaim:
				regarding.APIVersion = "v1"
				regarding.Kind = "PersistentVolumeClaim"
			case *corev1.Node:
				regarding.APIVersion = "v1"
				regarding.Kind = "Node"
			}
		}
	}
	namePrefix := fmt.Sprintf("dryrun.%s.%s", module, action)
	evName := kube.TruncatedEventName(namePrefix, target+"|"+module+"|"+action, now)
	note := fmt.Sprintf("[%s] module %s suppressed %s on %s", reason, module, action, target)
	if err := kube.EmitNormalEvent(ctx, cs, kube.WarningEvent{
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
	}
}
