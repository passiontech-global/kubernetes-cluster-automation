// konnectivity_patcher.go — port of
// hooks/10-konnectivity-agent-patcher.sh.
//
// Keeps daemonset kube-system/konnectivity-agent at
// resources.requests {cpu:25m, memory:32Mi} (Burstable) +
// priorityClassName system-node-critical — konnectivity is the
// apiserver's kubectl exec/logs path. The DS is owned by the k0s
// stack applier, which reverts the manifest (resources back to {} /
// BestEffort) on every apply event, not just upgrades, so drift comes
// back many times per hour. The watch patches it back in <1s; the 15m
// requeue replaces the old crontab safety net. Never patches while a
// rollout is in flight — that would stack a second rolling restart
// (double flap, "No agent available" on kubectl exec).
package konnectivitypatcher

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/system/pinnedworkload"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	konnectivityNamespace = "kube-system"
	konnectivityName      = "konnectivity-agent"
	konnectivityPriority  = "system-node-critical"
	defaultKeepaliveTime  = 45 * time.Second
	minKeepaliveTime      = 30 * time.Second
	keepaliveFlagPrefix   = "--keepalive-time="
	keepaliveFlagBare     = "--keepalive-time"
)

var konnectivityWantReq = corev1.ResourceList{
	corev1.ResourceCPU:    resource.MustParse("25m"),
	corev1.ResourceMemory: resource.MustParse("32Mi"),
}

type konnectivityPatcher struct {
	cs kubernetes.Interface
	// reader is the informer-cache client for the drift-detection Get
	// — the manager's DaemonSet informer is field-scoped to exactly
	// kube-system/konnectivity-agent (buildCacheOptions), so the
	// cached read is watch-fresh for the one object this module pins.
	// nil (tests, StubManager) falls back to the direct CS read;
	// Reconcile confirms on direct CS before building the JSONPatch.
	reader kube.CachedObjectReader
	// keepaliveTime holds the validated --keepalive-time duration string
	// resolved from KONNECTIVITY_AGENT_KEEPALIVE_TIME at Setup time.
	// Empty defaults to "45s" so struct literals in tests work cleanly.
	keepaliveTime string
}

// onlyKonnectivityDaemonSet is the exact predicate the For() watch
// below installs — a package var so the test exercises the predicate
// directly instead of introspecting controller-runtime internals.
var onlyKonnectivityDaemonSet = pinnedworkload.OnlyNamespacedName(konnectivityNamespace, konnectivityName)

// Setup reconciles only the konnectivity-agent DaemonSet (the informer
// is already field-scoped to it via the manager cache; the predicate is
// a cheap belt on top). Registration goes through shared.SetupWithConfig
// so KONNECTIVITY_AGENT_KEEPALIVE_TIME parses and warns even when disabled.
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, keepaliveTimeFromEnv, func(keepalive string) error {
		r := &konnectivityPatcher{
			cs:            d.CS,
			reader:        d.CachedClient(),
			keepaliveTime: keepalive,
		}
		// CountReconcile owns the returned-error accounting — one
		// IncError per non-nil Reconcile return; the reconcile body
		// never IncErrors an error it returns.
		return ctrl.NewControllerManagedBy(d.Mgr).
			Named(d.Name).
			For(&appsv1.DaemonSet{}, builder.WithPredicates(onlyKonnectivityDaemonSet)).
			Complete(shared.CountReconcile(d.Name, r.Reconcile))
	})
}

func keepaliveTimeFromEnv() string {
	raw := strings.TrimSpace(envx.Getenv("KONNECTIVITY_AGENT_KEEPALIVE_TIME", defaultKeepaliveTime.String()))
	d, err := time.ParseDuration(raw)
	if err != nil {
		envx.Warnf("invalid KONNECTIVITY_AGENT_KEEPALIVE_TIME — using default",
			"value", raw, "default", defaultKeepaliveTime.String(), "err", err)
		return defaultKeepaliveTime.String()
	}
	if d < minKeepaliveTime {
		envx.Warnf("KONNECTIVITY_AGENT_KEEPALIVE_TIME below minimum 30s — using default",
			"value", raw, "min", minKeepaliveTime.String(), "default", defaultKeepaliveTime.String())
		return defaultKeepaliveTime.String()
	}
	return raw
}

func (r *konnectivityPatcher) wantKeepalive() string {
	if r.keepaliveTime == "" {
		return defaultKeepaliveTime.String()
	}
	return r.keepaliveTime
}

// Reconcile checks kube-system/konnectivity-agent for priorityClass,
// resource request, or --keepalive-time drift and applies an atomic
// RFC 6902 JSONPatch preserving all existing k0s args once settled.
func (r *konnectivityPatcher) Reconcile(ctx context.Context, _ reconcile.Request) (ctrl.Result, error) {
	ctx = heal.WithModuleIfUnset(ctx, "konnectivity-patcher")
	log := logf.FromContext(ctx)
	res := ctrl.Result{RequeueAfter: shared.RequeueAfter(pinnedworkload.RequeueInterval)}

	ds, err := kube.GetDaemonSetCached(ctx, r.reader, r.cs, konnectivityNamespace, konnectivityName)
	if apierrors.IsNotFound(err) {
		return res, nil
	}
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("get daemonset %s/%s: %w", konnectivityNamespace, konnectivityName, err)
	}

	if !kube.DaemonSetSettled(ds) {
		log.Info("skip konnectivity-agent patch — DaemonSet not settled")
		return res, nil
	}

	wantKeepalive := r.wantKeepalive()
	if !konnectivityDriftedFor(ds, wantKeepalive) {
		return res, nil
	}

	// Confirm on direct apiserver client before constructing container-index
	// and args JSONPatch test ops so watch-cache lag cannot mis-index or
	// fail on stale args.
	if r.reader != nil {
		ds, err = r.cs.AppsV1().DaemonSets(konnectivityNamespace).Get(ctx, konnectivityName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return res, nil
		}
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("confirm daemonset %s/%s: %w", konnectivityNamespace, konnectivityName, err)
		}
		if !kube.DaemonSetSettled(ds) {
			log.Info("skip konnectivity-agent patch — DaemonSet not settled on confirm")
			return res, nil
		}
		if !konnectivityDriftedFor(ds, wantKeepalive) {
			return res, nil
		}
	}

	patch, ok, err := buildKonnectivityJSONPatch(ds, wantKeepalive)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("build konnectivity-agent jsonpatch: %w", err)
	}
	if !ok {
		log.Info("skip konnectivity-agent patch — konnectivity-agent container absent")
		return res, nil
	}

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     r.cs,
		Obj:    ds,
		Action: "patch",
		Now:    shared.SystemClock.Now(),
	}, func(ctx context.Context) error {
		_, perr := r.cs.AppsV1().DaemonSets(konnectivityNamespace).Patch(ctx,
			konnectivityName, types.JSONPatchType, patch, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if apierrors.IsInvalid(err) || apierrors.IsConflict(err) {
			log.Info("konnectivity-agent patch raced on test precondition — retrying",
				"err", err)
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, fmt.Errorf("patch daemonset %s/%s: %w", konnectivityNamespace, konnectivityName, err)
	}
	if executed {
		log.Info("PATCH: restored kube-system/konnectivity-agent pinned spec+keepalive",
			"priorityClass", konnectivityPriority, "keepaliveTime", wantKeepalive)
	}
	return res, nil
}

// konnectivityDrifted reports whether the DS lacks the pinned
// requests/priorityClassName/keepalive arg. A missing container counts as drifted
// (the bash jsonpath probe yields an empty $cur then too).
func konnectivityDrifted(ds *appsv1.DaemonSet) bool {
	return konnectivityDriftedFor(ds, defaultKeepaliveTime.String())
}

func konnectivityDriftedFor(ds *appsv1.DaemonSet, wantKeepalive string) bool {
	_, c := findKonnectivityContainer(ds)
	if c == nil {
		return true
	}
	if ds.Spec.Template.Spec.PriorityClassName != konnectivityPriority {
		return true
	}
	// konnectivity pins requests only — the nil limits half
	// of ResourcesDrifted is skipped.
	if pinnedworkload.ResourcesDrifted(c, konnectivityWantReq, nil) {
		return true
	}
	_, argsDrifted := desiredKeepaliveArgs(c.Args, wantKeepalive)
	return argsDrifted
}

func findKonnectivityContainer(ds *appsv1.DaemonSet) (int, *corev1.Container) {
	if ds == nil {
		return -1, nil
	}
	for i := range ds.Spec.Template.Spec.Containers {
		if ds.Spec.Template.Spec.Containers[i].Name == konnectivityName {
			return i, &ds.Spec.Template.Spec.Containers[i]
		}
	}
	return -1, nil
}

// desiredKeepaliveArgs returns the normalized args slice preserving all
// unrelated k0s flags in order, plus whether a change is needed.
func desiredKeepaliveArgs(args []string, wantKeepalive string) ([]string, bool) {
	wantFlag := keepaliveFlagPrefix + wantKeepalive
	out := make([]string, 0, len(args)+1)
	seen := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case strings.HasPrefix(arg, keepaliveFlagPrefix):
			if !seen {
				out = append(out, wantFlag)
				seen = true
			}
		case arg == keepaliveFlagBare:
			// Consume paired value token if it does not start another flag.
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
			if !seen {
				out = append(out, wantFlag)
				seen = true
			}
		default:
			out = append(out, arg)
		}
	}
	if !seen {
		out = append(out, wantFlag)
	}
	return out, !slices.Equal(args, out)
}

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

func buildKonnectivityJSONPatch(ds *appsv1.DaemonSet, wantKeepalive string) ([]byte, bool, error) {
	idx, c := findKonnectivityContainer(ds)
	if c == nil {
		return nil, false, nil
	}
	base := fmt.Sprintf("/spec/template/spec/containers/%d", idx)
	ops := []jsonPatchOp{
		{Op: "test", Path: base + "/name", Value: konnectivityName},
	}
	if ds.Spec.Template.Spec.PriorityClassName != konnectivityPriority {
		ops = append(ops, jsonPatchOp{
			Op:    "add",
			Path:  "/spec/template/spec/priorityClassName",
			Value: konnectivityPriority,
		})
	}
	if pinnedworkload.ResourcesDrifted(c, konnectivityWantReq, nil) {
		switch {
		case len(c.Resources.Requests) > 0:
			ops = append(ops,
				jsonPatchOp{Op: "add", Path: base + "/resources/requests/cpu", Value: "25m"},
				jsonPatchOp{Op: "add", Path: base + "/resources/requests/memory", Value: "32Mi"},
			)
		case len(c.Resources.Limits) > 0 || len(c.Resources.Claims) > 0:
			ops = append(ops, jsonPatchOp{
				Op:    "add",
				Path:  base + "/resources/requests",
				Value: map[string]string{"cpu": "25m", "memory": "32Mi"},
			})
		default:
			ops = append(ops, jsonPatchOp{
				Op:   "add",
				Path: base + "/resources",
				Value: map[string]any{
					"requests": map[string]string{"cpu": "25m", "memory": "32Mi"},
				},
			})
		}
	}
	if desiredArgs, drifted := desiredKeepaliveArgs(c.Args, wantKeepalive); drifted {
		if len(c.Args) > 0 {
			ops = append(ops, jsonPatchOp{Op: "test", Path: base + "/args", Value: c.Args})
		}
		ops = append(ops, jsonPatchOp{Op: "add", Path: base + "/args", Value: desiredArgs})
	}
	if len(ops) == 1 {
		return nil, false, nil
	}
	b, err := json.Marshal(ops)
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}
