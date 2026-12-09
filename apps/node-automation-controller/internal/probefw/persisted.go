// persisted.go — the first-seen→min-age persistence-window pattern
// ~14 checks hand-roll: ledger.Observe stamps the signature key on
// first sight, the check logs "tracking first-seen" and waits out a
// min-age window before the signature counts, and a per-sweep Prune
// against the live-key set drops resolved keys so a flap re-arms.
// Persisted is the Observe+window half; the Prune stays per site
// (each check's live-key set is shaped differently) — see
// kcm_workqueue_watchdog / stateful_masterless_services /
// image_pull_storm / argocd_app_stuck for the reference shapes.
package probefw

import (
	"context"
	"errors"
	"time"

	"github.com/go-logr/logr"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// ErrHealSuppressed is returned by PersistedAnnoPatchFunc when heal.PatchObject
// suppresses an annotation write (dry-run or passiontech.dev/self-heal opt-out)
// so callers can suppress overlay/ledger updates without logging a patch error.
var ErrHealSuppressed = errors.New("annotation patch suppressed")

// PersistedAnnoPatchFunc constructs the patch callback expected by
// heal.StampPersistedMulti / heal.FirstSeenPersisted / heal.ClearPersistedFirstSeen,
// wrapping patchFn in heal.WithModuleIfUnset + heal.PatchObject and returning
// ErrHealSuppressed when PatchObject does not execute the write.
func (d *Deps) PersistedAnnoPatchFunc(module string, obj metav1.Object,
	action string, now time.Time,
	patchFn func(context.Context, []byte) error) func(context.Context, []byte) error {

	if now.IsZero() {
		now = d.Now()
	}
	return func(pctx context.Context, data []byte) error {
		pctx = heal.WithModuleIfUnset(pctx, module)
		executed, err := heal.PatchObject(pctx, heal.MutationOpts{
			CS:     d.CS,
			Obj:    obj,
			Action: action,
			Now:    now,
			Policy: d.Policy,
		}, func(mctx context.Context) error {
			return patchFn(mctx, data)
		})
		if err != nil {
			return err
		}
		if !executed {
			return ErrHealSuppressed
		}
		return nil
	}
}

// PersistedDynMergePatchFunc builds a dynamic MergePatch callback backed by
// PersistedAnnoPatchFunc for CR annotation persistence helpers.
func (d *Deps) PersistedDynMergePatchFunc(module string, gvr schema.GroupVersionResource,
	obj metav1.Object, action string, now time.Time) func(context.Context, []byte) error {

	return d.PersistedAnnoPatchFunc(module, obj, action, now,
		func(pctx context.Context, data []byte) error {
			ns := obj.GetNamespace()
			rc := d.Dyn.Resource(gvr)
			var err error
			if ns != "" {
				_, err = rc.Namespace(ns).Patch(pctx, obj.GetName(), types.MergePatchType, data, metav1.PatchOptions{})
			} else {
				_, err = rc.Patch(pctx, obj.GetName(), types.MergePatchType, data, metav1.PatchOptions{})
			}
			return err
		})
}

// PersistedNodeMergePatchFunc builds a corev1.Node MergePatch callback backed
// by PersistedAnnoPatchFunc.
func (d *Deps) PersistedNodeMergePatchFunc(module string, node *corev1.Node,
	action string, now time.Time) func(context.Context, []byte) error {

	return d.PersistedAnnoPatchFunc(module, node, action, now,
		func(pctx context.Context, data []byte) error {
			_, err := d.CS.CoreV1().Nodes().Patch(pctx, node.Name, types.MergePatchType, data, metav1.PatchOptions{})
			return err
		})
}

// PersistedHPAMergePatchFunc builds an autoscaling/v2 HPA MergePatch callback
// backed by PersistedAnnoPatchFunc.
func (d *Deps) PersistedHPAMergePatchFunc(module string, hpa *autoscalingv2.HorizontalPodAutoscaler,
	action string, now time.Time) func(context.Context, []byte) error {

	return d.PersistedAnnoPatchFunc(module, hpa, action, now,
		func(pctx context.Context, data []byte) error {
			_, err := d.CS.AutoscalingV2().HorizontalPodAutoscalers(hpa.Namespace).
				Patch(pctx, hpa.Name, types.MergePatchType, data, metav1.PatchOptions{})
			return err
		})
}

// Persisted implements the first-seen persistence window every
// "signature must hold for >N before it counts" check shares. It
// observes key on the ledger: a key NOT already tracked is stamped
// now, logged ("tracking first-seen" — the wording every logging
// site uses), and reported inside the window (false); a tracked key
// reports now.Sub(first) >= minAge. Two reference sites
// (image_pull_storm, argocd_app_stuck) ignore `tracked` and never
// log — the early false is observation-identical whenever
// minAge > 0 (age reads 0 on first sight either way), so callers
// that must keep silence pass logr.Discard().
//
//	fs.Observe(key, now)          -> first, tracked
//	if !tracked                   -> log + return false
//	return now.Sub(first) >= minAge
func Persisted(fs *state.FirstSeenLedger, key string, now time.Time,
	minAge time.Duration, log logr.Logger) bool {

	first, tracked := fs.Observe(key, now)
	if !tracked {
		log.Info("signature — tracking first-seen", "key", key)
		return false
	}
	return now.Sub(first) >= minAge
}
