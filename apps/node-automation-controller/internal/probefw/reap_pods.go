// reap_pods.go — shared terminal-pod reaper on an IP-exhausted node
// (shared by cilium_node_ipam_exhaustion and cloud_cni_nat_guard).
package probefw

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// ReapTerminalPodsOpts configures Deps.ReapTerminalPodsOnNode.
type ReapTerminalPodsOpts struct {
	CheckName string
	Node      string
	Heals     *state.CooldownSet
	HealKey   string // defaults to SelfHealKey(CheckName, "reap/"+Node) if empty
	Cooldown  time.Duration
	MaxReaps  int
	Now       time.Time
	LogReason string // optional context label for log lines
}

// ReapTerminalPodsOnNode deletes up to opts.MaxReaps non-terminating
// Succeeded/Failed pods on opts.Node with UID preconditions and sweep-overlay
// tombstoning, gated by opts.Heals per opts.Cooldown. Terminal pods hold no
// traffic, so this is garbage collection (no maintenance mutex or fleet budget
// token). Tolerated list/delete sub-failures increment the check's error
// counter without aborting the caller's finding report. Returns the count of
// pods deleted in this pass.
func (d *Deps) ReapTerminalPodsOnNode(ctx context.Context, log logr.Logger, opts ReapTerminalPodsOpts) int {
	if opts.Node == "" {
		return 0
	}
	now := opts.Now
	if now.IsZero() {
		now = d.Now()
	}
	key := opts.HealKey
	if key == "" {
		key = SelfHealKey(opts.CheckName, "reap/"+opts.Node)
	}
	if opts.Heals != nil && opts.Cooldown > 0 && opts.Heals.CooledDown(key, opts.Cooldown, now) {
		return 0
	}
	pods, err := d.PodsOnNode(ctx, opts.Node)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("list pods forbidden — terminal reap skipped",
				"check", opts.CheckName, "node", opts.Node, "error", err)
			return 0
		}
		d.IncError(ctx)
		log.Info("WARN: list pods failed — terminal reap deferred",
			"check", opts.CheckName, "node", opts.Node, "error", err)
		return 0
	}
	if opts.CheckName != "" {
		ctx = heal.WithModuleIfUnset(ctx, opts.CheckName)
	}
	reaped := 0
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil ||
			(pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed) {
			continue
		}
		if opts.MaxReaps > 0 && reaped >= opts.MaxReaps {
			break
		}
		var rawErr error
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     d.CS,
			Obj:    pod,
			Action: "reap-terminal-pod",
			Now:    now,
			Policy: d.Policy,
		}, func(dctx context.Context) error {
			rawErr = d.CS.CoreV1().Pods(pod.Namespace).Delete(dctx, pod.Name,
				kube.UIDDeleteOptions(pod.UID, ""))
			return rawErr
		})
		switch {
		case apierrors.IsNotFound(rawErr), apierrors.IsConflict(rawErr):
			kube.MarkPodDeleted(ctx, pod.UID)
			d.Census.MarkPodDeleted(pod.UID)
		case apierrors.IsForbidden(rawErr) || apierrors.IsForbidden(derr):
			log.V(1).Info("terminal pod reap forbidden — aborting remaining reaps on node",
				"check", opts.CheckName, "node", opts.Node, "pod", pod.Namespace+"/"+pod.Name)
			return reaped
		case derr != nil:
			d.IncError(ctx)
			log.Error(derr, "terminal pod reap failed",
				"check", opts.CheckName, "pod", pod.Namespace+"/"+pod.Name)
		case executed:
			kube.MarkPodDeleted(ctx, pod.UID)
			d.Census.MarkPodDeleted(pod.UID)
			reaped++
		}
	}
	if reaped > 0 {
		if opts.Heals != nil {
			opts.Heals.Stamp(key, now)
		}
		reason := opts.LogReason
		if reason == "" {
			reason = "IP-exhausted"
		}
		log.Info("REAP: deleted terminal pods on "+reason+" node",
			"check", opts.CheckName, "node", opts.Node, "count", reaped)
	}
	return reaped
}
