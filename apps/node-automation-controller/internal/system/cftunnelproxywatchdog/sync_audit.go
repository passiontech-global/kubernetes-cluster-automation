// sync_audit.go — the cf-gateway-sync-error check of the cf-tunnel
// proxy watchdog: a bounded log-tail audit of the
// cloudflare-tunnel-gateway-controller mirroring sync failures to
// node_automation_cftunnel_gateway_sync_error (split out of
// cftunnel_proxy_watchdog.go — see its header for the module
// contract).
package cftunnelproxywatchdog

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// cf-gateway-sync-error — cloudflare-tunnel-gateway-controller sync-error audit.
// ---------------------------------------------------------------------------

// auditControllerSyncErrors reads a bounded log tail of every
// cloudflare-tunnel-gateway-controller pod and mirrors the finding to
// node_automation_cftunnel_gateway_sync_error. The gauge sets to 1 on
// the first sweep that sees a signature and only resets to 0 once a
// sweep with a clean tail lands at least cfTunnelSyncErrClearAfter
// after the last errored one — so a single clean sweep sandwiched
// between error sweeps cannot clear a live desync, and an errored or
// empty log read (controller pod restarting) never clears it either.
// Observational only: failures log, they never abort the sweep.
func (w *cfTunnelProxyWatchdog) auditControllerSyncErrors(ctx context.Context) {
	log := logf.FromContext(ctx)
	now := w.now.Now()
	all, err := w.podsInNS(ctx, w.namespace)
	if err != nil {
		metrics.IncError(w.queue)
		log.Info("WARN: gateway controller pod list failed — sync-error audit skipped",
			"namespace", w.namespace, "error", err.Error())
		return
	}
	pods, err := matchPodSelector(all, cfTunnelGatewayCtrlSelector)
	if err != nil {
		metrics.IncError(w.queue)
		log.Info("WARN: gateway controller selector parse failed — sync-error audit skipped",
			"error", err.Error())
		return
	}
	w.syncHealCooldown.PruneExpired(now, cfTunnelSyncErrHealCooldown)
	errSeen := false
	var erroredPod *corev1.Pod
	readOK := false
	readFailed := false
	for i := range pods {
		logs, rerr := w.controllerLogTail(ctx, &pods[i])
		if rerr != nil {
			// A failed read leaves that replica's evidence
			// unverifiable — with 2 replicas a clean read on the
			// other must NOT clear the gauge (the crash-loop shape
			// is exactly when one tail is unreadable).
			readFailed = true
			log.Info("WARN: gateway controller log tail read failed",
				"pod", pods[i].Name, "error", rerr.Error())
			continue
		}
		if strings.TrimSpace(logs) == "" {
			// Empty tail (fresh pod, quiet window) is inconclusive —
			// no clean evidence, so it never clears either.
			continue
		}
		readOK = true
		if controllerSyncErrors(logs) {
			errSeen = true
			erroredPod = &pods[i]
			break
		}
	}
	if errSeen {
		w.syncErrLast.Stamp(w.namespace, now)
		streak := w.syncErrStreak.Hit(w.namespace)
		metrics.CFTunnelGatewaySyncError.WithLabelValues(w.namespace).Set(1)
		log.Info("gateway controller sync error detected",
			"namespace", w.namespace, "pods", len(pods), "streak", streak)
		if w.syncHealEnabled && streak >= cfTunnelSyncErrMinSweeps {
			w.healSustainedSyncError(ctx, log, pods, erroredPod, now)
		}
		return
	}
	if _, stamped := w.syncErrLast.Last(w.namespace); stamped && (readOK || len(pods) == 0) && !readFailed &&
		!w.syncErrLast.CooledDown(w.namespace, cfTunnelSyncErrClearAfter, now) {
		metrics.CFTunnelGatewaySyncError.WithLabelValues(w.namespace).Set(0)
		w.syncErrLast.Forget(w.namespace)
		w.syncErrStreak.Reset(w.namespace)
		log.Info("gateway controller sync error cleared",
			"namespace", w.namespace)
	}
}

func (w *cfTunnelProxyWatchdog) healSustainedSyncError(
	ctx context.Context, log logr.Logger, pods []corev1.Pod,
	erroredPod *corev1.Pod, now time.Time) {

	if w.syncHealCooldown.CooledDown(w.namespace, cfTunnelSyncErrHealCooldown, now) {
		log.Info("skip gateway sync heal: inside 1h cooldown", "namespace", w.namespace)
		return
	}
	dep, err := w.cs.AppsV1().Deployments(w.namespace).Get(ctx, cfTunnelGatewayCtrlDeployName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return
	}
	if err != nil {
		metrics.IncError(w.queue)
		log.Error(err, "get gateway controller deployment failed — sync heal skipped",
			"namespace", w.namespace, "deployment", cfTunnelGatewayCtrlDeployName)
		return
	}
	if dep.Status.ReadyReplicas < 1 {
		log.Info("skip gateway sync heal: readyReplicas < 1",
			"namespace", w.namespace, "readyReplicas", dep.Status.ReadyReplicas)
		return
	}

	if w.syncHealMode == "resync" {
		if w.dyn != nil {
			proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Verdict: w.verdict, CS: w.cs, Dyn: w.dyn, Key: w.namespace, Now: now})
			if unverifiable {
				metrics.IncError(w.queue)
				return
			}
			if !proceed {
				return
			}
		}
		patch, err := kube.MergePatchAnnos(map[string]any{
			cfTunnelResyncAnno: strconv.FormatInt(now.Unix(), 10),
		})
		if err != nil {
			metrics.IncError(w.queue)
			return
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     w.cs,
			Obj:    dep,
			Action: "stamp-force-resync",
			Now:    now,
		}, func(ctx context.Context) error {
			_, perr := w.cs.AppsV1().Deployments(w.namespace).Patch(
				ctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			metrics.IncError(w.queue)
			log.Error(err, "stamp gateway force-resync failed", "deployment", w.namespace+"/"+dep.Name)
			return
		}
		if !executed {
			return
		}
		w.syncHealCooldown.Stamp(w.namespace, now)
		metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues(w.namespace, "force-resync").Inc()
		log.Info("ACTION: stamped force-resync on gateway controller deployment after sustained sync errors",
			"namespace", w.namespace, "deployment", dep.Name)
		return
	}

	target := pickSyncHealPod(pods, erroredPod)
	if target == nil {
		return
	}
	var evicted, refused bool
	var evictErr error
	if w.dyn != nil {
		var proceed, unverifiable bool
		proceed, unverifiable, evicted, refused, evictErr = heal.EvictPodV(
			ctx, log, w.verdict, w.cs, w.dyn, &w.syncHealCooldown,
			w.namespace, cfTunnelSyncErrHealCooldown, target, now)
		if unverifiable {
			metrics.IncError(w.queue)
			return
		}
		if !proceed || refused {
			return
		}
	} else {
		evicted, refused, evictErr = heal.EvictPod(
			ctx, w.cs, &w.syncHealCooldown, w.namespace, target, now)
		if refused {
			return
		}
	}
	if evictErr != nil {
		metrics.IncError(w.queue)
		log.Error(evictErr, "gateway controller pod eviction failed",
			"pod", target.Namespace+"/"+target.Name)
		return
	}
	if evicted {
		metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues(w.namespace, "evict-pod").Inc()
		_ = k8sevents.EmitWarningEvent(ctx, w.cs, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("cf-gateway-sync-heal."+target.Name, w.namespace+"/"+target.Name, now),
			Namespace: w.namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  target.Namespace,
				Name:       target.Name,
				UID:        target.UID,
			},
			Reason:            "CFTunnelGatewaySyncHeal",
			Note:              fmt.Sprintf("Evicted gateway controller pod %s after >=2 sweeps of cf-gateway-sync-error", target.Name),
			ReportingInstance: w.queue,
			Now:               now,
		})
		log.Info("ACTION: evicted gateway controller pod after sustained sync errors",
			"namespace", w.namespace, "pod", target.Name)
	}
}

func pickSyncHealPod(pods []corev1.Pod, preferred *corev1.Pod) *corev1.Pod {
	if preferred != nil && preferred.DeletionTimestamp == nil && preferred.Status.Phase == corev1.PodRunning {
		return preferred
	}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning {
			return p
		}
	}
	return nil
}

// controllerLogTail is the bounded GetLogs tail of one controller
// pod: SinceSeconds=300, TailLines=200, byte-capped.
func (w *cfTunnelProxyWatchdog) controllerLogTail(ctx context.Context,
	p *corev1.Pod) (string, error) {
	return kube.ReadPodLogText(ctx, w.cs, p, kube.PodLogOpts{
		TailLines:    cfTunnelSyncErrTailLines,
		SinceSeconds: cfTunnelSyncErrSinceSeconds,
		MaxBytes:     cfTunnelSyncErrLogMaxBytes,
		Timeout:      cfTunnelSyncErrLogTimeout,
	})
}

// controllerSyncErrors matches the observed Cloudflare API sync
// failure signatures in the controller's log (case-insensitive).
func controllerSyncErrors(logs string) bool {
	l := strings.ToLower(logs)
	return strings.Contains(l, "failed to update tunnel configuration") ||
		strings.Contains(l, "429 too many requests") ||
		strings.Contains(l, "authentication error")
}
