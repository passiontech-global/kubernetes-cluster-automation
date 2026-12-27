// reload_inhibit.go — CoreDNS Corefile reload-failure tracking, Prometheus
// gauge/event emission, and stale-pod recovery inhibition so pods running a
// last-good in-memory Corefile are preserved. Split from stale_recover.go.
package corednswatchdog

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	corednsReloadFailedEventCooldown = 30 * time.Minute
	corednsReloadFailedEventReason   = "CoreDNSReloadFailed"
	// corednsReloadFailedClearSweeps is the number of consecutive sweeps with
	// delta == 0 on coredns_reload_failed_total before clearing the recovery
	// inhibit, since coredns_reload_failed_total is a cumulative counter.
	corednsReloadFailedClearSweeps = 2
)

var coreDNSReloadFailedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_coredns_reload_failed",
	Help: "1 while a CoreDNS pod reports coredns_reload_failed_total > 0 (inhibits stale-pod restart/eviction to preserve last-good Corefile).",
}, []string{"pod"})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSReloadFailedGauge)
}

func (w *coreDNSWatchdog) nowTime() time.Time {
	if w.now != nil {
		return w.now.Now()
	}
	return time.Now()
}

func (w *coreDNSWatchdog) pruneReloadFailedState(livePods map[string]bool) {
	for name := range w.reloadFailedPrev {
		if !livePods[name] {
			delete(w.reloadFailedPrev, name)
		}
	}
	for name := range w.reloadFailedActive {
		if !livePods[name] {
			delete(w.reloadFailedActive, name)
		}
	}
	for name := range w.reloadFailedZeroStreak {
		if !livePods[name] {
			delete(w.reloadFailedZeroStreak, name)
		}
	}
}

func (w *coreDNSWatchdog) observeReloadFailed(log logr.Logger, podName string, reloadFailed float64) {
	if w.reloadFailedPrev == nil {
		w.reloadFailedPrev = map[string]float64{}
	}
	if w.reloadFailedActive == nil {
		w.reloadFailedActive = map[string]bool{}
	}
	if w.reloadFailedZeroStreak == nil {
		w.reloadFailedZeroStreak = map[string]int{}
	}

	if reloadFailed <= 0 {
		w.reloadFailedPrev[podName] = 0
		delete(w.reloadFailedActive, podName)
		delete(w.reloadFailedZeroStreak, podName)
		return
	}

	prev, seen := w.reloadFailedPrev[podName]
	delta := reloadFailed
	if seen && reloadFailed >= prev {
		delta = reloadFailed - prev
	}
	w.reloadFailedPrev[podName] = reloadFailed

	if !seen || delta > 0 {
		w.reloadFailedZeroStreak[podName] = 0
		w.reloadFailedActive[podName] = true
		log.Info("metrics: coredns_reload_failed_total increased — Corefile reload failed",
			"pod", podName, "total", reloadFailed, "delta", delta)
		return
	}

	if !w.reloadFailedActive[podName] {
		return
	}
	w.reloadFailedZeroStreak[podName]++
	if w.reloadFailedZeroStreak[podName] >= corednsReloadFailedClearSweeps {
		delete(w.reloadFailedActive, podName)
		delete(w.reloadFailedZeroStreak, podName)
		log.Info("metrics: coredns_reload_failed_total stabilized — clearing reload-failure inhibit",
			"pod", podName, "total", reloadFailed, "quietSweeps", corednsReloadFailedClearSweeps)
	}
}

func (w *coreDNSWatchdog) reloadFailedPodNames() []string {
	if len(w.reloadFailedActive) == 0 {
		return nil
	}
	names := make([]string, 0, len(w.reloadFailedActive))
	for name, active := range w.reloadFailedActive {
		if active {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (w *coreDNSWatchdog) reconcileReloadFailedMetrics(ctx context.Context) {
	failedPods := w.reloadFailedPodNames()
	desired := make(map[string][]string, len(failedPods))
	for _, name := range failedPods {
		desired[name] = []string{name}
		coreDNSReloadFailedGauge.WithLabelValues(name).Set(1)
	}
	w.reloadFailedLedger.Reconcile(desired, coreDNSReloadFailedGauge.DeleteLabelValues)
	if len(failedPods) == 0 {
		return
	}
	objReader, _ := w.nodeReader.(kube.CachedObjectReader)
	deploy, err := kube.GetDeploymentCached(ctx, objReader, w.cs, corednsNS, "coredns")
	if err != nil {
		deploy = nil
	}
	w.emitReloadFailedEvent(ctx, logf.FromContext(ctx), deploy, failedPods)
}

func (w *coreDNSWatchdog) inhibitRecoveryOnReloadFailed(
	ctx context.Context,
	log logr.Logger,
	deploy *appsv1.Deployment,
	suspects []string,
) bool {
	failedPods := w.reloadFailedPodNames()
	if len(failedPods) == 0 {
		return false
	}
	log.Info("SKIP recovery: CoreDNS Corefile reload failed — refusing to restart pods running last-good config",
		"pods", suspects, "reloadFailedPods", failedPods)
	desired := make(map[string][]string, len(failedPods))
	for _, name := range failedPods {
		desired[name] = []string{name}
		coreDNSReloadFailedGauge.WithLabelValues(name).Set(1)
	}
	w.reloadFailedLedger.Reconcile(desired, coreDNSReloadFailedGauge.DeleteLabelValues)
	w.emitReloadFailedEvent(ctx, log, deploy, failedPods)
	return true
}

func (w *coreDNSWatchdog) emitReloadFailedEvent(
	ctx context.Context,
	log logr.Logger,
	deploy *appsv1.Deployment,
	failedPods []string,
) {
	now := w.nowTime()
	var uid types.UID
	if deploy != nil {
		uid = deploy.UID
	}
	em := k8sevents.NewEventEmitter(w.cs, log, &w.reloadFailedEvents,
		corednsReloadFailedEventCooldown, 1, cmp.Or(w.queue, "coredns-stale-watchdog"), now)
	em.Emit(ctx, "coredns-reload-failed", k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("coredns-reload-failed", "kube-system/coredns", now),
		Namespace: corednsNS,
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  corednsNS,
			Name:       "coredns",
			UID:        uid,
		},
		Reason: corednsReloadFailedEventReason,
		Note: fmt.Sprintf("CoreDNS pod(s) [%s] report coredns_reload_failed_total > 0; inhibiting stale-pod restart/eviction to preserve last-good in-memory config",
			strings.Join(failedPods, ", ")),
		ReportingInstance: cmp.Or(w.queue, "coredns-stale-watchdog"),
		Now:               now,
	})
}
