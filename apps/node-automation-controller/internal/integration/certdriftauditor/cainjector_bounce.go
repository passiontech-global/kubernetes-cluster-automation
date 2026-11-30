// cainjector_bounce.go — Wave 8 #13a extension for cert-drift-auditor:
// when >= 2 cert-manager.io/inject-ca-from targets (MWC/VWC/CRD/APIService)
// drift for >= 2 consecutive sweeps, evicts 1 cert-manager-cainjector pod
// via heal.EvictPodV (maintenance mutex + 1h cooldown + TargetBreaker).
package certdriftauditor

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	caInjectorNS             = "cert-manager"
	caInjectorPodPrefix      = "cert-manager-cainjector"
	caInjectorTargetKey      = "cert-manager/cainjector"
	caInjectorMinDriftCount  = 2
	caInjectorMinDriftSweeps = 2
	caInjectorBounceCooldown = time.Hour
)

var caInjectorBouncesTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_cert_drift_cainjector_bounces_total",
	Help: "Total cert-manager-cainjector pod evictions triggered by sustained inject-ca-from CA bundle drift.",
})

func init() {
	ctrlmetrics.Registry.MustRegister(caInjectorBouncesTotal)
}

func (a *certDriftAuditor) maybeBounceCAInjector(ctx context.Context, drifted map[string]bool) {
	confirmed := 0
	for _, key := range slices.Sorted(maps.Keys(drifted)) {
		if a.caInjectDriftStreak.Hit(key) >= caInjectorMinDriftSweeps {
			confirmed++
		}
	}
	a.caInjectDriftStreak.Prune(func(k string) bool { return drifted[k] })

	if confirmed < caInjectorMinDriftCount {
		if a.queue != "" {
			heal.RecordTargetHealthy(a.queue, caInjectorTargetKey)
		}
		return
	}
	if a.disableCAInjectorBounce || a.cs == nil {
		return
	}

	log := logf.FromContext(ctx)
	now := a.now.Now()
	if a.caInjectorHeals.CooledDown(caInjectorTargetKey, caInjectorBounceCooldown, now) {
		log.Info("skip cainjector bounce: inside 1h cooldown", "driftedTargets", confirmed)
		return
	}

	pods, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize},
		kube.Pods(a.cs, caInjectorNS))
	if err != nil {
		metrics.IncError(a.queue)
		log.Error(err, "list cert-manager pods for cainjector bounce failed")
		return
	}
	target := findCAInjectorPod(pods)
	if target == nil {
		log.Info("skip cainjector bounce: no Running cert-manager-cainjector pod found",
			"namespace", caInjectorNS, "driftedTargets", confirmed)
		return
	}

	if allowed, reason := heal.TryAcquireTarget(a.queue, caInjectorTargetKey, now); !allowed {
		log.Info("defer cainjector bounce: target breaker open",
			"target", caInjectorTargetKey, "reason", reason)
		return
	}

	proceed, unverifiable, evicted, refused, evictErr := heal.EvictPodV(ctx, log, a.verdict,
		a.cs, a.dyn, &a.caInjectorHeals, caInjectorTargetKey, caInjectorBounceCooldown, target, now)
	if !proceed {
		heal.RefundTarget(a.queue, caInjectorTargetKey, now)
		if unverifiable {
			metrics.IncError(a.queue)
		}
		return
	}
	if refused {
		heal.RefundTarget(a.queue, caInjectorTargetKey, now)
		log.Info("defer cainjector bounce: eviction refused (PDB/L1/conflict)",
			"pod", target.Namespace+"/"+target.Name)
		return
	}
	if evictErr != nil {
		metrics.IncError(a.queue)
		log.Error(evictErr, "cainjector pod eviction failed",
			"pod", target.Namespace+"/"+target.Name)
		return
	}
	if evicted {
		caInjectorBouncesTotal.Inc()
		log.Info("ACTION: evicted cert-manager-cainjector pod due to sustained inject-ca-from CA drift",
			"pod", target.Namespace+"/"+target.Name, "driftedTargets", confirmed)
	}
}

func findCAInjectorPod(pods []corev1.Pod) *corev1.Pod {
	if p := heal.OldestRunningPod(pods, caInjectorPodPrefix); p != nil {
		return p
	}
	var oldest *corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
			continue
		}
		if p.Labels["app.kubernetes.io/component"] != "cainjector" {
			continue
		}
		if oldest == nil || p.CreationTimestamp.Before(&oldest.CreationTimestamp) {
			oldest = p
		}
	}
	return oldest
}
