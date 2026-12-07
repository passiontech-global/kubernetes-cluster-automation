// pod_bounce.go — the circuit-breaker-bounce stage-1 remediation behind the C1
// circuit breaker: a webhook backend whose Ready endpoints ALL fail
// the TCP+TLS handshake has hung pods, not partitioned ones, so the
// sweep evicts the oldest Ready backing pod for its controller to
// recreate fresh — one bounce per service per BounceCooldown, routed
// through the shared heal preamble (per-service cooldown + the
// maintenance mutex + the fleet-wide heal budget, all fail closed).
package circuitbreaker

import (
	"context"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// bounceHungWebhookPods is the circuit-breaker-bounce stage-1 remediation: for every
// Service referenced by a webhook config whose census verdict is
// "unresponsive" (Ready endpoints on healthy nodes, ALL probed IPs
// failing TCP+TLS), evict the oldest Ready backing pod — its owner
// controller (Deployment/ReplicaSet) recreates it fresh, which is
// the rolling bounce a hung webhook process needs. One bounce per
// service per BounceCooldown; every bounce runs the shared heal
// preamble (heal.EvictPodV — the per-service cooldown on the shared
// bounceAt ledger, the maintenance mutex (a cordon/drain/kured reboot
// or an in-flight k0s upgrade defers the kill) and the fleet-wide
// heal budget) and all three fail closed like every other pod kill
// in this module.
func (b *Breaker) bounceHungWebhookPods(ctx context.Context,
	snap *guardstate.Snapshot, ready guardstate.EndpointCensus) {
	log := logf.FromContext(ctx)
	if probeBlind(ready) {
		// Fleet-blind guard: when EVERY probed backend failed the
		// handshake, this pod's path to webhook pods is the likely
		// culprit (NetworkPolicy/CNI on the monitor) — one vantage
		// point must not read as a fleet-wide brownout, and the
		// kills would hit healthy Ready pods.
		log.Info("DEFER: every probed webhook backend failed the handshake from this pod — monitor likely blind, bounce skipped")
		return
	}
	// Distinct unresponsive webhook backend services, deduped across
	// configs and kinds — several webhooks routinely share one
	// Service, and one hung pod set is one bounce.
	var keys []string
	seen := map[string]bool{}
	add := func(svc *admissionv1.ServiceReference) {
		if svc == nil || svc.Namespace == "" || svc.Name == "" {
			return
		}
		key := svc.Namespace + "/" + svc.Name
		if seen[key] {
			return
		}
		if ready.Effective[key] <= 0 || !ready.Probed[key] || ready.Responsive[key] {
			return // not brownout-hung — healthy, partitioned or unprobed
		}
		seen[key] = true
		keys = append(keys, key)
	}
	snap.ForEachWebhookConfig(func(cfg guardstate.WebhookConfigView) {
		for i := range cfg.Hooks {
			add(cfg.Hooks[i].Service)
		}
	})
	if len(keys) == 0 {
		return
	}
	b.bounceServiceKeys(ctx, snap, ready, keys, "hung TCP+TLS handshake")
}

// bounceServiceKeys bounces the oldest Ready live backing pod for each
// service in keys, shared between unresponsive TLS handshakes and
// Prometheus-degraded slow/5xx webhooks under the common BounceCooldown.
func (b *Breaker) bounceServiceKeys(ctx context.Context, snap *guardstate.Snapshot,
	ready guardstate.EndpointCensus, keys []string, reason string) {
	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()
	// The bounce target is confirmed LIVE before the heal preamble
	// runs: a stale census ref must not spend a budget grant or open
	// the per-service cooldown on nothing. The mutex evaluation is
	// memoized through the Guard verdict, so the pass pays ONE
	// maintenance check no matter how many services bounce — the
	// preamble itself (cooldown + mutex + budget grant) now rides
	// inside deleteBouncePod's heal.EvictPodV call.
	for _, key := range keys {
		// Check in-RAM per-service cooldown BEFORE paying per-pod API
		// Reads inside oldestLiveBackingPod so a cooled-down webhook
		// never issues N Pods.Get calls on every 15s sweep.
		if b.bounceAt.CooledDown(key, BounceCooldown, now) {
			log.V(1).Info("webhook bounce: inside per-service cooldown — skipped",
				"service", key, "reason", reason)
			continue
		}
		target := b.oldestLiveBackingPod(ctx, snap, key, ready.BackingPods[key], now)
		if target == nil {
			log.Info("webhook bounce: no live Ready backing pod found — endpoint refs are stale",
				"service", key, "reason", reason)
			continue
		}
		b.deleteBouncePod(ctx, snap, key, target, now, reason)
	}
}

// oldestLiveBackingPod resolves the oldest Ready, non-terminating,
// live backing pod of an unresponsive webhook Service — "oldest"
// because the hung process is usually the longest-lived replica, and
// one pod per bounce keeps the rollout gentle. Split from the delete
// so the bounce paths can confirm a target BEFORE spending the heal
// preamble's budget grant. Returns nil when nothing qualifies — the
// caller logs "no target" in its own wording.
func (b *Breaker) oldestLiveBackingPod(ctx context.Context, snap *guardstate.Snapshot,
	svcKey string, refs []guardstate.PodRef, now time.Time) *corev1.Pod {
	g := snap.G
	log := logf.FromContext(ctx)
	var oldest *corev1.Pod
	for _, r := range refs {
		p, getErr := g.CS.CoreV1().Pods(r.Namespace).Get(ctx, r.Name, metav1.GetOptions{})
		gone, err := kube.ConfirmAbsent(getErr)
		if err != nil {
			metrics.IncError(g.Queue)
			log.Error(err, "webhook backing pod get failed",
				"pod", r.Namespace+"/"+r.Name, "service", svcKey)
			continue
		}
		if gone {
			continue // endpoint ref already stale — the pod is gone
		}
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning ||
			!kube.PodReadyCond(p) {
			continue
		}
		if oldest == nil ||
			p.CreationTimestamp.Time.Before(oldest.CreationTimestamp.Time) {
			oldest = p
		}
	}
	return oldest
}

// deleteBouncePod runs the whole preamble→actuation pair for a
// pre-resolved bounce target in ONE call (heal.EvictPodV). reason is
// the caller's trigger ("hung TCP+TLS handshake" / "degraded admission
// latency/5xx") and rides the BOUNCE log so an operator can tell which
// duty killed the pod; the older hardcoded handshake text hid the
// Prometheus-driven bounces behind a misleading message. The
// per-service cooldown on the shared bounceAt ledger, the maintenance
// mutex (memoized through the Guard verdict) and the fleet-wide heal
// budget grant, then the UID-preconditioned eviction through the
// policy/v1 Eviction API (heal.EvictPod) — never a raw Delete, which
// would bypass every PodDisruptionBudget and could take the backend's
// last Ready replica (the contract the unmeshed path already runs
// on). The single-call pairing is what refunds the budget grant on a
// PDB refusal (429): the deferral delivered no heal, so a backend
// wedged behind a drained disruptionsAllowed must not burn one fleet
// grant per sweep and starve every other heal-gated module. refused
// stays a DEFERRAL, never an error: the pod stays hung, nothing is
// metered and bounceAt is not stamped, so the next sweep retries once
// disruptions free up. EvictPodV stamps bounceAt on a DELIVERED
// bounce only — a failed eviction leaves the pod hung and the next
// sweep retries.
func (b *Breaker) deleteBouncePod(ctx context.Context, snap *guardstate.Snapshot,
	svcKey string, target *corev1.Pod, now time.Time, reason string) {
	g := snap.G
	log := logf.FromContext(ctx)
	proceed, unverifiable, _, refused, err := heal.EvictPodV(heal.WithSkipRegistryAuthFreeze(ctx), log,
		g.Verdict, g.CS, g.Dyn, &b.bounceAt, svcKey, BounceCooldown,
		target, now)
	if !proceed {
		// Cooldown / held mutex / spent budget — the preamble already
		// logged the defer reason; unverifiable is fail-closed and
		// owed this module's error counter.
		if unverifiable {
			metrics.IncError(g.Queue)
		}
		return
	}
	log.Info("BOUNCE: evicting oldest Ready webhook pod — "+reason,
		"service", svcKey, "pod", target.Namespace+"/"+target.Name,
		"reason", reason,
		"age", now.Sub(target.CreationTimestamp.Time).Truncate(time.Second))
	switch {
	case refused:
		log.Info("DEFER: PDB refused webhook pod bounce — keeping pod alive",
			"service", svcKey, "pod", target.Namespace+"/"+target.Name)
	case err != nil:
		metrics.IncError(g.Queue)
		log.Error(err, "webhook pod bounce eviction failed",
			"pod", target.Namespace+"/"+target.Name, "service", svcKey)
	default:
		g.Census.MarkPodDeleted(target.UID)
	}
}
