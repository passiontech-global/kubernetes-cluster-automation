// healwire.go — the boot-time wiring bridging platform/heal's
// per-target non-convergent breaker to the metrics counter and the
// Warning event emission. Lives in shared (not cmd/manager): shared
// may import metrics + platform while platform/heal — a depguard
// leaf — may import neither, so the hook bridges are the composition
// the leaf's hook points exist for. Moving it here keeps cmd/manager
// to flag parsing + manager/module wiring and makes the bridge
// unit-testable without re-executing the manager binary.
package shared

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// eventReasonRemediationCircuitBreakerOpen is the Warning event
// reason stamped on the remediation target Node when its per-target
// heal circuit opens — one event per open episode (the breaker fires
// the hook once per transition).
const eventReasonRemediationCircuitBreakerOpen = "RemediationCircuitBreakerOpen"

// emitCircuitOpenEvent stamps the RemediationCircuitBreakerOpen
// Warning Event on the target Node — the events.k8s.io/v1 shape the
// health-check emitters use (Regarding+Action, deprecated corev1
// fields unset); the ClusterRole grants cluster-wide events create
// (the zone-starvation emitter's rule). Best-effort: a failure is
// logged and never escalates — the HealTargetCircuitBrokenTotal
// counter is the guaranteed signal.
const maxCircuitEventNameLen = 253

// circuitOpenEventName turns an arbitrary target key (e.g.
// "loop-node/worker-7", "ns.ds.node", "Foo_Bar") into a valid RFC
// 1123 DNS subdomain Event metadata.name while preserving the
// trailing .<hex> timestamp suffix. Metrics and Regarding.Name keep
// the raw target unchanged.
func circuitOpenEventName(target string, now time.Time) string {
	suffix := fmt.Sprintf(".%x", uint64(now.UnixNano()))
	var segments []string
	for _, seg := range strings.Split(target, ".") {
		var b strings.Builder
		b.Grow(len(seg))
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
				b.WriteByte(c)
			case c >= 'A' && c <= 'Z':
				b.WriteByte(c + ('a' - 'A'))
			default:
				b.WriteByte('-')
			}
		}
		clean := strings.Trim(b.String(), "-")
		if clean != "" {
			segments = append(segments, clean)
		}
	}
	base := strings.Join(segments, ".")
	if base == "" {
		base = "target"
	}
	if maxBase := maxCircuitEventNameLen - len(suffix); len(base) > maxBase {
		if maxBase <= 0 {
			return strings.TrimLeft(suffix, ".")
		}
		base = strings.TrimRight(base[:maxBase], ".-")
		if base == "" {
			base = "target"
		}
	}
	return base + suffix
}

func emitCircuitOpenEvent(parentCtx context.Context, cs kubernetes.Interface, module, target, reason string) {
	if cs == nil {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	now := time.Now()
	ev := &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name: circuitOpenEventName(target, now),
		},
		EventTime:           metav1.NewMicroTime(now),
		Reason:              eventReasonRemediationCircuitBreakerOpen,
		Note:                fmt.Sprintf("%s remediated this node repeatedly without convergence (%s) — further remediation is deferred until the window expires or the node reports healthy", module, reason),
		Type:                corev1.EventTypeWarning,
		ReportingController: "node-automation-controller",
		ReportingInstance:   module,
		Action:              eventReasonRemediationCircuitBreakerOpen,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       target,
		},
	}
	// events.k8s.io/v1 Event is a NAMESPACED resource — NamespaceAll
	// would POST to the cluster-scoped collection path and the create
	// is rejected. The kubelet convention for node-scoped events is
	// the "default" namespace; the ClusterRole already grants events
	// create cluster-wide.
	if _, err := cs.EventsV1().Events("default").
		Create(ctx, ev, metav1.CreateOptions{}); err != nil {
		ctrl.Log.Error(err, "RemediationCircuitBreakerOpen event create failed",
			"module", module, "node", target)
		return
	}
	ctrl.Log.Info("EVENT: RemediationCircuitBreakerOpen — remediation deferred",
		"module", module, "node", target, "reason", reason)
}

// healTargetLedger is the bounded emitted-tuples ledger behind
// HealTargetCircuitBrokenTotal{module,target}: the open hook records
// every tuple it Inc'd and the breaker's forget hook (the expiry GC
// / healthy reset dropping the target's history — see
// heal.SetTargetCircuitForgetHook) retires exactly the recorded
// tuples, so a series lives no longer than the breaker's own state
// for that target instead of the process lifetime (a counter Inc is
// never undone by its own code path — the ledger is what lets the
// forget path find and delete it). Mutex-guarded: the hooks fire from
// several module sweep goroutines.
type healTargetLedger struct {
	mu      sync.Mutex
	emitted map[[2]string]struct{}
}

func (l *healTargetLedger) emit(module, target string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.emitted == nil {
		l.emitted = map[[2]string]struct{}{}
	}
	l.emitted[[2]string{module, target}] = struct{}{}
}

// forget deletes the series for a forgotten target — only when this
// ledger emitted it: the breaker forgets targets whose circuits never
// opened too (grants under the limit, then expired), and their series
// do not exist. Deleting a tuple that was never WithLabelValues'd is
// harmless, but gating on the ledger keeps `delete` doubling as the
// exists-probe honest for tests.
func (l *healTargetLedger) forget(module, target string,
	del func(labelValues ...string) bool) {
	l.mu.Lock()
	key := [2]string{module, target}
	_, ok := l.emitted[key]
	delete(l.emitted, key)
	l.mu.Unlock()
	if ok {
		del(module, target)
	}
}

const targetBreakerHookQueueSize = 32

type targetBreakerHookJob struct {
	module  string
	target  string
	reason  string
	barrier chan struct{}
}

type targetBreakerHookDispatcher struct {
	cs kubernetes.Interface

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.RWMutex
	closed bool
	ch     chan targetBreakerHookJob
}

var (
	targetBreakerDispatcherMu sync.Mutex
	targetBreakerDispatcher   *targetBreakerHookDispatcher
)

func newTargetBreakerHookDispatcher(baseCtx context.Context, cs kubernetes.Interface) *targetBreakerHookDispatcher {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	d := &targetBreakerHookDispatcher{
		cs:     cs,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
		ch:     make(chan targetBreakerHookJob, targetBreakerHookQueueSize),
	}
	go d.run()
	return d
}

func (d *targetBreakerHookDispatcher) enqueue(module, target, reason string) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	select {
	case d.ch <- targetBreakerHookJob{module: module, target: target, reason: reason}:
	default:
		ctrl.Log.WithName("heal").Info("WARN: target breaker async hook queue full — dropping event/forensics delivery",
			"module", module, "target", target, "reason", reason)
	}
	d.mu.RUnlock()
}

func (d *targetBreakerHookDispatcher) flush(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	barrier := make(chan struct{})
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		<-d.done
		return
	}
	var enqueued bool
	select {
	case d.ch <- targetBreakerHookJob{barrier: barrier}:
		enqueued = true
	case <-d.done:
	case <-ctx.Done():
	}
	d.mu.RUnlock()
	if !enqueued {
		return
	}
	select {
	case <-barrier:
	case <-d.done:
	case <-ctx.Done():
	}
}

func (d *targetBreakerHookDispatcher) shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	select {
	case <-d.done:
	case <-ctx.Done():
		d.cancel()
		<-d.done
	}
}

func (d *targetBreakerHookDispatcher) run() {
	defer d.cancel()
	defer close(d.done)
	for job := range d.ch {
		if job.barrier != nil {
			close(job.barrier)
			continue
		}
		d.deliverOpen(job.module, job.target, job.reason)
	}
}

func (d *targetBreakerHookDispatcher) deliverOpen(module, target, reason string) {
	if d.ctx.Err() != nil {
		return
	}
	emitCircuitOpenEvent(d.ctx, d.cs, module, target, reason)
	if d.ctx.Err() != nil || !heal.DefaultPolicy().EscalationEnabled() {
		return
	}
	fb := heal.CaptureTargetBreakerForensics(d.ctx, d.cs, module, target, reason, time.Now())
	targetKind := "Node"
	targetNS := ""
	targetName := target
	if ns, name, ok := strings.Cut(target, "/"); ok && ns != "" && name != "" {
		targetKind = "Workload"
		targetNS = ns
		targetName = name
	}
	heal.Escalate(d.ctx, heal.EscalationEvent{
		SourceModule:      module,
		Severity:          "warning",
		GuardrailReason:   reason,
		TargetKind:        targetKind,
		TargetNamespace:   targetNS,
		TargetName:        targetName,
		EvidenceSummary:   fmt.Sprintf("%s target circuit breaker opened for %s (%s)", module, target, reason),
		ManualRunbookHint: "Inspect target pod/node events and resolve underlying non-convergence before clearing breaker",
		Forensics:         fb,
	})
}

// ShutdownTargetBreaker drains and stops the async event/forensics dispatcher
// installed by WireTargetBreaker / WireTargetBreakerWithContext up to ctx's
// deadline.
func ShutdownTargetBreaker(ctx context.Context) {
	targetBreakerDispatcherMu.Lock()
	cur := targetBreakerDispatcher
	targetBreakerDispatcher = nil
	targetBreakerDispatcherMu.Unlock()
	if cur != nil {
		cur.shutdown(ctx)
	}
}

func flushTargetBreaker(ctx context.Context) {
	targetBreakerDispatcherMu.Lock()
	cur := targetBreakerDispatcher
	targetBreakerDispatcherMu.Unlock()
	if cur != nil {
		cur.flush(ctx)
	}
}

// WireTargetBreaker installs the process-global per-target
// non-convergent breaker and its hook bridges using context.Background() as
// the dispatcher base context. Production callers should prefer
// WireTargetBreakerWithContext(workCtx, cs) so in-flight network I/O cancels
// cleanly on manager shutdown.
func WireTargetBreaker(cs kubernetes.Interface) {
	WireTargetBreakerWithContext(context.Background(), cs)
}

// WireTargetBreakerWithContext installs the process-global per-target
// non-convergent breaker and its hook bridges — the boot-time wiring
// that keeps platform/heal a depguard leaf (the package cannot import
// internal/metrics or hold a clientset). The open transition
// increments HealTargetCircuitBrokenTotal, records the tuple in the
// ledger and dispatches Warning event + forensics escalation
// asynchronously on a bounded queue bound to baseCtx so callers are
// never stalled by apiserver I/O; the forget transition prunes
// exactly the recorded tuples, so a target the breaker no longer
// tracks cannot pin its series forever.
func WireTargetBreakerWithContext(baseCtx context.Context, cs kubernetes.Interface) {
	var ledger healTargetLedger
	disp := newTargetBreakerHookDispatcher(baseCtx, cs)
	targetBreakerDispatcherMu.Lock()
	prev := targetBreakerDispatcher
	targetBreakerDispatcher = disp
	targetBreakerDispatcherMu.Unlock()
	if prev != nil {
		prev.shutdown(context.Background())
	}

	heal.ConfigureTargetBreaker(heal.TargetBreakerLimit, heal.TargetBreakerWindow)
	heal.SetTargetCircuitOpenHook(func(module, target, reason string) {
		ledger.emit(module, target)
		metrics.HealTargetCircuitBrokenTotal.WithLabelValues(module, target).Inc()
		disp.enqueue(module, target, reason)
	})
	heal.SetTargetCircuitForgetHook(func(module, target string) {
		ledger.forget(module, target,
			metrics.HealTargetCircuitBrokenTotal.DeleteLabelValues)
	})
}

// WireDryRun installs the process-global dry-run hook bridging
// platform/heal's central dry-run/audit/disabled enforcement to
// node_automation_dry_run_actions_total and a fallback Kubernetes
// clientset for callers that do not pass cs directly, as well as the
// node reader used for L3 diagnostic condition digests in escalations.
func WireDryRun(cs kubernetes.Interface) {
	heal.SetDryRunEventCS(cs)
	if cs != nil {
		heal.SetEscalationNodeReader(func(ctx context.Context, name string) (*corev1.Node, error) {
			return cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		})
	} else {
		heal.SetEscalationNodeReader(nil)
	}
	heal.SetDryRunHook(func(sig heal.DryRunSignal) {
		metrics.DryRunActionsTotal.WithLabelValues(sig.Module, sig.Action).Inc()
	})
}

// WireEscalation installs the process-global drop-metric hook bridging
// platform/heal's non-blocking escalation client to
// node_automation_escalation_dropped_total{reason}.
func WireEscalation() {
	heal.SetEscalationDroppedHook(func(reason string) {
		metrics.EscalationDroppedTotal.WithLabelValues(reason).Inc()
	})
}

const (
	eventReasonClusterPartitionFreeze = "ClusterPartitionFreeze"
	partitionEventCooldown            = 15 * time.Minute
	partitionHookQueueSize            = 16
)

type partitionHookJob struct {
	sig     heal.PartitionGuardSignal
	barrier chan struct{}
}

type partitionHookDispatcher struct {
	cs        kubernetes.Interface
	namespace string

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu          sync.RWMutex
	closed      bool
	ch          chan partitionHookJob
	eventDedupe state.CooldownSet
}

var (
	partitionDispatcherMu sync.Mutex
	partitionDispatcher   *partitionHookDispatcher
)

func newPartitionHookDispatcher(baseCtx context.Context, cs kubernetes.Interface, namespace string) *partitionHookDispatcher {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	d := &partitionHookDispatcher{
		cs:        cs,
		namespace: namespace,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		ch:        make(chan partitionHookJob, partitionHookQueueSize),
	}
	go d.run()
	return d
}

func (d *partitionHookDispatcher) enqueue(sig heal.PartitionGuardSignal) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	select {
	case d.ch <- partitionHookJob{sig: sig}:
	default:
		ctrl.Log.WithName("heal").Info("WARN: partition guard async hook queue full — dropping forensics/event delivery",
			"reason", sig.Reason)
	}
	d.mu.RUnlock()
}

func (d *partitionHookDispatcher) flush(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	barrier := make(chan struct{})
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		<-d.done
		return
	}
	var enqueued bool
	select {
	case d.ch <- partitionHookJob{barrier: barrier}:
		enqueued = true
	case <-d.done:
	case <-ctx.Done():
	}
	d.mu.RUnlock()
	if !enqueued {
		return
	}
	select {
	case <-barrier:
	case <-d.done:
	case <-ctx.Done():
	}
}

func (d *partitionHookDispatcher) shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	select {
	case <-d.done:
	case <-ctx.Done():
		d.cancel()
		<-d.done
	}
}

func (d *partitionHookDispatcher) run() {
	defer d.cancel()
	defer close(d.done)
	for job := range d.ch {
		if job.barrier != nil {
			close(job.barrier)
			continue
		}
		d.deliverTrip(job.sig)
	}
}

func (d *partitionHookDispatcher) deliverTrip(sig heal.PartitionGuardSignal) {
	if d.ctx.Err() != nil {
		return
	}
	if heal.DefaultPolicy().EscalationEnabled() {
		fb := heal.CapturePartitionForensics(d.ctx, d.cs, sig, time.Now())
		heal.Escalate(d.ctx, heal.EscalationEvent{
			SourceModule:      "partition-guard",
			Severity:          "critical",
			GuardrailReason:   sig.Reason,
			TargetKind:        "Cluster",
			TargetNamespace:   d.namespace,
			TargetName:        "cluster",
			EvidenceSummary:   fmt.Sprintf("Cluster partition guard froze destructive heals (%s: %d/%d workers, %.0f%%)", sig.Reason, sig.Affected, sig.Total, sig.Ratio*100),
			ManualRunbookHint: "Verify cluster network/control-plane/node health before resuming automated destructive heals",
			Forensics:         fb,
		})
	}
	if d.cs == nil || d.ctx.Err() != nil {
		return
	}
	now := time.Now()
	if d.eventDedupe.CooledDown("trip:"+sig.Reason, partitionEventCooldown, now) {
		return
	}
	ectx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	err := k8sevents.EmitWarningEvent(ectx, d.cs, k8sevents.WarningEvent{
		Namespace:         d.namespace,
		Name:              fmt.Sprintf("cluster-partition-freeze.%x", uint64(now.UnixNano())),
		Reason:            eventReasonClusterPartitionFreeze,
		Note:              fmt.Sprintf("Centralized cluster partition guard froze destructive heals (%s: %d/%d workers, %.0f%%)", sig.Reason, sig.Affected, sig.Total, sig.Ratio*100),
		ReportingInstance: "platform/heal",
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Namespace:  d.namespace,
			Name:       d.namespace,
		},
		Now: now,
	})
	if err != nil {
		ctrl.Log.Error(err, "ClusterPartitionFreeze event create failed", "reason", sig.Reason)
		return
	}
	d.eventDedupe.Stamp("trip:"+sig.Reason, now)
}

// ShutdownPartitionGuard drains and stops the async forensics/event dispatcher
// installed by WirePartitionGuard / WirePartitionGuardWithContext up to ctx's
// deadline.
func ShutdownPartitionGuard(ctx context.Context) {
	partitionDispatcherMu.Lock()
	cur := partitionDispatcher
	partitionDispatcher = nil
	partitionDispatcherMu.Unlock()
	if cur != nil {
		cur.shutdown(ctx)
	}
}

func flushPartitionGuard(ctx context.Context) {
	partitionDispatcherMu.Lock()
	cur := partitionDispatcher
	partitionDispatcherMu.Unlock()
	if cur != nil {
		cur.flush(ctx)
	}
}

// WirePartitionGuard installs the process-global partition guard hook
// bridging platform/heal's correlated cluster freeze transitions to
// Prometheus metrics and a deduped Warning Event using context.Background()
// as the dispatcher base context. Production callers should prefer
// WirePartitionGuardWithContext(workCtx, cs, namespace) so in-flight
// forensics and Warning Event I/O cancel immediately on leader lease loss.
func WirePartitionGuard(cs kubernetes.Interface, namespace string) {
	WirePartitionGuardWithContext(context.Background(), cs, namespace)
}

// WirePartitionGuardWithContext installs the process-global partition guard
// hook bridging platform/heal's correlated cluster freeze transitions to
// Prometheus metrics and a deduped Warning Event, binding the async
// forensics/event dispatcher to baseCtx so in-flight network I/O cancels
// cleanly on leader lease loss or manager shutdown.
func WirePartitionGuardWithContext(baseCtx context.Context, cs kubernetes.Interface, namespace string) {
	var hookMu sync.Mutex
	if namespace == "" {
		namespace = metav1.NamespaceDefault
	}
	disp := newPartitionHookDispatcher(baseCtx, cs, namespace)
	partitionDispatcherMu.Lock()
	prev := partitionDispatcher
	partitionDispatcher = disp
	partitionDispatcherMu.Unlock()
	if prev != nil {
		prev.shutdown(context.Background())
	}

	heal.SetPartitionGuardHook(func(sig heal.PartitionGuardSignal) {
		hookMu.Lock()
		// Re-read the side-effect-free authoritative frozen state rather than
		// PartitionFrozen()/Status() so a concurrent CP-trip TTL expiry cannot
		// recursively re-enter this hook while hookMu is held.
		frozen, _ := heal.DefaultPolicy().CurrentPartitionFrozen()
		if frozen {
			metrics.HealPartitionGuardFrozen.Set(1)
		} else {
			metrics.HealPartitionGuardFrozen.Set(0)
		}

		if !sig.Frozen {
			hookMu.Unlock()
			ctrl.Log.WithName("heal").Info("cluster partition guard cleared — destructive heals resumed",
				"reason", sig.Reason, "affected", sig.Affected, "total", sig.Total, "ratio", sig.Ratio)
			return
		}
		metrics.HealPartitionGuardTripsTotal.WithLabelValues(sig.Reason).Inc()
		hookMu.Unlock()

		ctrl.Log.WithName("heal").Info("WARN: cluster partition guard tripped — freezing destructive heals cluster-wide",
			"reason", sig.Reason, "affected", sig.Affected, "total", sig.Total, "ratio", sig.Ratio)
		// Decouple forensics + Warning Event network I/O from hookMu and
		// PartitionGuard.obsMu via the bounded async dispatcher.
		disp.enqueue(sig)
	})

	// ADR-108 -mode=healer observability: keep HealPartitionGuardFrozen aligned
	// with cross-process safety verdict freshness transitions so operators see
	// fail-closed staleness on the partition-guard freeze gauge.
	heal.SetCrossProcessSafetyHook(func(fresh bool) {
		hookMu.Lock()
		frozen, _ := heal.DefaultPolicy().CurrentPartitionFrozen()
		if frozen {
			metrics.HealPartitionGuardFrozen.Set(1)
		} else {
			metrics.HealPartitionGuardFrozen.Set(0)
		}
		hookMu.Unlock()
		if !fresh {
			ctrl.Log.WithName("heal").Info("WARN: cross-process safety verdicts stale/unreadable — destructive heals frozen (fail-closed)")
		}
	})
}

const (
	eventReasonGlobalDisruptionBudget      = "GlobalRemediationBudgetTripped"
	eventReasonCrossControllerOscillation  = "CrossControllerOscillationDetected"
	globalDisruptionBudgetEventCooldown    = 15 * time.Minute
	crossControllerOscillationEventCooloff = 10 * time.Minute
	disruptionHookQueueSize                = 32
)

type disruptionHookJob struct {
	budgetSig *heal.GlobalDisruptionBudgetSignal
	oscSig    *heal.CrossControllerOscillationSignal
	barrier   chan struct{}
}

type disruptionHookDispatcher struct {
	cs        kubernetes.Interface
	namespace string

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu          sync.RWMutex
	closed      bool
	ch          chan disruptionHookJob
	eventDedupe state.CooldownSet
}

var (
	disruptionDispatcherMu sync.Mutex
	disruptionDispatcher   *disruptionHookDispatcher
)

func newDisruptionHookDispatcher(baseCtx context.Context, cs kubernetes.Interface, namespace string) *disruptionHookDispatcher {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	d := &disruptionHookDispatcher{
		cs:        cs,
		namespace: namespace,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		ch:        make(chan disruptionHookJob, disruptionHookQueueSize),
	}
	go d.run()
	return d
}

func (d *disruptionHookDispatcher) enqueue(job disruptionHookJob) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	select {
	case d.ch <- job:
	default:
		ctrl.Log.WithName("heal").Info("WARN: global disruption budget async hook queue full — dropping event delivery")
	}
	d.mu.RUnlock()
}

func (d *disruptionHookDispatcher) flush(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	barrier := make(chan struct{})
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		<-d.done
		return
	}
	var enqueued bool
	select {
	case d.ch <- disruptionHookJob{barrier: barrier}:
		enqueued = true
	case <-d.done:
	case <-ctx.Done():
	}
	d.mu.RUnlock()
	if !enqueued {
		return
	}
	select {
	case <-barrier:
	case <-d.done:
	case <-ctx.Done():
	}
}

func (d *disruptionHookDispatcher) shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	select {
	case <-d.done:
	case <-ctx.Done():
		d.cancel()
		<-d.done
	}
}

func (d *disruptionHookDispatcher) run() {
	defer d.cancel()
	defer close(d.done)
	var coolOffTimer *time.Timer
	var coolOffCh <-chan time.Time
	stopTimer := func() {
		if coolOffTimer != nil {
			if !coolOffTimer.Stop() {
				select {
				case <-coolOffTimer.C:
				default:
				}
			}
			coolOffTimer = nil
			coolOffCh = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case job, ok := <-d.ch:
			if !ok {
				return
			}
			if job.barrier != nil {
				close(job.barrier)
				continue
			}
			if job.budgetSig != nil {
				if job.budgetSig.Exhausted && job.budgetSig.CoolOffRemaining > 0 {
					stopTimer()
					coolOffTimer = time.NewTimer(job.budgetSig.CoolOffRemaining + 50*time.Millisecond)
					coolOffCh = coolOffTimer.C
				} else if !job.budgetSig.Exhausted {
					stopTimer()
				}
				d.deliverBudgetTrip(*job.budgetSig)
			}
			if job.oscSig != nil {
				d.deliverOscillation(*job.oscSig)
			}
		case <-coolOffCh:
			coolOffTimer = nil
			coolOffCh = nil
			if d.ctx.Err() == nil {
				heal.DefaultPolicy().GlobalDisruptionBudgetStatus(time.Now())
			}
		case <-d.ctx.Done():
			return
		}
	}
}

func (d *disruptionHookDispatcher) deliverBudgetTrip(sig heal.GlobalDisruptionBudgetSignal) {
	if d.ctx.Err() != nil || !sig.Exhausted {
		return
	}
	now := time.Now()
	d.eventDedupe.PruneExpired(now, globalDisruptionBudgetEventCooldown)
	if heal.DefaultPolicy().EscalationEnabled() {
		heal.Escalate(d.ctx, heal.EscalationEvent{
			SourceModule:      "global-disruption-budget",
			Severity:          "critical",
			GuardrailReason:   eventReasonGlobalDisruptionBudget,
			TargetKind:        "Cluster",
			TargetNamespace:   d.namespace,
			TargetName:        "cluster",
			EvidenceSummary:   fmt.Sprintf("Global remediation disruption budget tripped (%s, module=%s, target=%s, enforced=%v, readyWorkers=%d)", sig.Reason, sig.Module, sig.Target, sig.Enforced, sig.ReadyWorkers),
			ManualRunbookHint: "Inspect active remediation storms across modules before increasing budget or re-enabling autonomous heals",
		})
	}
	if d.cs == nil || d.ctx.Err() != nil {
		return
	}
	key := "global:" + string(sig.Kind)
	if d.eventDedupe.CooledDown(key, globalDisruptionBudgetEventCooldown, now) {
		return
	}
	ectx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	if err := k8sevents.EmitWarningEvent(ectx, d.cs, k8sevents.WarningEvent{
		Namespace:         d.namespace,
		Name:              k8sevents.TruncatedEventName("global-disruption-budget", string(sig.Kind), now),
		Reason:            eventReasonGlobalDisruptionBudget,
		Note:              fmt.Sprintf("Unified fleet-wide remediation disruption budget tripped (%s, module=%s, target=%s, enforced=%v)", sig.Reason, sig.Module, sig.Target, sig.Enforced),
		ReportingInstance: "platform/heal",
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Namespace:  d.namespace,
			Name:       d.namespace,
		},
		Now: now,
	}); err == nil {
		d.eventDedupe.Stamp(key, now)
	}
}

func (d *disruptionHookDispatcher) deliverOscillation(sig heal.CrossControllerOscillationSignal) {
	if d.ctx.Err() != nil || d.cs == nil {
		return
	}
	mgr := sig.Manager
	if mgr == "" {
		mgr = "unknown"
	}
	now := time.Now()
	d.eventDedupe.PruneExpired(now, globalDisruptionBudgetEventCooldown)
	key := "osc:" + sig.Key + ":" + mgr
	if d.eventDedupe.CooledDown(key, crossControllerOscillationEventCooloff, now) {
		return
	}
	evNS := sig.Namespace
	if evNS == "" {
		evNS = d.namespace
	}
	regarding := heal.ObjectReference(sig.Obj)
	if regarding.Namespace == "" {
		regarding.Namespace = sig.Namespace
	}
	if regarding.Name == "" {
		regarding.Name = sig.Name
	}
	ectx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	if err := k8sevents.EmitWarningEvent(ectx, d.cs, k8sevents.WarningEvent{
		Namespace:         evNS,
		Name:              k8sevents.TruncatedEventName("cross-controller-oscillation", sig.Key+"|"+mgr, now),
		Reason:            eventReasonCrossControllerOscillation,
		Note:              fmt.Sprintf("External controller %q reverted %s shortly after %s mutated it (enforced=%v) — fix desired state in Git/external controller", mgr, sig.Key, sig.Module, sig.Enforced),
		ReportingInstance: "platform/heal",
		Regarding:         regarding,
		Now:               now,
	}); err == nil {
		d.eventDedupe.Stamp(key, now)
	}
}

// ShutdownGlobalDisruptionBudget drains and stops the async event/cool-off
// dispatcher installed by WireGlobalDisruptionBudget up to ctx's deadline.
func ShutdownGlobalDisruptionBudget(ctx context.Context) {
	disruptionDispatcherMu.Lock()
	cur := disruptionDispatcher
	disruptionDispatcher = nil
	disruptionDispatcherMu.Unlock()
	if cur != nil {
		cur.shutdown(ctx)
	}
}

func flushGlobalDisruptionBudget(ctx context.Context) {
	disruptionDispatcherMu.Lock()
	cur := disruptionDispatcher
	disruptionDispatcherMu.Unlock()
	if cur != nil {
		cur.flush(ctx)
	}
}

// WireGlobalDisruptionBudget installs the metric, async Warning Event, and
// escalation hooks for the unified fleet-wide remediation disruption budget
// and cross-controller managedFields revert-war guard.
func WireGlobalDisruptionBudget(baseCtx context.Context, cs kubernetes.Interface, namespace string) {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if namespace == "" {
		namespace = metav1.NamespaceDefault
	}
	disp := newDisruptionHookDispatcher(baseCtx, cs, namespace)
	disruptionDispatcherMu.Lock()
	prev := disruptionDispatcher
	disruptionDispatcher = disp
	disruptionDispatcherMu.Unlock()
	if prev != nil {
		prev.shutdown(context.Background())
	}

	heal.SetGlobalDisruptionBudgetHook(func(sig heal.GlobalDisruptionBudgetSignal) {
		if !sig.Exhausted {
			metrics.GlobalDisruptionBudgetExhausted.Set(0)
			ctrl.Log.WithName("heal").Info("global remediation disruption budget cool-off cleared")
			sigCopy := sig
			disp.enqueue(disruptionHookJob{budgetSig: &sigCopy})
			return
		}
		metrics.GlobalDisruptionBudgetExhausted.Set(1)
		sigCopy := sig
		disp.enqueue(disruptionHookJob{budgetSig: &sigCopy})
	})

	heal.SetCrossControllerOscillationHook(func(sig heal.CrossControllerOscillationSignal) {
		mgr := sig.Manager
		if mgr == "" {
			mgr = "unknown"
		}
		metrics.CrossControllerOscillationTotal.WithLabelValues(mgr).Inc()
		sigCopy := sig
		disp.enqueue(disruptionHookJob{oscSig: &sigCopy})
	})
}
