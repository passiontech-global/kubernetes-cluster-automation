// linkerd_sidecar_oom_guard.go — the linkerd-sidecar-oom-guard check:
// a linkerd-proxy sidecar (injected as an initContainer with
// restartPolicy: Always under nativeSidecar) killed by the kernel
// OOM killer under its memory limit dies WITHOUT restarting the
// pod's app containers — the sidecar restarts alone, but every TCP/
// gRPC stream it held is severed while the pod keeps reporting
// Running/Ready (the invisible-disconnect class this guard flags).
// Both InitContainerStatuses (nativeSidecar) and ContainerStatuses
// (classic sidecar) are scanned for a linkerd-proxy OOMKilled inside
// the lookback window; each flagged pod emits the
// node_automation_linkerd_sidecar_oom gauge plus a deduped
// LinkerdSidecarOOMKilled Warning Event on the pod.
package linkerd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// linkerdSidecarOOMCheck is the linkerd-proxy OOMKill watchdog.
type linkerdSidecarOOMCheck struct {
	*probefw.Deps

	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	emitted state.GaugeLedger[string]
	// evented dedupes the LinkerdSidecarOOMKilled K8s Event per pod
	// per termination count — a new OOM kill (restart bump) re-fires
	// while a repeating status is reported once.
	evented state.SeenSet

	// linkerd-init-deadlock (linkerdInitSidecarDeadlock): since tracks the
	// Init:Error / Init:CrashLoopBackOff signature per pod (the 5m
	// persistence window, pruned when the pod leaves the state so a
	// later flap re-arms); deadlockEmitted reconciles the deadlock
	// gauge; deadlockEvented dedupes the Warning Event per pod per
	// offending init's restart count.
	deadlockSince   state.FirstSeenLedger
	deadlockEmitted state.GaugeLedger[string]
	deadlockEvented state.SeenSet
}

// NewLinkerdSidecarOOMGuardCheck builds the linkerd-sidecar-oom-guard
// check — its only state is the emitted-gauge ledger + event dedup.
func NewLinkerdSidecarOOMGuardCheck(d *probefw.Deps) probefw.Check {
	return &linkerdSidecarOOMCheck{Deps: d}
}

const (
	CheckNameLinkerdSidecarOOMGuard = "linkerd-sidecar-oom-guard"

	// linkerdOOMWindow bounds how fresh a termination must read —
	// an OOM kill older than the window is history, not a live
	// signature (the proxy has long since restarted).
	linkerdOOMWindow = 30 * time.Minute
	// linkerdOOMEventReason is the Warning Event reason stamped on
	// the pod — the byte-stable reason the alert runbook references.
	linkerdOOMEventReason = "LinkerdSidecarOOMKilled"

	// linkerd-init-deadlock — linkerdInitSidecarDeadlock knobs.
	// linkerdInitContainer is the injected mesh-setup init container
	// (runs BEFORE linkerd-proxy is injected into the init chain).
	linkerdInitContainer = "linkerd-init"
	// linkerdInitDeadlockMinAge is how long the Init:Error /
	// Init:CrashLoopBackOff signature must persist before a pod
	// counts as deadlocked — an init that retries transiently
	// settles inside it.
	linkerdInitDeadlockMinAge = 5 * time.Minute
	// linkerdInitDeadlockEventReason is the Warning Event reason
	// stamped on the deadlocked pod — byte-stable for the runbook.
	linkerdInitDeadlockEventReason = "LinkerdInitSidecarOrderDeadlock"
	// linkerdInitDeadlockRefused is the log line an app init container
	// prints when it dials the sidecar's inbound proxy BEFORE
	// linkerd-proxy (an always-running nativeSidecar ordered after
	// it) has started — the order deadlock's smoking gun.
	linkerdInitDeadlockRefused = "127.0.0.1:4140: connect: connection refused"
	// linkerdInitDeadlockRestarts is the restart-count arm of the
	// app-init crash predicate — a looping app init before the proxy.
	linkerdInitDeadlockRestarts = int32(2)
)

// The init backoff waiting reasons that read "stuck" — kubelet's
// Init:<reason> spelling on the init container's waiting state.
const (
	initWaitReasonError        = "Init:Error"
	initWaitReasonCrashLoop    = "Init:CrashLoopBackOff"
	kubeWaitReasonError        = "Error"
	kubeWaitReasonCrashLoop    = "CrashLoopBackOff"
	kubeWaitReasonRunContainer = "RunContainerError"
)

var (
	// linkerd-sidecar-oom-guard — a pod whose linkerd-proxy was
	// OOMKilled inside the window.
	linkerdSidecarOOMGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_linkerd_sidecar_oom",
		Help: "1 while a pod's linkerd-proxy container shows an OOMKilled termination inside the 30m window.",
	}, []string{"namespace", "pod"})
	// linkerd-init-deadlock — a pod stuck Pending in Init:Error/Init:CrashLoopBackOff
	// past 5m whose completed linkerd-init proves the mesh setup ran
	// while an app init ordered before linkerd-proxy still crashes.
	linkerdInitDeadlockGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_linkerd_init_deadlock_pods",
		Help: "1 while a pod is stuck Pending with Init:Error/Init:CrashLoopBackOff past 5m, linkerd-init completed (exit 0), and an app initContainer ordered before linkerd-proxy crash-loops (restarts or 127.0.0.1:4140 connect: connection refused).",
	}, []string{"namespace", "pod"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		linkerdSidecarOOMGauge, linkerdInitDeadlockGauge)
}

// checkLinkerdSidecarOOM scans every pod for a linkerd-proxy
// OOMKilled termination inside the window, in BOTH status maps —
// nativeSidecar pods report the proxy under initContainerStatuses,
// classic sidecars under containerStatuses; scanning only one shape
// blinds the check to the other half of the fleet.
func (p *linkerdSidecarOOMCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	pods, err := p.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	var rep probefw.SweepReport
	live := map[string]bool{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		hits, found := linkerdProxyOOMKills(pod, now)
		if !found {
			continue
		}
		key := pod.Namespace + "/" + pod.Name
		live[key] = true
		rep.Emit(linkerdSidecarOOMGauge, key,
			[]string{pod.Namespace, pod.Name},
			fmt.Sprintf("%s (restarts=%d)", key, hits))
		if p.evented.Add(fmt.Sprintf("%s/%s/%d", key, pod.UID, hits)) {
			p.emitOOMEvent(ctx, log, pod, hits)
		}
	}
	p.evented.Prune(func(k string) bool {
		for key := range live {
			if len(k) > len(key) && k[:len(key)] == key && k[len(key)] == '/' {
				return true
			}
		}
		return false
	})
	res := rep.Result(&p.emitted, linkerdSidecarOOMGauge.DeleteLabelValues,
		"linkerd-proxy OOMKilled inside 30m: ", ", ")

	// linkerd-init-deadlock — the init-order deadlock detector rides the same pod
	// census as its own gauge/window/event (the oom emitted ledger
	// keys into a different vec, so it carries its own report tail).
	res2 := p.scanInitDeadlock(ctx, log, pods, now)
	if res2.Infra != nil && res.Infra == nil {
		res.Infra = res2.Infra
	}
	if !res2.Pass {
		if res.Why != "" {
			res.Why += " | "
		}
		res.Why += res2.Why
		res.Pass = false
	}
	return res
}

// ---------------------------------------------------------------------------
// linkerd-init-deadlock — linkerdInitSidecarDeadlock
// ---------------------------------------------------------------------------

// scanInitDeadlock sweeps the pod census for the init-order deadlock:
// a pod stuck Pending with an init container reading Init:Error /
// Init:CrashLoopBackOff past the 5m window, where linkerd-init has
// ALREADY completed (Terminated.ExitCode == 0 — the mesh setup ran
// fine) and an app initContainer ordered before linkerd-proxy is
// crashing (RestartCount >= linkerdInitDeadlockRestarts, or its log
// tail carries the :4140 connection-refused dial against the proxy
// that has not started yet). Each flagged pod emits the deadlock
// gauge plus a deduped Warning Event; a pod that leaves the state
// prunes both (the gauge ledger reconciles the series away, the
// first-seen window re-arms on a later flap).
func (p *linkerdSidecarOOMCheck) scanInitDeadlock(
	ctx context.Context, log logr.Logger, pods []corev1.Pod,
	now time.Time) probefw.Result {

	var rep probefw.SweepReport
	live := map[string]bool{}
	// shape tracks every pod currently matching the deadlock shape —
	// the first-seen ledger prunes against THIS set (set at
	// signature-detection time), not against live: the 5m window must
	// be allowed to mature across sweeps, and pruning against the
	// fired set would reset it every sweep (dead detector).
	shape := map[string]bool{}
	type deadlockCand struct {
		pod      *corev1.Pod
		offender corev1.ContainerStatus
		key      string
		arm      bool
		scanIdx  int
	}
	var cands []deadlockCand
	var scanPods []*corev1.Pod
	var scanOffenders []string
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		offender, ok := linkerdInitDeadlockShape(pod)
		if !ok {
			continue
		}
		key := pod.Namespace + "/" + pod.Name
		shape[key] = true
		if !probefw.Persisted(&p.deadlockSince, key, now,
			linkerdInitDeadlockMinAge, logr.Discard()) {
			continue // inside the 5m window — a retrier, not a wedge
		}
		// Two arming channels: the restart-count crash loop, or the
		// offender's log tail dialing the proxy that has not started
		// (a first crash whose backoff has not bumped the counter
		// yet). A log read failure is inconclusive — not a flag.
		arm := offender.RestartCount >= linkerdInitDeadlockRestarts
		scanIdx := -1
		if !arm && offender.Name != "" {
			scanIdx = len(scanPods)
			scanPods = append(scanPods, pod)
			scanOffenders = append(scanOffenders, offender.Name)
		}
		cands = append(cands, deadlockCand{
			pod:      pod,
			offender: offender,
			key:      key,
			arm:      arm,
			scanIdx:  scanIdx,
		})
	}
	var scans []kube.PodLogScan[bool]
	if len(scanPods) > 0 {
		offenderByPod := make(map[*corev1.Pod]string, len(scanPods))
		for i, pod := range scanPods {
			offenderByPod[pod] = scanOffenders[i]
		}
		scans = kube.ScanPodLogs(ctx, scanPods, linkerdH2LogWorkers,
			func(sctx context.Context, pod *corev1.Pod) (bool, error) {
				return kube.ReadPodLogTail(sctx, p.CS, pod,
					kube.PodLogOpts{
						// offender is an INIT container status — without
						// Container the read resolves to a regular
						// container (PodInitializing 400 on a Pending
						// pod), never seeing the dial-refused line.
						Container:    offenderByPod[pod],
						TailLines:    probefw.DefaultTailLines,
						SinceSeconds: 900,
						MaxBytes:     probefw.LogMaxBytes,
						Timeout:      probefw.LogTimeout,
					}, func(line string) bool {
						return strings.Contains(line, linkerdInitDeadlockRefused)
					})
			})
	}
	for _, cand := range cands {
		pod, offender, key := cand.pod, cand.offender, cand.key
		if !cand.arm && cand.scanIdx >= 0 {
			sc := scans[cand.scanIdx]
			if sc.Err != nil {
				// Inconclusive, not clean — carry the pod's held
				// deadlock series so a kubelet log flap cannot
				// read as recovery. deadlockSince keeps its
				// first-seen entry via shape[key] above, and
				// live[key] keeps the deadlockEvented marker so
				// the prune below cannot re-fire the Event.
				live[key] = true
				for k, lv := range p.deadlockEmitted.Last() {
					if k == key {
						rep.Carry(k, lv)
						rep.Find(key)
					}
				}
				continue
			}
			if !sc.Value {
				continue
			}
		}
		live[key] = true
		rep.Emit(linkerdInitDeadlockGauge, key,
			[]string{pod.Namespace, pod.Name},
			fmt.Sprintf("%s init-deadlock (offender=%s restarts=%d)",
				key, offender.Name, offender.RestartCount))
		if p.deadlockEvented.Add(
			fmt.Sprintf("%s/%s/%d", key, pod.UID, offender.RestartCount)) {
			p.emitDeadlockEvent(ctx, log, pod, offender.Name,
				int(offender.RestartCount))
		}
	}
	p.deadlockSince.Prune(func(k string) bool { _, ok := shape[k]; return ok })
	p.deadlockEvented.Prune(func(k string) bool {
		for key := range live {
			if len(k) > len(key) && k[:len(key)] == key && k[len(key)] == '/' {
				return true
			}
		}
		return false
	})
	return rep.Result(&p.deadlockEmitted,
		linkerdInitDeadlockGauge.DeleteLabelValues,
		"linkerd init-order deadlocked pods >=5m: ", ", ")
}

// linkerdInitDeadlockShape is the shape predicate: the pod must be
// Pending with an init waiting reason Init:Error /
// Init:CrashLoopBackOff, linkerd-init terminated exit 0, and a
// linkerd-proxy init container ordered AFTER the app inits. It
// returns the worst-crashing app init ordered before the proxy (the
// restart arm and the log arm's target) and whether the stuck shape
// holds. Pure — the unit tests cover each leg.
func linkerdInitDeadlockShape(pod *corev1.Pod) (corev1.ContainerStatus, bool) {
	var noStatus corev1.ContainerStatus
	if pod.Status.Phase != corev1.PodPending {
		return noStatus, false
	}
	inits := pod.Status.InitContainerStatuses
	proxyIdx, initIdx, completedInit := -1, -1, false
	for i, cs := range inits {
		switch cs.Name {
		case linkerdInitContainer:
			if t := cs.State.Terminated; t != nil && t.ExitCode == 0 {
				completedInit = true
			}
			initIdx = i
		case kube.LinkerdProxyContainer:
			proxyIdx = i
		}
	}
	if proxyIdx < 0 {
		return noStatus, false
	}
	if initIdx >= 0 && (!completedInit || initIdx > proxyIdx) {
		// linkerd-init present but not completed or ordered after proxy.
		return noStatus, false
	}
	var offender corev1.ContainerStatus
	hasOffender := false
	for _, cs := range inits[:proxyIdx] {
		if cs.Name == linkerdInitContainer {
			continue
		}
		if cs.State.Terminated != nil && cs.State.Terminated.ExitCode == 0 {
			continue
		}
		if !linkerdInitContainerFailing(cs) {
			continue
		}
		if !hasOffender || cs.RestartCount >= offender.RestartCount {
			offender = cs
			hasOffender = true
		}
	}
	if !hasOffender {
		// No stuck pre-proxy app init container (e.g. only linkerd-proxy itself is stuck).
		return noStatus, false
	}
	return offender, true
}

func linkerdInitContainerFailing(cs corev1.ContainerStatus) bool {
	if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
		return true
	}
	if cs.State.Waiting == nil {
		return false
	}
	switch cs.State.Waiting.Reason {
	case kubeWaitReasonError, kubeWaitReasonCrashLoop, kubeWaitReasonRunContainer,
		initWaitReasonError, initWaitReasonCrashLoop:
		return true
	}
	return false
}

// emitDeadlockEvent stamps the LinkerdInitSidecarOrderDeadlock
// Warning Event on the pod — the events.k8s.io/v1 shape
// emitOOMEvent uses, rendered through the shared kube.EmitWarningEvent
// helper. Best-effort: a Forbidden is logged, never escalated — the
// gauge stays the signal.
func (p *linkerdSidecarOOMCheck) emitDeadlockEvent(
	ctx context.Context, log logr.Logger, pod *corev1.Pod,
	initName string, restarts int) {

	now := p.Now()
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName(pod.Name, pod.Namespace+"/"+pod.Name, now),
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason: linkerdInitDeadlockEventReason,
		Note: fmt.Sprintf("init container %s crash-loops (%d restarts) while dialing 127.0.0.1:4140 before the linkerd-proxy nativeSidecar starts — linkerd-init already completed; reorder the app initContainers after linkerd-proxy or drop the proxy dial",
			initName, restarts),
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: LinkerdInitSidecarOrderDeadlock event create failed (RBAC?)",
			"pod", pod.Namespace+"/"+pod.Name, "error", err)
		return
	}
	log.Info("EVENT: LinkerdInitSidecarOrderDeadlock — app init dials the not-yet-started proxy",
		"pod", pod.Namespace+"/"+pod.Name, "init", initName, "restarts", restarts)
}

// linkerdProxyOOMKills is the sidecar-oom-guard's view of the shared
// linkerdProxyOOMKill scan with ITS window (linkerdOOMWindow): the
// proxy's restart count rides out for the event dedup key.
func linkerdProxyOOMKills(pod *corev1.Pod, now time.Time) (int, bool) {
	return linkerdProxyOOMKill(pod, now, linkerdOOMWindow)
}

// emitOOMEvent stamps the LinkerdSidecarOOMKilled Warning Event on
// the pod — the events.k8s.io/v1 shape the other check emitters use
// (Regarding+Action, deprecated corev1 fields unset), rendered
// through the shared kube.EmitWarningEvent helper. Best-effort: a
// Forbidden is logged, never escalated — the gauge stays the signal.
func (p *linkerdSidecarOOMCheck) emitOOMEvent(
	ctx context.Context, log logr.Logger, pod *corev1.Pod, restarts int) {

	now := p.Now()
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName(pod.Name, pod.Namespace+"/"+pod.Name, now),
		Namespace: pod.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
		Reason: linkerdOOMEventReason,
		Note: fmt.Sprintf("linkerd-proxy container OOMKilled inside the last %s — in-flight TCP/gRPC streams severed while the pod stayed Ready (restarts=%d)",
			linkerdOOMWindow, restarts),
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: LinkerdSidecarOOMKilled event create failed (RBAC?)",
			"pod", pod.Namespace+"/"+pod.Name, "error", err)
		return
	}
	log.Info("EVENT: LinkerdSidecarOOMKilled — sidecar OOM severed live streams",
		"pod", pod.Namespace+"/"+pod.Name, "restarts", restarts)
}
