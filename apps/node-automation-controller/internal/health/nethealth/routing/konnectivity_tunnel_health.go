// konnectivity_tunnel_health.go — the konnectivity-tunnel-health
// check (konnectivity-tunnel-health): the konnectivity-agent half-open tunnel watchdog.
// A konnectivity-agent pod can keep a "connected" gRPC session to
// FEWER konnectivity-servers than there are Ready control-plane
// nodes — a stale HTTP/2 stream pinned in conntrack, or a CP whose
// konnectivity-server restarted while the agent's other streams
// stayed up. kube-apiserver on the unserved CP then hangs ~30s and
// 502s on every tunnel-routed call (ValidatingWebhooks,
// kubectl logs/exec, kubelet /healthz) — exactly the cross-DC
// flap shape the brainstorm calls out. The check reads each agent's
// open_server_connections from Prometheus; once a deficit persists
// 10m while a sibling agent demonstrably holds full connections
// (proving the servers are reachable), the agent pod is deleted so
// it re-dials every server. The expected count is the Ready
// control-plane node count on standard clusters; hub-spoke
// topologies (k0s workers, apiserver + konnectivity-servers on a
// remote hub — zero in-cluster CP nodes) derive it from the
// healthiest live agent instead, so the check is not vacuous there.
package routing

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// konnectivityTunnelHealthCheck is the konnectivity-tunnel-health half-open tunnel
// watchdog.
type konnectivityTunnelHealthCheck struct {
	*probefw.Deps

	// seen: "ns/pod" → first sweep the agent's open server
	// connections read below the Ready control-plane count — the
	// 10m persistence window before the deficit counts. In-RAM by
	// contract (state.FirstSeenLedger): a restart re-arms the
	// window and delays the heal, the safe direction.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	emitted state.GaugeLedger[string]
	// podLogFn fetches the recent log tail of a konnectivity-agent pod
	// for split-brain detection. Nil in production -> reads the last 50
	// lines via kube.ReadPodLogTailTimed; injectable in tests.
	podLogFn  func(ctx context.Context, pod *corev1.Pod) (string, error)
	logScanAt map[string]time.Time
}

// NewKonnectivityTunnelHealthCheck builds the konnectivity-tunnel-health check — its
// state is the seen/emitted ledgers (zero value usable); pod-delete
// cooldowns ride the shared Deps.Heals set via DeletePodHeal.
func NewKonnectivityTunnelHealthCheck(d *probefw.Deps) probefw.Check {
	return &konnectivityTunnelHealthCheck{Deps: d}
}

const (
	CheckNameKonnectivityTunnelHealth = "konnectivity-tunnel-health"

	// konnectivity-tunnel-health — konnectivity-tunnel-health knobs.
	konnHalfOpenMinAge = 10 * time.Minute
	konnHealCool       = 30 * time.Minute
	konnAgentNS        = "kube-system"
	konnAgentPodPrefix = "konnectivity-agent-"
	// konnHealCapPerSweep bounds agent deletes per sweep: a
	// half-open signature can fire on many DaemonSet members at
	// once (a konnectivity-server rollout), and bouncing every
	// agent in one pass would drop ALL tunnel paths simultaneously
	// — the exact outage the heal exists to prevent. The gauge
	// still fires for every persisted agent; only the heal is
	// capped, with the remainder retried next sweep.
	konnHealCapPerSweep = 2

	// Split-brain detection knobs: when any agent shows a connection
	// deficit OR server backend connections are imbalanced across
	// controllers (one == 0 while another > 0), inspect the last 50 log
	// lines of each konnectivity-agent pod. >=5 occurrences of
	// "duplicate server connection attempt" proves the agent is stuck in
	// a split-brain reconnect loop and triggers bounded rolling-delete.
	konnSplitBrainLogTailLines = int64(50)
	konnSplitBrainLogSinceSec  = int64(900)
	konnSplitBrainMarker       = "duplicate server connection attempt"
	konnSplitBrainMinMatches   = 5
	konnLogScanWorkers         = 4
)

var (
	// konnectivity-tunnel-health — a konnectivity-agent pod holding fewer open server
	// connections than its expected count (Ready control-plane nodes,
	// or the healthiest live agent on CP-less hub-spoke clusters)
	// past the persistence window.
	konnAgentHalfOpenGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_konnectivity_agent_half_open",
		Help: "1 while a konnectivity-agent pod holds fewer open server connections than expected for >=10m — konnectivity-tunnel-health.",
	}, []string{"pod", "node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		konnAgentHalfOpenGauge)
}

// isKonnectivityAgentPod reports whether the pod is a member of the
// kube-system/konnectivity-agent DaemonSet — the k8s-app or
// app.kubernetes.io/name label where the chart stamps it, else the
// konnectivity-agent-<hash> name shape (label-drift fallback, the
// isDNSPod posture).
func isKonnectivityAgentPod(pod *corev1.Pod) bool {
	if pod.Namespace != konnAgentNS {
		return false
	}
	if pod.Labels["k8s-app"] == "konnectivity-agent" ||
		pod.Labels["app.kubernetes.io/name"] == "konnectivity-agent" {
		return true
	}
	return strings.HasPrefix(pod.Name, konnAgentPodPrefix)
}

// checkKonnectivityTunnelHealth compares every live
// konnectivity-agent pod's open server connections against the
// Ready control-plane count. The deficit must persist
// konnHalfOpenMinAge before the gauge fires and the pod is deleted
// (30m shared cooldown, maintenance-gated, UID-preconditioned) —
// konnectivity-server rollouts legitimately flap per-agent counts
// for seconds at a time. The heal ALSO requires a sibling agent
// holding the full count: if no live agent reaches expectedCPCount,
// the konnectivity-servers themselves are the outage and bouncing
// agents only prolongs it.
func (p *konnectivityTunnelHealthCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()

	var rep probefw.SweepReport
	pods, err := p.PodsIn(ctx, konnAgentNS)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list %s pods: %w", konnAgentNS, err)}
	}
	hasAgents := false
	for _, pod := range pods {
		if isKonnectivityAgentPod(pod) {
			hasAgents = true
			break
		}
	}
	if !hasAgents {
		p.seen.Prune(func(string) bool { return false })
		clear(p.logScanAt)
		return rep.Result(&p.emitted, konnAgentHalfOpenGauge.DeleteLabelValues,
			"konnectivity-agent pods with half-open tunnels: ", ", ")
	}

	// expectedCPCount — every agent should hold one open server
	// connection per Ready control-plane node. Zero Ready CP no
	// longer skips the check: hub-spoke clusters (k0s workers, the
	// apiserver and its konnectivity-servers on a remote hub) have
	// no in-cluster CP nodes at all, and the old early-Pass made
	// the watchdog vacuous exactly where tunnels break (nonprod
	// 2026-11-13: dial failures for 6h, check silent). expectedConns
	// below derives the expectation from live agents for that shape.
	nodes, err := p.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	expectedCP := 0
	for i := range nodes {
		if kube.IsControlPlane(&nodes[i]) && kube.NodeReady(&nodes[i]) {
			expectedCP++
		}
	}

	// The connection counts only exist where a Prometheus endpoint
	// resolves — same "no endpoint configured, skip" gate the other
	// metrics-backed checks use. An unreadable endpoint or failed
	// query is "can't tell", NOT "resolved": every tuple the last
	// sweep fired Carries + re-Finds (the imagepull_secret_auditor
	// pattern) so a monitoring flap cannot prune live half-open
	// series — and the seen ledger stays untouched so the 10m
	// persistence windows do not re-arm on a Prometheus outage.
	carry := func(what string, err error) probefw.Result {
		log.Info("WARN: "+what+" — half-open signal carried, not evaluated",
			"error", err)
		for k, lv := range p.emitted.Last() {
			rep.Carry(k, lv)
			rep.Find(k + "(prometheus unreadable — carried)")
		}
		return rep.Result(&p.emitted, konnAgentHalfOpenGauge.DeleteLabelValues,
			"konnectivity-agent pods with half-open tunnels: ", ", ")
	}
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "open_conns", Query: `max by (pod) (konnectivity_network_proxy_agent_open_server_connections{namespace="kube-system"})`},
			{Name: "srv_backend", Query: `konnectivity_network_proxy_server_ready_backend_connections`, Optional: true},
		},
	})
	if sw.Skipped() {
		return carry("konnectivity prometheus endpoint unavailable", sw.Err)
	}
	if !sw.OK() {
		// An unreachable Prometheus is inconclusive, not a clean
		// bill — warn and pass rather than fail the sweep on a
		// monitoring outage (the coredns/rabbitmq posture), but the
		// previously-firing tuples still carry forward.
		return carry("konnectivity agent connections query failed", sw.Err)
	}
	conns := map[string]float64{}
	for _, s := range sw.At(0).Samples {
		if podName := s.Pod(); podName != "" {
			conns[podName] = s.Value
		}
	}
	// expectedConns — the per-agent open-server-connection count a
	// healthy agent should hold. The Ready-CP count is the standard
	// expectation; on CP-less (hub-spoke) clusters it derives from
	// the healthiest LIVE agent — peerMax over Running members'
	// series — floored at 1 so an all-agents-at-zero total tunnel
	// loss still reads as deficit (alerting is the contract; the
	// heal still requires a healthy peer and never fires on a
	// server-side outage).
	expectedConns := float64(expectedCP)
	if expectedCP == 0 {
		peerMax := 0.0
		for _, pod := range pods {
			if !isKonnectivityAgentPod(pod) || pod.DeletionTimestamp != nil ||
				pod.Status.Phase != corev1.PodRunning {
				continue
			}
			if v, ok := conns[pod.Name]; ok && v > peerMax {
				peerMax = v
			}
		}
		expectedConns = peerMax
		if expectedConns < 1 {
			expectedConns = 1
		}
	}
	// Check konnectivity-server ready backend connections for controller
	// imbalance (one server == 0 while another > 0) — the split-brain
	// signature where agents stay pinned to a subset of servers even
	// when open_server_connections looks nominal. Query failure or empty
	// result fails open (no imbalance signal) so the half-open path stays
	// unaffected on clusters without server metrics.
	serverImbalance := false
	if srvRes := sw.At(1); srvRes.Err != nil {
		log.V(1).Info("konnectivity server backend connections query failed — skipping imbalance check",
			"error", srvRes.Err)
	} else {
		serverImbalance = hasServerBackendImbalance(srvRes.Samples)
	}

	// Cheap exit first: with no series below the expected count and no
	// server backend imbalance there is nothing to evaluate.
	deficit := false
	for _, v := range conns {
		if v < expectedConns {
			deficit = true
			break
		}
	}
	if !deficit && !serverImbalance && len(p.emitted.Last()) == 0 {
		// Healthy AND nothing held from last sweep — but the
		// reconcile still owes the ledgers: seen entries must drop
		// so a recovering agent re-arms the window. (Returning Pass
		// without the reconcile would leak series pinned at 1.)
		p.seen.Prune(func(string) bool { return false })
		return rep.Result(&p.emitted, konnAgentHalfOpenGauge.DeleteLabelValues,
			"konnectivity-agent pods with half-open tunnels: ", ", ")
	}

	halfOpen := map[string]bool{} // live-key set for the seen prune
	var liveAgents []*corev1.Pod
	var targets []*corev1.Pod
	healthyPeer := false
	for i := range pods {
		pod := pods[i]
		if !isKonnectivityAgentPod(pod) || pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodRunning {
			continue
		}
		liveAgents = append(liveAgents, pod)
		v, ok := conns[pod.Name]
		if !ok {
			// The pod has no series — inconclusive, never evidence:
			// it cannot count as the "servers are reachable" peer
			// and it is not flagged either. But "can't tell" is not
			// "resolved": keep its first-seen stamp and carry any
			// emitted tuple, or a one-sweep metrics gap would prune
			// a live half-open series and re-arm the 10m window.
			key := pod.Namespace + "/" + pod.Name
			halfOpen[key] = true
			if lv, held := p.emitted.Last()[key]; held {
				rep.Carry(key, lv)
				rep.Find(key + "(connections series missing — carried)")
			}
			continue
		}
		if v >= expectedConns {
			// A LIVE agent holding the full count is the only
			// admissible proof the konnectivity-servers are up —
			// a stale series on a dead pod must not author it.
			healthyPeer = true
			continue
		}
		halfOpen[pod.Namespace+"/"+pod.Name] = true
		targets = append(targets, pod)
	}

	// Split-brain log scan: when any agent has a connection deficit OR
	// konnectivity-servers show ready-backend imbalance across
	// controllers, inspect the last 50 log lines of each live agent.
	// >=5 "duplicate server connection attempt" matches marks the pod
	// as split-brain for bounded rolling-delete.
	splitBrain := map[string]int{}
	liveLogKeys := make(map[string]bool, len(liveAgents))
	for _, pod := range liveAgents {
		liveLogKeys[pod.Namespace+"/"+pod.Name] = true
	}
	if (deficit || serverImbalance) && len(liveAgents) > 0 {
		// Snapshot watermarks serially before fan-out so worker goroutines stay race-free.
		prevScans := make([]struct {
			prev    time.Time
			scanned bool
		}, len(liveAgents))
		idxByPod := make(map[*corev1.Pod]int, len(liveAgents))
		for i, pod := range liveAgents {
			key := pod.Namespace + "/" + pod.Name
			prevScans[i].prev, prevScans[i].scanned = probefw.ReadLogScanAt(p.logScanAt, key)
			idxByPod[pod] = i
		}
		scans := kube.ScanPodLogs(ctx, liveAgents, konnLogScanWorkers, func(lctx context.Context, pod *corev1.Pod) (konnLogScanResult, error) {
			ps := prevScans[idxByPod[pod]]
			return p.readAgentLogsTimed(lctx, pod, ps.prev, ps.scanned)
		})
		for i, sc := range scans {
			pod := liveAgents[i]
			key := pod.Namespace + "/" + pod.Name
			if sc.Err != nil {
				log.V(1).Info("WARN: konnectivity-agent log read failed — split-brain check skipped for pod",
					"pod", key, "error", sc.Err)
				continue
			}
			probefw.AdvanceLogScanAt(&p.logScanAt, key, sc.Value.streamNewest, now)
			if sc.Value.dupCount >= konnSplitBrainMinMatches {
				splitBrain[key] = sc.Value.dupCount
			}
		}
	}
	probefw.PruneLogScanAt(p.logScanAt, liveLogKeys)

	healedThisSweep := 0
	handled := map[string]bool{}
	for _, pod := range targets {
		key := pod.Namespace + "/" + pod.Name
		if dupCount := splitBrain[key]; dupCount >= konnSplitBrainMinMatches {
			handled[key] = true
			rep.Emit(konnAgentHalfOpenGauge, key,
				[]string{pod.Name, pod.Spec.NodeName},
				fmt.Sprintf("%s(split-brain: duplicate_server_connection=%d connections=%.0f/%.0f node=%s)",
					key, dupCount, conns[pod.Name], expectedConns, pod.Spec.NodeName))
			if healedThisSweep >= konnHealCapPerSweep {
				log.Info("DEFER: konnectivity heal cap reached this sweep — retry next sweep",
					"pod", key, "cap", konnHealCapPerSweep, "reason", "split-brain")
				continue
			}
			targetKey := kube.PodControllerKey(pod) + "/" + pod.Spec.NodeName
			if p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameKonnectivityTunnelHealth, TargetKey: targetKey, Pod: pod, Cooldown: konnHealCool, Now: now, Scope: heal.ScopeNode}) {
				healedThisSweep++
			}
			continue
		}
		if !probefw.Persisted(&p.seen, key, now, konnHalfOpenMinAge, log) {
			continue
		}
		rep.Emit(konnAgentHalfOpenGauge, key,
			[]string{pod.Name, pod.Spec.NodeName},
			fmt.Sprintf("%s(connections=%.0f/%.0f node=%s)",
				key, conns[pod.Name], expectedConns, pod.Spec.NodeName))
		if !healthyPeer {
			log.Info("skip konnectivity heal: no live agent reports full "+
				"connections — a server-side outage, not a half-open tunnel",
				"pod", key)
			continue
		}
		if healedThisSweep >= konnHealCapPerSweep {
			log.Info("DEFER: konnectivity heal cap reached this sweep — retry next sweep",
				"pod", key, "cap", konnHealCapPerSweep)
			continue
		}
		// The cooldown keys on the pod's CONTROLLER AND NODE, not
		// just its name or controller: this is a DaemonSet, one
		// agent per node, and keying on the shared DaemonSet alone
		// would put EVERY node's agent into a 30m cooldown after
		// bouncing a single node's wedge. Node is also the actual
		// failure domain — a replacement pod on the same node must
		// not re-heal inside the window, while a different node's
		// agent keeps its independent key.
		targetKey := kube.PodControllerKey(pod) + "/" + pod.Spec.NodeName
		if p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameKonnectivityTunnelHealth, TargetKey: targetKey, Pod: pod, Cooldown: konnHealCool, Now: now, Scope: heal.ScopeNode}) {
			healedThisSweep++
		}
	}
	// Remaining split-brain agents that were not in half-open targets
	// (e.g. triggered via server backend imbalance while open_server_connections
	// stayed >= expectedConns).
	for _, pod := range liveAgents {
		key := pod.Namespace + "/" + pod.Name
		if handled[key] {
			continue
		}
		dupCount := splitBrain[key]
		if dupCount < konnSplitBrainMinMatches {
			continue
		}
		rep.Emit(konnAgentHalfOpenGauge, key,
			[]string{pod.Name, pod.Spec.NodeName},
			fmt.Sprintf("%s(split-brain: duplicate_server_connection=%d node=%s)",
				key, dupCount, pod.Spec.NodeName))
		if healedThisSweep >= konnHealCapPerSweep {
			log.Info("DEFER: konnectivity heal cap reached this sweep — retry next sweep",
				"pod", key, "cap", konnHealCapPerSweep, "reason", "split-brain")
			continue
		}
		targetKey := kube.PodControllerKey(pod) + "/" + pod.Spec.NodeName
		if p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameKonnectivityTunnelHealth, TargetKey: targetKey, Pod: pod, Cooldown: konnHealCool, Now: now, Scope: heal.ScopeNode}) {
			healedThisSweep++
		}
	}
	p.seen.Prune(func(k string) bool { return halfOpen[k] })
	return rep.Result(&p.emitted, konnAgentHalfOpenGauge.DeleteLabelValues,
		"konnectivity-agent pods with half-open tunnels: ", ", ")
}

// hasServerBackendImbalance reports whether konnectivity-server backend
// connection series show at least one controller with 0 ready backends
// while another controller holds >0.
func hasServerBackendImbalance(series []promq.Sample) bool {
	hasZero, hasPositive := false, false
	for _, s := range series {
		if s.Value == 0 {
			hasZero = true
		} else if s.Value > 0 {
			hasPositive = true
		}
	}
	return hasZero && hasPositive
}

type konnLogScanResult struct {
	dupCount     int
	streamNewest time.Time
}

// readAgentLogsTimed fetches the bounded log tail of a konnectivity-agent pod
// using kube.ReadPodLogTailTimed (SinceSeconds + Timestamps) and counts only
// split-brain matches newer than prevScan so old log lines never re-trigger
// bounces after cooldown expires.
func (p *konnectivityTunnelHealthCheck) readAgentLogsTimed(
	ctx context.Context,
	pod *corev1.Pod,
	prevScan time.Time,
	scanned bool,
) (konnLogScanResult, error) {
	var res konnLogScanResult
	matchLine := func(line string) bool {
		ts, hasTS := kube.PodLogLineTS(line)
		if hasTS && !probefw.LogLineFresh(scanned, ts, prevScan) {
			return false
		}
		if strings.Contains(strings.ToLower(line), konnSplitBrainMarker) {
			res.dupCount++
			return true
		}
		return false
	}

	if p.podLogFn != nil {
		text, err := p.podLogFn(ctx, pod)
		if err != nil {
			return konnLogScanResult{}, err
		}
		for line := range strings.SplitSeq(text, "\n") {
			if ts, ok := kube.PodLogLineTS(line); ok && ts.After(res.streamNewest) {
				res.streamNewest = ts
			}
			matchLine(line)
		}
		return res, nil
	}

	_, _, streamNewest, err := kube.ReadPodLogTailTimed(ctx, p.CS, pod, kube.PodLogOpts{
		TailLines:    konnSplitBrainLogTailLines,
		SinceSeconds: konnSplitBrainLogSinceSec,
		MaxBytes:     probefw.LogMaxBytes,
		Timeout:      probefw.LogTimeout,
		Timestamps:   true,
	}, matchLine)
	if err != nil {
		return konnLogScanResult{}, err
	}
	res.streamNewest = streamNewest
	return res, nil
}
