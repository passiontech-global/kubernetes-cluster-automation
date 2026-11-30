// coredns-stale-watchdog — port of hooks/40-coredns-stale-watchdog.sh.
//
// Detects the CoreDNS "stale watch" failure (incident 2026-09-25):
// after a long konnectivity->apiserver outage the pod SA token expires
// before renewal, the kubernetes-plugin informer dies with
// `Failed to watch: ... Unauthorized` while the process keeps serving
// a FROZEN cache — records created/changed after that return NODATA.
// Per-replica detection in 3 layers (detection writes nothing to the
// apiserver):
//
//  1. log fast-path: grep the informer/reflector death signature in
//     the last 10m of logs — the signature must hold on two
//     consecutive runs (streak) before the pod counts as stale, so
//     a one-off blip in the window cannot restart a healthy pod.
//  2. active freshness query: pick a Service <10m old with a ready
//     EndpointSlice (its delta certainly crossed a healthy watch) and
//     resolve <svc>.<ns>.svc.cluster.local directly against each pod's
//     podIP over both UDP :53 and TCP :53 — one wedged listener is
//     the same stale signature. Two consecutive failed runs (streak)
//     = stale. If NO pod answers at all the layer aborts without
//     bumping streaks — the probe path itself is broken, not the fleet.
//  3. metrics :9153: coredns_panics_total > 0 = plugin panic.
//
// Recovery deletes only the stale pods by name; falls back to a full
// rollout restart when the entire fleet is stale. 30m cooldown via an
// annotation on the Deployment object (does NOT trigger a rollout),
// plus storm-gate (NotReady nodes) and rollout-in-progress skips.
package corednswatchdog

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	hosthttpx "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	corednsNS          = "kube-system"
	corednsPodSelector = "k8s-app=kube-dns"
	corednsLogSinceS   = 600 // layer-1 log window / layer-2 max service age
	corednsCooldownS   = 1800
	corednsStreakMax   = 2 // consecutive flagged runs before action
	corednsTSAnno      = kube.AnnoLastCoreDNSRestart
	corednsMaxLogBytes = 256 * 1024
	// corednsFQDNCacheTTL is how long a layer-2 probe target stays
	// cached: the same 10m window the freshness logic uses (a Service
	// <10m old proves a healthy watch), so a cached target cannot
	// outlive the freshness argument it was picked on.
	corednsFQDNCacheTTL = 10 * time.Minute
	// probePoolSize bounds the per-pod fan-out of layer 2: each DNS
	// probe dials UDP+TCP :53 with multi-second timeouts, and one
	// goroutine per pod would let a wide CoreDNS fleet fan out
	// unbounded.
	probePoolSize = 4
)

// corednsPodLabelSelector is the parsed form of
// corednsPodSelector for the cached pod census — the informer
// watch selector (cmd/manager buildCacheOptions) covers exactly
// this label set.
var corednsPodLabelSelector = labels.SelectorFromSet(
	labels.Set{"k8s-app": "kube-dns"})

type coreDNSWatchdog struct {
	cs kubernetes.Interface
	// dyn feeds the maintenance mutex's autopilot-Plan signal —
	// stale-pod deletes/rollout restarts defer while a drain or k0s
	// upgrade is in flight.
	dyn  dynamic.Interface
	http *http.Client
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	// verdict memoizes the maintenance-mutex evaluation inside
	// recover() so back-to-back recovery runs pay one evaluation
	// per TTL window.
	verdict *maintenance.Verdict
	// streak replaces the bash /tmp/coredns-streak-* files: pod ->
	// consecutive layer-2 failures. Resets on operator restart,
	// biasing conservative like the old tmpfs files did.
	streak state.StreakLedger
	// logStreak is layer-1's own consecutive-hit counter, kept
	// SEPARATE from the layer-2 streak: a run whose 10m log window
	// no longer shows the death signature is not proof of health
	// (the line scrolled out), so the miss resets only this ledger —
	// resetting the shared streak here would let a clean log window
	// erase layer-2's probe evidence forever and stale pods would
	// never reach the two-failure threshold.
	logStreak state.StreakLedger
	// now is the clock seam — tests pin it so the recovery cooldown
	// window and the stamped timestamps are deterministic.
	// nil → time.Now.
	now shared.Clock
	// Probe seams: the real implementations are the logHit/dnsProbe/
	// panics methods below — fields so tests can stub log-stream,
	// UDP+TCP:53 and :9153 access that the fake clientset cannot reach.
	logHitFn  func(ctx context.Context, pod string) string
	prevLogFn func(ctx context.Context, pod *corev1.Pod) string
	// dnsFn resolves fqdn through one coredns pod and returns the
	// A-record IPs it answered — the coredns-probe-fallback fallback verifies them
	// against the live EndpointSlice/ClusterIP instead of accepting
	// any answer as "fresh". nil → dnsProbe.
	dnsFn func(ctx context.Context, podIP, fqdn string) ([]string, error)
	// dnsExchangeFn is the per-transport seam dnsProbe loops over
	// (udp, tcp) — a listener wedged on one protocol is the same
	// stale signature. nil → dnsExchange (real net.Resolver dial).
	dnsExchangeFn func(ctx context.Context, network, podIP, fqdn string) ([]string, error)
	panicsFn      func(ctx context.Context, podIP string) (float64, bool)
	// podHeals is the per-UID/pod cooldown for PARTIAL recovery
	// passes: the Deployment-level 30m stamp only lands when every
	// suspect was evicted in one pass, so a capped/PDB-refused/
	// already-cooled remainder must not re-evict pods this window —
	// keyed by UID (a recreated pod arrives under a new UID and is
	// judged on fresh evidence, not this stamp).
	podHeals state.CooldownSet
	// fqdnMu guards the layer-2 probe-target cache below — runs are
	// serialized by the periodic loop, but the probe seams make a
	// concurrent caller possible and the guard is one mutex.
	fqdnMu sync.Mutex
	// cachedFQDN/cachedWant/cachedAt memoize the layer-2 probe target
	// for corednsFQDNCacheTTL: picking one costs a LIST of every
	// Service and EndpointSlice in the cluster, and re-paying that
	// every 60s sweep is exactly the periodic apiserver load this
	// watchdog was not built to add. TTL is the same 10m window the
	// freshness argument runs on, so a cached target never outlives
	// its "crossed a healthy watch" proof. Only a CONCLUSIVE pick
	// (fqdn != "") is cached — an inconclusive one re-lists next run.
	cachedFQDN string
	cachedWant map[string]bool
	cachedAt   time.Time
	// cachedNS/cachedName/cachedFresh keep the picked target's
	// identity so an expired or invalidated entry refreshes through
	// one Service GET + one namespaced EndpointSlice list instead
	// of re-scanning every Service in the cluster. cachedFresh
	// records which selection path produced the target: the
	// <10m-Service path (fresh=true) refreshes on both TTL expiry
	// and invalidation while re-proving its age window; a headless
	// fallback (fresh=false) refreshes only on mid-cycle invalidation
	// (so TTL expiry re-picks cluster-wide), and a ClusterIP fallback
	// (fresh=false) never refreshes so a newer headless or <10m target
	// is picked instead.
	cachedNS    string
	cachedName  string
	cachedFresh bool
	// nodeReader is the informer-cache client for the storm-gate
	// node census (CountNotReadyNodesCached): the manager cache
	// mirrors Nodes, so the 60s sweep's not-ready count costs no
	// apiserver LIST. nil (tests, fixtures) falls back to the
	// direct read.
	nodeReader kube.CachedNodeReader
	// podReader is the same informer-cache client for the kube-dns
	// probe census (kube.ListPodsCached) — nil in tests falls back
	// to the direct paged list.
	podReader kube.CachedNodeReader
}

// probeFQDN returns the cached probe target while it is inside the
// TTL, else re-picks one (probeFQDNUncached — the Service/EndpointSlice
// lists) and caches it. An empty result is never cached: an
// inconclusive pick must re-list on the next sweep instead of
// latching "no target" for 10 minutes.
func (w *coreDNSWatchdog) probeFQDN(ctx context.Context) (string, map[string]bool) {
	fqdn, want, _ := w.probeFQDNState(ctx)
	return fqdn, want
}

// probeFQDNState is probeFQDN plus whether the returned target came
// from the TTL cache — the cycle needs that to distrust a cached
// want-set when the probe run fails (see invalidateFQDNCache).
func (w *coreDNSWatchdog) probeFQDNState(ctx context.Context) (string, map[string]bool, bool) {
	w.fqdnMu.Lock()
	fqdn, want, at := w.cachedFQDN, w.cachedWant, w.cachedAt
	ns, name, fresh := w.cachedNS, w.cachedName, w.cachedFresh
	w.fqdnMu.Unlock()
	if fqdn != "" {
		if age := w.now.Now().Sub(at); age >= 0 && age < corednsFQDNCacheTTL {
			return fqdn, want, true
		}
	}
	// TTL expired (or the entry was invalidated mid-cycle): refresh
	// the SAME target's want-set through targeted reads when either the
	// <10m freshness window (fresh=true) still holds or a headless
	// fallback was invalidated mid-cycle (fresh=false, invalidated).
	// On TTL expiry a fresh=false target must fall through to the full
	// pick so a newer <10m Service or EndpointIP target can supersede
	// it; ClusterIP fallbacks are always rejected by refreshProbeTarget.
	invalidated := fqdn == ""
	if ns != "" && (fresh || invalidated) {
		if fqdn, want, ok := w.refreshProbeTarget(ctx, ns, name, fresh); ok {
			w.fqdnMu.Lock()
			w.cachedFQDN, w.cachedWant, w.cachedAt = fqdn, want, w.now.Now()
			w.fqdnMu.Unlock()
			return fqdn, want, false
		}
	}
	fqdn, want, ns, name, fresh = w.probeFQDNUncached(ctx)
	if fqdn == "" {
		w.fqdnMu.Lock()
		w.cachedFQDN, w.cachedWant, w.cachedAt = "", nil, time.Time{}
		w.cachedNS, w.cachedName, w.cachedFresh = "", "", false
		w.fqdnMu.Unlock()
		return "", nil, false
	}
	w.fqdnMu.Lock()
	w.cachedFQDN, w.cachedWant, w.cachedAt = fqdn, want, w.now.Now()
	w.cachedNS, w.cachedName, w.cachedFresh = ns, name, fresh
	w.fqdnMu.Unlock()
	return fqdn, want, false
}

// invalidateFQDNCache drops the cached probe target mid-cycle. The
// cached want-set is a pick-time snapshot of the target's endpoint
// IPs: CoreDNS pods that roll inside the 10m TTL come back on NEW
// IPs, healthy replicas answer from the new set, and the stale
// want-set then marks every one of them failed — two such cycles
// would delete healthy pods. A failed probe run against a CACHED
// target clears the cache and re-probes once against a freshly-picked
// target (fresh EndpointSlice read → fresh want-set) before any
// verdict lands.
func (w *coreDNSWatchdog) invalidateFQDNCache() {
	w.fqdnMu.Lock()
	// The want-set is what's distrusted — the target's identity is
	// not. Keeping ns/name/fresh lets the next probeFQDNState
	// refresh a fresh=true or headless fallback target's want-set
	// through targeted reads instead of paying a cluster-wide re-pick;
	// a ClusterIP fallback or aged-out target falls through to the
	// full pick.
	w.cachedFQDN, w.cachedWant, w.cachedAt = "", nil, time.Time{}
	w.fqdnMu.Unlock()
}

// dnsProbeResults is one layer-2 pool probe's per-pod outcome. The
// cached-target re-probe (layer 2 in run) may run the pool twice in
// one cycle; verdicts — streak resets and hits — are applied exactly
// once, from the FINAL results, in run's deterministic pass, so the
// discarded cached run leaves no ledger evidence.
type dnsProbeResults struct {
	names    []string       // probe order, sorted
	fresh    map[string]int // pod -> answer count, fresh answers only
	failed   []string       // sorted — transport error or off-set answer
	answered int
}

// dnsLayerProbe dials fqdn on every probeable pod through the bounded
// worker pool and classifies each answer against wantIPs. Pods
// already proven stale by layer 1 and pods without a podIP never
// reach the pool (their DNS fn must never fire). Each dial can hold a
// multi-second timeout on UDP+TCP, so the pool bounds the sweep
// wall-clock without unbounded fan-out. It writes NOTHING to the
// streak ledgers — classification only; run concludes.
func (w *coreDNSWatchdog) dnsLayerProbe(ctx context.Context, podIP map[string]string, stale map[string]bool, fqdn string, wantIPs map[string]bool) dnsProbeResults {
	log := logf.FromContext(ctx)
	log.Info("dns: probing each coredns pod", "fqdn", fqdn, "wantIPs", len(wantIPs))
	names := make([]string, 0, len(podIP))
	for name := range podIP {
		if stale[name] || podIP[name] == "" {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	type dnsVerdict struct {
		ips []string
		err error
	}
	results := make([]dnsVerdict, len(names))
	boundedForEach(names, func(i int) {
		results[i].ips, results[i].err = w.dnsFn(ctx, podIP[names[i]], fqdn)
	})
	res := dnsProbeResults{names: names, fresh: make(map[string]int, len(names))}
	for i, name := range names {
		if err := results[i].err; err == nil && dnsAnswerFresh(results[i].ips, wantIPs) {
			res.answered++
			res.fresh[name] = len(results[i].ips)
		} else {
			res.failed = append(res.failed, name)
		}
	}
	return res
}

func newCoreDNSWatchdog(d shared.Deps) *coreDNSWatchdog {
	w := &coreDNSWatchdog{
		verdict: d.Maintenance,
		cs:      d.CS,
		dyn:     d.Dyn,
		http:    &http.Client{Timeout: 5 * time.Second, Transport: hosthttpx.PooledTransport(16, nil)},
		queue:   d.Name,
		now:     shared.SystemClock,
	}
	w.nodeReader = d.CachedClient()
	if kube.KubeSystemPodInformerEnabled() {
		w.podReader = d.CachedClient()
	}
	w.logHitFn = w.logHit
	w.prevLogFn = w.previousLogLoopHit
	w.dnsFn = w.dnsProbe
	w.panicsFn = w.panics
	return w
}

func Setup(d shared.Deps) error {
	// No env knobs to parse — SetupNoConfig IS the Deps.Disabled gate,
	// structural rather than comment-enforced: the module has no
	// GateEnv row today (always enabled), but a future gate resolves
	// through setupModules into Disabled and this Setup needs no
	// change.
	return shared.SetupNoConfig(d, func() error {
		w := newCoreDNSWatchdog(d)
		return shared.AddPeriodic(d.Mgr, w.queue, time.Minute, w.run)
	})
}

func (w *coreDNSWatchdog) run(ctx context.Context) error {
	log := logf.FromContext(ctx)

	// Paged like every sweep list — kube-system's pod population is
	// small today, but the selector-scoped List still gets the shared
	// 500-per-page bound so it stays cheap at fleet scale.
	podItems, err := kube.ListPodsCached(ctx, w.podReader, w.cs,
		corednsNS, corednsPodLabelSelector)
	if err != nil {
		// Inconclusive — the next minute's run re-evaluates; returning
		// nil avoids an error/retry hot loop on API flaps.
		log.Info("ABORT: cannot list coredns pods (API flap) — inconclusive", "error", err)
		return nil
	}
	podIP := map[string]string{}
	// podUID captures each pod's UID off the same list snapshot —
	// recover() deletes with a UID precondition so a same-named pod
	// recreated mid-sweep is never killed.
	podUID := map[string]types.UID{}
	// podNode carries Spec.NodeName off the SAME snapshot: recover()
	// needs it for heal.EvictPod's L1↔L3 local-remediation yield,
	// which would otherwise see an unscheduled synthetic pod.
	podNode := map[string]string{}
	// podMap carries a lean copy (UID, Annotations, OwnerReferences,
	// NodeName) so recoverWithPods preserves AnnoLastPodHealedAt for
	// L1 local-remediation yield without pinning the full pod list.
	podMap := map[string]*corev1.Pod{}
	totalPods := 0
	var crashLoopPods []*corev1.Pod
	loopUID := map[string]types.UID{}
	// The loop-recovery cooldown and target breaker are node-keyed —
	// capture the node from the SAME census as the UID precondition.
	loopNode := map[string]string{}
	loopPodMap := map[string]*corev1.Pod{}
	for i := range podItems {
		p := &podItems[i]
		if p.DeletionTimestamp == nil {
			totalPods++
			if podInCrashLoopBackOff(p) {
				cp := p
				crashLoopPods = append(crashLoopPods, cp)
				loopUID[p.Name] = p.UID
				loopNode[p.Name] = p.Spec.NodeName
				loopPodMap[p.Name] = &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:            p.Name,
						Namespace:       p.Namespace,
						UID:             p.UID,
						Annotations:     maps.Clone(p.Annotations),
						OwnerReferences: slices.Clone(p.OwnerReferences),
					},
					Spec: corev1.PodSpec{NodeName: p.Spec.NodeName},
				}
			}
		}
		// Only a pod that can actually answer :53 belongs in the probe
		// set — a Pending/Terminating/not-yet-Ready pod already has a
		// CNI-assigned IP but its resolver is not listening, so probing
		// it reports a false DNS failure: the watchdog would invalidate
		// the whole FQDN cache and restart a healthy fleet.
		if p.DeletionTimestamp != nil ||
			p.Status.Phase != corev1.PodRunning ||
			!kube.PodReadyCond(p) {
			continue
		}
		podIP[p.Name] = p.Status.PodIP
		podUID[p.Name] = p.UID
		podNode[p.Name] = p.Spec.NodeName
		podMap[p.Name] = &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            p.Name,
				Namespace:       p.Namespace,
				UID:             p.UID,
				Annotations:     maps.Clone(p.Annotations),
				OwnerReferences: slices.Clone(p.OwnerReferences),
			},
			Spec: corev1.PodSpec{NodeName: p.Spec.NodeName},
		}
	}
	// Release the full slice (non-crashloop pods are dropped).
	podItems = nil

	var loopErr error
	if len(crashLoopPods) > 0 {
		prevFn := w.prevLogFn
		if prevFn == nil {
			prevFn = w.previousLogLoopHit
		}
		crashNames := make([]string, len(crashLoopPods))
		for i, cp := range crashLoopPods {
			crashNames[i] = cp.Name
		}
		hits := make([]string, len(crashLoopPods))
		boundedForEach(crashNames, func(i int) {
			hits[i] = prevFn(ctx, crashLoopPods[i])
		})
		var loopSuspects []string
		for i, cp := range crashLoopPods {
			if hits[i] != "" {
				log.Info("log: CrashLoopBackOff plugin/loop detected", "pod", cp.Name, "match", hits[i])
				loopSuspects = append(loopSuspects, cp.Name)
			}
		}
		if len(loopSuspects) > 0 {
			slices.Sort(loopSuspects)
			loopErr = w.recoverLoopCrashPodsWithPods(ctx, loopSuspects, loopUID, loopNode, loopPodMap, totalPods)
		}
	}
	crashLoopPods = nil
	// Prune streaks of pods that vanished (recreates change names).
	w.streak.Prune(func(name string) bool {
		_, ok := podIP[name]
		return ok
	})
	w.logStreak.Prune(func(name string) bool {
		_, ok := podIP[name]
		return ok
	})
	// podHeals entries older than the cooldown can never gate a
	// delete again — prune them so the map only tracks live keys.
	w.podHeals.PruneExpired(w.now.Now(), corednsCooldownS*time.Second)
	stale := map[string]bool{}

	// ===== Layer 1: log fast-path =====
	// Mirror of layer-2's streak: the signature must hold on two
	// CONSECUTIVE runs before the pod counts as stale — one blip in
	// the 10m window must not restart a healthy pod (a stale pod
	// re-logs the reflector death every retry, so the hits keep
	// coming). Per-pod like before — only layer-2 carries the
	// fleet-wide abort.
	// The log streams fan out through the same bounded pool as
	// layer 2 (one pod-log stream per pod would serialize the
	// sweep on API latency); only the probes run concurrently —
	// streak writes and the stale map stay in this sequential
	// pass so verdicts land in one deterministic order.
	l1names := slices.Sorted(maps.Keys(podIP))
	l1hits := make([]string, len(l1names))
	boundedForEach(l1names, func(i int) {
		l1hits[i] = w.logHitFn(ctx, l1names[i])
	})
	for i, name := range l1names {
		if hit := l1hits[i]; hit != "" {
			if s := w.logStreak.Hit(name); s >= corednsStreakMax {
				stale[name] = true
				log.Info("log: STALE — informer death signature",
					"pod", name, "match", hit, "streak", s)
			} else {
				log.Info("log: suspect — informer death signature",
					"pod", name, "match", hit, "streak", s, "max", corednsStreakMax)
			}
		} else {
			// No signature this run: reset so the next hit re-arms
			// from zero instead of riding an old streak (only this
			// ledger — see logStreak's field comment).
			w.logStreak.Reset(name)
		}
	}

	// ===== Layer 2: active freshness query =====
	fqdn, wantIPs, fromCache := w.probeFQDNState(ctx)
	if fqdn == "" {
		log.Info("dns: skip layer 2 — no service <10m old and no usable endpointslice (inconclusive)")
	} else {
		res := w.dnsLayerProbe(ctx, podIP, stale, fqdn, wantIPs)
		if len(res.failed) > 0 && fromCache {
			// The cached want-set is a pick-time snapshot of the
			// target's endpoint IPs: CoreDNS pods that rolled inside
			// the 10m TTL answer from their NEW IP set, so a stale
			// want-set fails every healthy replica — two such cycles
			// would delete healthy pods. Drop the cache, re-pick a
			// target with a fresh EndpointSlice read, and re-probe
			// ONCE. Never conclude twice in one cycle: verdicts are
			// ledger writes in the single deterministic pass below,
			// so the discarded cached run leaves no streak evidence.
			log.Info("dns: cached probe target failed pods — want-set may predate a pod roll, re-picking fresh",
				"fqdn", fqdn, "failed", len(res.failed))
			w.invalidateFQDNCache()
			if fresh, freshWant := w.probeFQDN(ctx); fresh == "" {
				log.Info("dns: skip layer 2 re-probe — fresh pick inconclusive")
				res = dnsProbeResults{}
			} else {
				fqdn, wantIPs = fresh, freshWant
				res = w.dnsLayerProbe(ctx, podIP, stale, fqdn, wantIPs)
			}
		}
		if res.answered == 0 && len(res.failed) > 0 {
			// Every probe failed — our path to podIPs is likely broken
			// (CNI partition, netpol). Do NOT bump streaks: flagging
			// the whole fleet would restart healthy coredns while the
			// probe path itself is severed.
			log.Info("dns: ABORT layer 2 — no pod answered, probe path to podIP likely broken (inconclusive)")
		} else {
			for _, name := range res.names {
				if n, ok := res.fresh[name]; ok {
					w.streak.Reset(name)
					log.Info("dns: fresh", "pod", name, "answers", n)
				}
			}
			for _, name := range res.failed {
				s := w.streak.Hit(name)
				if s >= corednsStreakMax {
					stale[name] = true
					log.Info("dns: STALE — cannot resolve probe fqdn",
						"pod", name, "fqdn", fqdn, "streak", s)
				} else {
					log.Info("dns: suspect — cannot resolve probe fqdn",
						"pod", name, "fqdn", fqdn, "streak", s, "max", corednsStreakMax)
				}
			}
		}
	}

	// ===== Layer 3: metrics :9153 per pod =====
	// Same bounded fan-out as layers 1-2: each scrape is an HTTP
	// GET with its own timeout, so serializing them multiplied the
	// sweep's wall time by the replica count. Scrapes run through
	// the pool; the stale/streak writes below stay sequential.
	var l3names []string
	for name, ip := range podIP {
		if ip == "" || stale[name] {
			continue
		}
		l3names = append(l3names, name)
	}
	slices.Sort(l3names)
	type panicVerdict struct {
		panics float64
		ok     bool
	}
	l3res := make([]panicVerdict, len(l3names))
	boundedForEach(l3names, func(i int) {
		p, ok := w.panicsFn(ctx, podIP[l3names[i]])
		l3res[i] = panicVerdict{p, ok}
	})
	for i, name := range l3names {
		v := l3res[i]
		if !v.ok {
			log.Info("metrics: UNKNOWN — cannot fetch :9153/metrics", "pod", name)
			continue
		}
		if v.panics > 0 {
			stale[name] = true
			w.streak.Set(name, corednsStreakMax)
			log.Info("metrics: STALE — coredns_panics_total>0", "pod", name, "panics", v.panics)
		}
	}

	if len(stale) == 0 {
		log.Info("sweep done: coredns fresh", "replicas", len(podIP))
		return loopErr
	}
	suspects := make([]string, 0, len(stale))
	for name := range stale {
		suspects = append(suspects, name)
	}
	slices.Sort(suspects)
	log.Info("STALE coredns replicas — dead watch or panic",
		"stale", len(suspects), "total", len(podIP), "pods", suspects)
	staleErr := w.recoverWithPods(ctx, suspects, podUID, podNode, podMap, len(podIP))
	return errors.Join(loopErr, staleErr)
}

func podInCrashLoopBackOff(p *corev1.Pod) bool {
	for i := range p.Status.ContainerStatuses {
		cs := &p.Status.ContainerStatuses[i]
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" &&
			cs.LastTerminationState.Terminated != nil {
			return true
		}
	}
	return false
}
