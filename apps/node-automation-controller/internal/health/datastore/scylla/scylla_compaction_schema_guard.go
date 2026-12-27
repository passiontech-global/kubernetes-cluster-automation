// scylla_compaction_schema_guard.go — the
// scylla-compaction-schema-guard check: scrapes each Ready member
// pod's :9180/metrics for a compaction backlog (>100 pending) and a
// coordinator schema-version split across members of the same
// cluster — both signatures the ScyllaCluster CR status can't see.
// scylla-shard-imbalance adds the Seastar shared-nothing signatures the same scrape
// already carries: a per-shard reactor-utilization skew (hot
// partition / tombstone avalanche saturating one shard while the
// pod stays Ready) and the per-sweep delta of the coordinator/
// sstable/querier-cache stall counters. Detection-only: no heals,
// the gauges are the alert contract.
package scylla

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// scyllaCompactionSchemaGuardCheck is the compaction/schema
// split-brain watchdog.
type scyllaCompactionSchemaGuardCheck struct {
	schemaSplitHealEnabled bool
	schemaHealBreaker      *heal.TargetBreaker

	// emittedSplit/emittedShard/emittedOverload are the emitted-gauge ledgers —
	// tuples that stop being reported get DeleteLabelValues'd rather
	// than leaking stale values (zero value usable; the serial sweep
	// needs no lock).
	// shardImbalanceSeen is the scylla-shard-imbalance first-seen ledger —
	// "ns/pod" → first sweep the hot-partition skew showed; it must
	// persist scyllaShardImbalanceMinAge before the gauge fires.
	// overloadLast is the per-pod counter baseline —
	// "ns/pod" → last sweep's stall counters; an increase between
	// sweeps is a live stall, a reset means the pod restarted.
	// A plain map, NOT state.CooldownSet: the value is a
	// scyllaOverloadSample (three counter readings to diff against),
	// and CooldownSet.Last carries only a time.Time — there is no
	// cooldown semantics here at all (the entry is read every sweep,
	// never suppressed), so the ledger types don't fit.
	emittedSplit       state.GaugeLedger[string]
	emittedShard       state.GaugeLedger[string]
	emittedOverload    state.GaugeLedger[string]
	shardImbalanceSeen state.FirstSeenLedger
	overloadLast       map[string]scyllaOverloadSample
	// carryLast is last sweep's per-pod evidence ("ns/pod" →
	// scyllaPodEvidence), re-asserted verbatim for pods whose
	// :9180 scrape failed this sweep — a dead metrics endpoint is
	// inconclusive, not resolved: without the carry one transient
	// fetch failure would prune live series, drop the split-brain
	// member's version set and reset the shard-imbalance window.
	carryLast map[string]scyllaPodEvidence
}

// scyllaPodEvidence is one member pod's last-sweep findings, kept so
// an inconclusive scrape can re-assert them — the gauge VALUES
// (backlog count, stall deltas) and the skew finding's detail text
// are not recoverable from the emitted ledger's label tuples alone.
type scyllaPodEvidence struct {
	backlog      float64            // last pending-compactions reading
	backlogHot   bool               // was over scyllaCompactionBacklogMax
	shardSkewed  bool               // skew signature present (keeps the first-seen stamp)
	shardEmitted bool               // past the window — the gauge tuple was live
	shardDetail  string             // skew finding detail
	overload     map[string]float64 // reason → last emitted stall delta
	versions     map[float64]bool   // last coordinator schema-version set
}

// NewScyllaCompactionSchemaGuardCheck builds the guard and resolves
// NODE_AUTOMATION_SCYLLA_SCHEMA_SPLIT_HEAL_ENABLED (opt-in default false).
func NewScyllaCompactionSchemaGuardCheck(d *probefw.Deps) probefw.Check {
	p := &scyllaCompactionSchemaGuardCheck{
		schemaSplitHealEnabled: envx.Gate(EnvScyllaSchemaSplitHealEnabled, false),
		schemaHealBreaker:      heal.NewTargetBreaker(scyllaSchemaHealBreakerLimit, scyllaSchemaHealBreakerWindow),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:  CheckNameScyllaCompactionSchemaGuard,
		Gauge: scyllaCompactionBacklogGauge,
		Run:   p.run,
	})
}

const (
	CheckNameScyllaCompactionSchemaGuard = "scylla-compaction-schema-guard"

	// EnvScyllaSchemaSplitHealEnabled opts in to single-node schema-divergent
	// Scylla StatefulSet pod UID-delete recovery when quorum holds (O2H-3).
	EnvScyllaSchemaSplitHealEnabled = "NODE_AUTOMATION_SCYLLA_SCHEMA_SPLIT_HEAL_ENABLED"

	// scylla-compaction-schema-guard knobs.
	scyllaCompactionBacklogMax    = 100
	scyllaMetricsPort             = 9180
	scyllaMetricsTimeout          = 8 * time.Second
	scyllaSchemaHealCooldown      = 2 * time.Hour
	scyllaSchemaHealBreakerLimit  = 2
	scyllaSchemaHealBreakerWindow = 24 * time.Hour
	scyllaSchemaHealEventReason   = "ScyllaSchemaDivergentPodDeleted"

	// The per-pod metrics-scrape fan-out cap (Component 3 pool).
	scyllaScrapeWorkers = 4

	// scylla-shard-imbalance — shard-imbalance signature: a Scylla pod's busiest
	// shard saturated while the average shard idles is the
	// hot-partition / tombstone-skew shape (a shard-per-core pod can
	// stall 1/8th of its coordinator work while staying Ready).
	scyllaShardHotUtil          = 0.98
	scyllaShardAvgUtilMax       = 0.50
	scyllaShardImbalanceMinAge  = 10 * time.Minute
	scyllaShardImbalanceMinSets = 2 // need >=2 shards for a skew to exist

	// scylla-shard-imbalance — overload stall counter names, all scraped off the
	// same :9180/metrics body: coordinator read timeouts, the
	// sstable read queue's overload drops and the querier cache's
	// drops. These are cumulative counters — a positive delta
	// between sweeps is a stall in progress.
	scyllaOverloadReasonReadTimeouts  = "read_timeouts"
	scyllaOverloadReasonQueueOverload = "sstable_queue_overloads"
	scyllaOverloadReasonCacheDrops    = "querier_cache_drops"
)

var (
	// Compaction backlog per member pod.
	scyllaCompactionBacklogGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_scylla_compaction_backlog",
		Help: "scylla_compaction_manager_pending_compactions per member pod — >100 means compaction cannot keep up.",
	}, []string{"namespace", "pod"})

	// Coordinator schema-version split across a cluster's members.
	scyllaSchemaSplitGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_scylla_schema_split",
		Help: "1 while members of the cluster report divergent coordinator schema versions.",
	}, []string{"namespace", "cluster"})

	// scylla-shard-imbalance — a member pod whose hottest shard is saturated while
	// the average shard idles: the hot-partition / tombstone skew
	// that stalls a fraction of coordinator work on a Ready pod.
	scyllaShardImbalanceGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_scylla_shard_imbalance",
		Help: "1 while a Scylla pod's max per-shard reactor utilization >=0.98 with shard-average <=0.50 for >=10m.",
	}, []string{"namespace", "pod"})

	// scylla-shard-imbalance — overload stalls in progress: per-sweep delta of the
	// coordinator/sstable/querier-cache stall counters.
	scyllaOverloadStallGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_scylla_overload_stall",
		Help: "Increase of a Scylla stall counter between sweeps (coordinator read timeouts, sstable read queue overloads, querier cache drops).",
	}, []string{"namespace", "pod", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		scyllaCompactionBacklogGauge,
		scyllaSchemaSplitGauge,
		scyllaShardImbalanceGauge,
		scyllaOverloadStallGauge)
}

// scyllaScrape is everything one :9180/metrics fetch yields for a
// member pod — the scylla-shard-imbalance additions read off the SAME body, so the
// pod pays zero extra HTTP calls for the shard/overload signatures.
type scyllaScrape struct {
	backlog  float64            // max scylla_compaction_manager_pending_compactions
	versions map[float64]bool   // coordinator schema versions reported
	shards   map[string]float64 // shard label -> scylla_reactor_utilization
	overload scyllaOverloadSample
}

// scyllaOverloadSample is the cumulative stall-counter snapshot used
// for the per-sweep delta: coordinator read timeouts, sstable read
// queue overloads, querier cache drops (each the max sample across
// series of that name — shard/shard-group split sums would
// double-count).
type scyllaOverloadSample struct {
	readTimeouts   float64
	queueOverloads float64
	cacheDrops     float64
}

// The six metric families one :9180/metrics body is scanned for —
// collected in a SINGLE bufio.Scanner pass (the previous shape ran
// six strings.Split passes + six ParseMetricValues scans over the
// same body, peaking ~180 MiB of line-slice allocations on a large
// exposition; the scanner peaks at one line buffer).
const (
	scyllaMetricBacklog      = "scylla_compaction_manager_pending_compactions"
	scyllaMetricSchemaVer    = "scylla_storage_proxy_coordinator_schema_version"
	scyllaMetricReactorUtil  = "scylla_reactor_utilization"
	scyllaMetricReadTimeouts = "scylla_storage_proxy_coordinator_read_timeouts"
	scyllaMetricSSTableQueue = "scylla_database_sstable_read_queue_overloads"
	scyllaMetricQuerierCache = "scylla_database_querier_cache_drops"
)

// scyllaPodMetrics fetches the pod's :9180/metrics and returns every
// signature the page carries. ok=false on fetch/parse failure —
// inconclusive, not healthy (a dead endpoint and a sick pod are
// indistinguishable from here).
func (p *scyllaCompactionSchemaGuardCheck) scyllaPodMetrics(ctx context.Context, d *probefw.Deps,
	pod *corev1.Pod) (*scyllaScrape, bool) {

	sc := &scyllaScrape{
		versions: map[float64]bool{},
		shards:   map[string]float64{},
	}
	// One pass, six families, streamed directly from resp.Body
	// without buffering up to 16 MiB per worker. Each case re-checks
	// the exact metric name through ParseMetricValue (CutPrefix +
	// value parse + NaN/Inf rejection) — the HasPrefix dispatch only
	// saves the parse call on non-matching lines; acceptance semantics
	// are byte-identical to the old per-family scans.
	var readTimeouts, queueOverloads, cacheDrops float64
	httpClient := scyllaNoRedirectClient(d.HTTPClient)
	err := probefw.StreamPodMetrics(ctx, httpClient,
		pod.Status.PodIP, scyllaMetricsPort, scyllaMetricsTimeout, 16<<20,
		func(r io.Reader) error {
			scanner := bufio.NewScanner(r)
			// Exposition lines are small; the 4 MiB ceiling only
			// exists so a pathological single line degrades to
			// "inconclusive" instead of bufio's default 64 KiB
			// token error.
			scanner.Buffer(make([]byte, 64*1024), 4<<20)
			for scanner.Scan() {
				line := scanner.Text()
				switch {
				case strings.HasPrefix(line, scyllaMetricBacklog):
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricBacklog); ok &&
						v > sc.backlog {
						sc.backlog = v
					}
				case strings.HasPrefix(line, scyllaMetricSchemaVer):
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricSchemaVer); ok {
						sc.versions[v] = true
					}
				case strings.HasPrefix(line, scyllaMetricReactorUtil):
					// scylla-shard-imbalance — same body, per-shard
					// reactor utilization; the shard label IS the
					// series key.
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricReactorUtil); ok {
						if lv, lok := scyllaLabelValue(line, "shard"); lok {
							sc.shards[lv] = v
						}
					}
				case strings.HasPrefix(line, scyllaMetricReadTimeouts):
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricReadTimeouts); ok &&
						v > readTimeouts {
						readTimeouts = v
					}
				case strings.HasPrefix(line, scyllaMetricSSTableQueue):
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricSSTableQueue); ok &&
						v > queueOverloads {
						queueOverloads = v
					}
				case strings.HasPrefix(line, scyllaMetricQuerierCache):
					if v, ok := probefw.ParseMetricValue(line, scyllaMetricQuerierCache); ok &&
						v > cacheDrops {
						cacheDrops = v
					}
				}
			}
			return scanner.Err()
		})
	if err != nil {
		// A fetch or scan failure yields a partial scrape —
		// inconclusive beats half-parsed evidence.
		return nil, false
	}
	// The counters fan out per shard / scheduling group — the max
	// is the conservative "some shard is stalling" read (a sum
	// would multiply-count overlapping series).
	sc.overload = scyllaOverloadSample{
		readTimeouts:   readTimeouts,
		queueOverloads: queueOverloads,
		cacheDrops:     cacheDrops,
	}
	return sc, true
}

func scyllaNoRedirectClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cloned := *base
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// scyllaLabelValue extracts key="value" from a metric line's {label set},
// scanning quotes safely so OpenMetrics trailing exemplars (`# {trace_id=...}`)
// or `}` inside quoted label values cannot corrupt the label slice.
func scyllaLabelValue(line, key string) (string, bool) {
	lb := strings.IndexByte(line, '{')
	if lb < 0 {
		return "", false
	}
	rb := -1
	inQuote := false
	escaped := false
	for i := lb + 1; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inQuote = false
			}
			continue
		}
		if ch == '"' {
			inQuote = true
			continue
		}
		if ch == '}' {
			rb = i
			break
		}
	}
	if rb <= lb {
		return "", false
	}
	for kv := range strings.SplitSeq(line[lb+1:rb], ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && k == key {
			return strings.Trim(v, `"`), true
		}
	}
	return "", false
}

// checkScyllaCompactionSchemaGuard scrapes every Ready
// ScyllaCluster member's metrics endpoint: a pending-compactions
// count above scyllaCompactionBacklogMax means the cluster is
// drowning in compaction debt (sstable reads degrade every query
// path), and divergent coordinator schema versions across members
// mean a schema change stalled mid-propagation — the split-brain
// that drops writes on the minority side.
func (p *scyllaCompactionSchemaGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d, log := sc.Deps, sc.Log
	pods, err := d.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: scylla-compaction-schema-guard pod list forbidden (403)", "error", err)
			var backlogRep, splitRep, shardRep, overloadRep probefw.SweepReport
			const carryReason = "pod list forbidden (403)"
			backlogRep.CarryLedger(sc.Check.Emitted(), carryReason)
			splitRep.CarryLedger(&p.emittedSplit, carryReason)
			shardRep.CarryLedger(&p.emittedShard, carryReason)
			overloadRep.CarryLedger(&p.emittedOverload, carryReason)
			backlogRep.Close(sc.Check.Emitted(), scyllaCompactionBacklogGauge.DeleteLabelValues)
			splitRep.Close(&p.emittedSplit, scyllaSchemaSplitGauge.DeleteLabelValues)
			shardRep.Close(&p.emittedShard, scyllaShardImbalanceGauge.DeleteLabelValues)
			overloadRep.Close(&p.emittedOverload, scyllaOverloadStallGauge.DeleteLabelValues)
			return probefw.WhyFold(
				probefw.Section("compaction backlog >%d: %s",
					backlogRep.Sorted(), scyllaCompactionBacklogMax),
				probefw.Section("schema splits: %s", splitRep.Sorted()),
				probefw.Section("shard imbalance: %s", shardRep.Sorted()),
				probefw.Section("overload stalls: %s", overloadRep.Sorted()))
		}
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	// cluster -> namespace -> distinct schema versions across members.
	clusterVersions := map[string]map[string]map[float64]bool{}
	clusterScrapeIncomplete := map[string]bool{}
	var backlogRep, shardRep, overloadRep probefw.SweepReport
	memberLive := map[string]bool{} // "ns/pod" still a scrape candidate — inconclusive keeps baselines + carry evidence
	shardLive := map[string]bool{}  // "ns/pod" showing the skew THIS sweep (or carried) — the imbalance ledger's
	// Candidate pods scrape through a bounded worker pool (max
	// scyllaScrapeWorkers concurrent :9180 fetches); the signatures
	// apply serially below.
	var members []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if pod.Labels[scyllaClusterLabel] == "" || pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodRunning ||
			!kube.PodReadyCond(pod) {
			continue
		}
		members = append(members, pod)
	}
	scrapes := make([]*scyllaScrape, len(members))
	g := errgroup.Group{}
	g.SetLimit(scyllaScrapeWorkers)
	for j, pod := range members {
		g.Go(func() (err error) {
			// A panic in one pod's metrics scrape reads as that
			// pod's inconclusive sample (nil scrape) — never a
			// process crash.
			defer func() {
				if r := recover(); r != nil {
					log.Info("WARN: scylla pod metrics scrape panicked — evidence inconclusive",
						"pod", pod.Namespace+"/"+pod.Name, "panic", r)
				}
			}()
			scRes, ok := p.scyllaPodMetrics(ctx, d, pod)
			if ok {
				scrapes[j] = scRes
			}
			return nil
		})
	}
	_ = g.Wait()
	if p.carryLast == nil {
		p.carryLast = map[string]scyllaPodEvidence{}
	}
	for j, pod := range members {
		podKey := pod.Namespace + "/" + pod.Name
		ck := pod.Namespace + "/" + pod.Labels[scyllaClusterLabel]
		memberLive[podKey] = true
		scrape := scrapes[j]
		if scrape == nil {
			// A dead metrics endpoint is inconclusive — the pod may
			// be mid-restart; never read as healthy OR sick. Carry
			// last sweep's evidence so the flap can't prune live
			// series or reset first-seen windows, and fail-closed on
			// automated schema-split Pod deletion.
			clusterScrapeIncomplete[ck] = true
			log.Info("WARN: scylla pod metrics fetch failed — compaction/schema evidence inconclusive",
				"pod", podKey)
			p.carryScyllaPod(pod, podKey, &backlogRep, &shardRep,
				&overloadRep, clusterVersions, shardLive)
			continue
		}
		if len(scrape.versions) == 0 {
			clusterScrapeIncomplete[ck] = true
		}
		ev := scyllaPodEvidence{backlog: scrape.backlog, versions: scrape.versions}
		if scrape.backlog > scyllaCompactionBacklogMax {
			backlogRep.Set(scyllaCompactionBacklogGauge, scrape.backlog,
				podKey,
				[]string{pod.Namespace, pod.Name})
			backlogRep.Find(fmt.Sprintf(
				"%s/%s=%.0f", pod.Namespace, pod.Name, scrape.backlog))
			ev.backlogHot = true
		}
		// scylla-shard-imbalance — hot-partition skew: the busiest shard saturated
		// while the pod's average shard idles, persisting 10m.
		if max, avg, n := shardSkew(scrape.shards); n >= scyllaShardImbalanceMinSets &&
			max >= scyllaShardHotUtil && avg <= scyllaShardAvgUtilMax {
			shardLive[podKey] = true
			ev.shardSkewed = true
			ev.shardDetail = fmt.Sprintf("%s/%s max_shard=%.2f avg_shard=%.2f",
				pod.Namespace, pod.Name, max, avg)
			if probefw.Persisted(&p.shardImbalanceSeen, podKey, sc.Now,
				scyllaShardImbalanceMinAge, log) {
				shardRep.Emit(scyllaShardImbalanceGauge, podKey,
					[]string{pod.Namespace, pod.Name}, ev.shardDetail)
				ev.shardEmitted = true
			}
		}
		// scylla-shard-imbalance — stall counters: a positive delta since the last
		// scrape is a stall in progress; a drop means the pod
		// restarted its counters, not evidence either way.
		ev.overload = p.scyllaOverloadDelta(&overloadRep, pod, scrape.overload)
		p.carryLast[podKey] = ev
		ck = pod.Namespace + "/" + pod.Labels[scyllaClusterLabel]
		set := clusterVersions[ck]
		if set == nil {
			set = map[string]map[float64]bool{}
			clusterVersions[ck] = set
		}
		set[pod.Name] = scrape.versions
	}
	// Resolved pods drop out of the imbalance window, the counter
	// baselines and the carry evidence — a fresh occurrence re-arms
	// all three. memberLive (not scrape success) is the keep set: a
	// pod still in the census but mid-scrape-failure keeps its
	// baseline so the post-gap delta still spans the stall.
	p.shardImbalanceSeen.Prune(func(k string) bool { return shardLive[k] })
	for k := range p.overloadLast {
		if !memberLive[k] {
			delete(p.overloadLast, k)
		}
	}
	for k := range p.carryLast {
		if !memberLive[k] {
			delete(p.carryLast, k)
		}
	}

	podsByCluster := indexScyllaPodsByCluster(pods)
	var stsErr error
	var stsReplicasByName map[string]int
	var stsByCluster map[string]map[string]int
	stsLoaded := false
	ensureSTS := func() bool {
		if stsLoaded {
			return stsErr == nil
		}
		stsLoaded = true
		var stsList []appsv1.StatefulSet
		stsList, stsErr = d.AllStatefulSets(ctx)
		if stsErr != nil {
			log.V(1).Info("scylla schema-split: list statefulsets failed (fail-closed)", "error", stsErr)
			return false
		}
		stsReplicasByName, stsByCluster = buildScyllaSTSReplicaMaps(stsList)
		return true
	}

	var splitRep probefw.SweepReport
	var splitClusters []string
	for ck, members := range clusterVersions {
		distinct := map[float64]bool{}
		for _, versions := range members {
			for v := range versions {
				distinct[v] = true
			}
		}
		if len(distinct) <= 1 {
			if !clusterScrapeIncomplete[ck] && len(distinct) == 1 && ensureSTS() &&
				scyllaClusterAllMembersHealthy(ck, podsByCluster[ck], members, stsReplicasByName, stsByCluster) {
				if p.schemaHealBreaker != nil {
					p.schemaHealBreaker.RecordTargetHealthy(CheckNameScyllaCompactionSchemaGuard, ck)
				}
				heal.ResolvePolicy(ctx, d.Policy).RecordTargetHealthy(CheckNameScyllaCompactionSchemaGuard, ck)
			}
			continue
		}
		ns, cluster, _ := strings.Cut(ck, "/")
		splitRep.Set(scyllaSchemaSplitGauge, 1, ck, []string{ns, cluster})
		var vs []string
		for v := range distinct {
			vs = append(vs, strconv.FormatFloat(v, 'f', -1, 64))
		}
		slices.Sort(vs)
		splitRep.Find(fmt.Sprintf("%s versions=[%s]", ck, strings.Join(vs, ",")))
		splitClusters = append(splitClusters, ck)
	}
	if p.schemaSplitHealEnabled && len(splitClusters) > 0 {
		slices.Sort(splitClusters)
		if ensureSTS() {
			p.maybeHealSingleDivergentSchemaPods(ctx, sc, podsByCluster, stsReplicasByName, stsByCluster, splitClusters, clusterVersions, clusterScrapeIncomplete)
		}
	}

	backlogRep.Close(sc.Check.Emitted(), scyllaCompactionBacklogGauge.DeleteLabelValues)
	splitRep.Close(&p.emittedSplit, scyllaSchemaSplitGauge.DeleteLabelValues)
	shardRep.Close(&p.emittedShard, scyllaShardImbalanceGauge.DeleteLabelValues)
	overloadRep.Close(&p.emittedOverload, scyllaOverloadStallGauge.DeleteLabelValues)
	return probefw.WhyFold(
		probefw.Section("compaction backlog >%d: %s",
			backlogRep.Sorted(), scyllaCompactionBacklogMax),
		probefw.Section("schema splits: %s", splitRep.Sorted()),
		probefw.Section("shard imbalance: %s", shardRep.Sorted()),
		probefw.Section("overload stalls: %s", overloadRep.Sorted()))
}

func (p *scyllaCompactionSchemaGuardCheck) maybeHealSingleDivergentSchemaPods(
	ctx context.Context,
	sc *probefw.SweepContext,
	podsByCluster map[string]map[string]*corev1.Pod,
	stsReplicasByName map[string]int,
	stsByCluster map[string]map[string]int,
	splitClusters []string,
	clusterVersions map[string]map[string]map[float64]bool,
	clusterScrapeIncomplete map[string]bool,
) {
	d, log, now := sc.Deps, sc.Log, sc.Now
	if d.CS == nil {
		return
	}

	if p.schemaHealBreaker == nil {
		p.schemaHealBreaker = heal.NewTargetBreaker(scyllaSchemaHealBreakerLimit, scyllaSchemaHealBreakerWindow)
	}
	pol := heal.ResolvePolicy(ctx, d.Policy)

	for _, ck := range splitClusters {
		if clusterScrapeIncomplete[ck] {
			log.Info("skip scylla schema-split heal: Ready-pod metrics scrape failed or missing fresh schema reading (fail-closed)",
				"cluster", ck)
			continue
		}
		clusterPods := podsByCluster[ck]
		members := clusterVersions[ck]
		if len(clusterPods) == 0 || len(members) == 0 {
			continue
		}
		incompleteReady := false
		for podName, pod := range clusterPods {
			if pod != nil && pod.DeletionTimestamp == nil &&
				pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod) &&
				len(members[podName]) == 0 {
				incompleteReady = true
				break
			}
		}
		if incompleteReady {
			log.Info("skip scylla schema-split heal: Ready pod missing fresh schema reading (fail-closed)",
				"cluster", ck)
			continue
		}

		// Compute desired cluster size (want) from StatefulSets, falling back
		// to observed pods when tests omit the StatefulSet CR.
		want := scyllaClusterDesiredReplicas(ck, clusterPods, stsReplicasByName, stsByCluster)
		quorum := want/2 + 1
		if want < 3 {
			log.Info("skip scylla schema-split heal: cluster replicas < 3 cannot keep majority quorum",
				"cluster", ck, "want", want)
			continue
		}

		// Group pods with schema readings by canonical signature string.
		sigPods := make(map[string][]*corev1.Pod)
		for podName, verSet := range members {
			if len(verSet) == 0 {
				continue
			}
			pod := clusterPods[podName]
			if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning || !kube.PodReadyCond(pod) {
				continue
			}
			sig := canonicalScyllaSchemaSig(verSet)
			sigPods[sig] = append(sigPods[sig], pod)
		}
		if len(sigPods) <= 1 {
			continue
		}

		// Require a single strict majority signature (no ties) and exactly 1 divergent pod.
		var majSig string
		majCount := 0
		tie := false
		for sig, list := range sigPods {
			switch {
			case len(list) > majCount:
				majSig = sig
				majCount = len(list)
				tie = false
			case len(list) == majCount:
				tie = true
			}
		}
		if tie || majCount == 0 {
			log.Info("skip scylla schema-split heal: no unique schema majority",
				"cluster", ck)
			continue
		}

		var divergent []*corev1.Pod
		for sig, list := range sigPods {
			if sig == majSig {
				continue
			}
			divergent = append(divergent, list...)
		}
		if len(divergent) != 1 {
			log.Info("skip scylla schema-split heal: >=2 divergent pods detected (multi-node split guard)",
				"cluster", ck, "divergentCount", len(divergent))
			continue
		}

		divPod := divergent[0]
		ctrl := metav1.GetControllerOf(divPod)
		if ctrl == nil || ctrl.Kind != "StatefulSet" {
			log.Info("skip scylla schema-split heal: divergent pod is not StatefulSet-owned",
				"cluster", ck, "pod", divPod.Namespace+"/"+divPod.Name)
			continue
		}
		if probefw.IsProtectedSystemNamespace(divPod.Namespace) || probefw.IsK0smotronHostedCPNamespace(divPod.Namespace) {
			continue
		}

		// Require healthy remaining quorum on majority schema excluding divergent pod.
		otherReady := majCount
		if otherReady < quorum {
			log.Info("skip scylla schema-split heal: remaining ready majority below quorum",
				"cluster", ck, "otherReady", otherReady, "quorum", quorum, "want", want)
			continue
		}

		localOK, localReason := p.schemaHealBreaker.TryAcquireTarget(CheckNameScyllaCompactionSchemaGuard, ck, now)
		if !localOK {
			log.Info("skip scylla schema-split heal: TargetBreaker open",
				"cluster", ck, "reason", localReason)
			continue
		}
		polOK, polReason := pol.TryAcquireTarget(CheckNameScyllaCompactionSchemaGuard, ck, now)
		if !polOK {
			p.schemaHealBreaker.Refund(CheckNameScyllaCompactionSchemaGuard, ck, now)
			log.Info("skip scylla schema-split heal: policy TargetBreaker open",
				"cluster", ck, "reason", polReason)
			continue
		}

		deleted := d.DeletePodHeal(ctx, log, probefw.PodHealOpts{
			Check:             CheckNameScyllaCompactionSchemaGuard,
			TargetKey:         ck,
			Pod:               divPod,
			Cooldown:          scyllaSchemaHealCooldown,
			Now:               now,
			Scope:             heal.ScopeAny,
			RefundOnForbidden: true,
		})
		if !deleted {
			p.schemaHealBreaker.Refund(CheckNameScyllaCompactionSchemaGuard, ck, now)
			pol.RefundTarget(CheckNameScyllaCompactionSchemaGuard, ck, now)
			continue
		}

		if evErr := k8sevents.EmitNormalEvent(ctx, d.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("scylla-schema-split-heal", divPod.Namespace+"/"+divPod.Name, now),
			Namespace: divPod.Namespace,
			Reason:    scyllaSchemaHealEventReason,
			Note: fmt.Sprintf("UID-deleted single schema-divergent Scylla pod %s/%s (majority=%s, otherReady=%d >= quorum=%d/%d)",
				divPod.Namespace, divPod.Name, majSig, otherReady, quorum, want),
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  divPod.Namespace,
				Name:       divPod.Name,
				UID:        divPod.UID,
			},
			ReportingInstance: sc.Check.CheckName(),
			Now:               now,
		}); evErr != nil {
			log.Info("WARN: scylla schema-split heal normal event failed (RBAC?)",
				"pod", divPod.Namespace+"/"+divPod.Name, "error", evErr)
		}
	}
}

func canonicalScyllaSchemaSig(versions map[float64]bool) string {
	vs := make([]string, 0, len(versions))
	for v := range versions {
		vs = append(vs, strconv.FormatFloat(v, 'f', -1, 64))
	}
	slices.Sort(vs)
	return strings.Join(vs, ",")
}

func indexScyllaPodsByCluster(allPods []corev1.Pod) map[string]map[string]*corev1.Pod {
	podsByCluster := make(map[string]map[string]*corev1.Pod)
	for i := range allPods {
		pod := &allPods[i]
		cl := pod.Labels[scyllaClusterLabel]
		if cl == "" {
			continue
		}
		ck := pod.Namespace + "/" + cl
		if podsByCluster[ck] == nil {
			podsByCluster[ck] = make(map[string]*corev1.Pod)
		}
		podsByCluster[ck][pod.Name] = pod
	}
	return podsByCluster
}

func buildScyllaSTSReplicaMaps(stsList []appsv1.StatefulSet) (map[string]int, map[string]map[string]int) {
	stsReplicasByName := make(map[string]int, len(stsList))
	stsByCluster := make(map[string]map[string]int)
	for i := range stsList {
		sts := &stsList[i]
		rep := 1
		if sts.Spec.Replicas != nil {
			rep = int(*sts.Spec.Replicas)
		}
		stsReplicasByName[sts.Namespace+"/"+sts.Name] = rep
		if cl := sts.Labels[scyllaClusterLabel]; cl != "" {
			ck := sts.Namespace + "/" + cl
			if stsByCluster[ck] == nil {
				stsByCluster[ck] = make(map[string]int)
			}
			stsByCluster[ck][sts.Namespace+"/"+sts.Name] = rep
		}
	}
	return stsReplicasByName, stsByCluster
}

func scyllaClusterDesiredReplicas(
	ck string,
	clusterPods map[string]*corev1.Pod,
	stsReplicasByName map[string]int,
	stsByCluster map[string]map[string]int,
) int {
	want := 0
	countedSTS := make(map[string]bool)
	for stsKey, r := range stsByCluster[ck] {
		countedSTS[stsKey] = true
		want += r
	}
	for _, pod := range clusterPods {
		if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "StatefulSet" {
			stsKey := pod.Namespace + "/" + ctrl.Name
			if !countedSTS[stsKey] {
				if r, ok := stsReplicasByName[stsKey]; ok {
					countedSTS[stsKey] = true
					want += r
				}
			}
		}
	}
	if want == 0 {
		return len(clusterPods)
	}
	nonTerminating := 0
	for _, pod := range clusterPods {
		if pod != nil && pod.DeletionTimestamp == nil {
			nonTerminating++
		}
	}
	if want < nonTerminating {
		want = nonTerminating
	}
	return want
}

// scyllaClusterAllMembersHealthy returns true only when every non-terminating
// cluster pod is Running+Ready with a fresh schema version in members AND the
// healthy count reaches the desired cluster size want.
func scyllaClusterAllMembersHealthy(
	ck string,
	clusterPods map[string]*corev1.Pod,
	members map[string]map[float64]bool,
	stsReplicasByName map[string]int,
	stsByCluster map[string]map[string]int,
) bool {
	if len(clusterPods) == 0 {
		return false
	}
	want := scyllaClusterDesiredReplicas(ck, clusterPods, stsReplicasByName, stsByCluster)
	if want == 0 {
		return false
	}
	healthy := 0
	for podName, pod := range clusterPods {
		if pod == nil || pod.DeletionTimestamp != nil {
			continue
		}
		if pod.Status.Phase != corev1.PodRunning || !kube.PodReadyCond(pod) || len(members[podName]) == 0 {
			return false
		}
		healthy++
	}
	return healthy == want
}
