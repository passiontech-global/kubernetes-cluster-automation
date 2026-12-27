// apf_probe.go — apiserver APF (API Priority & Fairness)
// queue-starvation probe.
//
// The kube-apiserver's API Priority & Fairness layer sheds requests
// with 429s when a flow schema's queues overflow — the mirror image
// of the KCM workqueue stall (cp_freeze_heal.go): instead of the
// controller's own workqueue stalling, one client GROUP's queue
// saturates and its requests are rejected while the rest of the
// apiserver stays healthy. apiserver_flowcontrol_rejected_requests_total
// and apiserver_flowcontrol_current_inqueue_requests carry
// flow_schema + priority_level labels — the labels that name the
// congesting client group — so the probe mirrors both into
// node-agent-apiserver-apf.prom (node-exporter textfile channel:
// the subsystem registry is owned by controllerhygiene.go's New(),
// outside this file — see textfile_prom.go) and suspect-logs the
// offending pairs whenever the reject counters grow between
// consecutive scrapes. ProbeAPF rides the ungated-cycle slot
// dispatched from FreezeCheck.Run (see cdeps.CheckCPFreeze).

package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// APFRejectedMetric mirrors the apiserver's cumulative reject
	// counter per flow_schema+priority_level — increase() over it
	// names the client group being 429'd.
	APFRejectedMetric = "node_host_agent_apiserver_apf_rejected_total"
	// apfInqueueMetric mirrors the live queue depth per
	// flow_schema+priority_level — the leading edge before rejects.
	apfInqueueMetric = "node_host_agent_apiserver_apf_inqueue_requests"
	APFPromFile      = "node-agent-apiserver-apf.prom"
	// terminatedWatchersMetric mirrors the apiserver's cumulative
	// apiserver_terminated_watchers_total — the relist-storm 410-Gone
	// relist-storm signature (watch clients relisting en masse).
	terminatedWatchersMetric = "node_host_agent_apiserver_terminated_watchers"
	// apiserverRSSMetric mirrors the local apiserver's
	// process_resident_memory_bytes (apiserver-rss-gauge) — kube-apiserver RSS
	// growth/leak visibility without scraping the static pod.
	apiserverRSSMetric = "node_host_agent_apiserver_rss_bytes"
	// Wave 19 (#3): pre-OOM Go heap / GC cliff + etcd compacted revision
	// observe-only series & thresholds. Observe-only: NEVER restarts
	// kube-apiserver (restarting dumps the watch cache and worsens relist storms).
	apiserverHeapPressureMetric = "node_host_agent_apiserver_heap_pressure_ratio"
	apiserverGCCPUMetric        = "node_host_agent_apiserver_gc_cpu_ratio"
	apiserverCompactedMetric    = "node_host_agent_apiserver_etcd_compacted_events"
	apiserverHeapRatioWarn      = 0.85
	apiserverGCCPURatioWarn     = 0.30
	apiserverHeapGCConfirmTicks = 2
	apiserverCompactedWindow    = 5 * time.Minute
	apiserverCompactedPattern   = "required revision has been compacted"
	logKeyApiserverHeapGC       = "apiserver-heap-gc-pressure"
	logKeyApiserverCompacted    = "apiserver-etcd-compacted"
	// logKeyAPFStarve keys the suspectLog dedupe budget for the
	// reject-growth lines — no dedicated latch, same role as
	// cdeps.LogKeyDeadFallbk.
	logKeyAPFStarve = "apf-starvation"
	// apfOffenderSample caps the flow-schema list in one suspect
	// line — the rest still land in the textfile series.
	apfOffenderSample = 5
)

// APFSeriesKey identifies one APF series — the
// (flow_schema, priority_level) label pair shared by the rejected
// and inqueue families.
type APFSeriesKey struct {
	FlowSchema    string
	PriorityLevel string
}

// apfOffender is one (flow_schema, priority_level) pair whose reject
// counter grew since the previous scrape.
type apfOffender struct {
	key     APFSeriesKey
	delta   float64
	inqueue float64
}

var (
	// apfSeriesRe matches the two apiserver_flowcontrol families the
	// probe needs — same scrape-line grammar as kcmWorkqueueRe.
	apfSeriesRe = regexp.MustCompile(
		`(?m)^apiserver_flowcontrol_(rejected_requests_total|current_inqueue_requests)` +
			`(\{[^}]*\})?\s+([0-9.eE+-]+)`)
	apfFlowSchemaRe = regexp.MustCompile(`flow_schema="([^"]*)"`)
	apfPriorityRe   = regexp.MustCompile(`priority_level="([^"]*)"`)
	// terminatedWatchersRe extracts the apiserver's 410-Gone
	// terminated-watch counter (all label variants summed).
	terminatedWatchersRe = regexp.MustCompile(
		`(?m)^apiserver_terminated_watchers_total(\{[^}]*\})?\s+([0-9.eE+-]+)`)
	// apiserverRSSRe extracts process_resident_memory_bytes — the
	// apiserver's own RSS gauge (apiserver-rss-gauge).
	apiserverRSSRe = regexp.MustCompile(
		`(?m)^process_resident_memory_bytes(\{[^}]*\})?\s+([0-9.eE+-]+)`)
	// Wave 19 (#3): Go runtime heap / GOMEMLIMIT / GC CPU fraction metrics.
	apiserverHeapInuseRe = regexp.MustCompile(
		`(?m)^go_memstats_heap_inuse_bytes(?:\{[^}]*\})?\s+([0-9.eE+-]+)`)
	apiserverGoMemLimitRe = regexp.MustCompile(
		`(?m)^go_gc_gomemlimit_bytes(?:\{[^}]*\})?\s+([0-9.eE+-]+)`)
	apiserverGCCPURe = regexp.MustCompile(
		`(?m)^go_cpu_classes_gc_total_cpu_seconds_total(?:\{[^}]*\})?\s+([0-9.eE+-]+)`)
	apiserverTotalCPURe = regexp.MustCompile(
		`(?m)^go_cpu_classes_total_cpu_seconds_total(?:\{[^}]*\})?\s+([0-9.eE+-]+)`)
	apiserverGCFracRe = regexp.MustCompile(
		`(?m)^go_memstats_gc_cpu_fraction(?:\{[^}]*\})?\s+([0-9.eE+-]+)`)
)

// apfLabel extracts one label value from a `{...}` label set — ""
// when absent, which still groups consistently.
func apfLabel(labels string, re *regexp.Regexp) string {
	if m := re.FindStringSubmatch(labels); m != nil {
		return m[1]
	}
	return ""
}

// ParseAPFMetrics extracts the rejected_requests_total counters and
// current_inqueue_requests gauges, keyed by (flow_schema,
// priority_level). Missing APF families (a scraped endpoint that
// never served flowcontrol) yield empty maps — inconclusive, not a
// failure.
func ParseAPFMetrics(body string) (rejected, inqueue map[APFSeriesKey]float64) {
	rejected = map[APFSeriesKey]float64{}
	inqueue = map[APFSeriesKey]float64{}
	for _, m := range apfSeriesRe.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			continue
		}
		k := APFSeriesKey{
			FlowSchema:    apfLabel(m[2], apfFlowSchemaRe),
			PriorityLevel: apfLabel(m[2], apfPriorityRe),
		}
		switch m[1] {
		case "rejected_requests_total":
			rejected[k] += v
		case "current_inqueue_requests":
			inqueue[k] += v
		}
	}
	return rejected, inqueue
}

// ParseTerminatedWatchers sums the apiserver's
// apiserver_terminated_watchers_total counter across its label
// sets — relist-storm relist-storm evidence. seen=false when the family
// is absent (older apiserver / non-flowcontrol endpoint).
func ParseTerminatedWatchers(body string) (total float64, seen bool) {
	for _, m := range terminatedWatchersRe.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		total += v
		seen = true
	}
	return total, seen
}

// ParseApiserverRSS returns the largest
// process_resident_memory_bytes sample in the /metrics body — the
// apiserver exposes one per listener/process label set, so the max
// is the process's real RSS. seen=false when the family is absent.
func ParseApiserverRSS(body string) (rss float64, seen bool) {
	for _, m := range apiserverRSSRe.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		if !seen || v > rss {
			rss = v
		}
		seen = true
	}
	return rss, seen
}

// ApiserverHeapGCMetrics holds the Go runtime heap, GOMEMLIMIT, and GC CPU
// samples extracted from a kube-apiserver /metrics scrape.
type ApiserverHeapGCMetrics struct {
	HeapInuse   float64
	HasHeap     bool
	GoMemLimit  float64
	HasLimit    bool
	GCCPU       float64
	HasGCCPU    bool
	TotalCPU    float64
	HasTotalCPU bool
	GCFrac      float64
	HasGCFrac   bool
}

func parseMaxGaugeMatch(body string, re *regexp.Regexp) (val float64, ok bool) {
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		if !ok || v > val {
			val = v
		}
		ok = true
	}
	return val, ok
}

// ParseApiserverHeapGC extracts go_memstats_heap_inuse_bytes,
// go_gc_gomemlimit_bytes, go_cpu_classes_gc_total_cpu_seconds_total,
// go_cpu_classes_total_cpu_seconds_total, and go_memstats_gc_cpu_fraction
// from a kube-apiserver /metrics scrape.
func ParseApiserverHeapGC(body string) ApiserverHeapGCMetrics {
	var out ApiserverHeapGCMetrics
	out.HeapInuse, out.HasHeap = parseMaxGaugeMatch(body, apiserverHeapInuseRe)
	out.GoMemLimit, out.HasLimit = parseMaxGaugeMatch(body, apiserverGoMemLimitRe)
	out.GCCPU, out.HasGCCPU = parseMaxGaugeMatch(body, apiserverGCCPURe)
	out.TotalCPU, out.HasTotalCPU = parseMaxGaugeMatch(body, apiserverTotalCPURe)
	out.GCFrac, out.HasGCFrac = parseMaxGaugeMatch(body, apiserverGCFracRe)
	return out
}

// resolveApiserverMemLimitBytes returns the effective memory ceiling for
// kube-apiserver heap-pressure ratio calculation: Go's GOMEMLIMIT when
// explicitly configured (< MaxInt64/2, since Go's default unset limit is
// math.MaxInt64), falling back to the controller cgroup's memory.max file.
func (c *FreezeCheck) resolveApiserverMemLimitBytes(goMemLimit float64, hasLimit bool) float64 {
	const unsetGoMemLimitThreshold = float64(math.MaxInt64 / 2)
	if hasLimit && goMemLimit > 0 && goMemLimit < unsetGoMemLimitThreshold {
		return goMemLimit
	}
	evPath := c.d.Cfg.OOMLoop.CGroupEventsFile
	if evPath == "" {
		return 0
	}
	maxPath := filepath.Join(filepath.Dir(evPath), "memory.max")
	raw, err := os.ReadFile(maxPath) // #nosec G304 -- derived from configured cgroup path
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

// observeApiserverHeapGC evaluates Wave 19 (#3) observe-only heap pressure
// and Go runtime GC CPU fraction. Strictly observe-only: never restarts
// kube-apiserver.
func (c *FreezeCheck) observeApiserverHeapGC(body string) {
	now := c.d.Cfg.Clock.Now()
	m := ParseApiserverHeapGC(body)

	c.apiserverHeapRatioSeen = false
	if m.HasHeap && m.HeapInuse >= 0 {
		if limit := c.resolveApiserverMemLimitBytes(m.GoMemLimit, m.HasLimit); limit > 0 {
			c.apiserverHeapRatio = m.HeapInuse / limit
			c.apiserverHeapRatioSeen = true
			if c.d.ApiserverHeapPressureRatio != nil {
				c.d.ApiserverHeapPressureRatio.Set(c.apiserverHeapRatio)
			}
		}
	}
	if !c.apiserverHeapRatioSeen && c.d.ApiserverHeapPressureRatio != nil {
		c.d.ApiserverHeapPressureRatio.Set(-1)
	}

	c.apiserverGCRatioSeen = false
	if m.HasGCCPU && m.HasTotalCPU && m.GCCPU >= 0 && m.TotalCPU >= 0 {
		if c.apiserverPrevCPUSet {
			dGC := m.GCCPU - c.apiserverPrevGCCPU
			dTotal := m.TotalCPU - c.apiserverPrevTotalCPU
			backward := !c.apiserverPrevGCAt.IsZero() && now.Before(c.apiserverPrevGCAt)
			if backward || dGC < 0 || dTotal < 0 {
				// Backward clock jump or apiserver restart reset: re-baseline cleanly.
				c.apiserverHeapGCStreak = 0
			} else if dTotal > 0 {
				ratio := dGC / dTotal
				if ratio > 1 {
					ratio = 1
				}
				c.apiserverGCRatio = ratio
				c.apiserverGCRatioSeen = true
				if c.d.ApiserverGCCPURatio != nil {
					c.d.ApiserverGCCPURatio.Set(c.apiserverGCRatio)
				}
			}
		}
		c.apiserverPrevGCCPU = m.GCCPU
		c.apiserverPrevTotalCPU = m.TotalCPU
		c.apiserverPrevCPUSet = true
		c.apiserverPrevGCAt = now
	} else if m.HasGCFrac && m.GCFrac >= 0 {
		// Fallback when Go runtime cpu_classes metrics are absent.
		c.apiserverPrevCPUSet = false
		c.apiserverGCRatio = m.GCFrac
		c.apiserverGCRatioSeen = true
		if c.d.ApiserverGCCPURatio != nil {
			c.d.ApiserverGCCPURatio.Set(c.apiserverGCRatio)
		}
	}
	if !c.apiserverGCRatioSeen && c.d.ApiserverGCCPURatio != nil {
		c.d.ApiserverGCCPURatio.Set(-1)
	}

	heapHot := c.apiserverHeapRatioSeen && c.apiserverHeapRatio >= apiserverHeapRatioWarn
	gcHot := c.apiserverGCRatioSeen && c.apiserverGCRatio > apiserverGCCPURatioWarn
	if heapHot || gcHot {
		c.apiserverHeapGCStreak++
		if c.apiserverHeapGCStreak >= apiserverHeapGCConfirmTicks {
			c.d.State.SuspectLog(logKeyApiserverHeapGC, fmt.Sprintf(
				"suspect: apiserver pre-OOM Go heap/GC cliff (observe-only, no restart) "+
					"heap_ratio=%.3f gc_cpu_ratio=%.3f streak=%d",
				c.apiserverHeapRatio, c.apiserverGCRatio, c.apiserverHeapGCStreak),
				c.d.Cfg.SuspectLogCadence)
		}
	} else if c.apiserverHeapRatioSeen || c.apiserverGCRatioSeen {
		c.apiserverHeapGCStreak = 0
	}
}

// observeApiserverCompactedJournal scans the local controller journal for etcd
// MVCC "required revision has been compacted" events in the last 5m. Runs
// independently of /metrics scrape availability so a wedged/503 apiserver
// during an etcd compaction storm is still observed.
func (c *FreezeCheck) observeApiserverCompactedJournal(ctx context.Context) {
	now := c.d.Cfg.Clock.Now()
	jOut, jErr := c.d.JournalTextGrepObserve(ctx, now.Add(-apiserverCompactedWindow), apiserverCompactedPattern)
	if jErr == nil {
		hits := float64(strings.Count(strings.ToLower(jOut), apiserverCompactedPattern))
		c.apiserverCompactedHits = hits
		c.apiserverCompactedSeen = true
		if c.d.ApiserverEtcdCompactedEvents != nil {
			c.d.ApiserverEtcdCompactedEvents.Set(hits)
		}
		if hits > 0 {
			c.d.State.SuspectLog(logKeyApiserverCompacted, fmt.Sprintf(
				"suspect: apiserver journal shows %.0f '%s' events in last %s (observe-only)",
				hits, apiserverCompactedPattern, apiserverCompactedWindow),
				c.d.Cfg.SuspectLogCadence)
		}
	} else {
		c.apiserverCompactedSeen = false
	}
}

// apfKeysSorted returns the map keys in a stable order — the
// textfile content stays byte-stable between scrapes.
func apfKeysSorted(m map[APFSeriesKey]float64) []APFSeriesKey {
	keys := make([]APFSeriesKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b APFSeriesKey) int {
		if c := cmp.Compare(a.FlowSchema, b.FlowSchema); c != 0 {
			return c
		}
		return cmp.Compare(a.PriorityLevel, b.PriorityLevel)
	})
	return keys
}

// apfMetrics fetches the local apiserver /metrics body. The default
// path reuses the mTLS client the rv probe already builds from the
// admin credentials (the secure :6443 /metrics endpoint requires
// client auth — the insecure healthz/metrics probe client would get
// a 401). ensureClient()==nil is "not a controller / no creds" —
// inconclusive, same posture as the hub check.
func (c *FreezeCheck) apfMetrics(ctx context.Context) (string, error) {
	if c.APFMetricsFn != nil {
		return c.APFMetricsFn(ctx)
	}
	client := c.d.EnsureClient()
	if client == nil {
		return "", errors.New("no apiserver client credentials")
	}
	qctx, cancel := context.WithTimeout(ctx, c.d.Cfg.QueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet,
		"https://"+c.d.Cfg.Hub.SelfEndpoint+"/metrics", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		httpx.DrainAndClose(resp.Body, 64<<10)
		return "", fmt.Errorf("apiserver /metrics status %d", resp.StatusCode)
	}
	return scanAPFMetrics(resp.Body)
}

// apfMetricPrefixes are the exposition families the APF/relist/RSS
// parses match — every parse regex anchors `^` to the line start, so
// a body of just the kept lines yields byte-identical matches to the
// full scrape.
var apfMetricPrefixes = [][]byte{
	[]byte("apiserver_flowcontrol_rejected_requests_total"),
	[]byte("apiserver_flowcontrol_current_inqueue_requests"),
	[]byte("apiserver_terminated_watchers_total"),
	[]byte("process_resident_memory_bytes"),
	[]byte("go_memstats_heap_inuse_bytes"),
	[]byte("go_gc_gomemlimit_bytes"),
	[]byte("go_cpu_classes_gc_total_cpu_seconds_total"),
	[]byte("go_cpu_classes_total_cpu_seconds_total"),
	[]byte("go_memstats_gc_cpu_fraction"),
}

// scanAPFMetrics streams the /metrics body through a 64 KiB
// bufio.Scanner, keeping only the four exposition families the
// probes parse — the raw body is a few MiB on a healthy cluster and
// the parse needs a few KiB, so the multi-MiB string never gets
// materialized. The 16MiB kept-lines budget mirrors the old body cap.
func scanAPFMetrics(r io.Reader) (string, error) {
	return promfile.ScanLinesWithPrefixes(r, apfMetricPrefixes, 16<<20)
}

// ProbeAPF scrapes the local apiserver /metrics, mirrors the APF
// rejected/inqueue series into the textfile, and suspect-logs the
// (flow_schema, priority_level) pairs whose reject counter grew —
// the observable signature of APF queue overflow (requests denied
// with 429). A scrape failure degrades to headers-only emission so
// the series goes absent rather than pinning a stale counter.
func (c *FreezeCheck) ProbeAPF(ctx context.Context) {
	c.observeApiserverCompactedJournal(ctx)
	body, err := c.apfMetrics(ctx)
	if err != nil {
		c.apiserverRSSSeen = false // blind scrape drops the series
		c.apiserverHeapRatioSeen = false
		c.apiserverGCRatioSeen = false
		if c.d.ApiserverHeapPressureRatio != nil {
			c.d.ApiserverHeapPressureRatio.Set(-1)
		}
		if c.d.ApiserverGCCPURatio != nil {
			c.d.ApiserverGCCPURatio.Set(-1)
		}
		c.EmitAPFMetrics(nil, nil, 0, false)
		logger().Debug("controllerhygiene: apf metrics scrape failed",
			"error", err)
		return
	}
	rejected, inqueue := ParseAPFMetrics(body)
	tw, twOK := ParseTerminatedWatchers(body)
	rss, rssOK := ParseApiserverRSS(body)
	c.apiserverRSS, c.apiserverRSSSeen = rss, rssOK
	c.observeApiserverHeapGC(body)
	c.EmitAPFMetrics(rejected, inqueue, tw, twOK)

	// Reject deltas vs the previous scrape — the APF counters are
	// cumulative, so a growth window is what proves CURRENT
	// congestion (same consecutive-scrape posture as
	// KCMQueueStalled). No baseline → inconclusive.
	var offenders []apfOffender
	if c.apfPrevRejected != nil {
		reset := false
		for k, cur := range rejected {
			// Prometheus counters are lazily created on first reject (0 -> N):
			// once a baseline scrape exists, a newly-appearing series with
			// cur > 0 is a real delta from 0, not an unknown baseline.
			prev := c.apfPrevRejected[k]
			d := cur - prev
			switch {
			case d > 0:
				offenders = append(offenders, apfOffender{
					key: k, delta: d, inqueue: inqueue[k]})
			case d < 0:
				reset = true // counter reset — apiserver restarted
			}
		}
		if reset {
			logger().Debug("controllerhygiene: apf reject counters went backwards — apiserver restarted, re-baselining")
		}
	}
	c.apfPrevRejected = rejected
	if len(offenders) == 0 {
		return
	}
	slices.SortFunc(offenders, func(a, b apfOffender) int {
		return cmp.Compare(b.delta, a.delta) // worst first
	})
	if len(offenders) > apfOffenderSample {
		offenders = offenders[:apfOffenderSample]
	}
	parts := make([]string, 0, len(offenders))
	for _, o := range offenders {
		parts = append(parts, fmt.Sprintf(
			"flow_schema=%s priority_level=%s +%.0f rejects (inqueue %.0f)",
			o.key.FlowSchema, o.key.PriorityLevel, o.delta, o.inqueue))
	}
	c.d.State.SuspectLog(logKeyAPFStarve,
		"suspect: apiserver APF queue starvation — flow-schema queues rejecting requests: "+
			strings.Join(parts, "; "), c.d.Cfg.SuspectLogCadence)
}

// EmitAPFMetrics renders node-agent-apiserver-apf.prom — the
// rejected family as a mirrored counter (TYPE counter: the apiserver
// series is cumulative), the inqueue family as a gauge. nil maps
// emit headers only so a blind scrape drops the series instead of
// leaving a stale reading live.
func (c *FreezeCheck) EmitAPFMetrics(rejected, inqueue map[APFSeriesKey]float64,
	terminatedWatchers float64, twSeen bool) {
	var p promfile.Builder
	p.HeaderType(APFRejectedMetric,
		"apiserver_flowcontrol_rejected_requests_total mirrored from the "+
			"local apiserver — APF queue-overflow rejects by flow_schema "+
			"and priority_level.", "counter")
	for _, k := range apfKeysSorted(rejected) {
		p.Line(fmt.Sprintf("%s{flow_schema=\"%s\",priority_level=\"%s\"} %s",
			APFRejectedMetric,
			promfile.EscapeLabelValue(k.FlowSchema),
			promfile.EscapeLabelValue(k.PriorityLevel),
			strconv.FormatFloat(rejected[k], 'f', -1, 64)))
	}
	inqueueHelp := "apiserver_flowcontrol_current_inqueue_requests " +
		"mirrored from the local apiserver — APF queue depth by " +
		"flow_schema and priority_level."
	if len(inqueue) == 0 {
		p.Header(apfInqueueMetric, inqueueHelp)
	}
	for _, k := range apfKeysSorted(inqueue) {
		p.GaugeLabels(apfInqueueMetric, inqueueHelp, fmt.Sprintf(
			"flow_schema=\"%s\",priority_level=\"%s\"",
			promfile.EscapeLabelValue(k.FlowSchema),
			promfile.EscapeLabelValue(k.PriorityLevel)), inqueue[k])
	}
	// relist-storm: the terminated-watchers counter rides the same
	// textfile — headers-only when the family wasn't in the
	// scrape so a blind scrape drops the series rather than
	// pinning a stale reading.
	twHelp := "apiserver_terminated_watchers_total mirrored from the " +
		"local apiserver — watches dropped with 410 Gone (relist-storm signal)."
	if !twSeen {
		p.HeaderType(terminatedWatchersMetric, twHelp, "counter")
	} else {
		p.HeaderType(terminatedWatchersMetric, twHelp, "counter")
		p.Line(fmt.Sprintf("%s %s", terminatedWatchersMetric,
			strconv.FormatFloat(terminatedWatchers, 'f', -1, 64)))
		c.d.TerminatedWatchersVal.Store(math.Float64bits(terminatedWatchers))
	}
	// apiserver-rss-gauge: apiserver RSS — headers-only when the scrape lacked
	// the family so a blind scrape drops the series.
	rssHelp := "kube-apiserver process_resident_memory_bytes " +
		"mirrored from the local apiserver — RSS growth/leak watch."
	if !c.apiserverRSSSeen {
		p.Header(apiserverRSSMetric, rssHelp)
	} else {
		p.Gauge(apiserverRSSMetric, rssHelp, c.apiserverRSS)
	}
	// Wave 19 (#3): observe-only Go heap pressure ratio, GC CPU ratio, and
	// etcd compacted-revision journal counter.
	heapHelp := "Ratio of local kube-apiserver go_memstats_heap_inuse_bytes " +
		"to GOMEMLIMIT or cgroup memory.max (observe-only)."
	if !c.apiserverHeapRatioSeen {
		p.Header(apiserverHeapPressureMetric, heapHelp)
	} else {
		p.Gauge(apiserverHeapPressureMetric, heapHelp, c.apiserverHeapRatio)
	}
	gcHelp := "Fraction of local kube-apiserver CPU spent in Go GC " +
		"(go_cpu_classes_gc_total_cpu_seconds_total / go_cpu_classes_total_cpu_seconds_total, " +
		"fallback go_memstats_gc_cpu_fraction; observe-only)."
	if !c.apiserverGCRatioSeen {
		p.Header(apiserverGCCPUMetric, gcHelp)
	} else {
		p.Gauge(apiserverGCCPUMetric, gcHelp, c.apiserverGCRatio)
	}
	compactedHelp := "Count of 'required revision has been compacted' lines " +
		"in the local controller unit journal over the last 5m (observe-only)."
	if !c.apiserverCompactedSeen {
		p.Header(apiserverCompactedMetric, compactedHelp)
	} else {
		p.Gauge(apiserverCompactedMetric, compactedHelp, c.apiserverCompactedHits)
	}
	c.d.WriteTextfileProm(APFPromFile, p.String())
}
