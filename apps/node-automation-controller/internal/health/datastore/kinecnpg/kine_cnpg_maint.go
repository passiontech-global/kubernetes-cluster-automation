// Package kinecnpg implements kine-cnpg-maint — direct CloudNativePG primary
// (-rw:5432, bypassing PgBouncer Pooler) Kine SQL stats auditing, paced
// advisory-locked emergency compaction, and scheduled REINDEX TABLE CONCURRENTLY.
package kinecnpg

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKineCNPGMaint is the registry check name for kine-cnpg-maint.
	CheckNameKineCNPGMaint = "kine-cnpg-maint"

	defaultCNPGPort        = "5432"
	defaultKineTable       = "kine"
	defaultKineDatabase    = "kine"
	defaultRetainedMax     = 150000
	defaultRowsMax         = 400000
	defaultWatchTail       = 30000
	defaultChunkRevs       = 50000
	defaultMaxChunks       = 20
	defaultChunkPause      = 200 * time.Millisecond
	defaultReindexWindow   = "02:00-04:00"
	defaultSSLMode         = "require"
	reindexWindowCooldown  = 20 * time.Hour
	kineCompactionCooldown = 10 * time.Minute
	historyCleanCooldown   = time.Hour
	urgentBloatIndexRatio  = 3
	urgentBloatMinIdxBytes = 1 << 30
	statsQueryTimeout      = 15 * time.Second
	maintQueryTimeout      = 10 * time.Minute
	maintCheckTimeout      = 12 * time.Minute
)

var (
	kineCNPGRevisionHorizonGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_cnpg_revision_horizon",
		Help: "Current Kine revision backlog (MAX(id) - compact_rev_key) measured directly on CNPG primary.",
	}, []string{"cluster"})

	kineCNPGTableBytesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_cnpg_table_bytes",
		Help: "Size in bytes of the Kine table on CNPG primary by component (heap|indexes|total).",
	}, []string{"cluster", "part"})

	kineCNPGDeadTupleRatioGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_cnpg_dead_tuple_ratio",
		Help: "Dead-tuple ratio n_dead_tup / (n_dead_tup + n_live_tup) on the CNPG Kine table.",
	}, []string{"cluster"})

	kineCNPGActiveLocksGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_cnpg_active_locks",
		Help: "Active lock-waiting sessions in the CNPG Kine database.",
	}, []string{"cluster"})

	kineCNPGInvalidIndexesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_cnpg_invalid_indexes",
		Help: "Number of invalid indexes (indisvalid=false) on the CNPG Kine table.",
	}, []string{"cluster"})

	kineCNPGCompactionRunsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_kine_cnpg_compaction_runs_total",
		Help: "Emergency chunked Kine compaction sessions executed against CNPG primary by outcome.",
	}, []string{"cluster", "outcome"})

	kineCNPGReindexRunsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_kine_cnpg_reindex_runs_total",
		Help: "REINDEX TABLE CONCURRENTLY kine runs executed against CNPG primary by outcome.",
	}, []string{"cluster", "outcome"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		kineCNPGRevisionHorizonGauge,
		kineCNPGTableBytesGauge,
		kineCNPGDeadTupleRatioGauge,
		kineCNPGActiveLocksGauge,
		kineCNPGInvalidIndexesGauge,
		kineCNPGCompactionRunsTotal,
		kineCNPGReindexRunsTotal,
	)
}

type maintenanceWindow struct {
	configured bool
	startMin   int
	endMin     int
}

func parseMaintenanceWindow(spec string) (maintenanceWindow, error) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.EqualFold(s, "off") || strings.EqualFold(s, "disabled") {
		return maintenanceWindow{}, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return maintenanceWindow{}, fmt.Errorf("invalid maintenance window %q (want HH:MM-HH:MM UTC)", spec)
	}
	parseClock := func(raw string) (int, error) {
		hhmm := strings.Split(strings.TrimSpace(raw), ":")
		if len(hhmm) != 2 {
			return 0, fmt.Errorf("invalid time %q", raw)
		}
		h, err := strconv.Atoi(hhmm[0])
		if err != nil || h < 0 || h > 23 {
			return 0, fmt.Errorf("invalid hour %q", hhmm[0])
		}
		m, err := strconv.Atoi(hhmm[1])
		if err != nil || m < 0 || m > 59 {
			return 0, fmt.Errorf("invalid minute %q", hhmm[1])
		}
		return h*60 + m, nil
	}
	start, err := parseClock(parts[0])
	if err != nil {
		return maintenanceWindow{}, err
	}
	end, err := parseClock(parts[1])
	if err != nil {
		return maintenanceWindow{}, err
	}
	return maintenanceWindow{configured: true, startMin: start, endMin: end}, nil
}

func (w maintenanceWindow) contains(now time.Time) bool {
	if !w.configured {
		return false
	}
	utc := now.UTC()
	cur := utc.Hour()*60 + utc.Minute()
	if w.startMin == w.endMin {
		return true
	}
	if w.startMin < w.endMin {
		return cur >= w.startMin && cur < w.endMin
	}
	// Overnight wrap-around window, e.g. 23:00-01:00.
	return cur >= w.startMin || cur < w.endMin
}

type targetConfig struct {
	namespace        string
	cluster          string
	secretName       string
	database         string
	databaseExplicit bool
	table            string
	rwHost           string
	port             string
	sslMode          string
	windowSpec       string
	window           maintenanceWindow
}

func (t targetConfig) clusterKey() string {
	return t.namespace + "/" + t.cluster
}

func parseTargets(raw, defaultWindow string) ([]targetConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []targetConfig
	seen := map[string]bool{}
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		base, queryStr, hasQuery := strings.Cut(entry, "?")
		ns, cluster, ok := strings.Cut(strings.TrimSpace(base), "/")
		ns = strings.TrimSpace(ns)
		cluster = strings.TrimSpace(cluster)
		if !ok || ns == "" || cluster == "" {
			return nil, fmt.Errorf("invalid kine-cnpg target %q (want <namespace>/<cluster>)", entry)
		}
		key := ns + "/" + cluster
		if seen[key] {
			continue
		}
		seen[key] = true

		tgt := targetConfig{
			namespace:  ns,
			cluster:    cluster,
			secretName: cluster + "-app",
			database:   defaultKineDatabase,
			table:      defaultKineTable,
			rwHost:     fmt.Sprintf("%s-rw.%s.svc", cluster, ns),
			port:       defaultCNPGPort,
			windowSpec: defaultWindow,
		}
		if hasQuery {
			q, err := url.ParseQuery(queryStr)
			if err != nil {
				return nil, fmt.Errorf("parse query for target %q: %w", entry, err)
			}
			if v := q.Get("secret"); v != "" {
				tgt.secretName = v
			}
			if v := q.Get("db"); v != "" {
				tgt.database = v
				tgt.databaseExplicit = true
			}
			if v := q.Get("table"); v != "" {
				tgt.table = v
			}
			if v := q.Get("rw_host"); v != "" {
				tgt.rwHost = v
			}
			if v := q.Get("port"); v != "" {
				tgt.port = v
			}
			if v := q.Get("sslmode"); v != "" {
				tgt.sslMode = v
			}
			if q.Has("window") {
				tgt.windowSpec = q.Get("window")
			}
		}
		if _, err := quoteIdent(tgt.table); err != nil {
			return nil, fmt.Errorf("target %s invalid table %q: %w", key, tgt.table, err)
		}
		win, err := parseMaintenanceWindow(tgt.windowSpec)
		if err != nil {
			return nil, fmt.Errorf("target %s invalid window %q: %w", key, tgt.windowSpec, err)
		}
		tgt.window = win
		out = append(out, tgt)
	}
	return out, nil
}

// KineCNPGMaintCheck implements periodic Kine CNPG primary stats export,
// advisory-locked emergency compaction, and scheduled CONCURRENTLY reindexing.
type KineCNPGMaintCheck struct {
	*probefw.ManagedCheck
	*probefw.Deps

	targetsRaw     string
	targets        []targetConfig
	targetParseErr error
	retainedMax    int64
	rowsMax        int64
	watchTail      int64
	chunkRevs      int64
	maxChunks      int
	chunkPause     time.Duration
	defaultWindow  string
	defaultSSLMode string

	horizonEmitted     state.GaugeLedger[string]
	bytesEmitted       state.GaugeLedger[string]
	deadEmitted        state.GaugeLedger[string]
	locksEmitted       state.GaugeLedger[string]
	invalidIdxEmit     state.GaugeLedger[string]
	maintHeals         state.CooldownSet
	lastReindexAt      map[string]time.Time
	lastUrgentReidx    map[string]time.Time
	historyCleanCursor map[string]int64
	lastHistoryClean   map[string]historyCleanState
	opener             sessionOpener
	pauseSleepFn       func(ctx context.Context, d time.Duration) error
}

type historyCleanState struct {
	compactRev int64
	at         time.Time
}

// NewKineCNPGMaintCheck constructs kine-cnpg-maint and resolves all env knobs once.
func NewKineCNPGMaintCheck(d *probefw.Deps) probefw.Check {
	targetsRaw := envx.Getenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", "")
	retainedMax := int64(envx.GetenvIntMin("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", defaultRetainedMax, 1000))
	rowsMax := int64(envx.GetenvIntMin("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", defaultRowsMax, 1000))
	watchTail := int64(envx.GetenvIntMin("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", defaultWatchTail, 100))
	chunkRevs := int64(envx.GetenvIntMin("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", defaultChunkRevs, 1000))
	maxChunks := envx.GetenvIntMin("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", defaultMaxChunks, 1)
	chunkPause := envx.Duration("NODE_AUTOMATION_KINE_CNPG_CHUNK_PAUSE", defaultChunkPause)
	defWindow := envx.Getenv("NODE_AUTOMATION_KINE_CNPG_REINDEX_WINDOW", defaultReindexWindow)
	defSSL := envx.Getenv("NODE_AUTOMATION_KINE_CNPG_SSL_MODE", defaultSSLMode)

	targets, parseErr := parseTargets(targetsRaw, defWindow)
	c := &KineCNPGMaintCheck{
		Deps:               d,
		targetsRaw:         targetsRaw,
		targets:            targets,
		targetParseErr:     parseErr,
		retainedMax:        retainedMax,
		rowsMax:            rowsMax,
		watchTail:          watchTail,
		chunkRevs:          chunkRevs,
		maxChunks:          maxChunks,
		chunkPause:         chunkPause,
		defaultWindow:      defWindow,
		defaultSSLMode:     defSSL,
		lastReindexAt:      map[string]time.Time{},
		lastUrgentReidx:    map[string]time.Time{},
		historyCleanCursor: map[string]int64{},
		lastHistoryClean:   map[string]historyCleanState{},
		opener:             openPGXSession,
		pauseSleepFn:       sleepCtx,
	}
	c.ManagedCheck = probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNameKineCNPGMaint,
		Run:  c.run,
	})
	return c
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// PerCheckTimeout implements probefw.PerCheckTimeoutProvider so emergency
// compaction and REINDEX CONCURRENTLY can complete up to maintQueryTimeout
// (10m) plus stats/lock overhead without raising the 2m timeout for all checks.
func (c *KineCNPGMaintCheck) PerCheckTimeout() time.Duration {
	return maintCheckTimeout
}

func (c *KineCNPGMaintCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameKineCNPGMaint)
	if c.Policy != nil {
		ctx = heal.WithPolicy(ctx, c.Policy)
	}
	var horizonRep, bytesRep, deadRep, locksRep, invalidRep, summaryRep probefw.SweepReport
	closeAll := func() {
		horizonRep.Close(&c.horizonEmitted, kineCNPGRevisionHorizonGauge.DeleteLabelValues)
		bytesRep.Close(&c.bytesEmitted, kineCNPGTableBytesGauge.DeleteLabelValues)
		deadRep.Close(&c.deadEmitted, kineCNPGDeadTupleRatioGauge.DeleteLabelValues)
		locksRep.Close(&c.locksEmitted, kineCNPGActiveLocksGauge.DeleteLabelValues)
		invalidRep.Close(&c.invalidIdxEmit, kineCNPGInvalidIndexesGauge.DeleteLabelValues)
	}
	if c.targetParseErr != nil {
		closeAll()
		return probefw.Result{Infra: c.targetParseErr}
	}
	if len(c.targets) == 0 {
		closeAll()
		return probefw.Result{Pass: true}
	}

	log := sc.Log
	now := sc.Now
	c.maintHeals.PruneExpired(now, reindexWindowCooldown)
	opener := c.opener
	if opener == nil {
		opener = openPGXSession
	}

	for _, tgt := range c.targets {
		key := tgt.clusterKey()
		connCfg, err := c.buildConnConfig(ctx, tgt)
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: kine-cnpg-maint secret access forbidden (403)", "cluster", key, "error", err)
				c.carryClusterGauges(key, &horizonRep, &bytesRep, &deadRep, &locksRep, &invalidRep)
				continue
			}
			summaryRep.InfraErr(fmt.Errorf("cluster %s config: %w", key, err))
			c.carryClusterGauges(key, &horizonRep, &bytesRep, &deadRep, &locksRep, &invalidRep)
			continue
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, statsQueryTimeout)
		sess, err := opener(dialCtx, connCfg)
		dialCancel()
		if err != nil {
			summaryRep.InfraErr(fmt.Errorf("connect CNPG primary %s (%s:%s): %w", key, connCfg.Host, connCfg.Port, err))
			c.carryClusterGauges(key, &horizonRep, &bytesRep, &deadRep, &locksRep, &invalidRep)
			continue
		}

		func() {
			defer func() {
				if cerr := sess.Close(ctx); cerr != nil {
					log.V(1).Info("kine-cnpg-maint session close warning", "cluster", key, "error", cerr)
				}
			}()
			c.runClusterMaint(ctx, log, sess, tgt, now,
				&horizonRep, &bytesRep, &deadRep, &locksRep, &invalidRep, &summaryRep)
		}()
	}

	closeAll()
	return summaryRep.Verdict(CheckNameKineCNPGMaint+": ", "; ")
}

func (c *KineCNPGMaintCheck) carryClusterGauges(key string, horizonRep, bytesRep, deadRep, locksRep, invalidRep *probefw.SweepReport) {
	if lv, ok := c.horizonEmitted.Last()[key]; ok {
		horizonRep.Carry(key, lv)
	}
	for _, part := range []string{"heap", "indexes", "total"} {
		pk := key + "/" + part
		if lv, ok := c.bytesEmitted.Last()[pk]; ok {
			bytesRep.Carry(pk, lv)
		}
	}
	if lv, ok := c.deadEmitted.Last()[key]; ok {
		deadRep.Carry(key, lv)
	}
	if lv, ok := c.locksEmitted.Last()[key]; ok {
		locksRep.Carry(key, lv)
	}
	if lv, ok := c.invalidIdxEmit.Last()[key]; ok {
		invalidRep.Carry(key, lv)
	}
}

func (c *KineCNPGMaintCheck) runClusterMaint(
	ctx context.Context,
	log logr.Logger,
	sess dbSession,
	tgt targetConfig,
	now time.Time,
	horizonRep, bytesRep, deadRep, locksRep, invalidRep, summaryRep *probefw.SweepReport,
) {
	key := tgt.clusterKey()
	qCtx, qCancel := context.WithTimeout(ctx, statsQueryTimeout)
	st, err := sess.ReadKineStats(qCtx, tgt.table)
	qCancel()
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("cluster %s read kine stats: %w", key, err))
		c.carryClusterGauges(key, horizonRep, bytesRep, deadRep, locksRep, invalidRep)
		return
	}

	horizon := st.head - st.compactRev
	if horizon < 0 {
		horizon = 0
	}
	var deadRatio float64
	if tot := st.deadTuples + st.liveTuples; tot > 0 {
		deadRatio = float64(st.deadTuples) / float64(tot)
	}

	horizonRep.Set(kineCNPGRevisionHorizonGauge, float64(horizon), key, []string{key})
	bytesRep.Set(kineCNPGTableBytesGauge, float64(st.heapBytes), key+"/heap", []string{key, "heap"})
	bytesRep.Set(kineCNPGTableBytesGauge, float64(st.indexBytes), key+"/indexes", []string{key, "indexes"})
	bytesRep.Set(kineCNPGTableBytesGauge, float64(st.heapBytes+st.indexBytes), key+"/total", []string{key, "total"})
	deadRep.Set(kineCNPGDeadTupleRatioGauge, deadRatio, key, []string{key})
	locksRep.Set(kineCNPGActiveLocksGauge, float64(st.activeLock), key, []string{key})

	invCtx, invCancel := context.WithTimeout(ctx, statsQueryTimeout)
	invalids, invErr := sess.ListInvalidIndexes(invCtx, tgt.table)
	invCancel()
	if invErr != nil {
		log.Error(invErr, "list invalid kine indexes failed", "cluster", key)
		summaryRep.InfraErr(fmt.Errorf("cluster %s list invalid indexes: %w", key, invErr))
		if lv, ok := c.invalidIdxEmit.Last()[key]; ok {
			invalidRep.Carry(key, lv)
		}
	} else {
		invalidRep.Set(kineCNPGInvalidIndexesGauge, float64(len(invalids)), key, []string{key})
	}

	// Emergency paced chunked compaction when horizon/rows exceeds thresholds.
	compacted := false
	sessionPoisoned := false
	if horizon > c.retainedMax || st.rows > c.rowsMax {
		compacted, sessionPoisoned = c.runCompaction(ctx, log, sess, tgt, st, horizon, summaryRep)
	}
	if sessionPoisoned {
		// Drop the poisoned pgx session (timeout, cancellation, or transport
		// error during compaction/VACUUM) instead of reusing it for REINDEX.
		log.Info("skip kine-cnpg reindex on poisoned session after compaction error", "cluster", key)
		return
	}

	// Scheduled REINDEX TABLE CONCURRENTLY during per-cluster maintenance window,
	// or out-of-band on severe index bloat (>3x heap AND >1GiB, once per 20h).
	// Read a fresh clock at the action boundary so earlier compaction work cannot
	// start a scheduled reindex after the target's maintenance window has closed.
	actionNow := c.Now()
	scheduledDue := tgt.window.contains(actionNow) && actionNow.Sub(c.lastReindexAt[key]) >= reindexWindowCooldown
	urgentBloat := isUrgentIndexBloat(st.heapBytes, st.indexBytes) && actionNow.Sub(c.lastUrgentReidx[key]) >= reindexWindowCooldown
	if scheduledDue || urgentBloat {
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline && time.Until(deadline) < maintQueryTimeout {
			log.Info("skip kine-cnpg reindex: insufficient remaining check deadline",
				"cluster", key, "remaining", time.Until(deadline).Round(time.Second), "need", maintQueryTimeout)
			return
		}
		if compacted || invErr != nil {
			refCtx, refCancel := context.WithTimeout(ctx, statsQueryTimeout)
			freshInvalids, refErr := sess.ListInvalidIndexes(refCtx, tgt.table)
			refCancel()
			if refErr == nil {
				invalids = freshInvalids
				invalidRep.Set(kineCNPGInvalidIndexesGauge, float64(len(invalids)), key, []string{key})
			} else {
				log.Error(refErr, "refresh invalid kine indexes before reindex failed", "cluster", key)
			}
		}
		if c.runReindex(ctx, log, sess, tgt, invalids, urgentBloat && !scheduledDue, summaryRep) {
			if scheduledDue {
				c.lastReindexAt[key] = actionNow
			}
			if urgentBloat {
				c.lastUrgentReidx[key] = actionNow
			}
		}
	}
	_ = now
}

func isUrgentIndexBloat(heap, idx int64) bool {
	if idx <= urgentBloatMinIdxBytes || heap < 0 || heap > math.MaxInt64/urgentBloatIndexRatio {
		return false
	}
	return idx > urgentBloatIndexRatio*heap
}

// allowSQLMaint enforces dry-run mode (including -mode=auditor forced dry-run),
// per-target cooldown (private maintHeals), and the maintenance/heal budget gate
// before opening any SQL advisory lock or executing DDL/DML writes on CNPG.
func (c *KineCNPGMaintCheck) allowSQLMaint(ctx context.Context, log logr.Logger, action, gateSuffix string, cooldown time.Duration, now time.Time, disruptionRecorded *bool) bool {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameKineCNPGMaint)
	if c.Policy != nil {
		ctx = heal.WithPolicy(ctx, c.Policy)
	}
	if _, active := heal.DryRunReason(ctx, nil); active {
		heal.ResolvePolicy(ctx, c.Policy).CheckDryRunAt(ctx, c.CS, nil, action, now)
		return false
	}
	proceed, unverifiable, recorded := c.HealAllowedTracked(ctx, log, heal.GateOpts{
		Heals:    &c.maintHeals,
		Key:      probefw.SelfHealKey(CheckNameKineCNPGMaint, gateSuffix),
		Cooldown: cooldown,
		Now:      now,
	})
	if disruptionRecorded != nil {
		*disruptionRecorded = recorded
	}
	if unverifiable {
		c.IncError(ctx)
		return false
	}
	return proceed
}

func (c *KineCNPGMaintCheck) refundSQLMaint(ctx context.Context, disruptionRecorded bool, now time.Time) {
	if disruptionRecorded {
		c.RefundGrant(ctx, now)
		return
	}
	c.RefundFleetBudget(ctx, now)
}

func (c *KineCNPGMaintCheck) runCompaction(
	ctx context.Context,
	log logr.Logger,
	sess dbSession,
	tgt targetConfig,
	initial kineStats,
	initialHorizon int64,
	summaryRep *probefw.SweepReport,
) (compacted bool, sessionPoisoned bool) {
	key := tgt.clusterKey()
	gateNow := c.Now()
	gateSuffix := key + "/compact"
	healKey := probefw.SelfHealKey(CheckNameKineCNPGMaint, gateSuffix)
	var disruptionRecorded bool
	if !c.allowSQLMaint(ctx, log, "compact-kine-cnpg:"+key, gateSuffix, kineCompactionCooldown, gateNow, &disruptionRecorded) {
		return false, false
	}
	lockCtx, lockCancel := context.WithTimeout(ctx, maintQueryTimeout)
	defer lockCancel()

	acquired, err := sess.TryAdvisoryLock(lockCtx, int64(kineAdvisoryLockID))
	if err != nil {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		kineCNPGCompactionRunsTotal.WithLabelValues(key, "error").Inc()
		summaryRep.InfraErr(fmt.Errorf("cluster %s advisory lock: %w", key, err))
		return false, true
	}
	if !acquired {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		log.Info("skip kine-cnpg emergency compaction: advisory lock busy", "cluster", key)
		kineCNPGCompactionRunsTotal.WithLabelValues(key, "skipped_lock_busy").Inc()
		return false, false
	}
	defer func() {
		uCtx, uCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer uCancel()
		if uerr := sess.AdvisoryUnlock(uCtx, int64(kineAdvisoryLockID)); uerr != nil {
			log.V(1).Info("kine-cnpg advisory unlock failed", "cluster", key, "error", uerr)
		}
	}()

	// Re-read stats AFTER acquiring advisory lock so concurrent Kine compaction is observed cleanly.
	cur, err := sess.ReadKineStats(lockCtx, tgt.table)
	if err != nil {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		kineCNPGCompactionRunsTotal.WithLabelValues(key, "error").Inc()
		summaryRep.InfraErr(fmt.Errorf("cluster %s re-read stats under lock: %w", key, err))
		return false, true
	}
	horizon := cur.head - cur.compactRev
	if cur.head <= c.watchTail {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		log.Info("skip kine-cnpg compaction: head inside watch tail", "cluster", key, "head", cur.head, "tail", c.watchTail)
		return false, false
	}
	if horizon <= c.retainedMax && cur.rows <= c.rowsMax {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		return false, false
	}

	target := cur.head - c.watchTail
	curLo := cur.compactRev
	advanceMarker := true
	firstChunkInclusive := false
	if target <= cur.compactRev {
		// Sweep dead compacted history below compact_rev_key when row count remains bloated.
		// Resume from the per-target cleanup cursor when still within [minID, compactRev)
		// so capped sweeps walk the full backlog instead of rescanning from minID forever.
		if cur.rows > c.rowsMax && cur.minID < cur.compactRev {
			target = cur.compactRev
			advanceMarker = false
			if c.historyCleanCursor == nil {
				c.historyCleanCursor = map[string]int64{}
			}
			if cursor, ok := c.historyCleanCursor[key]; ok && cursor >= cur.minID && cursor < target {
				curLo = cursor
				firstChunkInclusive = false
			} else {
				if last, ok := c.lastHistoryClean[key]; ok && last.compactRev == cur.compactRev && gateNow.Sub(last.at) < historyCleanCooldown {
					c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
					log.Info("skip kine-cnpg below-horizon history sweep: inside history-clean cooldown",
						"cluster", key, "compactRev", cur.compactRev)
					return false, false
				}
				curLo = cur.minID
				firstChunkInclusive = true
			}
		} else {
			c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
			return false, false
		}
	}

	sleepFn := c.pauseSleepFn
	if sleepFn == nil {
		sleepFn = sleepCtx
	}

	var totalDeleted int64
	for chunks := 0; curLo < target && chunks < c.maxChunks; chunks++ {
		next := nextChunkHi(curLo, target, c.chunkRevs)
		inclusiveLo := !advanceMarker && chunks == 0 && firstChunkInclusive
		deleted, cerr := sess.CompactChunk(lockCtx, tgt.table, curLo, next, inclusiveLo, advanceMarker)
		if cerr != nil {
			kineCNPGCompactionRunsTotal.WithLabelValues(key, "error").Inc()
			summaryRep.InfraErr(fmt.Errorf("cluster %s compact chunk (%d..%d): %w", key, curLo, next, cerr))
			return true, true
		}
		totalDeleted += deleted
		curLo = next
		if !advanceMarker {
			c.historyCleanCursor[key] = curLo
			if deleted > 0 && c.lastHistoryClean != nil {
				delete(c.lastHistoryClean, key)
			}
		}
		if curLo < target && chunks+1 < c.maxChunks {
			if serr := sleepFn(lockCtx, c.chunkPause); serr != nil {
				kineCNPGCompactionRunsTotal.WithLabelValues(key, "error").Inc()
				summaryRep.InfraErr(serr)
				return true, true
			}
		}
	}

	if !advanceMarker && curLo >= target {
		delete(c.historyCleanCursor, key)
		if c.lastHistoryClean == nil {
			c.lastHistoryClean = map[string]historyCleanState{}
		}
		c.lastHistoryClean[key] = historyCleanState{
			compactRev: cur.compactRev,
			at:         c.Now(),
		}
	}
	c.maintHeals.Stamp(healKey, gateNow)
	if totalDeleted == 0 {
		kineCNPGCompactionRunsTotal.WithLabelValues(key, "ok").Inc()
		log.Info("kine-cnpg compaction sweep completed with 0 rows deleted",
			"cluster", key, "compactRev", cur.compactRev, "rowsBefore", cur.rows,
			"cursor", curLo, "advanceMarker", advanceMarker)
		return true, false
	}

	if verr := sess.VacuumAnalyze(lockCtx, tgt.table); verr != nil {
		kineCNPGCompactionRunsTotal.WithLabelValues(key, "error").Inc()
		summaryRep.InfraErr(fmt.Errorf("cluster %s VACUUM (ANALYZE): %w", key, verr))
		return true, true
	}
	kineCNPGCompactionRunsTotal.WithLabelValues(key, "ok").Inc()
	log.Info("kine-cnpg emergency compaction completed",
		"cluster", key, "initialHorizon", initialHorizon, "deleted", totalDeleted,
		"rowsBefore", cur.rows, "cursor", curLo, "advanceMarker", advanceMarker)
	_ = initial
	return true, false
}

func nextChunkHi(curLo, target, chunkRevs int64) int64 {
	if chunkRevs <= 0 {
		return target
	}
	if curLo >= 0 {
		if chunkRevs < target-curLo {
			return curLo + chunkRevs
		}
		return target
	}
	if target >= 0 && curLo < target-chunkRevs {
		return curLo + chunkRevs
	}
	if target < 0 && chunkRevs < target-curLo {
		return curLo + chunkRevs
	}
	return target
}

var reOrphanReindexIdx = regexp.MustCompile(`_(?:ccnew|ccold)[0-9]*$`)

func isOrphanReindexName(name string) bool {
	return reOrphanReindexIdx.MatchString(name)
}

func (c *KineCNPGMaintCheck) runReindex(
	ctx context.Context,
	log logr.Logger,
	sess dbSession,
	tgt targetConfig,
	invalids []invalidIndex,
	urgent bool,
	summaryRep *probefw.SweepReport,
) bool {
	key := tgt.clusterKey()
	gateNow := c.Now()
	gateSuffix := key + "/reindex"
	if urgent {
		gateSuffix = key + "/urgent-reindex"
	}
	healKey := probefw.SelfHealKey(CheckNameKineCNPGMaint, gateSuffix)
	var disruptionRecorded bool
	if !c.allowSQLMaint(ctx, log, "reindex-kine-cnpg:"+key, gateSuffix, reindexWindowCooldown, gateNow, &disruptionRecorded) {
		return false
	}
	rCtx, rCancel := context.WithTimeout(ctx, maintQueryTimeout)
	defer rCancel()

	acquired, err := sess.TryAdvisoryLock(rCtx, int64(kineAdvisoryLockID))
	if err != nil {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		kineCNPGReindexRunsTotal.WithLabelValues(key, "error").Inc()
		summaryRep.InfraErr(fmt.Errorf("cluster %s reindex lock: %w", key, err))
		return false
	}
	if !acquired {
		c.refundSQLMaint(ctx, disruptionRecorded, gateNow)
		log.Info("skip kine-cnpg reindex: advisory lock busy", "cluster", key)
		kineCNPGReindexRunsTotal.WithLabelValues(key, "skipped_lock_busy").Inc()
		return false
	}
	defer func() {
		uCtx, uCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer uCancel()
		_ = sess.AdvisoryUnlock(uCtx, int64(kineAdvisoryLockID))
	}()

	// Reap orphaned *_ccnew[N] / *_ccold[N] invalid shells before CONCURRENTLY reindexing.
	for _, idx := range invalids {
		if !reSQLIdent.MatchString(idx.name) || (idx.schema != "" && !reSQLIdent.MatchString(idx.schema)) {
			continue
		}
		if !isOrphanReindexName(idx.name) {
			log.Info("keeping non-orphan invalid index for operator inspection", "cluster", key, "schema", idx.schema, "index", idx.name)
			continue
		}
		if derr := sess.DropIndexConcurrently(rCtx, idx); derr != nil {
			log.Error(derr, "drop invalid kine index failed", "cluster", key, "schema", idx.schema, "index", idx.name)
			summaryRep.InfraErr(fmt.Errorf("cluster %s drop invalid index %s.%s: %w", key, idx.schema, idx.name, derr))
		}
	}

	if rerr := sess.ReindexConcurrently(rCtx, tgt.table); rerr != nil {
		kineCNPGReindexRunsTotal.WithLabelValues(key, "error").Inc()
		summaryRep.InfraErr(fmt.Errorf("cluster %s REINDEX TABLE CONCURRENTLY: %w", key, rerr))
		return false
	}
	c.maintHeals.Stamp(healKey, gateNow)
	kineCNPGReindexRunsTotal.WithLabelValues(key, "ok").Inc()
	log.Info("kine-cnpg REINDEX TABLE CONCURRENTLY completed", "cluster", key, "urgent", urgent)
	return true
}
