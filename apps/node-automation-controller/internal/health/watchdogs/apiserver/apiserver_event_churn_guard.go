// apiserver_event_churn_guard.go — the apiserver-event-churn-guard check (Wave 8):
// detects Kubernetes Event storms bloating etcd/kine watch caches and identifies
// controller write-churn / tug-of-war loops:
//
//	(a) Cluster core/v1 Event count (paged ListAll with ResourceVersion="0")
//	    and top (involvedObject, reason) flooders;
//	(b) Controller PUT/PATCH write-churn attribution via PromQL
//	    topk(5, sum by (resource, client) (rate(apiserver_request_total{verb=~"PUT|PATCH"}[5m])))
//	    — degrades gracefully via CarryLedger when Prometheus is unavailable.
//
// Emits private gauges (node_automation_apiserver_cluster_events_total,
// node_automation_apiserver_event_flooder, node_automation_apiserver_write_churn_rps)
// and a cooldown-deduped Warning Event (APIServerEventChurn).
//
// Emergency Event GC is default-on (NODE_AUTOMATION_EVENT_STORM_GC_ENABLED, default true; opt-out with "false"):
// when total cluster Events exceed 20,000, UID-deletes Normal Events and older
// duplicate non-Normal Events older than 15m (preserving all recent Warning
// Events and the newest representative of old Warning groups), capped at
// 500/sweep with a 15m cooldown.
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameAPIServerEventChurnGuard is the registry check name for apiserver-event-churn-guard.
	CheckNameAPIServerEventChurnGuard = "apiserver-event-churn-guard"

	eventChurnTotalThreshold         = 20000
	eventChurnFlooderObjectThreshold = 200
	eventChurnFlooderCountThreshold  = 1000
	eventChurnRecentWindow           = 30 * time.Minute
	eventChurnTopFlooders            = 5
	eventChurnWriteRateThreshold     = 5.0 // PUT/PATCH req/s over 5m

	eventChurnGCMinAge             = 15 * time.Minute
	eventChurnGCCooldown           = 15 * time.Minute
	eventChurnGCMaxDeletesPerSweep = 500
	eventChurnEventCooldown        = time.Hour
	eventChurnEventReason          = "APIServerEventChurn"

	// Exclude resource="leases": kube-apiserver does not emit a `client`
	// label on apiserver_request_total, so sum by (resource, client)
	// aggregates every leader-election and node-lease holder across all
	// namespaces into one ("leases", "-") bucket and false-triggers on
	// normal fleet heartbeats. Per-lease flapping is guarded separately
	// by controller-lease-guard.
	eventChurnWriteQuery = `topk(5, sum by (resource, client) (rate(apiserver_request_total{verb=~"PUT|PATCH",resource!="leases"}[5m])))`
)

var (
	eventChurnTotalGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_apiserver_cluster_events_total",
		Help: "Total core/v1 Event objects observed in the cluster — apiserver-event-churn-guard.",
	})

	eventChurnFlooderGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apiserver_event_flooder",
		Help: "Object count for top (involved_object, reason) Event flooders (involved_object normalized to Kind/namespace) — apiserver-event-churn-guard.",
	}, []string{"involved_object", "reason"})

	eventChurnWriteChurnGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apiserver_write_churn_rps",
		Help: "PUT/PATCH request rate per (resource, client) exceeding threshold — apiserver-event-churn-guard.",
	}, []string{"resource", "client"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		eventChurnTotalGauge,
		eventChurnFlooderGauge,
		eventChurnWriteChurnGauge,
	)
}

type eventCountSample struct {
	at    time.Time
	count int
}

type apiserverEventChurnGuardCheck struct {
	*probefw.Deps

	gcEnabled      bool
	totalThreshold int

	flooderEmitted    state.GaugeLedger[string]
	writeEmitted      state.GaugeLedger[string]
	eventCooldown     state.CooldownSet
	eventCountHistory map[types.UID][]eventCountSample
}

// NewAPIServerEventChurnGuard constructs the apiserver-event-churn-guard check,
// resolving env knobs once at construction.
func NewAPIServerEventChurnGuard(d *probefw.Deps) probefw.Check {
	return &apiserverEventChurnGuardCheck{
		Deps:           d,
		gcEnabled:      envx.Gate("NODE_AUTOMATION_EVENT_STORM_GC_ENABLED", true),
		totalThreshold: eventChurnTotalThreshold,
	}
}

type eventFlooderGroup struct {
	involvedObj     string
	involvedObjNorm string
	reason          string
	objCount        int
	recentHits      int
}

func (p *apiserverEventChurnGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, eventChurnEventCooldown)

	threshold := p.totalThreshold
	if threshold <= 0 {
		threshold = eventChurnTotalThreshold
	}

	var rep probefw.SweepReport
	var flooderRep probefw.SweepReport
	var writeRep probefw.SweepReport

	events, eventsErr := p.AllEvents(ctx)
	if eventsErr != nil {
		flooderRep.CarryLedgerTo(&p.flooderEmitted, "event list error", &rep, nil)
		rep.InfraErr(fmt.Errorf("list cluster events: %w", eventsErr))
	} else {
		eventChurnTotalGauge.Set(float64(len(events)))
		p.evaluateEventFlooders(log, events, threshold, now, &flooderRep, &rep)
	}
	flooderRep.Close(&p.flooderEmitted, eventChurnFlooderGauge.DeleteLabelValues)

	runWriteProm, gateErr := p.ShouldRunAPIServerPromQL(ctx)
	switch {
	case !runWriteProm && gateErr != nil:
		log.V(1).Info("apiserver-event-churn-guard: PromQL write-churn query unavailable",
			"error", gateErr)
		writeRep.CarryLedgerTo(&p.writeEmitted, "prometheus unavailable", &rep, nil)
	case !runWriteProm:
		log.V(1).Info("apiserver-event-churn-guard: hosted control plane without apiserver metrics — skipping write-churn query")
	default:
		sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{{Name: "event_write_churn", Query: eventChurnWriteQuery}},
		})
		if !sw.OK() {
			log.V(1).Info("apiserver-event-churn-guard: PromQL write-churn query unavailable",
				"error", sw.Err)
			writeRep.CarryLedgerTo(&p.writeEmitted, "prometheus unavailable", &rep, nil)
		} else {
			for _, s := range sw.At(0).Samples {
				if s.Value < eventChurnWriteRateThreshold {
					continue
				}
				res := s.Label("resource")
				if res == "" {
					res = "-"
				}
				client := s.Label("client")
				if client == "" {
					client = "-"
				}
				key := res + "|" + client
				writeRep.Set(eventChurnWriteChurnGauge, s.Value, key, []string{res, client})
				rep.Find(fmt.Sprintf("write churn %s (%s) %.1f/s", res, client, s.Value))
			}
		}
	}
	writeRep.Close(&p.writeEmitted, eventChurnWriteChurnGauge.DeleteLabelValues)

	if eventsErr == nil && p.gcEnabled && len(events) > threshold {
		p.gcStaleEvents(ctx, log, events, now, &rep)
	}

	if eventsErr == nil {
		p.emitEventChurnEvent(ctx, log, rep.Findings(), now)
	}

	return rep.Verdict("apiserver event churn: ", ", ")
}

func (p *apiserverEventChurnGuardCheck) evaluateEventFlooders(log logr.Logger, events []corev1.Event,
	threshold int, now time.Time, flooderRep, rep *probefw.SweepReport) {

	groupsMap := map[string]*eventFlooderGroup{}
	nextHistory := make(map[types.UID][]eventCountSample, len(events))
	for i := range events {
		e := &events[i]
		inv := formatEventInvolvedObject(e.InvolvedObject)
		reason := e.Reason
		if reason == "" {
			reason = "-"
		}
		key := inv + "|" + reason
		g, ok := groupsMap[key]
		if !ok {
			g = &eventFlooderGroup{
				involvedObj:     inv,
				involvedObjNorm: formatEventInvolvedObjectLabel(e.InvolvedObject),
				reason:          reason,
			}
			groupsMap[key] = g
		}
		g.objCount++
		g.recentHits += p.recentEventHits(e, now, nextHistory)
	}
	p.eventCountHistory = nextHistory

	groups := make([]*eventFlooderGroup, 0, len(groupsMap))
	for _, g := range groupsMap {
		groups = append(groups, g)
	}
	slices.SortFunc(groups, func(a, b *eventFlooderGroup) int {
		if c := cmp.Compare(b.objCount, a.objCount); c != 0 {
			return c
		}
		if c := cmp.Compare(b.recentHits, a.recentHits); c != 0 {
			return c
		}
		if c := cmp.Compare(a.involvedObj, b.involvedObj); c != 0 {
			return c
		}
		return cmp.Compare(a.reason, b.reason)
	})

	stormTotal := len(events) > threshold
	if stormTotal {
		rep.Find(fmt.Sprintf("cluster events=%d (>%d)", len(events), threshold))
	}

	type normBucket struct {
		normObj string
		reason  string
		count   int
	}
	gaugeBuckets := map[string]*normBucket{}
	var gaugeOrder []string

	emitted := 0
	for _, g := range groups {
		if emitted >= eventChurnTopFlooders {
			break
		}
		breach := stormTotal ||
			g.objCount >= eventChurnFlooderObjectThreshold ||
			g.recentHits >= eventChurnFlooderCountThreshold
		if !breach {
			continue
		}
		gKey := g.involvedObjNorm + "|" + g.reason
		b, ok := gaugeBuckets[gKey]
		if !ok {
			b = &normBucket{normObj: g.involvedObjNorm, reason: g.reason}
			gaugeBuckets[gKey] = b
			gaugeOrder = append(gaugeOrder, gKey)
		}
		b.count += g.objCount

		rep.Find(fmt.Sprintf("flooder %s reason=%s objs=%d recent=%d",
			g.involvedObj, g.reason, g.objCount, g.recentHits))
		log.V(1).Info("apiserver event flooder",
			"involvedObject", g.involvedObj, "reason", g.reason,
			"objs", g.objCount, "recent", g.recentHits)
		emitted++
	}
	for _, gKey := range gaugeOrder {
		b := gaugeBuckets[gKey]
		flooderRep.Set(eventChurnFlooderGauge, float64(b.count), gKey, []string{b.normObj, b.reason})
	}
}

func eventChurnListOpts() metav1.ListOptions {
	return metav1.ListOptions{
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
	}
}

func formatEventInvolvedObject(ref corev1.ObjectReference) string {
	kind := ref.Kind
	if kind == "" {
		kind = "Object"
	}
	name := ref.Name
	if name == "" {
		name = "unknown"
	}
	if ref.Namespace == "" {
		return kind + "/" + name
	}
	return kind + "/" + ref.Namespace + "/" + name
}

// formatEventInvolvedObjectLabel normalizes InvolvedObject to Kind/namespace
// (or Kind for cluster-scoped objects) so ephemeral Pod/Job names do not
// grow TSDB series cardinality unboundedly.
func formatEventInvolvedObjectLabel(ref corev1.ObjectReference) string {
	kind := ref.Kind
	if kind == "" {
		kind = "Object"
	}
	if ref.Namespace == "" {
		return kind
	}
	return kind + "/" + ref.Namespace
}

func (p *apiserverEventChurnGuardCheck) gcStaleEvents(ctx context.Context,
	log logr.Logger, events []corev1.Event, now time.Time, rep *probefw.SweepReport) {

	gcKey := probefw.SelfHealKey(CheckNameAPIServerEventChurnGuard, "event-gc")
	if p.Heals.CooledDown(gcKey, eventChurnGCCooldown, now) {
		return
	}

	type oldEvent struct {
		ev *corev1.Event
		ts time.Time
	}
	var candidates []oldEvent
	dupGroups := map[string][]oldEvent{}

	for i := range events {
		e := &events[i]
		if e.DeletionTimestamp != nil {
			continue
		}
		ts := k8sevents.EventTime(e)
		if ts.IsZero() || now.Sub(ts) <= eventChurnGCMinAge {
			// Preserve all recent Events (especially recent Warning Events).
			continue
		}
		if e.Type == corev1.EventTypeNormal {
			candidates = append(candidates, oldEvent{ev: e, ts: ts})
			continue
		}
		// For old non-Normal (e.g. Warning) events, preserve unique and newest
		// entries per (namespace, involvedObject, reason); only older
		// duplicates become GC candidates.
		groupKey := e.Namespace + "|" + formatEventInvolvedObject(e.InvolvedObject) + "|" + e.Reason
		dupGroups[groupKey] = append(dupGroups[groupKey], oldEvent{ev: e, ts: ts})
	}

	for _, grp := range dupGroups {
		if len(grp) <= 1 {
			continue
		}
		slices.SortFunc(grp, func(a, b oldEvent) int {
			if c := a.ts.Compare(b.ts); c != 0 {
				return c
			}
			return cmp.Compare(a.ev.Name, b.ev.Name)
		})
		// Keep newest (last element), GC older duplicates.
		candidates = append(candidates, grp[:len(grp)-1]...)
	}

	if len(candidates) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b oldEvent) int {
		if c := a.ts.Compare(b.ts); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ev.Namespace, b.ev.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.ev.Name, b.ev.Name)
	})

	if len(candidates) > eventChurnGCMaxDeletesPerSweep {
		candidates = candidates[:eventChurnGCMaxDeletesPerSweep]
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerEventChurnGuard)
	deleted := 0
gcLoop:
	for _, c := range candidates {
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    c.ev,
			Action: "gc-stale-event",
			Now:    now,
			Policy: p.Policy,
		}, func(dctx context.Context) error {
			return p.CS.CoreV1().Events(c.ev.Namespace).Delete(dctx, c.ev.Name,
				kube.UIDDeleteOptions(c.ev.UID, ""))
		})
		switch {
		case apierrors.IsNotFound(err) || apierrors.IsConflict(err):
			continue
		case apierrors.IsForbidden(err):
			log.Info("WARN: event storm GC delete forbidden (RBAC)",
				"event", c.ev.Namespace+"/"+c.ev.Name)
			break gcLoop
		case err != nil:
			p.IncError(ctx)
			log.Error(err, "event storm GC delete failed",
				"event", c.ev.Namespace+"/"+c.ev.Name)
			continue
		}
		if !executed {
			continue
		}
		deleted++
	}

	if deleted > 0 {
		p.InvalidateEvents(ctx)
		p.Heals.Stamp(gcKey, now)
		rep.Find(fmt.Sprintf("healed: gc'd %d stale events", deleted))
		log.Info("ACTION: emergency GC'd stale cluster Events", "deleted", deleted)
	}
}

func (p *apiserverEventChurnGuardCheck) emitEventChurnEvent(ctx context.Context,
	log logr.Logger, findings []string, now time.Time) {

	if len(findings) == 0 {
		return
	}
	ck := probefw.SelfHealKey(CheckNameAPIServerEventChurnGuard, "event")
	msg := "apiserver event churn: " + strings.Join(findings, "; ")
	if len(msg) > 1024 {
		msg = msg[:1021] + "..."
	}
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, eventChurnEventCooldown, 20, p.Name, now)
	em.OnError = func() { p.IncError(ctx) }
	em.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      "apiserver-event-churn-" + now.Format("20060102-150405"),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason: eventChurnEventReason,
		Note:   msg,
	})
}

func eventTotalHits(e *corev1.Event) int {
	if e.Count > 0 {
		return int(e.Count)
	}
	if e.Series != nil && e.Series.Count > 0 {
		return int(e.Series.Count)
	}
	return 1
}

func eventFirstTime(e *corev1.Event) time.Time {
	if !e.FirstTimestamp.IsZero() {
		return e.FirstTimestamp.Time
	}
	return e.CreationTimestamp.Time
}

// recentEventHits estimates how many occurrences of e fell inside
// [now-eventChurnRecentWindow, now]. Long-lived recurring Events accumulate
// e.Count over days (e.g. a periodic 3m check reaching Count=1223 over 62h);
// counting lifetime e.Count as 30m hits causes chronic false positives, while
// per-UID sample delta tracking still catches sudden bursts on old Events.
func (p *apiserverEventChurnGuardCheck) recentEventHits(e *corev1.Event, now time.Time,
	nextHistory map[types.UID][]eventCountSample) int {

	last := k8sevents.EventTime(e)
	if d := now.Sub(last); d < 0 || d > eventChurnRecentWindow {
		return 0
	}
	hits := eventTotalHits(e)
	first := eventFirstTime(e)
	winStart := now.Add(-eventChurnRecentWindow)

	// When the Event's whole span fits inside the 30m window (or has no
	// earlier start timestamp), all hits happened recently.
	if first.IsZero() || !first.Before(winStart) || !last.After(first) {
		return hits
	}

	var kept []eventCountSample
	if e.UID != "" {
		for _, s := range p.eventCountHistory[e.UID] {
			if d := now.Sub(s.at); d > 0 && d <= eventChurnRecentWindow && s.count <= hits {
				kept = append(kept, s)
			}
		}
		if len(kept) > 0 {
			nextHistory[e.UID] = append(slices.Clone(kept), eventCountSample{at: now, count: hits})
		} else {
			nextHistory[e.UID] = []eventCountSample{{at: now, count: hits}}
		}
	}

	if len(kept) > 0 {
		oldest := kept[0]
		recent := hits - oldest.count
		if oldest.at.After(winStart) && oldest.at.After(first) {
			preSpan := oldest.at.Sub(first)
			tail := oldest.at.Sub(winStart)
			recent += int(math.Ceil(float64(oldest.count) * float64(tail) / float64(preSpan)))
		}
		if recent < 0 {
			return 0
		}
		if recent > hits {
			return hits
		}
		return recent
	}

	span := last.Sub(first)
	overlapEnd := last
	if now.Before(overlapEnd) {
		overlapEnd = now
	}
	overlap := overlapEnd.Sub(winStart)
	if overlap <= 0 {
		return 1
	}
	est := int(math.Ceil(float64(hits) * float64(overlap) / float64(span)))
	if est < 1 {
		return 1
	}
	if est > hits {
		return hits
	}
	return est
}
