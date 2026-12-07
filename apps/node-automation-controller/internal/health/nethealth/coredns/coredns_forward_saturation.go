// coredns_forward_saturation.go — the coredns-forward-saturation
// check (P1.7b): CoreDNS's forward plugin rejecting concurrent
// upstream queries (coredns_forward_max_concurrent_rejects_total
// climbing) means the resolver pool is saturated — every rejected
// query is a client-visible DNS timeout, and under an API/apiserver
// storm the blast radius is the whole cluster's name resolution.
//
// Signature: sum(rate(coredns_forward_max_concurrent_rejects_total
// [5m])) > 0 persisting >=5m. Past the window the check:
//   - emits node_automation_coredns_forward_saturation + one deduped
//     cluster Event,
//   - stamps kube.AnnoCoreDNSBoostUntil (now+30m) on the
//     kube-system/coredns Deployment — the coredns-patcher reads
//     the stamp and adds COREDNS_SATURATION_BOOST_REPLICAS to the
//     proportional replica pin while it is fresh,
//   - bumps .spec.replicas immediately by the same boost amount so
//     relief does not wait for the next patcher reconcile.
//
// The annotation IS the persisted cooldown: the boost action only
// fires when the stamp is absent or expired, so a re-detection
// inside the window re-arms the gauge/event but never double-
// bumps replicas. The patch goes through heal.FluxPatchGate — the
// Deployment is k0s/GitOps-owned and a Git source pinning replicas
// would otherwise ping-pong the bump every sweep.
package coredns

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"math"
	"strconv"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// coreDNSForwardSaturationCheck is the forward-reject detector +
// replica-boost healer.
type coreDNSForwardSaturationCheck struct {
	*probefw.Deps

	// seen tracks the reject signature's first-seen sweep — the
	// persistence window; pruned on recovery.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger.
	emitted state.GaugeLedger[string]
	// eventHealed dedupes the cluster Event per window.
	eventHealed state.CooldownSet
	// ndotsEventCooldown dedupes CoreDNSNdotsAmplification events per workload (6h).
	ndotsEventCooldown state.CooldownSet
	// corefileEmitted tracks node_automation_coredns_config_risk series.
	corefileEmitted state.GaugeLedger[string]
	// corefileEventCooldown dedupes CoreDNSCorefileRisk events (6h).
	corefileEventCooldown state.CooldownSet
	// conntrackAAAAEmitted tracks node_automation_coredns_conntrack_aaaa_posture_risk series.
	conntrackAAAAEmitted state.GaugeLedger[string]
	// conntrackEventCooldown dedupes DNSConntrackAAAARaceRisk events (6h).
	conntrackEventCooldown state.CooldownSet
	// boostReplicas is COREDNS_SATURATION_BOOST_REPLICAS resolved
	// at construction — the SAME knob the coredns-patcher reads,
	// so the check's one-shot bump and the patcher's steady-state
	// boost can never drift apart.
	boostReplicas int32
	// marshalFn overrides json.Marshal in unit tests (nil = json.Marshal).
	marshalFn func(any) ([]byte, error)
}

// NewCoreDNSForwardSaturationCheck builds the check.
func NewCoreDNSForwardSaturationCheck(d *probefw.Deps) probefw.Check {
	return &coreDNSForwardSaturationCheck{Deps: d,
		boostReplicas: int32(envx.GetenvIntMin(
			"COREDNS_SATURATION_BOOST_REPLICAS", 2, 0))}
}

const (
	CheckNameCoreDNSForwardSaturation = "coredns-forward-saturation"

	// The reject signature must hold this long before relief —
	// a single burst of concurrent queries is normal.
	coreDNSFwdSatMinAge = 5 * time.Minute
	// One cluster Event per window.
	coreDNSFwdSatEventCooldown = 30 * time.Minute
	// The boost window stamped on the Deployment — the patcher's
	// replica boost and this check's one-shot bump share it.
	coreDNSFwdSatBoostWindow = 30 * time.Minute
	// coreDNSFwdSatBoostWindow doubles as the heal-budget cooldown —
	// one boost grant per window matches the stamp's own semantics.
)

var (
	// coredns-forward-saturation — 1 while forward rejects
	// persist past the window.
	coreDNSForwardSaturationGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_coredns_forward_saturation",
		Help: "1 while CoreDNS forward max_concurrent rejects persist past the window — coredns-forward-saturation.",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSForwardSaturationGauge)
}

// coreDNSFwdSatRejectsQuery is the PromQL read: rejected concurrent
// forward queries per second over 5m.
const coreDNSFwdSatRejectsQuery = `sum(rate(coredns_forward_max_concurrent_rejects_total[5m]))`

// Run evaluates forward saturation and the ndots amplification audit
// on every sweep, then reconciles the emitted gauge and returns the verdict.
func (p *coreDNSForwardSaturationCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventHealed.PruneExpired(now, coreDNSFwdSatEventCooldown)
	p.ndotsEventCooldown.PruneExpired(now, coreDNSNdotsEventCooldown)
	p.corefileEventCooldown.PruneExpired(now, coreDNSCorefileEventCool)
	p.conntrackEventCooldown.PruneExpired(now, coreDNSConntrackEventCooldown)
	var rep, corefileRep, conntrackAAAARep probefw.SweepReport

	p.auditCorefilePosture(ctx, log, now, &rep, &corefileRep)

	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "rejects", Query: coreDNSFwdSatRejectsQuery, Optional: true},
			{Name: "nxdomain_ratio", Query: coreDNSNXDOMAINRatioQuery, Optional: true},
			{Name: "qps", Query: coreDNSQPSQuery, Optional: true},
			{Name: "conntrack_insert_failed", Query: coreDNSConntrackInsertFailedQuery, Optional: true},
		},
		Report: &rep,
		Ledger: &p.emitted,
	})
	if sw.Skipped() || sw.Err != nil {
		reason := "prometheus unavailable"
		switch {
		case sw.CircuitOpen:
			reason = "prometheus circuit open"
		case sw.Unconfigured:
			reason = "prometheus unconfigured"
		}
		corefileRep.Close(&p.corefileEmitted, coreDNSConfigRiskGauge.DeleteLabelValues)
		conntrackAAAARep.CarryLedgerTo(&p.conntrackAAAAEmitted, reason, &rep, nil)
		conntrackAAAARep.Close(&p.conntrackAAAAEmitted, coreDNSConntrackAAAARiskGauge.DeleteLabelValues)
		return rep.Result(&p.emitted,
			coreDNSForwardSaturationGauge.DeleteLabelValues,
			"coredns forward saturation: ", ", ")
	}

	p.evalForwardSaturation(ctx, log, now, &rep, sw.At(0))
	p.auditNdotsAmplification(ctx, log, now, &rep, sw.At(1), sw.At(2))
	p.auditConntrackAAAARace(ctx, log, now, &rep, &conntrackAAAARep, sw.At(3))

	corefileRep.Close(&p.corefileEmitted, coreDNSConfigRiskGauge.DeleteLabelValues)
	conntrackAAAARep.Close(&p.conntrackAAAAEmitted, coreDNSConntrackAAAARiskGauge.DeleteLabelValues)
	return rep.Result(&p.emitted,
		coreDNSForwardSaturationGauge.DeleteLabelValues,
		"coredns forward saturation: ", ", ")
}

func (p *coreDNSForwardSaturationCheck) evalForwardSaturation(ctx context.Context,
	log logr.Logger, now time.Time, rep *probefw.SweepReport, q probefw.PromQueryResult) {

	if q.Err != nil {
		// Inconclusive, not clear — carry held tuples forward so a
		// scrape flap cannot flap a live saturation off.
		for k, lv := range p.emitted.Last() {
			rep.Carry(k, lv)
		}
		rep.InfraErr(fmt.Errorf("coredns forward saturation query: %w", q.Err))
		return
	}
	saturated := sumSamples(q.Samples) > 0
	if !saturated {
		p.seen.Forget("coredns")
		return
	}
	first, _ := p.seen.Observe("coredns", now)
	if now.Sub(first) < coreDNSFwdSatMinAge {
		return
	}

	key := "kube-system/coredns"
	rep.Flag(coreDNSForwardSaturationGauge, key,
		[]string{"kube-system", "coredns"})
	rep.Find(key)
	p.emitSaturationEvent(ctx, log, now)
	p.boostCoreDNS(ctx, log, now)
}

// emitSaturationEvent fires ONE deduped Warning event per window.
func (p *coreDNSForwardSaturationCheck) emitSaturationEvent(ctx context.Context,
	log logr.Logger, now time.Time) {

	ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "event")
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventHealed, coreDNSFwdSatEventCooldown, 0, p.Name, now)
	em.OnError = func() { p.IncError(ctx) }
	em.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      "coredns-forward-saturation-" + now.Format("20060102-150405"),
		Namespace: "kube-system",
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  "kube-system",
			Name:       "coredns",
		},
		Reason: "CoreDNSForwardSaturation",
		Note:   "coredns forward max_concurrent rejects sustained — replica boost window stamped",
	})
}

// boostCoreDNS stamps AnnoCoreDNSBoostUntil (now+boost window) and
// bumps .spec.replicas by the boost amount — but only when the
// existing stamp is absent or expired (the stamp IS the persisted
// cooldown). The write goes through heal.FluxPatchGate: the
// Deployment is k0s-owned and a Git-pinned replica count would
// otherwise ping-pong the bump.
func (p *coreDNSForwardSaturationCheck) boostCoreDNS(ctx context.Context,
	log logr.Logger, now time.Time) {

	dep, err := p.Deployment(ctx, "kube-system", "coredns")
	switch {
	case err != nil:
		p.IncError(ctx)
		log.Info("WARN: coredns boost deployment get failed", "error", err)
		return
	case dep == nil:
		return
	}
	if until, ok := kube.AnnoTimeCtx(ctx, dep, kube.AnnoCoreDNSBoostUntil); ok &&
		now.Before(until) {
		return // boost window still fresh — stamp is the cooldown
	}
	if p.boostReplicas <= 0 {
		return // operator disabled the bump — the stamp alone buys nothing
	}
	// The replica bump is a live-workload write — it must pass the
	// shared maintenance mutex + heal budget like every other
	// destructive-adjacent act (fail closed on unverifiable).
	ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "boost")
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: coreDNSFwdSatBoostWindow, Now: now})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return
	case !proceed:
		return
	}
	until := now.Add(coreDNSFwdSatBoostWindow).UTC().Format(time.RFC3339)
	current := int32(0)
	if dep.Spec.Replicas != nil {
		current = *dep.Spec.Replicas
	}
	// Staircase guard: never compound a previous saturation boost on top of
	// an already-boosted replica count across consecutive boost windows.
	base := current
	// The patcher may have written a fresh base earlier in this same
	// sweep — EffectiveAnno reads the overlay before the snapshot's
	// own map, so a stale dep copy cannot compound a new boost on top
	// of an already-boosted replica count.
	if raw := kube.EffectiveAnno(ctx, dep, kube.AnnoCoreDNSBoostBase); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 32); err == nil && parsed > 0 {
			base = int32(parsed)
		}
	}
	boosted := max(current, base+p.boostReplicas)
	marshal := p.marshalFn
	if marshal == nil {
		marshal = func(v any) ([]byte, error) { return json.Marshal(v) }
	}
	payload, err := marshal(map[string]any{
		"spec": map[string]any{"replicas": boosted},
		"metadata": map[string]any{"annotations": map[string]any{
			kube.AnnoCoreDNSBoostUntil: until,
			kube.AnnoCoreDNSBoostBase:  strconv.FormatInt(int64(base), 10),
		}},
	})
	if err != nil {
		p.RefundGrant(ctx, now) // no patch attempted — hand the token back
		p.IncError(ctx)
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCoreDNSForwardSaturation)
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           dep,
		Action:        "coredns-boost-replicas",
		Now:           now,
		Policy:        p.Policy,
		FluxKind:      "deployment",
		FluxKey:       CheckNameCoreDNSForwardSaturation + ":kube-system/coredns",
		BudgetGranted: true,
	}, func(pctx context.Context) error {
		_, err := p.CS.AppsV1().Deployments("kube-system").Patch(pctx,
			"coredns", types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			p.IncError(ctx)
			log.Error(perr, "coredns boost patch failed")
		}
		return
	}
	if !executed {
		return
	}
	p.Heals.Stamp(ck, now)
	log.Info("ACTION: coredns forward saturation boost",
		"replicas", current, "->", boosted, "boostUntil", until)
	// Mirror the landed annotation without mutating shared Deployment.Spec.
	kube.RecordAnnoPatch(ctx, dep, payload)
	p.InvalidateDeployments(ctx)
}

// sumSamples totals a PromQuery result — the scalar query returns
// at most one sample, but summing keeps a multi-series surprise
// from silently under-reading. (Local copy: the watchdogs helper
// is package-private.)
func sumSamples(samples []promq.Sample) float64 {
	total := 0.0
	for _, s := range samples {
		total += s.Value
	}
	return total
}

const (
	coreDNSNXDOMAINRatioQuery = `sum(rate(coredns_dns_responses_total{rcode="NXDOMAIN"}[10m])) / sum(rate(coredns_dns_responses_total[10m]))`
	coreDNSQPSQuery           = `sum(rate(coredns_dns_responses_total[10m]))`

	coreDNSNXDOMAINRatioThreshold = 0.40
	coreDNSQPSThreshold           = 50.0
	coreDNSNdotsAuditMinReplicas  = int32(3)
	coreDNSNdotsEventCooldown     = 6 * time.Hour
	coreDNSNdotsEventReason       = "CoreDNSNdotsAmplification"
)

var coreDNSNXDOMAINRatioGauge = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "node_automation_coredns_nxdomain_ratio",
	Help: "Current CoreDNS NXDOMAIN response ratio over 10m (sum(rate(coredns_dns_responses_total{rcode=\"NXDOMAIN\"}[10m])) / sum(rate(coredns_dns_responses_total[10m]))).",
})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSNXDOMAINRatioGauge)
}

func (p *coreDNSForwardSaturationCheck) auditNdotsAmplification(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	ratioQ, qpsQ probefw.PromQueryResult,
) {
	if ratioQ.Err != nil || qpsQ.Err != nil {
		err := ratioQ.Err
		if err == nil {
			err = qpsQ.Err
		}
		log.Info("WARN: coredns ndots audit PromQL query failed", "error", err)
		rep.InfraErr(fmt.Errorf("coredns ndots audit query: %w", err))
		return
	}

	ratio := sumSamples(ratioQ.Samples)
	qps := sumSamples(qpsQ.Samples)
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 {
		ratio = 0
	}
	if math.IsNaN(qps) || math.IsInf(qps, 0) || qps < 0 {
		qps = 0
	}
	coreDNSNXDOMAINRatioGauge.Set(ratio)

	if ratio <= coreDNSNXDOMAINRatioThreshold || qps <= coreDNSQPSThreshold {
		return
	}

	deps, err := p.AllDeployments(ctx)
	if err != nil {
		rep.InfraErr(fmt.Errorf("list deployments for ndots audit: %w", err))
		return
	}
	stss, err := p.AllStatefulSets(ctx)
	if err != nil {
		rep.InfraErr(fmt.Errorf("list statefulsets for ndots audit: %w", err))
		return
	}

	type ndotsOffender struct {
		kind     string
		ns       string
		name     string
		uid      types.UID
		replicas int32
	}
	var offenders []ndotsOffender

	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		replicas := int32(1)
		if dep.Spec.Replicas != nil {
			replicas = *dep.Spec.Replicas
		}
		if replicas < coreDNSNdotsAuditMinReplicas {
			continue
		}
		if hasNdotsDNSOption(dep.Spec.Template.Spec) {
			continue
		}
		offenders = append(offenders, ndotsOffender{
			kind:     "Deployment",
			ns:       dep.Namespace,
			name:     dep.Name,
			uid:      dep.UID,
			replicas: replicas,
		})
	}

	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil {
			continue
		}
		replicas := int32(1)
		if sts.Spec.Replicas != nil {
			replicas = *sts.Spec.Replicas
		}
		if replicas < coreDNSNdotsAuditMinReplicas {
			continue
		}
		if hasNdotsDNSOption(sts.Spec.Template.Spec) {
			continue
		}
		offenders = append(offenders, ndotsOffender{
			kind:     "StatefulSet",
			ns:       sts.Namespace,
			name:     sts.Name,
			uid:      sts.UID,
			replicas: replicas,
		})
	}

	for _, o := range offenders {
		rep.Find(fmt.Sprintf("%s/%s/%s missing ndots", o.kind, o.ns, o.name))
		p.emitNdotsAuditEvent(ctx, log, now, o.kind, o.ns, o.name, o.uid, o.replicas, ratio, qps)
	}
}

func hasNdotsDNSOption(spec corev1.PodSpec) bool {
	if spec.DNSPolicy == corev1.DNSDefault || spec.DNSPolicy == corev1.DNSNone {
		return true
	}
	if spec.DNSConfig == nil {
		return false
	}
	for _, opt := range spec.DNSConfig.Options {
		if opt.Name == "ndots" {
			return true
		}
	}
	return false
}

func (p *coreDNSForwardSaturationCheck) emitNdotsAuditEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	kind, ns, name string,
	uid types.UID,
	replicas int32,
	ratio, qps float64,
) {
	ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "ndots/"+kind+"/"+ns+"/"+name)
	probefw.EmitWarningDeduped(ctx, p.CS, log, &p.ndotsEventCooldown, ck, coreDNSNdotsEventCooldown, now, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("coredns-ndots."+kind+"."+ns+"."+name, kind+"/"+ns+"/"+name, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason: coreDNSNdotsEventReason,
		Note: fmt.Sprintf(
			"CoreDNS NXDOMAIN ratio %.2f (>%.2f) at %.1f QPS; %s %s/%s (%d replicas) lacks spec.template.spec.dnsConfig.options[name=ndots] — consider setting ndots:2 to reduce search-path DNS amplification",
			ratio, coreDNSNXDOMAINRatioThreshold, qps, kind, ns, name, replicas),
		ReportingInstance: p.Name,
	})
}
